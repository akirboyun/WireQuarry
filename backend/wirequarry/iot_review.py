"""Read-only, capture-scoped packet evidence. No DNS or vendor lookups over the network."""
import re
import struct
from collections import Counter
from contextlib import ExitStack

import dpkt
from sqlalchemy import case, func, or_

from . import queries
from .capture import Frame, decode
from .device_identifier import clean_name, unicast
from .dhcp_evidence import MESSAGES, read_message
from .finding_context import assessment
from .iot_protocols import delivery, device_signal, discovery, infer, local
from .models import packets, sensitive_findings, http_transactions

PORTS = (6666, 6667, 7000, 20002, 54321, 1900, 5353)
KINDS = ('unicast', 'broadcast', 'multicast', 'unknown')
UPDATE = re.compile(rb'(?i)(?:^|[/_.-])(?:firmware|ota|fwupdate|sysupgrade)(?:$|[/_.-])|\.(?:bin|ota|trx|img)$')


def payload(raw, row):
    if raw is None or row.raw_ref is None or not row.captured_length:
        return None
    try:
        raw.seek(row.raw_ref)
        data = raw.read(row.captured_length)
        if len(data) == row.captured_length:
            pkt = decode(Frame(row.ts, row.length, row.linktype, data))
            pkt.app_protocol = row.app_protocol
            return pkt
    except (OSError, dpkt.UnpackError, ValueError, struct.error, IndexError, TypeError):
        pass
    return None


def events(raw, row, state):
    """Correlate only within a source MAC, in timestamp order."""
    source = row.src_mac
    if row.app_protocol == 'DHCP':
        message = read_message(raw, row) if raw else None
        if message:
            client, kind, hostname, requested = message
            if client and client.hex(':') != source:
                return
            if hostname and len(state['names']) < 64:
                state['names'].add(hostname)
            yield 'DHCP', MESSAGES.get(kind, str(kind)), requested, None, None
        return
    if row.protocol == 'UDP' and (row.src_port in PORTS or row.dst_port in PORTS):
        pkt = payload(raw, row)
        if not pkt:
            return
        if row.app_protocol == 'mDNS':
            try:
                dns = dpkt.dns.DNS(pkt.payload)
                if dns.qr and dns.an:
                    for rr in [*dns.an, *dns.ar]:
                        if rr.type in (1, 28) and isinstance(rr.name, str) and len(state['names']) < 64:
                            state['names'].add(clean_name(rr.name))
                    yield 'mDNS', None, None, None, None
            except (ValueError, dpkt.UnpackError, IndexError, struct.error, AttributeError):
                pass
            return
        kind = discovery(pkt)
        if kind:
            if device_signal(pkt, kind):
                state['signals'].add(kind)
            channel = 'Tuya' if kind.startswith('Tuya') else kind
            previous = state.get(channel)
            if device_signal(pkt, kind) or kind == 'SSDP':
                if previous:
                    old, ts, packet_id = previous
                    if old != kind and old.startswith('Tuya') and kind.startswith('Tuya'):
                        yield 'format', old + ' → ' + kind, None, row.ts - ts, packet_id
                    elif old == kind and row.ts - ts >= 30:
                        yield 'gap', kind, None, row.ts - ts, packet_id
                state[channel] = kind, row.ts, row.id
            yield 'discovery', kind, None, None, None
    elif row.app_protocol == 'HTTP':
        pkt = payload(raw, row)
        if not pkt:
            return
        first = pkt.payload[:4096].split(b'\r\n', 1)[0].split()
        if len(first) == 3 and first[0] == b'GET' and first[2].startswith(b'HTTP/'):
            path = first[1].split(b'?', 1)[0].split(b'#', 1)[0]
            if UPDATE.search(path):
                yield 'firmware', 'HTTP GET', None, None, None


def review(conn, directory, sid, hidden, view, mode, device, page, size):
    p = packets.c
    base = queries.packet_query(sid, hidden, include_device_names=False)
    stmt = base.with_only_columns(p.id, p.ts, p.stream_id, p.length, p.src_mac, p.dst_mac,
        p.src_ip, p.dst_ip, p.app_protocol, p.protocol, p.src_port, p.dst_port, p.raw_ref,
        p.captured_length, p.linktype)
    if device:
        stmt = stmt.where((p.src_mac == device) | (p.dst_mac == device) | (p.protocol == 'ARP'))
    if view == 'findings':
        f = sensitive_findings.c
        stmt = stmt.join(sensitive_findings, (f.packet_id == p.id) & (f.session_id == sid)).add_columns(f.result)
        stmt = stmt.order_by(p.ts, p.id, f.id)
    elif view == 'flows':
        stmt = stmt.order_by(p.stream_id, p.ts, p.id)
    else:
        stmt = stmt.order_by(p.ts, p.id)
    profiles = {}
    if view == 'devices':
        profiles = {d['mac']: d for d in queries.device_list(conn, sid, hidden, with_risk=False)}
    counts, sources, stats, machines = Counter(), set(), {}, {}
    common = None
    total = unreadable = truncated = 0
    items = []
    start = (page - 1) * size

    def emit(record):
        nonlocal total
        if start <= total < start + size:
            items.append(record)
        total += 1

    def observe(src, dst, layer, packet_id, amount, cut):
        nonlocal truncated, common
        kind = delivery(dst, layer)
        counts[kind] += amount
        if kind == 'unicast':
            if unicast(src):
                sources.add(src)
            endpoints = {dst, src} if unicast(src) else {dst}
            common = endpoints if common is None else common & endpoints
        truncated += cut
        if view == 'devices' and (not mode or mode == kind):
            for addr in {src, dst}:
                if not unicast(addr) or (device and device != addr):
                    continue
                if addr not in stats:
                    stats[addr] = dict(packet=packet_id, counts=Counter(), sent=0, received=0)
                info = stats[addr]
                info['packet'] = min(info['packet'], packet_id)
                info['counts'][kind] += amount
                info['sent' if addr == src else 'received'] += amount
        return kind

    aggregate = view in ('devices', 'timeline')
    if aggregate:
        # Keep ordinary traffic in SQL. Read each ARP frame for legacy Ethernet addresses.
        group = stmt.order_by(None).where(p.protocol != 'ARP').with_only_columns(
            p.src_mac, p.dst_mac, p.linktype, func.min(p.id), func.count(),
            func.sum(case((func.coalesce(p.captured_length, 0) < p.length, 1), else_=0))
        ).group_by(p.src_mac, p.dst_mac, p.linktype)
        for values in conn.execute(group.execution_options(yield_per=1000)):
            observe(*values)
        stmt = stmt.where(or_(p.protocol == 'ARP', p.app_protocol.in_(
            ('DHCP', 'mDNS', 'HTTP') if view == 'timeline' else ('DHCP', 'mDNS')),
            (p.protocol == 'UDP') & (p.src_port.in_(PORTS) | p.dst_port.in_(PORTS))))
    current = last_packet = None
    with ExitStack() as stack:
        try:
            raw = stack.enter_context((directory / f'{sid}.frames').open('rb'))
        except FileNotFoundError:
            raw = None
        for row in conn.execute(stmt.execution_options(yield_per=2000)):
            src, dst = row.src_mac, row.dst_mac
            if row.protocol == 'ARP' and row.linktype == 1:
                # Captures imported by earlier releases stored ARP THA instead of Ethernet DA.
                if raw and row.raw_ref is not None and (row.captured_length or 0) >= 14:
                    raw.seek(row.raw_ref)
                    header = raw.read(12)
                    src, dst = (header[6:].hex(':'), header[:6].hex(':')) if len(header) == 12 else (None, None)
                else:
                    dst = None
            kind = delivery(dst, row.linktype)
            if device and device not in (src, dst):
                continue
            if row.id != last_packet and (not aggregate or row.protocol == 'ARP'):
                observe(src, dst, row.linktype, row.id, 1, int((row.captured_length or 0) < row.length))
                last_packet = row.id
            if view != 'devices' and mode and mode != kind:
                continue
            def evidence():
                return dict(packet=row.id, ts=row.ts, flow=row.stream_id, src=src, dst=dst,
                            source=row.src_ip, target=row.dst_ip, protocol=row.app_protocol,
                            delivery=kind, size=row.length)
            if view == 'packets':
                emit(evidence() if start <= total < start + size else None)
            elif view == 'flows':
                if not current or row.stream_id != current['flow']:
                    current = dict(evidence(), counts=Counter(), packets=0, size=0)
                    emit(current)
                current['packets'] += 1
                current['size'] += row.length
                current['counts'][kind] += 1
            elif view == 'findings':
                if start <= total < start + size:
                    finding = row.result['finding']
                    pkt = payload(raw, row)
                    label = assessment(pkt.payload if pkt else b'', finding['match_offset'],
                                       finding['match_length'], row.app_protocol)
                    emit(dict(evidence(), event=label, detail=finding['rule_id']))
                else:
                    emit(None)
            else:
                if (device and src != device) or (not unicast(src) and row.app_protocol != 'HTTP'):
                    continue
                if not (row.app_protocol in ('HTTP', 'DHCP', 'mDNS') or (
                        row.protocol == 'UDP' and (row.src_port in PORTS or row.dst_port in PORTS))):
                    continue
                if src not in machines:
                    machines[src] = dict(names=set(), signals=set())
                state = machines[src]
                if raw is None or row.raw_ref is None:
                    unreadable += 1
                    continue
                for event, detail, requested, interval, previous in events(raw, row, state):
                    if view == 'timeline':
                        emit(dict(evidence(), event=event, detail=detail, requested=requested,
                                  interval=interval, previous=previous, local=local(row.dst_ip)))
    if view == 'timeline':
        # A request alone does not prove a download. Link only an unambiguous visible response.
        candidates = [item for item in items if item['event'] == 'firmware']
        if candidates:
            h = http_transactions.c
            response = base.join(http_transactions, (h.flow_id == p.stream_id) & (h.response_ts == p.ts)
                                 & (h.session_id == sid)).where(
                h.flow_id.in_({a['flow'] for a in candidates}), h.method == 'GET',
                h.ts.in_({a['ts'] for a in candidates}), p.app_protocol == 'HTTP'
            ).with_only_columns(h.flow_id, h.ts, h.status_code, p.id, p.dst_mac, h.id.label('transaction'))
            matches = {}
            for hit in conn.execute(response):
                matches.setdefault((hit.flow_id, hit.ts, hit.dst_mac), []).append(hit)
            for item in candidates:
                hits = matches.get((item['flow'], item['ts'], item['src']), [])
                if len(hits) == 1:
                    item.update(response=hits[0].id, status=hits[0].status_code, transaction=hits[0].transaction)
    if view == 'devices':
        for addr, info in sorted(stats.items(), key=lambda pair: -sum(pair[1]['counts'].values())):
            profile = profiles.get(addr, {})
            state = machines.get(addr, {})
            names, signals = state.get('names', set()), state.get('signals', set())
            detected = infer(names, profile.get('vendor'), signals)
            if detected == 'unknown' and profile.get('detected_type') in ('phone', 'iot'):
                detected = profile['detected_type']
            emit(dict(info, mac=addr, vendor=profile.get('vendor'), name=profile.get('custom_name'),
                      type=profile.get('custom_type') or detected, manual=bool(profile.get('custom_type')),
                      type_tr=profile.get('device_type_name'), type_en=profile.get('device_type_name_en'),
                      signals=sorted(signals), names=sorted(names)[:8]))
    return dict(items=items, total=total, counts={key: counts[key] for key in KINDS},
                unicast_sources=len(sources), common_macs=sorted(common or ()), truncated=truncated, unreadable=unreadable)
