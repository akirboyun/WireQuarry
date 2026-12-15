import struct
from itertools import groupby
from collections import Counter, defaultdict
from hashlib import sha256
from ipaddress import ip_address

import dpkt
from sqlalchemy import func, select

from . import alert_rules, queries, table_search
from .capture import Frame, decode
from .http_inspector import HttpInspector, tls_client_hello
from .web_domains import VERSION as DOMAIN_INDEX_VERSION
from .models import http_transaction_packets, web_domain_scans
from .models import alerts, devices, flows, hidden_packets, http_transactions, packets, sessions
from .pcap_observations import dns_answer_set
from .protocol_tracker import blocked_protocols

ROW_LIMIT = 250
PACKET_SAMPLE = 12000
HTTP_REPLAY_BYTES = 16 * 1024 * 1024


def ready_capture(conn, sid):
    return conn.execute(select(sessions).where(sessions.c.id == sid, sessions.c.status == 'ready')).mappings().one_or_none()


def evidence(sid, kind, ref, ts=None):
    return dict(capture_id=sid, kind=kind, id=ref, ts=ts) if ref is not None else None


def packet_scope(conn, sid, hidden, protocol=None, bounds=None):
    p = packets.c
    blocked = blocked_protocols(conn, sid, hidden)
    where = [p.session_id == sid, ~select(hidden_packets.c.packet_id).where(hidden_packets.c.packet_id == p.id).exists()]
    if blocked:
        where.append(p.app_protocol.not_in(blocked))
    if protocol:
        where.append(p.app_protocol == protocol)
    if bounds:
        where.extend((p.ts >= bounds[0], p.ts <= bounds[1]))
    return where


def read_sample(conn, directory, sid, where, limit=PACKET_SAMPLE, byte_limit=None):
    p = packets.c
    stmt = select(p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length).where(*where).order_by(p.id).limit(limit + 1)
    rows = conn.execute(stmt).all()
    remaining = byte_limit
    with (directory / f'{sid}.frames').open('rb') as raw:
        for index, row in enumerate(rows):
            if index == limit:
                yield None, None
                break
            if row.raw_ref is None or not row.captured_length:
                continue
            if remaining is not None:
                remaining -= row.captured_length
                if remaining < 0:
                    yield None, None
                    break
            raw.seek(row.raw_ref)
            try:
                packet = decode(Frame(row.ts, row.length, row.linktype, raw.read(row.captured_length)))
            except (dpkt.Error, ValueError, IndexError, struct.error):
                continue
            yield row.id, packet


def replay_http_flow(conn, directory, sid, flow_id, protocol):
    # Replay each persistent connection once. Never export the whole flow as a fallback.
    inspector = HttpInspector()
    matches = {}
    scope = (packets.c.session_id == sid, packets.c.stream_id == flow_id)
    try:
        for packet_id, packet in read_sample(conn, directory, sid, scope, byte_limit=HTTP_REPLAY_BYTES):
            if packet is None:
                return {}
            packet.app_protocol = protocol
            packet.stream_key = str(flow_id)
            linked = []
            inspector.on_packet(packet, frame_id=packet_id, evidence=linked)
            for record, frames in linked:
                matches.setdefault(id(record), (record, set()))[1].update(frames)
    except FileNotFoundError:
        return {}
    grouped = defaultdict(list)
    for record, frames in matches.values():
        grouped[http_identity(record)].append((record, frames))
    return grouped


def http_identity(record):
    return tuple(record.get(key) for key in ('method', 'url', 'host', 'ts'))


def matching_frames(grouped, transaction):
    candidates = [ids for record, ids in grouped.get(http_identity(transaction), ()) if ids and all(
        transaction[key] is None or transaction[key] == record.get(key) for key in ('status_code', 'response_ts')
    )]
    return sorted(candidates[0]) if len(candidates) == 1 else None


def http_evidence_packets(conn, directory, sid, transaction):
    grouped = replay_http_flow(conn, directory, sid, transaction['flow_id'], transaction['app_protocol'])
    return matching_frames(grouped, transaction)


def transaction_index_ready(conn, sid):
    return conn.scalar(select(web_domain_scans.c.version).where(
        web_domain_scans.c.session_id == sid)) == DOMAIN_INDEX_VERSION


def web_export_packets(conn, directory, sid, scope):
    t = http_transactions.c
    if transaction_index_ready(conn, sid):
        link = http_transaction_packets.c
        selected = scope.with_only_columns(t.id).subquery()
        links = selected.outerjoin(http_transaction_packets,
            (link.session_id == sid) & (link.transaction_id == selected.c.id))
        related, missing = set(), 0
        for packet_id in conn.scalars(select(link.packet_id).select_from(links)):
            if packet_id is None:
                missing += 1
            else:
                related.add(packet_id)
        return related, missing
    rows = scope.with_only_columns(t.flow_id, flows.c.app_protocol, t.method, t.url, t.host, t.ts,
                                   t.status_code, t.response_ts).order_by(t.flow_id)
    related = set()
    missing = 0
    for flow_id, entries in groupby(conn.execute(rows).mappings(), key=lambda row: row['flow_id']):
        grouped = None
        for entry in entries:
            if grouped is None:
                grouped = replay_http_flow(conn, directory, sid, flow_id, entry['app_protocol'])
            frames = matching_frames(grouped, entry)
            if frames:
                related.update(frames)
            else:
                missing += 1
    return related, missing


def http_evidence_scope(conn, directory, sid, transaction, include_hidden):
    p = packets.c
    where = [*packet_scope(conn, sid, include_hidden), p.stream_id == transaction["flow_id"]]
    if transaction_index_ready(conn, sid):
        link = http_transaction_packets.c
        indexed = select(link.packet_id).where(link.session_id == sid, link.transaction_id == transaction["id"])
        if conn.scalar(indexed.limit(1)) is not None:
            return [*where, p.id.in_(indexed)], "transaction"
        return where, "flow"
    related = http_evidence_packets(conn, directory, sid, transaction)
    if related is None:
        return where, "flow"
    return [*where, p.id.in_(related)], "transaction"


def observations(conn, directory, sid, hidden, bounds=None):
    dns, tls, domains = {}, {}, {}
    pending = {}
    samples = defaultdict(list)
    count = Counter()
    limited = []
    for protocol in ('DNS', 'HTTPS'):
        for ref, packet in read_sample(conn, directory, sid, packet_scope(conn, sid, hidden, protocol, bounds)):
            if packet is None:
                limited.append(protocol)
                break
            if protocol == 'DNS':
                payload = packet.payload
                if packet.protocol == 'TCP':
                    if len(payload) < 2 or int.from_bytes(payload[:2], 'big') != len(payload) - 2:
                        continue
                    payload = payload[2:]
                try:
                    message = dpkt.dns.DNS(payload)
                except (dpkt.Error, ValueError):
                    continue
                for question in message.qd:
                    name = question.name.rstrip('.').lower()
                    domain = domains.setdefault(name, dict(label=name, count=0, evidence=evidence(sid, 'packet', ref, packet.ts)))
                    domain['count'] += 1
                    key = (message.id, name, question.type, packet.endpoint(bool(message.qr)), packet.endpoint(not message.qr))
                    if not message.qr:
                        pending[key] = (packet.ts, ref)
                        count['dns_queries'] += 1
                        continue
                    answers = sorted(str(ip_address(value)) for value in dns_answer_set(message, question))
                    label = f'{name} · {question.type} · RCODE {message.rcode} · {", ".join(answers) or "—"}'
                    record = dns.setdefault(label, dict(label=label, count=0, evidence=evidence(sid, 'packet', ref, packet.ts)))
                    record['count'] += 1
                    if key in pending:
                        sent, request_id = pending.pop(key)
                        if sent <= packet.ts:
                            samples[label].append((packet.ts - sent) * 1000)
                            record['request'] = evidence(sid, 'packet', request_id, sent)
            else:
                record = tls_identity(packet)
                if record:
                    category, label = record
                    item = tls.setdefault(f'{category}:{label}', dict(label=label, kind=category, count=0,
                                          evidence=evidence(sid, 'packet', ref, packet.ts)))
                    item['count'] += 1
    for label, delays in samples.items():
        dns[label]['latency_ms'] = round(sum(delays) / len(delays), 3)
        dns[label]['pairs'] = len(delays)
    return dict(dns=dns, tls=tls, domains=domains, limited=limited, dns_queries=count['dns_queries'])


def tls_identity(packet):
    payload = packet.payload
    if packet.protocol != 'TCP' or len(payload) < 9:
        return None
    hello = tls_client_hello(payload, fingerprint=True)
    if hello and hello.fingerprint:
        return 'ja3', hello.fingerprint
    if payload[0] != 22 or int.from_bytes(payload[3:5], 'big') > len(payload) - 5:
        return None
    handshake = payload[5:5 + int.from_bytes(payload[3:5], 'big')]
    length = int.from_bytes(handshake[1:4], 'big')
    if length > len(handshake) - 4:
        return None
    if handshake[0] == 11 and length >= 6:
        body = handshake[4:4 + length]
        leaf = int.from_bytes(body[3:6], 'big')
        if int.from_bytes(body[:3], 'big') == len(body) - 3 and 0 < leaf <= len(body) - 6:
            from cryptography import x509
            der = body[6:6 + leaf]
            try:
                x509.load_der_x509_certificate(der)
            except ValueError:
                return None
            return 'certificate', sha256(der).hexdigest()
    if handshake[0] == 2 and length >= 38:
        try:
            hello = dpkt.ssl.TLSServerHello(handshake[4:4 + length])
            version = next((int.from_bytes(value, 'big') for ext, value in getattr(hello, 'extensions', [])
                            if ext == 43 and len(value) == 2), hello.version)
        except (dpkt.Error, ValueError):
            return None
        return 'version', {0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3'}.get(version, hex(version))
    return None


def capture_facts(conn, directory, item, hidden=False, start=0, end=None):
    sid = item['id']
    p, f, web, a, d = packets.c, flows.c, http_transactions.c, alerts.c, devices.c
    base = packet_scope(conn, sid, hidden)
    first, last = conn.execute(select(func.min(p.ts), func.max(p.ts)).where(*base)).one()
    if first is None:
        first = last = 0
    low, high = first + start, min(last, first + end) if end is not None else last
    visible = packet_scope(conn, sid, hidden, bounds=(low, high))
    blocked = blocked_protocols(conn, sid, hidden)
    flow_where = [f.session_id == sid, f.start_ts <= high, f.end_ts >= low]
    if blocked:
        flow_where.append(f.app_protocol.not_in(blocked))
    facts = {}
    facts['protocols'] = {
        name: dict(label=name, count=count, bytes=size, evidence=evidence(sid, 'packet', ref))
        for name, count, size, ref in conn.execute(select(p.app_protocol, func.count(), func.sum(p.length), func.min(p.id))
                                                    .where(*visible).group_by(p.app_protocol))
    }
    known = {}
    for column in (p.src_device_id, p.dst_device_id):
        for did, ref in conn.execute(select(column, func.min(p.id)).where(*visible, column.is_not(None)).group_by(column)):
            known[did] = min(ref, known.get(did, ref))
    custom_name, _ = queries.device_profile(devices, sid)
    facts['devices'] = {mac: dict(label=label or mac, count=1, evidence=evidence(sid, 'packet', known[did]))
                        for did, mac, label in conn.execute(select(d.id, d.mac, custom_name).where(d.id.in_(known)))}
    domain = table_search.web_domain()
    facts['domains'] = {name: dict(label=name, count=count, evidence=evidence(sid, 'http', ref))
                        for name, count, ref in conn.execute(select(domain, func.count(), func.min(web.id)).select_from(http_transactions)
                            .join(flows, f.id == web.flow_id).where(web.session_id == sid, web.ts.between(low, high),
                                                                 *flow_where, domain.is_not(None)).group_by(domain))}
    facts['services'] = {f'{proto}/{port}': dict(label=f'{proto}/{port}', count=count, evidence=evidence(sid, 'flow', ref))
                         for proto, port, count, ref in conn.execute(select(f.app_protocol, f.dst_port, func.count(), func.min(f.id))
                                                                    .where(*flow_where, f.dst_port.is_not(None))
                                                                    .group_by(f.app_protocol, f.dst_port))}
    facts['alerts'] = {name: dict(label=name, count=count, evidence=evidence(sid, 'packet', ref))
                       for name, count, ref in conn.execute(select(a.rule, func.count(), func.min(a.packet_id)).select_from(alerts)
                                                           .join(flows, f.id == a.flow_id).where(*flow_where, a.session_id == sid,
                                                            a.ts.between(low, high), alert_rules.active_record()).group_by(a.rule))}
    details = observations(conn, directory, sid, hidden, (low, high))
    for name, record in details['domains'].items():
        current = facts['domains'].setdefault(name, dict(record, count=0))
        current['count'] += record['count']
    facts.update(dns=details['dns'], tls=details['tls'])
    meta = dict(id=sid, filename=item['filename'], start_ts=low, end_ts=max(low, high), duration=max(0, high - low),
                packets=sum(row['count'] for row in facts['protocols'].values()), skipped=item['skipped'],
                sampled_protocols=details['limited'], dns_queries=details['dns_queries'])
    return meta, facts


def compare(conn, directory, left, right, hidden=False, start=0, end=None):
    a, before = capture_facts(conn, directory, left, hidden, start, end)
    b, after = capture_facts(conn, directory, right, hidden, start, end)
    sections = {}
    for category in before:
        old, new = before[category], after[category]
        rows = []
        for key in old.keys() | new.keys():
            l, r = old.get(key), new.get(key)
            delta = (r['count'] if r else 0) - (l['count'] if l else 0)
            def rate(row, meta):
                return round(row['count'] / meta['duration'] * 60, 3) if row and meta['duration'] and category != 'devices' else None
            latency_delta = round(r['latency_ms'] - l['latency_ms'], 3) if l and r and 'latency_ms' in l and 'latency_ms' in r else None
            rows.append(dict(key=key, label=(r or l)['label'], left=l, right=r, delta=delta, latency_delta=latency_delta,
                             left_per_min=rate(l, a), right_per_min=rate(r, b),
                             change='right_only' if l is None else 'left_only' if r is None else 'both'))
        rows.sort(key=lambda row: (-abs(row['delta']), -abs(row['latency_delta'] or 0), row['key']))
        sections[category] = dict(total=len(rows), rows=rows[:ROW_LIMIT])
    return dict(left=a, right=b, sections=sections, scope=dict(start=start, end=end, include_hidden=hidden))


def flow_diagnostics(conn, directory, sid, flow_id, hidden):
    flow = conn.execute(queries.flow_query(sid, hidden).where(flows.c.id == flow_id)).mappings().one_or_none()
    if flow is None:
        return None
    syn, sent, timing, duplicates, sample, count = {}, set(), [], [], False, Counter()
    for ref, packet in read_sample(conn, directory, sid, [*packet_scope(conn, sid, hidden), packets.c.stream_id == flow_id]):
        if packet is None:
            sample = True
            break
        if packet.protocol != 'TCP':
            continue
        src, dst = packet.endpoint(True), packet.endpoint(False)
        flags = packet.flags
        count['tcp'] += 1
        if 'R' in flags:
            count['resets'] += 1
        if 'S' in flags:
            if 'A' in flags:
                initial = syn.get((dst, src, (packet.ack - 1) % 2**32))
                if initial and initial[0] <= packet.ts:
                    timing.append(dict(ms=round((packet.ts - initial[0]) * 1000, 3),
                                       syn=evidence(sid, 'packet', initial[1], initial[0]),
                                       syn_ack=evidence(sid, 'packet', ref, packet.ts)))
            else:
                syn.setdefault((src, dst, packet.seq), (packet.ts, ref))
        if packet.payload:
            sig = src, dst, packet.seq, sha256(packet.payload).digest()
            if sig in sent:
                count['repeated_segments'] += 1
                if len(duplicates) < 10:
                    duplicates.append(evidence(sid, 'packet', ref, packet.ts))
            sent.add(sig)
    return dict(flow_id=flow_id, packets=dict(count), handshake_samples=timing[:20], repeated_evidence=duplicates,
                sampled=sample, observed_packets=flow['packets'])


def case_graph(conn, directory, captures):
    assets = defaultdict(list)
    by_signature = defaultdict(dict)
    sampled = []
    for item, point in captures:
        sid = item['id']
        aliases = {(row['ip'], row['port']): (row['canonical_ip'], row['canonical_port']) for row in point.get('endpoint_aliases', [])}
        _, facts = capture_facts(conn, directory, item)
        for kind in ('devices', 'domains', 'services', 'tls'):
            for key, record in facts[kind].items():
                if record.get('kind') == 'version':
                    continue
                assets[(kind, key)].append(record)
        where = packet_scope(conn, sid, False) + [packets.c.protocol == 'TCP', packets.c.flags == 'S']
        for ref, pkt in read_sample(conn, directory, sid, where, 4000):
            if pkt is None:
                sampled.append(sid)
                break
            if pkt.seq is not None:
                src, dst = pkt.endpoint(True), pkt.endpoint(False)
                key = (aliases.get(src, src), aliases.get(dst, dst), pkt.seq)
                by_signature[key].setdefault(sid, dict(**evidence(sid, 'packet', ref, pkt.ts),
                                                        corrected_ts=pkt.ts + point['offset_ms'] / 1000))
    shared = [dict(kind=kind, key=key, label=values[0]['label'], links=[row['evidence'] for row in values])
              for (kind, key), values in assets.items() if len(values) >= 2]
    shared.sort(key=lambda row: (-len(row['links']), row['kind'], row['key']))
    paths = []
    for (src, dst, _), captures_by_signature in by_signature.items():
        if len(captures_by_signature) < 2:
            continue
        matches = sorted(captures_by_signature.values(), key=lambda row: row['corrected_ts'])
        corrected_ms = round((matches[-1]['corrected_ts'] - matches[0]['corrected_ts']) * 1000, 3)
        paths.append(dict(source=list(src), target=list(dst), elapsed_ms=corrected_ms, packets=matches))
    paths.sort(key=lambda row: (-len(row['packets']), row['elapsed_ms']))
    return dict(assets=shared[:ROW_LIMIT], total_assets=len(shared), path_matches=paths[:100],
                total_path_matches=len(paths), sampled_path_captures=sampled)
