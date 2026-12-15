"""Bounded, read-only analysis of transport evidence already stored in a capture."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import replace
import re

from sqlalchemy import select

from . import capture_rules, queries
from .dns_fields import DNS_TYPES, dns_fields, dns_messages
from .http_inspector import HttpInspector, tls_client_hello
from .investigation_analysis import packet_scope, read_sample
from .models import flows, packets, sensitive_findings
from .sensitive_data_detector import masking_matches

REPLAY_LIMIT = 24 * 1024 * 1024
PREVIEW_LIMIT = 65536
POINT_LIMIT = 700
MASK = 42
HTTP_SECRETS = re.compile(rb'(?:^|\n)[ \t]*(?:authorization|proxy-authorization|cookie|set-cookie)[ \t]*:[ \t]*([^\r\n]*(?:\r?\n[ \t][^\r\n]*)*)', re.I)
FTP_SECRETS = re.compile(rb'(?:^|\n)(?:PASS|ACCT)[ \t]+([^\r\n]*)', re.I)
HALF_SEQUENCE = 1 << 31


def seq_delta(value, origin):
    return (value - origin + HALF_SEQUENCE) % (2 * HALF_SEQUENCE) - HALF_SEQUENCE


def flow_row(conn, sid, flow_id, hidden):
    return conn.execute(queries.flow_query(sid, hidden, include_device_names=False).where(
        flows.c.id == flow_id).add_columns(flows.c.stream_key)).mappings().one_or_none()


def sample(conn, root, sid, where, *, budget=REPLAY_LIMIT, limit=12000):
    rows = []
    try:
        for ref, pkt in read_sample(conn, root, sid, where, limit=limit, byte_limit=budget):
            if pkt is None:
                return rows, True
            rows.append((ref, pkt))
    except FileNotFoundError:
        return [], True
    return rows, False


def flow_sample(conn, root, sid, flow, hidden, **options):
    same_stream = select(flows.c.id).where(flows.c.session_id == sid, flows.c.stream_key == flow['stream_key'])
    scope = [*packet_scope(conn, sid, hidden), packets.c.stream_id.in_(same_stream)]
    rows, limited = sample(conn, root, sid, scope, **options)
    return rows, limited or any(pkt.details.get('capture_truncated') or pkt.details.get('ip_fragmented') for _, pkt in rows)


def split_directions(flow, rows):
    endpoints = ((flow['src_ip'], flow['src_port']), (flow['dst_ip'], flow['dst_port']))
    groups = [[], []]
    for ref, pkt in rows:
        source, target = pkt.endpoint(True), pkt.endpoint(False)
        if endpoints[0] != endpoints[1] and (source, target) in (endpoints, endpoints[::-1]):
            groups[int(source == endpoints[1])].append((ref, pkt))
    return endpoints, groups


def payload_seq(pkt):
    return pkt.seq + int('S' in pkt.flags)


def origin_for(group):
    return next((pkt.seq + 1 for _, pkt in group if 'S' in pkt.flags),
                next((payload_seq(pkt) for _, pkt in group if pkt.payload), group[0][1].seq if group else 0))


def reassemble(group):
    """First bytes in sequence order win; conflicting overlap is reported."""
    origin = origin_for(group)
    segments = sorted((seq_delta(payload_seq(pkt), origin), ref, pkt.payload)
                      for ref, pkt in group if pkt.payload)
    chunks = []
    conflict = False
    for offset, ref, data in segments:
        if not chunks or offset > chunks[-1][0] + len(chunks[-1][1]):
            chunks.append((offset, bytearray(data), [(ref, offset, offset + len(data))]))
            continue
        start, buf, evidence = chunks[-1]
        end = start + len(buf)
        overlap = max(0, min(end - offset, len(data)))
        if overlap and buf[offset - start:offset - start + overlap] != data[:overlap]:
            conflict = True
        if overlap < len(data):
            evidence.append((ref, offset + overlap, offset + len(data)))
            buf.extend(data[overlap:])
    return chunks, conflict


def mask_spans(buf, start, spans):
    for first, last in spans:
        left, right = max(0, first - start), min(len(buf), last - start)
        if right > left:
            buf[left:right] = bytes([MASK]) * (right - left)


def replay_masking(data, flow, source, target, profile):
    yield from (span for span, _ in masking_matches(data, flow, source, target, profile))
    if flow == 'FTP' or 21 in (source, target):
        yield from (match.span(1) for match in FTP_SECRETS.finditer(data))
    # HTTP can run on a port or flow originally classified as generic TCP.
    yield from (match.span(1) for match in HTTP_SECRETS.finditer(data))


def follow(conn, sid, flow, rows, partial):
    endpoints, groups = split_directions(flow, rows)
    payload_ids = [ref for ref, pkt in rows if pkt.payload]
    stored = defaultdict(list)
    if payload_ids:
        f = sensitive_findings.c
        for ref, result in conn.execute(select(f.packet_id, f.result).where(f.session_id == sid, f.packet_id.in_(payload_ids))):
            finding = result['finding']
            start = finding['match_offset']
            stored[ref].append((start, start + finding['match_length']))
    profile = capture_rules.redaction_profile(conn, sid)
    directions = []
    for index, group in enumerate(groups):
        origin = origin_for(group)
        chunks, conflict = reassemble(group)
        selected = []
        remaining = PREVIEW_LIMIT
        for start, buf, evidence in chunks[:80]:
            if remaining <= 0:
                break
            size = min(len(buf), remaining)
            selected.append((start, buf, evidence, size))
            remaining -= size

        spans = []
        other = endpoints[1 - index]
        endpoint = endpoints[index]
        # Scan only packets that can contribute bytes to the visible preview,
        # including alternate copies of those bytes in retransmissions.
        visible_ends = [start + size for start, _, _, size in selected]
        for ref, pkt in group:
            if not pkt.payload:
                continue
            relative = seq_delta(payload_seq(pkt), origin)
            candidate = bisect_right(visible_ends, relative)
            if candidate == len(selected) or selected[candidate][0] >= relative + len(pkt.payload):
                continue
            found = replay_masking(pkt.payload, flow['app_protocol'], pkt.src_port, pkt.dst_port, profile)
            spans.extend((relative + a, relative + b) for a, b in (*stored.get(ref, ()), *found))
        merged = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        span_ends = [end for _, end in merged]
        preview = []
        initial = 0 if any('S' in pkt.flags for _, pkt in group) else (chunks[0][0] if chunks else 0)
        previous = initial
        for start, buf, evidence, size in selected:
            # Look ahead in the joined bytes to mask values crossing segment boundaries.
            previous_end = start + len(buf)
            buf = buf[:size + 65536]
            end = start + len(buf)
            observe = bisect_right(span_ends, start)
            last = bisect_left(merged, (end,))
            mask_spans(buf, 0, replay_masking(bytes(buf), flow['app_protocol'], endpoint[1], other[1], profile))
            mask_spans(buf, start, merged[observe:last])
            display = bytes(buf[:size])
            preview.append(dict(offset=start, gap=max(0, start - previous), hex=display.hex(' '),
                                text=display.decode('utf-8', 'replace'),
                                packets=list(dict.fromkeys(ref for ref, a, _ in evidence if a < start + size))[:50]))
            previous = previous_end
        closed = any('F' in pkt.flags for _, pkt in group)
        missing_tail = max((seq_delta(payload_seq(pkt) + len(pkt.payload), origin)
                            for _, pkt in group if 'F' in pkt.flags), default=previous) - previous
        directions.append(dict(source=endpoint, destination=other, chunks=preview, conflict=conflict,
                               before_capture=bool(group and not any('S' in pkt.flags for _, pkt in group)),
                               closed=closed, trailing_gap=max(0, missing_tail) if len(preview) == len(chunks) else 0,
                               limited=len(preview) < len(chunks) or sum(len(buf) for _, buf, _ in chunks) > PREVIEW_LIMIT))
    return {'directions': directions, 'limited': partial}


def unique_range(ranges, start, end):
    index = bisect_left(ranges, (start,))
    if index and ranges[index - 1][1] >= start:
        index -= 1
    stop, fresh = index, end - start
    left, right = start, end
    while stop < len(ranges) and ranges[stop][0] <= right:
        a, b = ranges[stop]
        fresh -= max(0, min(b, end) - max(a, start))
        left, right = min(a, left), max(b, right)
        stop += 1
    ranges[index:stop] = [(left, right)]
    return fresh


def graph(flow, rows, limited):
    endpoints, groups = split_directions(flow, rows)
    first = min((pkt.ts for _, pkt in rows), default=0)
    last = max((pkt.ts for _, pkt in rows), default=first)
    width = max(1.0, (last - first) / 300)
    metrics = {kind: [] for kind in ('sequence', 'throughput', 'retransmissions', 'rtt')}
    counts = []
    for direction, group in enumerate(groups):
        origin = origin_for(group)
        def point(ref, pkt, value):
            return dict(packet=ref, t=round(pkt.ts - first, 6), value=value, direction=direction)

        ranges, sends, buckets = [], [], {}
        retransmissions = 0
        for ref, pkt in sorted(group, key=lambda item: (item[1].ts, item[0])):
            relative = seq_delta(payload_seq(pkt), origin)
            length = len(pkt.payload)
            if not length and 'S' not in pkt.flags:
                continue
            fresh = unique_range(ranges, relative - int('S' in pkt.flags), relative + length)
            full = length + int('S' in pkt.flags)
            sends.append((relative + length, ref, pkt, fresh < full))
            if not length:
                continue
            metrics['sequence'].append(point(ref, pkt, relative))
            if fresh < full:
                retransmissions += 1
                metrics['retransmissions'].append(point(ref, pkt, full - fresh))
            bucket = int((pkt.ts - first) / width)
            if fresh:
                item = buckets.setdefault(bucket, point(ref, pkt, 0))
                item['value'] += min(length, fresh) / width
        metrics['throughput'].extend(buckets.values())
        # A cumulative ACK can time one newly acknowledged segment. Skip ambiguous
        # samples after overlap, retransmission or an ACK that covers uncaptured bytes.
        ack_order = sorted(sends, key=lambda item: (item[0], item[2].ts))
        ends = [item[0] for item in ack_order]
        last_end, acked = -HALF_SEQUENCE, 0
        for ack_ref, ack in sorted(groups[1 - direction], key=lambda item: (item[1].ts, item[0])):
            if 'A' not in ack.flags or ack.ack is None:
                continue
            end = seq_delta(ack.ack, origin)
            if end <= last_end:
                continue
            last_end = end
            cutoff = bisect_right(ends, end)
            newly_acked = ack_order[acked:cutoff]
            acked = cutoff
            if not newly_acked or any(repeated or pkt.ts >= ack.ts for _, _, pkt, repeated in newly_acked):
                continue
            seq_end, _, sent, _ = newly_acked[-1]
            if seq_end == end:
                metrics['rtt'].append(point(ack_ref, ack, round((ack.ts - sent.ts) * 1000, 3)))
        counts.append(retransmissions)
    omitted = []
    for name, points in metrics.items():
        points.sort(key=lambda row: (row['t'], row['direction'], row['packet']))
        if len(points) > POINT_LIMIT:
            omitted.append(name)
            metrics[name] = [points[i * (len(points) - 1) // (POINT_LIMIT - 1)] for i in range(POINT_LIMIT)]
    return dict(metrics=metrics, endpoints=endpoints, bucket_seconds=width, limited=limited,
                downsampled=omitted, retransmissions=counts)


def decode_as(flow, rows, protocol):
    records = []
    rows = [(ref, pkt) for ref, pkt in rows if not (pkt.details.get('ip_fragmented') or pkt.details.get('capture_truncated'))]
    if protocol == 'HTTP':
        inspector = HttpInspector()
        indexed = {}
        _, groups = split_directions(flow, rows)
        replay = []
        for direction, group in enumerate(groups):
            chunks, conflict = reassemble(group)
            if conflict:
                continue
            original = dict(group)
            time = float('-inf')
            origin = origin_for(group)
            for start, buf, evidence in chunks:
                for ref, left, right in evidence:
                    pkt = original[ref]
                    time = max(time, pkt.ts)
                    replay.append((time, direction, left, ref, replace(pkt, ts=time,
                        seq=(origin + left) % (2 * HALF_SEQUENCE), payload=bytes(buf[left-start:right-start]),
                        app_protocol='HTTP', stream_key=str(flow['id']))))
        for _, _, _, ref, pkt in sorted(replay, key=lambda entry: entry[:4]):
            events = []
            inspector.on_packet(pkt, frame_id=ref, evidence=events)
            for record, refs in events:
                entry = indexed.setdefault(id(record), (record, set()))
                entry[1].update(refs)
        return [dict(method=record.get('method'), status=record.get('status_code'), packets=sorted(refs)[:30])
                for record, refs in indexed.values() if record.get('method') or record.get('status_code')][:100]
    _, groups = split_directions(flow, rows)
    if flow['protocol'] == 'TCP':
        chunks = []
        for group in groups:
            segments, conflict = reassemble(group)
            if not conflict:
                chunks.extend(segments)
    else:
        chunks = [(0, pkt.payload, [(ref, 0, len(pkt.payload))]) for ref, pkt in rows if pkt.payload]
    for start, data, evidence in chunks:
        if protocol == 'TLS':
            if hello := tls_client_hello(bytes(data[:131072])):
                records.append(dict(server_name=hello.server_name, packets=[evidence[0][0]]))
        elif protocol == 'DNS':
            for payload, position in dns_messages(data, flow['protocol'] == 'TCP'):
                if message := dns_fields(payload):
                    at = start + position
                    ref = next((ref for ref, a, b in evidence if a <= at < b), evidence[0][0])
                    records.append(dict(response=bool(message.qr), code=message.rcode, packets=[ref],
                                        question_types=[DNS_TYPES.get(q.type, str(q.type)) for q in message.qd]))
                if len(records) >= 100:
                    return records
    return records[:100]
