"""Reconstruct plaintext FTP and TFTP transfers from passive packet evidence."""
from dataclasses import dataclass, field
from hashlib import sha256

from sqlalchemy import or_

from .http_artifacts import safe_filename
from .investigation_analysis import packet_scope
from .models import packets
from .stream_tools import flow_sample, origin_for, payload_seq, reassemble, sample, seq_delta, split_directions
from .transfer_observations import ftp_ports

MAX_FILE = 16 * 1024 * 1024
MAX_FILES = 12


@dataclass
class Transfer:
    name: str
    direction: str
    protocol: str
    control: list
    evidence: list = field(default_factory=list)
    chunks: list = field(default_factory=list)
    reason: str = 'incomplete'
    size: int | None = None
    digest: str | None = None

    def finish(self, sink):
        if self.reason != 'complete':
            return
        self.size = sum(map(len, self.chunks))
        if self.size > MAX_FILE:
            self.size, self.reason = None, 'limit'
        else:
            checksum = sha256()
            for chunk in self.chunks:
                checksum.update(chunk)
                if sink is not None:
                    sink.write(chunk)
            self.digest = checksum.hexdigest()
        self.chunks.clear()

    def result(self, index):
        refs = list(dict.fromkeys((*self.control, *self.evidence)))
        return dict(id=index, filename=safe_filename(self.name.replace('\\', '/').rsplit('/', 1)[-1],
                                                     self.protocol.lower() + '.bin'),
                    direction=self.direction, protocol=self.protocol, status=self.reason,
                    size=self.size, sha256=self.digest, packets=refs[:100],
                    packet_count=len(refs))


def control_lines(group, direction):
    chunks, conflict = reassemble(group)
    if conflict or len(chunks) > 1:
        return None
    result = []
    if not chunks:
        return result
    origin, buf, evidence = chunks[0]
    if len(buf) > 1024 * 1024:
        return None
    times = {ref: pkt.ts for ref, pkt in group}
    cursor, span = 0, 0
    for line in buf.split(b'\r\n')[:-1]:
        line_end = cursor + len(line) + 2 + origin
        while span + 1 < len(evidence) and evidence[span][2] < line_end:
            span += 1
        ref = evidence[span][0]
        result.append((times[ref], ref, direction, bytes(line)))
        cursor += len(line) + 2
    return result


def endpoint_scope(p, left, right, protocol):
    return [p.protocol == protocol, or_((p.src_ip == left) & (p.dst_ip == right),
                                        (p.dst_ip == left) & (p.src_ip == right))]


def ftp_data(conn, root, sid, hidden, transfer, client, server, plan, started, finished):
    active, port, negotiated = plan
    p = packets.c
    address = client if active else server
    port_match = ((p.src_ip == address) & (p.src_port == port)) | ((p.dst_ip == address) & (p.dst_port == port))
    where = [*packet_scope(conn, sid, hidden, bounds=(negotiated, finished)), *endpoint_scope(p, client, server, 'TCP'), port_match]
    rows, limited = sample(conn, root, sid, where)
    if limited:
        transfer.reason = 'limit'
        return
    if not rows or client == server or any(pkt.details.get('ip_fragmented') for _, pkt in rows):
        return
    pairs = {tuple(sorted((pkt.endpoint(True), pkt.endpoint(False)))) for _, pkt in rows}
    if len(pairs) != 1:
        transfer.reason = 'ambiguous'
        return
    ordered = sorted(rows, key=lambda row: (row[1].ts, row[0]))
    openings = {(pkt.endpoint(True), pkt.seq) for _, pkt in ordered if 'S' in pkt.flags and 'A' not in pkt.flags}
    if len(openings) != 1 or any('R' in pkt.flags for _, pkt in rows):
        return
    sender = client if transfer.direction == 'upload' else server
    group = [(ref, pkt) for ref, pkt in ordered if pkt.src_ip == sender]
    origin = origin_for(group)
    syns = {pkt.seq for _, pkt in group if 'S' in pkt.flags and pkt.ts <= finished}
    if len(syns) != 1 or any(pkt.details.get('capture_truncated') for _, pkt in group):
        return
    ends = {seq_delta(payload_seq(pkt) + len(pkt.payload), origin) for _, pkt in group if 'F' in pkt.flags and pkt.ts >= started}
    if len(ends) != 1:
        return
    end = ends.pop()
    chunks, conflict = reassemble(group)
    if conflict:
        transfer.reason = 'ambiguous'
        return
    if not (0 <= end <= MAX_FILE and (end == 0 and not chunks or len(chunks) == 1
                                     and chunks[0][0] == 0 and len(chunks[0][1]) == end)):
        transfer.reason = 'limit' if end > MAX_FILE else 'incomplete'
        return
    if any(pkt.payload and pkt.ts < started for _, pkt in group):
        return
    transfer.chunks = [buf for _, buf, _ in chunks]
    transfer.evidence = [ref for ref, pkt in group if pkt.payload or 'F' in pkt.flags]
    transfer.reason = 'complete'


def ftp_files(conn, root, sid, flow, hidden, selected, sink):
    rows, limited = flow_sample(conn, root, sid, flow, hidden)
    endpoints, directions = split_directions(flow, rows)
    server_index = 0 if endpoints[0][1] == 21 else 1
    server, client = endpoints[server_index][0], endpoints[1 - server_index][0]
    if not client or not server:
        return [], limited
    streams = [control_lines(group, i) for i, group in enumerate(directions)]
    if any(stream is None for stream in streams):
        return [], limited
    transfers, plan, pending = [], None, None
    binary, type_pending, encrypted, restart, started = False, False, False, False, None
    negotiation, evidence, active_plan = None, [], None
    for ts, ref, i, raw in sorted(streams[0] + streams[1]):
        command, _, argument = raw.partition(b' ')
        command = command.upper()
        if i != server_index:
            if command == b'AUTH':
                encrypted = True
            elif command == b'TYPE':
                binary, type_pending = False, argument.upper() == b'I'
            elif command == b'REST':
                restart = True
            elif command in (b'PORT', b'EPRT', b'PASV', b'EPSV'):
                parsed = ftp_ports(command + b' ' + argument, client)
                plan = None
                negotiation = (command, parsed, ts, ref)
            elif command in (b'RETR', b'STOR') and len(transfers) < MAX_FILES:
                pending = Transfer(argument.decode('utf-8', 'replace'), 'upload' if command == b'STOR' else 'download', 'FTP',
                                   [*evidence, ref] if plan else [ref])
                transfers.append(pending)
                started = ts
                pending.reason = 'pending' if binary and plan and not encrypted and not restart else 'unsupported'
                active_plan, plan = plan, None
                restart = False
        else:
            if command == b'200' and type_pending:
                binary, type_pending = True, False
            if negotiation and (command.isdigit() and command[0:1] in (b'2', b'4', b'5')):
                mode, active, negotiated, request_ref = negotiation
                if mode in (b'PORT', b'EPRT') and command == b'200':
                    parsed = active
                elif (mode, command) in ((b'PASV', b'227'), (b'EPSV', b'229')):
                    parsed = ftp_ports(raw, client)
                else:
                    parsed = None
                if parsed and 0 < parsed[1] <= 65535:
                    plan, evidence = (*parsed, negotiated), [request_ref, ref]
                negotiation = None
            if pending and pending.reason == 'pending':
                if command in (b'125', b'150'):
                    pending.reason = 'started'
                    pending.control.append(ref)
                elif command.startswith((b'4', b'5')):
                    pending.reason = 'incomplete'
                    plan = None
            elif pending and pending.reason == 'started':
                if command in (b'226', b'250'):
                    pending.control.append(ref)
                    pending.reason = 'incomplete'
                    if not limited:
                        ftp_data(conn, root, sid, hidden, pending, client, server, active_plan, started, ts)
                        pending.finish(sink if len(transfers) == selected else None)
                    active_plan, pending = None, None
                elif command.startswith((b'4', b'5')):
                    pending.reason, plan = 'incomplete', None
    for transfer in transfers:
        if transfer.reason in ('pending', 'started'):
            transfer.reason = 'limit' if limited else 'incomplete'
    return transfers, limited or len(transfers) == MAX_FILES


def tftp_strings(data):
    if not data.endswith(b'\0'):
        return None
    fields = data[:-1].split(b'\0')
    return fields if all(fields) else None


def tftp_response(conn, root, sid, hidden, transfer, request, next_ts, opcode, options):
    client, server, port = request.src_ip, request.dst_ip, request.src_port
    p = packets.c
    same_client = ((p.src_ip == client) & (p.src_port == port)) | ((p.dst_ip == client) & (p.dst_port == port))
    where = [*packet_scope(conn, sid, hidden, bounds=(request.ts, next_ts)), *endpoint_scope(p, client, server, 'UDP'), same_client]
    rows, limited = sample(conn, root, sid, where)
    if limited:
        transfer.reason = 'limit'
        return
    upload = opcode == 2
    candidates = {}
    for ref, pkt in rows:
        data = pkt.payload
        if pkt.src_ip != server or pkt.ts < request.ts or len(data) < 2:
            continue
        opening = data[:2] in (b'\0\5', b'\0\6') or (data[:4] == (b'\0\4\0\0' if upload else b'\0\3\0\1'))
        if opening:
            candidates.setdefault(pkt.src_port, (ref, data))
    if len(candidates) != 1 or client == server:
        transfer.reason = 'ambiguous' if len(candidates) > 1 else 'incomplete'
        return
    server_port, (opening_ref, initial) = next(iter(candidates.items()))
    block_size, declared_size = 512, None
    if initial[:2] == b'\0\6':
        fields = tftp_strings(initial[2:])
        if not fields or len(fields) % 2:
            return
        agreed = dict(zip((key.lower() for key in fields[::2]), fields[1::2]))
        if (len(agreed) * 2 != len(fields) or agreed.keys() - options.keys()
                or not all(value.isdigit() and len(value) <= 10 for value in agreed.values())
                or agreed.keys() - {b'blksize', b'tsize', b'timeout', b'windowsize'}):
            transfer.reason = 'unsupported'
            return
        block_size, window = int(agreed.get(b'blksize', b'512')), int(agreed.get(b'windowsize', b'1'))
        if b'tsize' in agreed:
            declared_size = int(agreed[b'tsize'])
            if declared_size > MAX_FILE:
                transfer.reason = 'limit'
                return
        if (not 8 <= block_size <= 65464 or not 1 <= window <= 65535
                or b'blksize' in agreed and (not options[b'blksize'].isdigit() or len(options[b'blksize']) > 10
                                           or block_size > int(options[b'blksize']))
                or b'windowsize' in agreed and (not options[b'windowsize'].isdigit() or len(options[b'windowsize']) > 10
                                              or window > int(options[b'windowsize']))):
            return
    elif initial[:2] == b'\0\5':
        return
    blocks, acks, ends = {}, {}, set()
    sender = client if upload else server
    for ref, pkt in sorted(rows, key=lambda row: (row[1].ts, row[0])):
        if (pkt.src_port if pkt.src_ip == server else pkt.dst_port) != server_port:
            continue
        data = pkt.payload
        if len(data) < 2:
            continue
        if data[:2] == b'\0\5' or pkt.details.get('capture_truncated') or pkt.details.get('ip_fragmented'):
            return
        if len(data) < 4:
            continue
        block = int.from_bytes(data[2:4], 'big')
        if pkt.src_ip == sender and data[:2] == b'\0\3':
            if block == 0 or len(data) - 4 > block_size:
                transfer.reason = 'unsupported'
                return
            if block in blocks and blocks[block][0] != data[4:]:
                transfer.reason = 'ambiguous'
                return
            blocks.setdefault(block, (data[4:], ref, pkt.ts))
            if len(data) - 4 < block_size:
                ends.add(block)
        elif pkt.src_ip != sender and data[:2] == b'\0\4' and len(data) == 4:
            acks[block] = (ref, pkt.ts)
    if len(ends) != 1 or not blocks:
        return
    final, = ends
    if len(blocks) != final or max(blocks) != final or final not in acks or acks[final][1] < blocks[final][2]:
        return
    if declared_size is not None and sum(len(data) for data, _, _ in blocks.values()) != declared_size:
        return
    transfer.chunks = [blocks[block][0] for block in range(1, final + 1)]
    transfer.evidence = [opening_ref, *(blocks[block][1] for block in range(1, final + 1)), acks[final][0]]
    transfer.reason = 'complete'


def tftp_files(conn, root, sid, flow, hidden, selected, sink):
    rows, limited = flow_sample(conn, root, sid, flow, hidden)
    requests = {}
    for ref, pkt in sorted(rows, key=lambda row: (row[1].ts, row[0])):
        if pkt.dst_port != 69 or not pkt.src_ip or not pkt.dst_ip or pkt.payload[:2] not in (b'\0\1', b'\0\2'):
            continue
        fields = tftp_strings(pkt.payload[2:])
        if fields and len(fields) >= 2 and len(fields) % 2 == 0:
            requests[pkt.ts, ref, pkt.payload] = pkt, fields
    transfers = []
    # Requests are delimited only when their contents change. Identical immediate
    # retries share one transfer window; stronger correlation is the negotiated TID.
    ordered = []
    previous = None
    for request in requests.items():
        key = request[0]
        if previous is None or key[2] != previous[2] or key[0] - previous[0] > 1:
            ordered.append(request)
        previous = key
    for index, ((ts, ref, _), (pkt, fields)) in enumerate(ordered[:MAX_FILES]):
        opcode = pkt.payload[1]
        transfer = Transfer(fields[0].decode('utf-8', 'replace'), 'upload' if opcode == 2 else 'download', 'TFTP', [ref])
        transfers.append(transfer)
        if fields[1].lower() != b'octet' or pkt.details.get('capture_truncated') or pkt.details.get('ip_fragmented'):
            transfer.reason = 'unsupported'
        elif limited:
            transfer.reason = 'limit'
        else:
            end = min(ts + 120, ordered[index + 1][0][0]) if index + 1 < len(ordered) else ts + 120
            opts = dict(zip((key.lower() for key in fields[2::2]), fields[3::2]))
            tftp_response(conn, root, sid, hidden, transfer, pkt, end, opcode, opts)
            transfer.finish(sink if index + 1 == selected else None)
    return transfers, limited or len(ordered) > MAX_FILES


def recover(conn, root, sid, flow, hidden, selected=None, sink=None):
    endpoints = flow['src_port'], flow['dst_port']
    if flow['protocol'] == 'TCP' and 21 in endpoints:
        transfers, limited = ftp_files(conn, root, sid, flow, hidden, selected, sink)
    elif flow['protocol'] == 'UDP' and 69 in endpoints:
        transfers, limited = tftp_files(conn, root, sid, flow, hidden, selected, sink)
    else:
        transfers, limited = [], False
    results = [item.result(index) for index, item in enumerate(transfers, 1)]
    return {'files': results, 'limited': limited}
