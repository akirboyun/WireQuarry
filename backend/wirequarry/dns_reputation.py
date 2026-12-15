import struct
from functools import lru_cache

import dpkt
from sqlalchemy import JSON, Column, Float, Integer, MetaData, String, Table, literal, select, true
from .database import insert, inserted_count, serial_write

from .capture import Frame, decode
from .hostlists import DNS_RULE, domain_name
from .models import alerts, hostlist_scans, packets, sessions
from .protocol_tracker import visible

BATCH_SIZE = 4096

matches = Table(
    "hostlist_matches", MetaData(),
    Column("client", String, primary_key=True), Column("domain", String, primary_key=True),
    Column("packet_id", Integer, nullable=False), Column("flow_id", Integer, nullable=False),
    Column("ts", Float, nullable=False), Column("match_count", Integer, nullable=False),
    Column("evidence", JSON, nullable=False), prefixes=["TEMPORARY"],
)


def dns_messages(packet):
    payload = packet.payload
    if packet.protocol == "UDP":
        yield payload
    elif packet.protocol == "TCP":
        while len(payload) >= 2:
            size = int.from_bytes(payload[:2], "big")
            if size < 12 or size + 2 > len(payload):
                break
            yield payload[2:2 + size]
            payload = payload[2 + size:]


def query_domains(packet):
    if packet.details.get("capture_truncated") or packet.details.get("ip_fragmented"):
        return set()
    domains = set()
    for payload in dns_messages(packet):
        try:
            message = dpkt.dns.DNS(payload)
        except (dpkt.UnpackError, ValueError, IndexError, struct.error):
            continue
        if not message.qr and message.opcode == dpkt.dns.DNS_QUERY and not message.tc:
            domains.update(domain for question in message.qd[:16]
                           if question.cls == dpkt.dns.DNS_IN and (domain := domain_name(question.name)))
    return domains


def pending_sessions(engine, generation, preferred):
    s, scan = sessions.c, hostlist_scans.c
    with engine.connect() as conn:
        return conn.scalars(select(s.id).outerjoin(hostlist_scans, s.id == scan.session_id).where(
            s.status == "ready", visible(s.id, literal("DNS"), True),
            (scan.generation.is_(None) | (scan.generation != generation)),
        ).order_by((s.id == (preferred or 0)).desc(), s.id.desc())).all()


def packet_batches(conn, sid):
    p = packets.c
    query = select(p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length, p.src_device_id,
                   p.src_ip, p.src_mac, p.stream_id).where(p.session_id == sid, p.app_protocol == "DNS")
    after = 0
    while batch := conn.execute(query.where(p.id > after).order_by(p.id).limit(BATCH_SIZE)).mappings().all():
        yield batch
        after = batch[-1]["id"]


def packet_matches(raw, row, lookup):
    raw.seek(row["raw_ref"])
    payload = raw.read(row["captured_length"])
    if len(payload) != row["captured_length"]:
        raise EOFError("Stored DNS frame is incomplete")
    frame = Frame(row["ts"], row["length"], row["linktype"], payload)
    packet = decode(frame)
    device = row["src_device_id"]
    client = f"device:{device}" if device is not None else row["src_ip"] or row["src_mac"] or f"packet:{row['id']}"
    return [dict(client=client, domain=domain, packet_id=row["id"], flow_id=row["stream_id"], ts=row["ts"], match_count=1,
                 evidence={"client": client, "sources": sources})
            for domain in sorted(query_domains(packet)) if (sources := lookup(domain))]


def scan_frames(conn, stream_path, sid, snapshot):
    lookup = lru_cache(maxsize=32768)(snapshot.match)
    scanned = skipped = 0
    statement = insert(matches).on_conflict_do_update(index_elements=[matches.c.client, matches.c.domain],
                                                       set_={"match_count": matches.c.match_count + 1})
    # Open the frame store only when the capture contains DNS packets.
    batches = packet_batches(conn, sid)
    first = next(batches, None)
    if first is None:
        return scanned, skipped
    with stream_path.open("rb") as raw:
        batch = first
        while batch is not None:
            candidates = []
            for row in batch:
                scanned += 1
                if row["raw_ref"] is None or row["captured_length"] is None or row["linktype"] is None:
                    skipped += 1
                    continue
                try:
                    candidates.extend(packet_matches(raw, row, lookup))
                except (dpkt.UnpackError, ValueError, IndexError, struct.error):
                    skipped += 1
            if candidates:
                conn.execute(statement, candidates)
            conn.commit()
            batch = next(batches, None)
    return scanned, skipped


def scan_session(engine, directory, sid, snapshot):
    valid = select(sessions.c.id).where(sessions.c.id == sid, sessions.c.status == "ready", visible(sid, literal("DNS"), True))
    with engine.connect() as conn:
        if not conn.scalar(valid):
            return None
        matches.create(conn)
        try:
            scanned, skipped = scan_frames(conn, directory / f"{sid}.frames", sid, snapshot)
            conn.commit()
            with conn.begin():
                serial_write(conn)
                if not conn.scalar(valid):
                    return None
                m = matches.c
                source = select(literal(sid), m.flow_id, m.packet_id, literal(DNS_RULE), literal("medium"),
                                m.domain, m.ts, m.match_count, m.evidence).where(true()).order_by(m.packet_id, m.domain)
                count = inserted_count(conn, insert(alerts).from_select(
                    ["session_id", "flow_id", "packet_id", "rule", "severity", "description", "ts", "match_count", "hostlist_evidence"],
                    source,
                ).on_conflict_do_nothing())
                result = {"scanned_packets": scanned, "skipped_packets": skipped, "added_alerts": count}
                values = {"generation": snapshot.generation, **result}
                conn.execute(insert(hostlist_scans).values(session_id=sid, **values).on_conflict_do_update(
                    index_elements=[hostlist_scans.c.session_id], set_=values,
                ))
                return result
        finally:
            conn.rollback()
            matches.drop(conn)
            conn.commit()
