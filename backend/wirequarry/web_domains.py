import struct
from collections import defaultdict

import dpkt
from sqlalchemy import Column, Float, Integer, MetaData, String, Table, case, literal, select
from .database import insert, serial_write

from .capture import Frame, decode
from .dns_reputation import query_domains
from .http_inspector import HttpInspector
from .models import http_transaction_packets, http_transactions, packets, sessions, web_domain_counts, web_domain_devices, web_domain_packets, web_domain_scans
from .web_filters import observed_domain

VERSION = 4
BATCH_SIZE = 4096
COUNT_FIELDS = {"HTTP": "http_packets", "HTTPS": "https_packets", "DNS": "dns_packets"}
staged = Table(
    "web_domains", MetaData(), Column("domain", String, primary_key=True),
    *(Column(field, Integer, nullable=False) for field in COUNT_FIELDS.values()), prefixes=["TEMPORARY"],
)
device_stage = Table(
    "web_domain_device_stage", MetaData(), Column("domain", String, primary_key=True),
    Column("device_id", Integer, primary_key=True), Column("protocol", String, primary_key=True),
    Column("packets", Integer, nullable=False), Column("last_seen", Float, nullable=False),
    Column("ip", String), prefixes=["TEMPORARY"],
)
packet_stage = Table(
    "web_domain_packet_stage", MetaData(), Column("domain", String, primary_key=True),
    Column("packet_id", Integer, primary_key=True), prefixes=["TEMPORARY"],
)


def pending_sessions(engine, preferred):
    s, scan = sessions.c, web_domain_scans.c
    with engine.connect() as conn:
        return conn.scalars(select(s.id).outerjoin(web_domain_scans, s.id == scan.session_id).where(
            s.status == "ready", (scan.version.is_(None) | (scan.version != VERSION)),
        ).order_by((s.id == (preferred or 0)).desc(), s.id.desc())).all()


transaction_stage = Table(
    "http_transaction_packet_stage", MetaData(), Column("transaction_id", Integer, primary_key=True),
    Column("packet_id", Integer, primary_key=True), prefixes=["TEMPORARY"],
)


def save_transaction_links(conn, sid, links):
    # Request timestamps can precede this batch when a response or body spans several batches.
    timestamps = sorted({key[1] for key in links})
    t = http_transactions.c
    ids = {}
    for start in range(0, len(timestamps), 800):
        rows = select(t.id, t.flow_id, t.ts, t.method, t.host, t.url).where(
            t.session_id == sid, t.ts.in_(timestamps[start:start + 800]))
        for row in conn.execute(rows):
            key = tuple(row[1:])
            # Do not assign a packet to an arbitrary transaction if identities collide.
            ids[key] = row.id if key not in ids else None
    batch = [{"transaction_id": ids[key], "packet_id": frame}
             for key, frames in links.items() if ids.get(key) is not None for frame in frames]
    if batch:
        conn.execute(insert(transaction_stage).on_conflict_do_nothing(), batch)


def packet_domains(raw, row, inspector, transactions):
    if row.raw_ref is None or row.captured_length is None or row.linktype is None:
        return set(), set()
    raw.seek(row.raw_ref)
    payload = raw.read(row.captured_length)
    if len(payload) != row.captured_length:
        raise EOFError("Stored web frame is incomplete")
    try:
        packet = decode(Frame(row.ts, row.length, row.linktype, payload))
    except (dpkt.UnpackError, ValueError, IndexError, struct.error):
        return set(), set()
    if row.app_protocol == "DNS":
        domains = query_domains(packet)
        return domains, {(domain, row.id) for domain in domains}
    packet.app_protocol = row.app_protocol
    packet.stream_key = str(row.stream_id)
    events, evidence = [], []
    records = inspector.on_packet(packet, events, frame_id=row.id, evidence=evidence)
    for msg, frames in evidence:
        identity = (row.stream_id, msg["ts"], msg.get("method"), msg.get("host"), msg.get("url"))
        transactions[identity].update(frames)
    # Keep the occurrence totals tied to HTTP request headers and TLS ClientHello names.
    messages = events if row.app_protocol == "HTTP" else records
    counted = {domain for msg in messages if (domain := observed_domain(row.app_protocol, msg.get("host"), msg.get("url")))}
    # Response and body bytes point to their owning request, even on a shared stream.
    linked = {(domain, frame) for msg, frames in evidence
              if (domain := observed_domain(row.app_protocol, msg.get("host"), msg.get("url"))) for frame in frames}
    return counted, linked


def scan_frames(conn, directory, sid):
    p = packets.c
    query = select(p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length, p.stream_id, p.app_protocol,
                   p.src_device_id, p.src_ip).where(
        p.session_id == sid, p.app_protocol.in_(tuple(COUNT_FIELDS)),
    ).order_by(p.id).limit(BATCH_SIZE)
    inspector = HttpInspector()
    link_insert = insert(packet_stage).on_conflict_do_nothing()
    statement = insert(staged)
    save = statement.on_conflict_do_update(index_elements=[staged.c.domain], set_={
        field: staged.c[field] + statement.excluded[field] for field in COUNT_FIELDS.values()
    })
    device_insert = insert(device_stage)
    old, new = device_stage.c, device_insert.excluded
    save_devices = device_insert.on_conflict_do_update(index_elements=[old.domain, old.device_id, old.protocol], set_={
        "packets": old.packets + new.packets,
        "last_seen": case((new.last_seen >= old.last_seen, new.last_seen), else_=old.last_seen),
        "ip": case((new.last_seen >= old.last_seen, new.ip), else_=old.ip),
    })
    batch = conn.execute(query).all()
    if not batch:
        return
    with (directory / f"{sid}.frames").open("rb") as raw:
        while batch:
            counts = defaultdict(lambda: dict.fromkeys(COUNT_FIELDS.values(), 0))
            associations = {}
            packet_links = []
            transactions = defaultdict(set)
            for row in batch:
                counted, linked = packet_domains(raw, row, inspector, transactions)
                packet_links.extend({"domain": domain, "packet_id": frame} for domain, frame in linked)
                for domain in counted:
                    counts[domain][COUNT_FIELDS[row.app_protocol]] += 1
                    if row.src_device_id is not None:
                        key = (domain, row.src_device_id, row.app_protocol)
                        item = associations.setdefault(key, dict(domain=domain, device_id=row.src_device_id,
                            protocol=row.app_protocol, packets=0, last_seen=row.ts, ip=row.src_ip))
                        item["packets"] += 1
                        if row.ts >= item["last_seen"]:
                            item.update(last_seen=row.ts, ip=row.src_ip)
            if transactions:
                save_transaction_links(conn, sid, transactions)
            if counts:
                conn.execute(save, [dict(domain=domain, **fields) for domain, fields in counts.items()])
            if associations:
                conn.execute(save_devices, list(associations.values()))
            if packet_links:
                conn.execute(link_insert, packet_links)
            conn.commit()
            batch = conn.execute(query.where(p.id > batch[-1].id)).all()


def scan_session(engine, directory, sid):
    ready = select(sessions.c.id).where(sessions.c.id == sid, sessions.c.status == "ready")
    with engine.connect() as conn:
        if not conn.scalar(ready):
            return False
        if conn.scalar(select(web_domain_scans.c.version).where(web_domain_scans.c.session_id == sid)) == VERSION:
            return True
        staged.create(conn)
        device_stage.create(conn)
        packet_stage.create(conn)
        transaction_stage.create(conn)
        try:
            scan_frames(conn, directory, sid)
            conn.commit()
            with conn.begin():
                serial_write(conn)
                if not conn.scalar(ready):
                    return False
                conn.execute(web_domain_counts.delete().where(web_domain_counts.c.session_id == sid))
                conn.execute(web_domain_counts.insert().from_select(
                    ["session_id", "domain", *COUNT_FIELDS.values()], select(literal(sid), *staged.c),
                ))
                conn.execute(web_domain_devices.delete().where(web_domain_devices.c.session_id == sid))
                conn.execute(web_domain_devices.insert().from_select(
                    ["session_id", *device_stage.c.keys()], select(literal(sid), *device_stage.c),
                ))
                conn.execute(web_domain_packets.delete().where(web_domain_packets.c.session_id == sid))
                conn.execute(web_domain_packets.insert().from_select(
                    ["session_id", *packet_stage.c.keys()], select(literal(sid), *packet_stage.c),
                ))
                conn.execute(http_transaction_packets.delete().where(http_transaction_packets.c.session_id == sid))
                conn.execute(http_transaction_packets.insert().from_select(
                    ["session_id", "transaction_id", "packet_id"], select(literal(sid), *transaction_stage.c),
                ))
                conn.execute(insert(web_domain_scans).values(session_id=sid, version=VERSION).on_conflict_do_update(
                    index_elements=[web_domain_scans.c.session_id], set_={"version": VERSION},
                ))
                return True
        finally:
            conn.rollback()
            transaction_stage.drop(conn)
            packet_stage.drop(conn)
            device_stage.drop(conn)
            staged.drop(conn)
            conn.commit()
