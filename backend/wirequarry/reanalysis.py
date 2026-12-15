import logging
import struct
from pathlib import Path

import dpkt
from sqlalchemy import Column, Float, Integer, MetaData, String, Table, exists, literal, select, true
from .database import insert, inserted_count, serial_write

from .alert_rules import enabled_builtin_keys, evaluate_catalog, refresh_event_rules
from .anomaly_catalog import CATALOG, LEGACY_KEYS
from .capture import Frame, decode
from .http_inspector import HttpInspector
from .models import alert_reanalyses, alerts, connect, flows, packets, protocol_events, protocol_tracking_rules
from .protocol_tracker import Mode, ProtocolTracker
from .traffic_risk_engine import TrafficRiskEngine

ACTIVE_STATUSES = ("queued", "running", "merging")
FAILED = "Yakalama yeniden analiz edilemedi."
INTERRUPTED = "Önceki yeniden analiz işlemi kesildi."
BATCH_SIZE = 4096
log = logging.getLogger(__name__)

# A private SQLite staging table keeps memory bounded and publishes no partial
# results if a frame cannot be read or the worker stops before the final merge.
candidates = Table(
    "reanalysis_candidates", MetaData(),
    Column("rule", String, primary_key=True), Column("packet_id", Integer, primary_key=True),
    Column("flow_id", Integer, nullable=False), Column("severity", String, nullable=False),
    Column("description", String, nullable=False), Column("ts", Float, nullable=False),
    Column("legacy_key", String), Column("window_start", Float, nullable=False),
    Column("window_end", Float, nullable=False), prefixes=["TEMPORARY"],
)
observations = Table(
    "reanalysis_protocol_events", MetaData(),
    Column("kind", String, primary_key=True), Column("packet_id", Integer, primary_key=True),
    prefixes=["TEMPORARY"],
)


def update_progress(conn, sid, run_id, **values):
    return conn.execute(alert_reanalyses.update().where(
        alert_reanalyses.c.session_id == sid, alert_reanalyses.c.status.in_(ACTIVE_STATUSES),
        alert_reanalyses.c.run_id == run_id,
    ).values(**values))


def packet_batch(conn, sid, after):
    p, f = packets.c, flows.c
    return conn.execute(select(p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length,
                               p.app_protocol, p.stream_id, f.stream_key)
                        .join(flows, f.id == p.stream_id)
                        .where(p.session_id == sid, p.id > after)
                        .order_by(p.id).limit(BATCH_SIZE)).mappings().all()


def add_candidates(conn, sid):
    c, a = candidates.c, alerts.c
    already_recorded = exists(select(1).where(
        a.session_id == sid, a.packet_id == c.packet_id, a.rule == c.rule,
    ))
    # The corresponding detector in the old catalog sometimes matched at
    # a different packet in the same flow and reporting window.
    legacy_match = exists(select(1).where(
        a.session_id == sid, a.flow_id == c.flow_id, a.rule == c.legacy_key,
        a.ts >= c.window_start, a.ts < c.window_end,
    ))
    values = select(literal(sid), c.flow_id, c.packet_id, c.rule, c.severity, c.description, c.ts).where(
        ~already_recorded, ~legacy_match,
    ).order_by(c.packet_id, c.rule)
    return inserted_count(conn, insert(alerts).from_select(
        ["session_id", "flow_id", "packet_id", "rule", "severity", "description", "ts"], values,
    ))


def add_events(conn, sid):
    rows = select(literal(sid), observations.c.kind, observations.c.packet_id).where(true())
    statement = insert(protocol_events).from_select(["session_id", "kind", "packet_id"], rows)
    return inserted_count(conn, statement.on_conflict_do_nothing())


def replay(conn, raw, sid, run_id, risk, tracker):
    http = HttpInspector(risk.pcap.slow, risk.pcap.ntlm)
    after = processed = skipped = 0
    while batch := packet_batch(conn, sid, after):
        pending = []
        event_rows = []
        for row in batch:
            if tracker.mode(row["app_protocol"]) == Mode.IGNORE:
                continue
            if row["raw_ref"] is None or row["captured_length"] is None:
                skipped += 1
                continue
            raw.seek(row["raw_ref"])
            data = raw.read(row["captured_length"])
            if len(data) != row["captured_length"]:
                raise EOFError("Stored capture frame is incomplete")
            try:
                packet = decode(Frame(row["ts"], row["length"], row["linktype"], data))
            except (dpkt.UnpackError, ValueError, IndexError, struct.error):
                skipped += 1
                continue
            packet.stream_key = row["stream_key"]
            packet.app_protocol = row["app_protocol"]
            events = [] if packet.app_protocol == "HTTP" else None
            http.on_packet(packet, events)
            for alarm in risk.on_packet(packet, events):
                window = CATALOG[alarm["rule"]]["window_sec"] or 60
                start = int(packet.ts // window) * window
                pending.append({**alarm, "flow_id": row["stream_id"], "packet_id": row["id"],
                                "legacy_key": LEGACY_KEYS.get(alarm["rule"]),
                                "window_start": start, "window_end": start + window})
            event_rows.extend({"kind": kind, "packet_id": row["id"]} for kind in sorted(packet.protocol_events))
        if pending:
            conn.execute(insert(candidates).on_conflict_do_nothing(), pending)
        if event_rows:
            conn.execute(insert(observations).on_conflict_do_nothing(), event_rows)
        conn.commit()
        after = batch[-1]["id"]
        processed += len(batch)
        running = update_progress(conn, sid, run_id, processed_packets=processed, skipped_packets=skipped).rowcount
        conn.commit()
        if not running:
            return False
    return True


def reanalyse(database, directory, sid, run_id):
    directory = Path(directory)
    engine = connect(database)
    try:
        with engine.connect() as conn:
            if not update_progress(conn, sid, run_id, status="running").rowcount:
                return
            risk = TrafficRiskEngine(enabled_rules=enabled_builtin_keys(conn))
            rules = protocol_tracking_rules.c
            tracker = ProtocolTracker(dict(conn.execute(
                select(rules.protocol, rules.mode).where(rules.session_id == sid)
            ).tuples().all()))
            candidates.create(conn)
            observations.create(conn)
            conn.commit()
            with (directory / f"{sid}.frames").open("rb") as raw:
                if not replay(conn, raw, sid, run_id, risk, tracker):
                    return
            if not update_progress(conn, sid, run_id, status="merging").rowcount:
                return
            conn.commit()
            with conn.begin():
                serial_write(conn)
                if update_progress(conn, sid, run_id, status="merging").rowcount:
                    added = add_candidates(conn, sid)
                    if add_events(conn, sid):
                        added += refresh_event_rules(conn, sid)
                    ignored = tuple(name for name, mode in tracker.modes.items() if mode == Mode.IGNORE)
                    added += evaluate_catalog(conn, sid, risk.enabled, ignored)
                    update_progress(conn, sid, run_id, status="completed", added_alerts=added)
    except Exception:
        log.exception("Reanalysis failed for session %s", sid)
        with engine.begin() as conn:
            update_progress(conn, sid, run_id, status="failed", error=FAILED)
    finally:
        engine.dispose()
