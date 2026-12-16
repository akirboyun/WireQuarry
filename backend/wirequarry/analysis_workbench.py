"""Capture-scoped analytics and opt-in local parser comparisons."""
from collections import defaultdict
from contextlib import contextmanager
from ipaddress import ip_address
from itertools import pairwise
from math import floor
import csv
from pathlib import Path
from statistics import fmean, median, pstdev
import struct
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore
from time import perf_counter
from typing import Annotated, Literal

import dpkt
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, literal, or_, select, union_all
from .database import insert

from . import accounts, alert_rules, dhcp_evidence, queries
from .capture import Frame, decode
from .http_inspector import HttpInspector
from .models import alerts, flows, hidden_packets, http_transactions, packets, protocol_events, saved_alert_rules, sessions, tls_fingerprint_samples
from .protocol_tracker import visible
from .tls_fingerprints import JA4_VERSION
from .web_security import MAX_JSON_BODY

FEATURE_LIMIT = 10000
TLS_LIMIT = 10000
COMPARE_LIMIT = 2000
SLOTS = BoundedSemaphore(2)


class AnalyticalRequest(BaseModel):
    capture_ids: list[Annotated[int, Field(ge=1, le=2**63 - 1)]] = Field(default_factory=list, max_length=7)
    backend: Literal["primary", "sqlite", "duckdb"] = "duckdb"


@contextmanager
def analytical_slot():
    if not SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Analiz çalışanları meşgul.")
    try:
        yield
    finally:
        SLOTS.release()


def frames(conn, directory, sid, scope, limit):
    p = packets.c
    stmt = scope.with_only_columns(p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length,
                                   p.stream_id, p.src_device_id, p.app_protocol, p.details).order_by(p.id).limit(limit)
    with (directory / f"{sid}.frames").open("rb") as raw:
        for row in conn.execute(stmt).mappings():
            if row["raw_ref"] is None or not row["captured_length"]:
                continue
            raw.seek(row["raw_ref"])
            data = raw.read(row["captured_length"])
            if len(data) == row["captured_length"]:
                yield row, Frame(row["ts"], row["length"], row["linktype"], data)


def collect_tls(conn, directory, sid, hidden, after):
    p, sample = packets.c, tls_fingerprint_samples.c
    scope = queries.packet_query(sid, hidden, protocol="HTTPS", include_device_names=False)
    evidence = scope.where(p.id > after, p.protocol == "TCP")
    items = []
    inspector = HttpInspector()
    seen, cursor = 0, after
    for row, frame in frames(conn, directory, sid, evidence, TLS_LIMIT + 1):
        seen += 1
        if seen > TLS_LIMIT:
            break
        cursor = row["id"]
        fingerprint = (row["details"] or {}).get("ja4")
        if not fingerprint:
            try:
                packet = decode(frame)
                packet.app_protocol = "HTTPS"
                packet.stream_key = str(row["stream_id"])
                inspector.on_packet(packet)
                fingerprint = packet.details.get("ja4")
            except (ValueError, dpkt.UnpackError, struct.error, IndexError):
                continue
        if fingerprint:
            items.append(dict(packet_id=row["id"], session_id=sid, algorithm=JA4_VERSION, fingerprint=fingerprint))
    added = conn.execute(insert(tls_fingerprint_samples).on_conflict_do_nothing(), items).rowcount if items else 0
    return {"processed": min(seen, TLS_LIMIT), "added": added, "limited": seen > TLS_LIMIT, "after": cursor}


def fingerprint_history(conn, account, sid, hidden):
    s, p, j = sessions.c, packets.c, tls_fingerprint_samples.c
    access = accounts.access_scope(account, s.owner_id)
    endpoint = func.distinct(case((j.session_id == sid, p.src_device_id)))
    pg = conn.dialect.name == "postgresql"
    endpoints = func.array_agg(endpoint) if pg else func.group_concat(endpoint)
    live = select(j.fingerprint).join(packets, p.id == j.packet_id).where(
        j.session_id == sid, j.algorithm == JA4_VERSION, visible(sid, p.app_protocol, hidden),
        ~select(hidden_packets.c.packet_id).where(hidden_packets.c.packet_id == p.id).exists(),
    ).correlate(None)
    history = select(j.fingerprint, func.count().label("observations"),
                     func.min(p.ts).label("first_seen"), func.max(p.ts).label("last_seen"),
                     func.min(case((j.session_id == sid, p.id))).label("packet_id"),
                     endpoints.label("current_devices"),
                     func.count(func.distinct(j.session_id)).label("captures")).select_from(
        tls_fingerprint_samples.join(packets, p.id == j.packet_id).join(sessions, s.id == j.session_id)
    ).where(j.algorithm == JA4_VERSION, access, s.status == "ready", s.hidden_at.is_(None),
            j.fingerprint.in_(live), visible(s.id, p.app_protocol, hidden),
            ~select(hidden_packets.c.packet_id).where(hidden_packets.c.packet_id == p.id).exists(),
    ).group_by(j.fingerprint).order_by(func.count().desc(), j.fingerprint).limit(101)
    rows = queries.rows(conn, history)
    for row in rows:
        values = (row["current_devices"] or []) if pg else (row["current_devices"] or "").split(",")
        row["current_devices"] = [int(value) for value in values if value is not None and value != ""]
        row["new_to_sampled_history"] = row["captures"] == 1
    return {"algorithm": JA4_VERSION, "items": rows[:100], "limited": len(rows) > 100}


def alert_timing(conn, sid, alert, hidden):
    p, e = packets.c, protocol_events.c
    if alert["saved_rule_id"] is not None:
        definitions = conn.execute(select(saved_alert_rules).where(saved_alert_rules.c.id == alert["saved_rule_id"])).mappings().all()
    else:
        definitions = alert_rules.CATALOG_MATCHES.get(alert["rule"], ())
    definition = next((item for item in definitions if item.get("rule_kind") == "window"
                       and (item.get("window_config") or {}).get("metric") in ("interval_cv", "interval_stddev")), None)
    if not definition:
        return None
    config = definition["window_config"]
    seconds, group = config["seconds"], config["group_by"]
    sample = conn.execute(select(packets).where(p.session_id == sid, p.id == alert["packet_id"])).mappings().one()
    start = floor(sample["ts"] / seconds) * seconds
    scope = queries.packet_query(sid, hidden, start=start, include_device_names=False).where(
        p.ts < start + seconds, alert_rules.packet_predicate(definition),
    )
    columns = {"source_ip": ("src_ip",), "destination_ip": ("dst_ip",), "flow": ("stream_id",),
               "source_destination": ("src_ip", "dst_ip"), "source_mac": ("src_mac",), "destination_mac": ("dst_mac",)}.get(group, ())
    for name in columns:
        scope = scope.where(p[name] == sample[name])
    if event := definition.get("event_key"):
        scope = scope.where(select(e.packet_id).where(e.session_id == sid, e.packet_id == p.id, e.kind == event).exists())
    rows = conn.execute(scope.with_only_columns(p.id, p.ts).order_by(p.ts, p.id).limit(4001)).all()
    gaps = [right.ts - left.ts for left, right in pairwise(rows[:4000])
            if right.ts > left.ts or config["metric"] != "interval_cv"]
    mean = fmean(gaps) if gaps else 0
    return {"start": start, "end": start + seconds, "samples": len(gaps), "mean": mean,
            "cv_percent": 100 * pstdev(gaps) / mean if mean else None,
            "packet_ids": [row.id for row in rows[:5]], "limited": len(rows) > 4000}


def typed_events(conn, sid, hidden, after, web_after=None):
    p, e, h = packets.c, protocol_events.c, http_transactions.c
    scope = queries.packet_query(sid, hidden, include_device_names=False)
    packet_ids = select(e.packet_id).where(e.session_id == sid, e.packet_id > after)
    selected = scope.with_only_columns(p.id, p.ts, p.stream_id).where(p.id.in_(packet_ids)).subquery()
    events = select(e.kind, selected.c.id.label("packet_id"), selected.c.stream_id.label("flow_id"), selected.c.ts).select_from(
        protocol_events.join(selected, selected.c.id == e.packet_id),
    ).where(e.session_id == sid, e.packet_id > after).order_by(e.packet_id, e.kind).limit(201)
    items = queries.rows(conn, events)
    for row in items:
        row.update(schema_version=1, source="wirequarry", capture_id=sid)
    # Timestamped HTTP/TLS transactions carry a verified flow reference.
    web_rows = []
    if web_after is not None or not after:
        web = select(h.id, h.flow_id, h.method, h.ts).join(flows, flows.c.id == h.flow_id).where(
            h.session_id == sid, h.id > (web_after or 0), visible(sid, flows.c.app_protocol, hidden),
            ~select(hidden_packets.c.packet_id).join(packets, p.id == hidden_packets.c.packet_id).where(
                p.stream_id == h.flow_id, or_(p.ts == h.ts, p.ts == h.response_ts)).exists(),
        ).order_by(h.id).limit(31)
        web_rows = conn.execute(web).all()
    web_items = [{"schema_version": 1, "source": "http_inspector", "capture_id": sid, "flow_id": row.flow_id,
                  "transaction_id": row.id, "ts": row.ts, "kind": "tls_client_hello" if row.method == "TLS" else "http_transaction"}
                 for row in web_rows[:30]]
    # Preserve events sharing the last packet across pages.
    page = items
    if len(items) > 200 and items[199]["packet_id"] == items[200]["packet_id"]:
        page = [row for row in items if row["packet_id"] < items[200]["packet_id"]]
    else:
        page = items[:200]
    return {"items": web_items + page, "has_more": len(items) > 200,
            "after": page[-1]["packet_id"] if page else after, "web_has_more": len(web_rows) > 30,
            "web_after": web_rows[min(len(web_rows), 30) - 1].id if web_rows else web_after or 0}


def parser_comparison(conn, directory, sid, hidden):
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether

    compared = 0
    unsupported = 0
    seen = 0
    mismatches = []
    streams = defaultdict(list)
    fragments = 0
    scope = queries.packet_query(sid, hidden, include_device_names=False)
    for row, frame in frames(conn, directory, sid, scope, COMPARE_LIMIT + 1):
        seen += 1
        if seen > COMPARE_LIMIT:
            break
        if frame.linktype != 1:
            unsupported += 1
            continue
        try:
            native = decode(frame)
            alternate = Ether(frame.raw)
            ip = alternate.getlayer(IP) or alternate.getlayer(IPv6)
            if ip is None:
                continue
            transport = ip.payload
            ports = (transport.sport, transport.dport) if isinstance(transport, (TCP, UDP)) else (None, None)
            alternate_values = str(ip_address(ip.src)), str(ip_address(ip.dst)), *ports
            native_values = native.src_ip, native.dst_ip, native.src_port, native.dst_port
            compared += 1
            if alternate_values != native_values:
                mismatches.append({"packet_id": row["id"], "fields": [
                    key for key, left, right in zip(("src_ip", "dst_ip", "src_port", "dst_port"), native_values, alternate_values)
                    if left != right]})
            if native.details.get("ip_fragmented"):
                fragments += 1
            if isinstance(transport, TCP) and native.payload:
                streams[row["stream_id"], native.endpoint(True)].append((int(transport.seq), len(native.payload), row["id"]))
        except (dpkt.Error, IndexError, TypeError, ValueError, struct.error):
            unsupported += 1
    diagnostics = []
    for (stream, _), chunks in streams.items():
        ordered = sorted(chunks)
        if len(ordered) < 2:
            continue
        end = ordered[0][0] + ordered[0][1]
        overlap = gap = 0
        for start, length, _ in ordered[1:]:
            gap += start > end
            overlap += start < end
            end = max(end, start + length)
        if gap or overlap:
            diagnostics.append({"flow_id": stream, "gaps": gap, "overlaps": overlap, "packet_id": ordered[0][2]})
    return {"reference": "Scapy", "compared": compared, "skipped": unsupported, "limited": seen > COMPARE_LIMIT,
            "mismatch_count": len(mismatches), "mismatches": mismatches[:50], "fragments": fragments, "tcp_diagnostics": diagnostics[:50]}


def feature_rows(conn, sid, hidden):
    p, f = packets.c, flows.c
    # For non-IP flows the first captured MAC defines direction. Compute it at
    # most once per flow, before joining the visible packets to the sample.
    first_mac = select(p.src_mac).where(p.stream_id == f.id).order_by(p.id).limit(1).correlate(flows).scalar_subquery()
    top = select(f.id, f.src_ip, f.dst_ip, f.src_port,
                 case((f.src_ip.is_(None), first_mac)).label("first_mac")).where(
        f.session_id == sid, visible(sid, f.app_protocol, hidden),
    ).order_by(f.id).limit(FEATURE_LIMIT).cte("feature_flows").prefix_with("MATERIALIZED", dialect="postgresql")
    flow = top.c
    forward = or_(and_(p.src_ip == flow.src_ip,
                       or_(flow.src_ip != flow.dst_ip, p.src_port.is_not_distinct_from(flow.src_port))),
                  and_(flow.src_ip.is_(None), p.src_mac == flow.first_mac))
    scope = queries.packet_query(sid, hidden, include_device_names=False).join(top, p.stream_id == flow.id)
    ordered = scope.with_only_columns(p.stream_id, p.app_protocol, p.ts, p.length, forward.label("forward"),
              (p.ts - func.lag(p.ts).over(partition_by=p.stream_id, order_by=(p.ts, p.id))).label("gap")).subquery()
    x = ordered.c
    summary = select(x.stream_id, x.app_protocol, func.count().label("packets"), func.sum(x.length).label("bytes"),
                     func.avg(x.length).label("mean_length"), func.avg(x.gap).label("mean_gap"),
                     (func.max(x.ts) - func.min(x.ts)).label("duration"),
                     func.sum(case((x.forward, x.length), else_=0)).label("forward_bytes"),
                     func.sum(case((x.forward, 0), else_=x.length)).label("reverse_bytes")
                    ).group_by(x.stream_id, x.app_protocol)
    return queries.rows(conn, summary)


def exploratory_scores(features):
    groups = defaultdict(list)
    for row in features:
        groups[row["app_protocol"]].append(row)
    keys = ("mean_length", "mean_gap", "duration", "forward_bytes", "reverse_bytes")
    ranked = []
    for rows in groups.values():
        if len(rows) < 5:
            continue
        scales = {}
        for key in keys:
            values = [float(row[key]) for row in rows if row[key] is not None]
            if values:
                middle = median(values)
                scales[key] = middle, max(median(abs(item - middle) for item in values), abs(middle) * .05, 1e-9)
        for row in rows:
            deviations = [(abs(float(row[key]) - middle) / scale, key) for key, (middle, scale) in scales.items() if row[key] is not None]
            score, reason = max(deviations, default=(0, ""))
            if score > 0:
                ranked.append({**row, "score": round(100 * score / (score + 10), 1), "reason": reason})
    return sorted(ranked, key=lambda item: (-item["score"], item["stream_id"]))[:40]


def columnar_scope(conn, ids):
    f, p, h = flows.c, packets.c, hidden_packets.c
    manually_filtered = set(conn.execute(select(h.session_id).where(h.session_id.in_(ids)).distinct()).scalars())
    regular = select(f.session_id, f.app_protocol, f.packets, f.bytes,
                     (f.end_ts - f.start_ts).label("duration")).where(
        f.session_id.in_(set(ids) - manually_filtered), visible(f.session_id, f.app_protocol))
    adjusted = []
    for sid in sorted(manually_filtered):
        scoped = queries.packet_query(sid, include_device_names=False)
        adjusted.append(scoped.with_only_columns(literal(sid), p.app_protocol, func.count(), func.sum(p.length),
                                                  func.max(p.ts) - func.min(p.ts))
                        .order_by(None).group_by(p.stream_id, p.app_protocol))
    return union_all(regular, *adjusted) if adjusted else regular


def experiment(conn, ids, backend):
    start = perf_counter()
    exported = columnar_scope(conn, ids)
    table = exported.subquery().c
    query = select(table.session_id, table.app_protocol, func.count().label("flows"),
                   func.sum(table.packets).label("packets"), func.sum(table.bytes).label("bytes"),
                   func.avg(table.duration).label("mean_duration")
                   ).group_by(table.session_id, table.app_protocol).order_by(table.session_id, table.app_protocol)
    baseline = queries.rows(conn, query)
    primary_ms = round((perf_counter() - start) * 1000, 2)
    primary = "PostgreSQL" if conn.dialect.name == "postgresql" else "SQLite"
    if backend != "duckdb":
        return {"backend": conn.dialect.name, "primary": primary, "items": baseline, "primary_ms": primary_ms,
                "sqlite_ms": primary_ms}
    try:
        import duckdb
    except ImportError:
        raise HTTPException(503, "DuckDB kurulumu gerekli.") from None
    start = perf_counter()
    with TemporaryDirectory(prefix="wirequarry-columnar-") as directory, duckdb.connect() as db:
        db.execute("SET threads=2")
        db.execute("SET memory_limit='256MB'")
        db.execute("SET temp_directory=?", [directory])
        db.execute("CREATE TABLE scoped_flows(sid BIGINT, protocol VARCHAR, packets BIGINT, bytes BIGINT, duration DOUBLE)")
        staging = Path(directory) / "flows.csv"
        with staging.open("w", newline="", encoding="utf-8") as csv_file:
            csv.writer(csv_file).writerows(conn.execute(exported))
        if staging.stat().st_size:
            db.execute("COPY scoped_flows FROM ? (FORMAT CSV, HEADER false)", [str(staging)])
        snapshot = str(Path(directory) / "flows.parquet")
        db.execute("COPY scoped_flows TO ? (FORMAT PARQUET)", [snapshot])
        export_ms = round((perf_counter() - start) * 1000, 2)
        exported_bytes = Path(snapshot).stat().st_size
        start = perf_counter()
        out = db.execute("""SELECT sid, protocol, count(*), sum(packets), sum(bytes), avg(duration) FROM read_parquet(?)
                            GROUP BY sid, protocol ORDER BY sid, protocol""", [snapshot]).fetchall()
        duckdb_ms = round((perf_counter() - start) * 1000, 2)
    columns = ("session_id", "app_protocol", "flows", "packets", "bytes", "mean_duration")
    rows = [dict(zip(columns, item)) for item in out]
    order = lambda row: (row["session_id"], row["app_protocol"])
    matches = len(rows) == len(baseline) and all(
        all(a[key] == b[key] for key in columns[:-1])
        and (a["mean_duration"] == b["mean_duration"] or (
            a["mean_duration"] is not None and b["mean_duration"] is not None
            and abs(a["mean_duration"] - b["mean_duration"]) < 1e-7))
        for a, b in zip(sorted(rows, key=order), sorted(baseline, key=order)))
    return {"backend": "duckdb", "primary": primary, "items": rows, "primary_ms": primary_ms,
            "sqlite_ms": primary_ms, "duckdb_ms": duckdb_ms, "snapshot_ms": export_ms,
            "snapshot_bytes": exported_bytes, "matches_primary": matches, "matches_sqlite": matches}


def make_router(engine, directory, capture_access, session):
    router = APIRouter(prefix="/sessions/{sid}", dependencies=[Depends(capture_access)], max_body_size=MAX_JSON_BODY)

    @router.get("/alerts/{alert_id}/timing")
    def timing(sid: int, alert_id: int, include_hidden: bool = False):
        with engine.connect() as conn:
            session(conn, sid, True)
            scope = queries.alert_query(sid, include_hidden, state="all")
            alert = conn.execute(scope.where(alerts.c.id == alert_id)).mappings().one_or_none()
            if not alert:
                raise HTTPException(404, "Alarm bulunamadı.")
            result = {"timing": alert_timing(conn, sid, alert, include_hidden)}
            if alert["packet_id"] and (alert["app_protocol"] == "DHCP" or alert["rule"].startswith("DHCP-")):
                result["dhcp"] = dhcp_evidence.evidence(conn, directory, sid, alert["packet_id"], include_hidden)
            return result

    @router.post("/analysis/fingerprints")
    def fingerprints_scan(sid: int, include_hidden: bool = False,
                          after: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0):
        with analytical_slot(), engine.begin() as conn:
            session(conn, sid, True)
            return collect_tls(conn, directory, sid, include_hidden, after)

    @router.get("/analysis/fingerprints")
    def fingerprints(sid: int, request: Request, include_hidden: bool = False):
        with engine.connect() as conn:
            session(conn, sid, True)
            return fingerprint_history(conn, request.state.account, sid, include_hidden)

    @router.get("/analysis/events")
    def events(sid: int, after: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
               web_after: Annotated[int | None, Query(ge=0, le=2**63 - 1)] = None, include_hidden: bool = False):
        with engine.connect() as conn:
            session(conn, sid, True)
            return typed_events(conn, sid, include_hidden, after, web_after)

    @router.post("/analysis/parser-comparison")
    def compare_parsers(sid: int, include_hidden: bool = False):
        with analytical_slot(), engine.connect() as conn:
            session(conn, sid, True)
            return parser_comparison(conn, directory, sid, include_hidden)

    @router.post("/analysis/features")
    def features(sid: int, include_hidden: bool = False):
        with analytical_slot(), engine.connect() as conn:
            session(conn, sid, True)
            samples = feature_rows(conn, sid, include_hidden)
            return {"schema_version": 1, "sample_count": len(samples), "limited": len(samples) == FEATURE_LIMIT,
                    "items": samples[:50], "exploratory": exploratory_scores(samples)}

    @router.post("/analysis/columnar")
    def columnar(sid: int, body: AnalyticalRequest, request: Request):
        ids = sorted({sid, *body.capture_ids})
        with analytical_slot(), engine.connect() as conn:
            for capture_id in ids:
                accounts.require_capture_access(conn, request.state.account, capture_id)
                session(conn, capture_id, True)
            return experiment(conn, ids, body.backend)

    return router
