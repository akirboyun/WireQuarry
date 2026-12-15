import json
import logging
import struct
from collections import defaultdict
from pathlib import Path

import dpkt
from sqlalchemy import delete, func, select, union
from .database import greatest, insert, least, serial_write

from . import capture_rules, mac_registry
from .alert_rules import enabled_builtin_keys, evaluate_catalog
from .analyzer import Recent, discover
from .capture import BadFrame, capture_frames, decode
from .device_identifier import TYPES, DeviceIdentifier, vendor_for
from .http_inspector import HttpInspector
from .models import (
    accounts, alerts, connect, device_links, device_observations, device_profiles, devices, flows,
    http_transactions, packets, protocol_events, protocol_tracking_rules, sensitive_findings, sessions,
)
from .protocol_tracker import Mode, ProtocolTracker
from .queries import prepare_traffic
from .sensitive_data_detector import SCAN_VERSION, SensitiveDataDetector
from .traffic_risk_engine import SEVERITY, TrafficRiskEngine
from .web_filters import observed_domain, observed_server

CHUNK_SIZE = 10_000
CHUNK_BYTES = 32 * 1024**2
MAX_CAPTURE_SIZE = 5 * 1024**3
log = logging.getLogger(__name__)


class Cancelled(Exception):
    pass


class Streams:
    def __init__(self):
        self.active = Recent(32768)
        self.serial = 0

    def assign(self, packet):
        base = packet.protocol, sorted([packet.endpoint(True), packet.endpoint(False)])
        key = json.dumps(base, separators=(",", ":"))
        if packet.protocol != "TCP":
            packet.stream_key = key
            return
        hint = packet.app_protocol
        syn = packet.flags == "S" or ("S" in packet.flags and "A" not in packet.flags)
        identity = self.active.get_or_create(key, lambda: {
            "syn": None, "protocol": hint, "key": key, "ts": packet.ts, "closed": False,
        })
        if (syn and (identity["closed"] or identity["syn"] != packet.seq or packet.ts - identity["ts"] > 120)
                or packet.ts - identity["ts"] > 300):
            self.serial += 1
            identity.update(syn=packet.seq if syn else None, protocol=hint, key=f"{key}:{self.serial}", closed=False)
        if hint != "TCP" and identity["protocol"] == "TCP":
            identity["protocol"] = hint
        if "R" in packet.flags or "F" in packet.flags:
            identity["closed"] = True
        identity["ts"] = packet.ts
        packet.stream_key = identity["key"]
        packet.app_protocol = identity["protocol"]


def merge_names(old, new):
    return sorted(set(old or ()).union(new))[:64]


def merge_device(previous, current):
    return {
        "first_seen": min(previous["first_seen"], current["first_seen"]),
        "last_seen": max(previous["last_seen"], current["last_seen"]),
        "device_type": max((previous["device_type"], current["device_type"]), key=TYPES.get),
        "ip_addresses": merge_names(previous["ip_addresses"], current["ip_addresses"]),
        "hostnames": merge_names(previous["hostnames"], current["hostnames"]),
    }


def profile(ts, info):
    return dict(first_seen=ts, last_seen=ts, device_type=info["device_type"],
                ip_addresses=[info["ip"]] if info["ip"] else [], hostnames=sorted(info["names"]))


def stronger(a, b):
    return max((a, b), key=SEVERITY.get)


class ImportService:
    def __init__(self, engine, directory, session_id):
        self.engine = engine
        self.directory = Path(directory)
        self.session_id = session_id
        with engine.connect() as conn:
            self.risk = TrafficRiskEngine(enabled_rules=enabled_builtin_keys(conn))
            self.capture_rules = capture_rules.load(conn)
        self.http = HttpInspector(self.risk.pcap.slow, self.risk.pcap.ntlm)
        self.devices = DeviceIdentifier()
        self.streams = Streams()
        self.sensitive_data = SensitiveDataDetector(profile=capture_rules.profile(self.capture_rules))
        self.plugins = list(discover())
        self.skipped = 0

    def check_cancel(self, conn):
        if conn.scalar(select(sessions.c.cancel_requested).where(sessions.c.id == self.session_id)):
            raise Cancelled

    def skip(self, offset, reason):
        self.skipped += 1
        if self.skipped <= 40:
            log.warning("Session %s, offset %s: %s", self.session_id, offset, reason)

    def run(self):
        upload = self.directory / f"{self.session_id}.upload"
        raw_path = self.directory / f"{self.session_id}.frames"
        try:
            with self.engine.connect() as conn:
                self.check_cancel(conn)
                tracker = ProtocolTracker(dict(conn.execute(select(
                    protocol_tracking_rules.c.protocol, protocol_tracking_rules.c.mode
                ).where(protocol_tracking_rules.c.session_id == self.session_id)).tuples().all()))
            size = upload.stat().st_size
            total, total_bytes, first, last = 0, 0, float("inf"), float("-inf")
            pending = []
            since_update, last_offset = 0, 0
            with upload.open("rb") as source, raw_path.open("wb") as raw:
                for frame in capture_frames(source):
                    since_update += 1
                    if isinstance(frame, BadFrame):
                        self.skip(frame.offset, frame.message)
                    else:
                        try:
                            packet = decode(frame)
                        except (dpkt.UnpackError, ValueError, IndexError, struct.error) as exc:
                            self.skip(frame.offset, str(exc))
                        else:
                            self.streams.assign(packet)
                            if tracker.mode(packet.app_protocol) != Mode.IGNORE:
                                http_events = [] if packet.app_protocol == "HTTP" else None
                                updates = self.http.on_packet(packet, http_events)
                                observations = self.devices.on_packet(packet)
                                if (sni := packet.details.get("tls_sni")) and packet.dst_mac in observations:
                                    info = observations[packet.dst_mac]
                                    if info["ip"]:
                                        info["names"].add(sni)
                                detections = self.risk.on_packet(packet, http_events)
                                for plugin in self.plugins:
                                    plugin.on_packet(packet)
                                findings = self.sensitive_data.scan_packet(packet, frame.offset)
                                offset = raw.tell()
                                raw.write(frame.raw)
                                packet.payload = b""
                                pending.append((packet, frame.offset, offset, len(frame.raw), observations, updates, detections, findings))
                                total += 1
                                total_bytes += packet.length
                                first, last = min(first, packet.ts), max(last, packet.ts)
                    source_offset = source.tell()
                    if since_update >= CHUNK_SIZE or source_offset - last_offset >= CHUNK_BYTES:
                        raw.flush()
                        self.commit(pending, source_offset / size, total, total_bytes)
                        pending.clear()
                        since_update, last_offset = 0, source_offset
                raw.flush()
                self.commit(pending, 0.999, total, total_bytes)
            if self.plugins:
                with self.engine.connect() as conn:
                    entries = conn.execute(select(flows).where(flows.c.session_id == self.session_id)).mappings()
                    for index, flow in enumerate(entries):
                        if index % CHUNK_SIZE == 0:
                            self.check_cancel(conn)
                        for plugin in self.plugins:
                            plugin.on_flow_end(dict(flow))
                for plugin in self.plugins:
                    plugin.finalize()
            with self.engine.begin() as conn:
                serial_write(conn)
                self.check_cancel(conn)
                evaluate_catalog(conn, self.session_id, self.risk.enabled)
                prepare_traffic(conn, self.session_id)
                self.check_cancel(conn)
                capture_rules.snapshot(conn, self.session_id, self.capture_rules)
                if conn.dialect.name == "postgresql":
                    self.remember_identities(conn)
                conn.execute(sessions.update().where(sessions.c.id == self.session_id).values(
                    status="ready", progress=1, duration_sec=max(0, last - first) if total else 0,
                    sensitive_scan_version=SCAN_VERSION,
                ))
        except Cancelled:
            self.abort(raw_path, "cancelled")
        except Exception as exc:
            log.exception("Import failed for session %s", self.session_id)
            self.abort(raw_path, "error", str(exc)[:240] if isinstance(exc, ValueError) else "Yakalama işlenemedi.")
        finally:
            upload.unlink(missing_ok=True)

    def remember_identities(self, conn):
        p, o, d = packets.c, device_observations.c, devices.c
        addresses = {mac for value in conn.scalars(union(
            select(p.src_mac).where(p.session_id == self.session_id, p.src_mac.is_not(None)),
            select(p.dst_mac).where(p.session_id == self.session_id, p.dst_mac.is_not(None)),
        )) if (mac := mac_registry.normalize(value))}
        observed = conn.execute(select(d.id, d.mac, o.hostnames).select_from(devices).join(device_observations, o.device_id == d.id)
                                .where(o.session_id == self.session_id)).all()
        observed_names = {(mac, name, "observed") for _, value, aliases in observed
                          if (mac := mac_registry.normalize(value)) for name in (aliases or [])}
        mac_registry.remember(self.directory, addresses | {item[0] for item in observed_names}, observed_names)
        owner = conn.scalar(select(accounts.c.id).join(sessions, sessions.c.owner_id == accounts.c.id)
                            .where(sessions.c.id == self.session_id, accounts.c.role == "admin"))
        if owner is not None:
            known = mac_registry.administrator_names(self.directory, {mac for _, mac, _ in observed})
            profiles = {did: name for did, mac, _ in observed if (name := known.get(mac))}
            if profiles:
                conn.execute(insert(device_profiles).on_conflict_do_nothing(), [
                    dict(owner_id=owner, device_id=did, custom_name=name) for did, name in profiles.items()
                ])

    def abort(self, raw_path, status, error=None):
        raw_path.unlink(missing_ok=True)
        with self.engine.begin() as conn:
            for table in (device_links, device_observations, packets, flows):
                conn.execute(delete(table).where(table.c.session_id == self.session_id))
            conn.execute(delete(devices).where(~select(device_observations.c.device_id).where(
                device_observations.c.device_id == devices.c.id).exists()))
            conn.execute(sessions.update().where(sessions.c.id == self.session_id).values(
                status=status, error=error, total_packets=0, total_bytes=0,
            ))

    def commit(self, rows, progress, total, total_bytes):
        with self.engine.begin() as conn:
            # Acquire SQLite's writer lock before the cancellation snapshot.
            serial_write(conn)
            self.check_cancel(conn)
            if rows:
                device_ids = self.save_devices(conn, rows)
                self.save_traffic(conn, rows, device_ids)
            conn.execute(sessions.update().where(sessions.c.id == self.session_id).values(
                progress=min(progress, 0.999), skipped=self.skipped, total_packets=total, total_bytes=total_bytes,
            ))

    def save_devices(self, conn, rows):
        summaries, by_protocol = {}, {}
        for pkt, _, _, _, observations, _, _, _ in rows:
            for address, info in observations.items():
                current = profile(pkt.ts, info)
                old = summaries.get(address)
                summaries[address] = merge_device(old, current) if old else current
                key = address, pkt.app_protocol
                prior = by_protocol.get(key)
                by_protocol[key] = {
                    **(merge_device(prior, current) if prior else current),
                    "packet_count": 1 + (prior["packet_count"] if prior else 0),
                    "byte_count": pkt.length + (prior["byte_count"] if prior else 0),
                }
        device_ids = {}
        addresses = list(summaries)
        for batch in slices(addresses):
            existing = {row["mac"]: row for row in conn.execute(select(devices).where(devices.c.mac.in_(batch))).mappings()}
            payload = []
            for address in batch:
                item, old = summaries[address], existing.get(address)
                payload.append(dict(
                    mac=address, vendor=old["vendor"] if old else vendor_for(address),
                    **(merge_device(old, item) if old else item),
                ))
            stmt = insert(devices).values(payload)
            device_ids.update(conn.execute(stmt.on_conflict_do_update(
                index_elements=["mac"], set_={k: getattr(stmt.excluded, k) for k in payload[0] if k != "mac"},
            ).returning(devices.c.mac, devices.c.id)).tuples().all())
        grouped = defaultdict(list)
        for (address, protocol), item in by_protocol.items():
            grouped[protocol].append((device_ids[address], item))
        for protocol, observations in grouped.items():
            for batch in slices(observations):
                existing = {row["device_id"]: row for row in conn.execute(select(device_observations).where(
                    device_observations.c.session_id == self.session_id, device_observations.c.app_protocol == protocol,
                    device_observations.c.device_id.in_([key for key, _ in batch]),
                )).mappings()}
                payload = []
                for key, item in batch:
                    old = existing.get(key)
                    merged = dict(item)
                    if old:
                        merged.update(merge_device(old, item), packet_count=old["packet_count"] + item["packet_count"],
                                      byte_count=old["byte_count"] + item["byte_count"])
                    payload.append(dict(session_id=self.session_id, app_protocol=protocol, device_id=key, **merged))
                stmt = insert(device_observations).values(payload)
                conn.execute(stmt.on_conflict_do_update(
                    index_elements=["session_id", "app_protocol", "device_id"],
                    set_={k: getattr(stmt.excluded, k) for k in observations[0][1]},
                ))
        return device_ids

    def save_traffic(self, conn, rows, ids):
        groups, links, updates = {}, {}, {}
        for pkt, _, _, _, _, http, detections, _ in rows:
            source, target = ids.get(pkt.src_mac), ids.get(pkt.dst_mac)
            key = pkt.stream_key, pkt.app_protocol
            risk = max((item["severity"] for item in detections), key=SEVERITY.get, default="low")
            flow = groups.setdefault(key, dict(
                session_id=self.session_id, stream_key=key[0], app_protocol=key[1],
                src_device_id=source, dst_device_id=target, src_ip=pkt.src_ip, dst_ip=pkt.dst_ip,
                src_port=pkt.src_port, dst_port=pkt.dst_port, protocol=pkt.protocol,
                packets=0, bytes=0, start_ts=pkt.ts, end_ts=pkt.ts, risk_level="low",
            ))
            flow.update(packets=flow["packets"] + 1, bytes=flow["bytes"] + pkt.length,
                        start_ts=min(flow["start_ts"], pkt.ts), end_ts=max(flow["end_ts"], pkt.ts),
                        risk_level=stronger(flow["risk_level"], risk))
            if source and target and source != target:
                a, b = sorted((source, target))
                link = links.setdefault((a, b, pkt.app_protocol), dict(
                    session_id=self.session_id, device_a=a, device_b=b, app_protocol=pkt.app_protocol,
                    protocols=[pkt.app_protocol], packet_count=0, byte_count=0, last_seen=pkt.ts, risk_level="low",
                ))
                link.update(packet_count=link["packet_count"] + 1, byte_count=link["byte_count"] + pkt.length,
                            last_seen=max(link["last_seen"], pkt.ts), risk_level=stronger(link["risk_level"], risk))
            for item in http:
                updates[id(item)] = (key, item)
        flow_ids = {}
        for batch in slices(list(groups.values())):
            stmt = insert(flows).values(batch)
            ex, cols = stmt.excluded, flows.c
            for key, protocol, flow_id in conn.execute(stmt.on_conflict_do_update(
                index_elements=["session_id", "stream_key", "app_protocol"],
                set_=dict(packets=cols.packets + ex.packets, bytes=cols.bytes + ex.bytes,
                          start_ts=least(cols.start_ts, ex.start_ts), end_ts=greatest(cols.end_ts, ex.end_ts),
                          risk_level=stronger_sql(cols.risk_level, ex.risk_level)),
            ).returning(cols.stream_key, cols.app_protocol, cols.id)):
                flow_ids[key, protocol] = flow_id
        for batch in slices(list(links.values())):
            stmt = insert(device_links).values(batch)
            ex, cols = stmt.excluded, device_links.c
            conn.execute(stmt.on_conflict_do_update(
                index_elements=["session_id", "app_protocol", "device_a", "device_b"],
                set_=dict(packet_count=cols.packet_count + ex.packet_count, byte_count=cols.byte_count + ex.byte_count,
                          last_seen=greatest(cols.last_seen, ex.last_seen), risk_level=stronger_sql(cols.risk_level, ex.risk_level)),
            ))
        packet_rows, alert_rows, event_rows, finding_rows = [], [], [], []
        current_id = conn.scalar(select(func.coalesce(func.max(packets.c.id), 0)))
        for pkt, original_offset, raw_offset, captured, _, _, detections, findings in rows:
            current_id += 1
            flow_id = flow_ids[pkt.stream_key, pkt.app_protocol]
            packet_rows.append(dict(
                id=current_id, session_id=self.session_id, stream_id=flow_id, raw_ref=raw_offset,
                ts=pkt.ts, src_mac=pkt.src_mac, dst_mac=pkt.dst_mac, src_ip=pkt.src_ip, dst_ip=pkt.dst_ip,
                src_port=pkt.src_port, dst_port=pkt.dst_port, protocol=pkt.protocol, app_protocol=pkt.app_protocol,
                length=pkt.length, flags=pkt.flags, linktype=pkt.linktype, captured_length=captured,
                src_device_id=ids.get(pkt.src_mac), dst_device_id=ids.get(pkt.dst_mac),
                details={**pkt.details, "capture_offset": original_offset},
            ))
            alert_rows.extend(dict(session_id=self.session_id, flow_id=flow_id, packet_id=current_id, **item) for item in detections)
            event_rows.extend(dict(session_id=self.session_id, packet_id=current_id, kind=event)
                              for event in sorted(pkt.protocol_events))
            for result in findings:
                result.update(packet_id=current_id, stream_id=flow_id)
                finding_rows.append(dict(session_id=self.session_id, packet_id=current_id, result=result,
                                         category=result["finding"]["category"], severity=result["finding"]["severity"]))
        conn.execute(packets.insert(), packet_rows)
        if alert_rows:
            conn.execute(alerts.insert(), alert_rows)
        if event_rows:
            conn.execute(protocol_events.insert(), event_rows)
        if finding_rows:
            conn.execute(sensitive_findings.insert(), finding_rows)
        for key, item in updates.values():
            data = {field: value for field, value in item.items() if field != "_id"}
            if "host" in data or "url" in data:
                data["stored_domain"] = observed_domain(key[1], data.get("host"), data.get("url"))
                data["stored_server"] = observed_server(data.get("host"), data.get("url"))
            if "_id" in item:
                conn.execute(http_transactions.update().where(http_transactions.c.id == item["_id"]).values(**data))
            else:
                result = conn.execute(http_transactions.insert().values(
                    flow_id=flow_ids[key], session_id=self.session_id, **data,
                ))
                item["_id"] = result.inserted_primary_key[0]


def slices(values, size=40):
    for at in range(0, len(values), size):
        yield values[at:at + size]


def stronger_sql(left, right):
    from sqlalchemy import case
    return case(
        (case(SEVERITY, value=left, else_=0) >= case(SEVERITY, value=right, else_=0), left),
        else_=right,
    )


def process_import(database, directory, session_id):
    engine = connect(database)
    try:
        ImportService(engine, directory, session_id).run()
    finally:
        engine.dispose()
