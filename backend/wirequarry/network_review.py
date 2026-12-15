"""Read-only observation and capture comparison, with optional per-capture inventory."""
import csv
import io
import json
import re
from collections import defaultdict
from ipaddress import ip_address, ip_network
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, IPvAnyNetwork, ValidationError, field_validator
from sqlalchemy import case, func, select
from .database import insert

from . import accounts, queries
from .models import device_observations, devices, hidden_packets, network_review_settings, packets, sessions
from .protocol_tracker import visible
from .web_security import MAX_JSON_BODY


class InventoryEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mac: str = Field(max_length=24)
    name: str = Field(default="", max_length=120)
    ip: IPvAnyAddress | None = None
    segment: IPvAnyNetwork | None = None

    @field_validator("mac")
    @classmethod
    def mac_address(cls, value):
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", value):
            raise ValueError("Invalid MAC address")
        return value.replace("-", ":").lower()


class InventoryDocument(BaseModel):
    text: str = Field(max_length=125000)
    format: Literal["csv", "json"]


class Reference(BaseModel):
    reference_id: int | None = Field(ge=1, le=2**63 - 1)


def parse_inventory(body):
    try:
        if body.format == "json":
            items = json.loads(body.text)
        else:
            reader = csv.DictReader(io.StringIO(body.text.lstrip("\ufeff")))
            if not reader.fieldnames or "mac" not in reader.fieldnames:
                raise ValueError()
            items = [{key: value.strip() for key, value in row.items() if value and key is not None} for row in reader]
        if not isinstance(items, list) or len(items) > 1000:
            raise ValueError()
        validated = [InventoryEntry.model_validate(item) for item in items]
        if len({item.mac for item in validated}) != len(validated):
            raise ValueError()
    except (ValueError, TypeError, ValidationError, csv.Error, AttributeError):
        raise HTTPException(422, "Envanterde benzersiz MAC adresleri ve geçerli IP veya segment kullanın.") from None
    return [item.model_dump(mode="json") for item in validated]


def save_settings(conn, sid, **fields):
    table = network_review_settings
    stmt = insert(table).values(session_id=sid, **fields)
    conn.execute(stmt.on_conflict_do_update(index_elements=[table.c.session_id],
                                           set_={key: stmt.excluded[key] for key in fields}))


def observed_devices(conn, sid, hidden):
    o, d = device_observations.c, devices.c
    name, _ = queries.device_profile(devices, sid)
    stmt = select(d.id, d.mac, name, o.ip_addresses).join(devices, d.id == o.device_id).where(
        o.session_id == sid, visible(sid, o.app_protocol, hidden))
    result = {}
    for did, mac, label, addresses in conn.execute(stmt):
        item = result.setdefault(mac, {"device_id": did, "mac": mac, "name": label or mac, "ips": set()})
        item["ips"].update(addresses)
    return result


def inventory_changes(expected, observed):
    changes = []
    for item in expected:
        info = observed.get(item["mac"])
        if info is None:
            changes.append({"kind": "not_observed", "mac": item["mac"], "name": item["name"], "device_id": None, "ips": []})
            continue
        addresses = sorted(info["ips"])
        for field, changed in {
            "unexpected_ip": item["ip"] and any(value != item["ip"] for value in addresses),
            "outside_segment": item["segment"] and any(ip_address(value) not in ip_network(item["segment"]) for value in addresses),
        }.items():
            if changed:
                changes.append({"kind": field, **info, "name": item["name"] or info["name"], "ips": addresses})
    known = {item["mac"] for item in expected}
    if known:
        changes.extend({"kind": "unlisted", **item, "ips": sorted(item["ips"])} for mac, item in observed.items() if mac not in known)
    return changes


def device_evidence(conn, directory, sid, did, hidden):
    p = packets.c
    base = queries.packet_query(sid, hidden, include_device_names=False).where(p.src_device_id == did)
    fields = (p.id, p.ts, p.raw_ref, p.captured_length, p.linktype, p.length, p.app_protocol, p.src_ip, p.details)
    found = {}
    for protocol in ("ARP", "DHCP", "mDNS", "NetBIOS"):
        row = conn.execute(base.with_only_columns(*fields).where(p.app_protocol == protocol).order_by(p.id).limit(1)).first()
        if row:
            found[protocol] = {"packet_id": row.id, "ts": row.ts}
    first = conn.execute(base.with_only_columns(p.id, p.ts).where(
        p.src_ip.is_not(None), p.app_protocol.not_in(("ARP", "DHCP", "mDNS", "NetBIOS")),
    ).order_by(p.id).limit(1)).first()
    if first:
        found["traffic"] = {"packet_id": first.id, "ts": first.ts}
    # Previously imported captures can be inspected without changing their packet rows.
    candidates = conn.execute(base.with_only_columns(*fields).where(p.app_protocol == "Ethernet").order_by(p.id).limit(257)).all()
    if candidates:
        with (directory / f"{sid}.frames").open("rb") as raw:
            for row in candidates[:256]:
                kind = (row.details or {}).get("discovery")
                if not kind and row.raw_ref is not None and row.captured_length:
                    raw.seek(row.raw_ref)
                    data = raw.read(min(4096, row.captured_length))
                    if row.linktype == 1 and len(data) >= 22:
                        if data[12:14] == b"\x88\xcc" and data[14] >> 1 == 1:
                            kind = "LLDP"
                        elif data[:6] == b"\x01\x00\x0c\xcc\xcc\xcc" and data[14:22] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
                            kind = "CDP"
                if kind in ("LLDP", "CDP"):
                    found.setdefault(kind, {"packet_id": row.id, "ts": row.ts})
    return {"sources": found, "passive_only": bool(found) and "traffic" not in found, "link_sample_limited": len(candidates) > 256}


def graph_summary(result):
    neighbors = defaultdict(set)
    for edge in result["edges"]:
        a, b = edge["data"]["source"], edge["data"]["target"]
        neighbors[int(a)].add(int(b))
        neighbors[int(b)].add(int(a))
    peers = [{"device_id": int(node["data"]["id"]), "name": node["data"]["label"],
              "peers": len(neighbors[int(node["data"]["id"])])} for node in result["nodes"]]
    peers.sort(key=lambda row: (-row["peers"], row["device_id"]))
    return {"top_peers": peers[:8], "limited": result["truncated"]}


def make_router(engine, directory, capture_access, session):
    router = APIRouter(prefix="/sessions/{sid}", dependencies=[Depends(capture_access)], max_body_size=MAX_JSON_BODY)

    @router.get("/devices/{device_id}/discovery")
    def discovery(sid: int, device_id: int, include_hidden: bool = False):
        with engine.connect() as conn:
            session(conn, sid, True)
            o = device_observations.c
            if not conn.scalar(select(o.id).where(o.session_id == sid, o.device_id == device_id).limit(1)):
                raise HTTPException(404, "Cihaz bulunamadı.")
            return device_evidence(conn, directory, sid, device_id, include_hidden)

    @router.get("/address-history")
    def address_history(sid: int, request: Request, ip: IPvAnyAddress, include_hidden: bool = False):
        p, s, d = packets.c, sessions.c, devices.c
        owner = accounts.access_scope(request.state.account, s.owner_id)
        with engine.connect() as conn:
            session(conn, sid, True)
            by_time = (p.ts, p.id)
            position = func.row_number().over(partition_by=s.id, order_by=by_time)
            device_position = func.row_number().over(partition_by=(s.id, p.src_device_id), order_by=by_time)
            matching = select(s.id.label("capture_id"), s.filename, p.src_device_id.label("device_id"), d.mac,
                              p.ts, p.id.label("packet_id"), (position - device_position).label("run")).select_from(
                packets.join(sessions, s.id == p.session_id).join(devices, d.id == p.src_device_id)
            ).where(owner, s.status == "ready", s.hidden_at.is_(None), p.src_ip == str(ip),
                    visible(p.session_id, p.app_protocol, include_hidden),
                    ~select(hidden_packets.c.packet_id).where(hidden_packets.c.packet_id == p.id).exists()
            ).subquery()
            item = matching.c
            statement = select(item.capture_id, item.filename, item.device_id, item.mac,
                               func.min(item.ts).label("first_seen"), func.max(item.ts).label("last_seen"),
                               func.min(item.packet_id).label("packet_id"), func.count().label("observations")
                               ).group_by(item.capture_id, item.filename, item.device_id, item.mac, item.run).order_by(
                                   func.max(item.ts).desc(), func.max(item.packet_id).desc()).limit(201)
            rows = queries.rows(conn, statement)
        return {"ip": str(ip), "items": rows[:200], "limited": len(rows) > 200}

    @router.get("/network-review")
    def network_review(sid: int, request: Request, include_hidden: bool = False):
        table = network_review_settings.c
        with engine.connect() as conn:
            session(conn, sid, True)
            row = conn.execute(select(table.inventory, table.reference_id).where(table.session_id == sid)).first()
            observed = observed_devices(conn, sid, include_hidden)
            expected = row.inventory if row else []
            graph = queries.graph(conn, sid, include_hidden, None, 1, None, None)
            result = {"inventory_count": len(expected), "changes": inventory_changes(expected, observed)[:100], **graph_summary(graph)}
            result["reference_id"] = None
            if row and row.reference_id:
                accounts.require_capture_access(conn, request.state.account, row.reference_id)
                previous = observed_devices(conn, row.reference_id, False)
                result["reference_id"] = row.reference_id
                result["new_devices"] = [{"device_id": item["device_id"], "name": item["name"], "mac": mac}
                                         for mac, item in observed.items() if mac not in previous][:50]
                result["changed_ips"] = [{"device_id": observed[mac]["device_id"], "name": observed[mac]["name"],
                                          "previous": sorted(previous[mac]["ips"]), "current": sorted(observed[mac]["ips"])}
                                         for mac in observed.keys() & previous.keys() if observed[mac]["ips"] != previous[mac]["ips"]][:50]
                def links(g):
                    return {(e["data"]["source"], e["data"]["target"]): e["data"]["protocols"] for e in g["edges"]}
                reference = queries.graph(conn, row.reference_id, False, None, 1, None, None)
                current_links, old_links = links(graph), links(reference)
                result["new_links"] = [{"source": int(a), "target": int(b), "protocols": current_links[a, b]}
                                       for a, b in sorted(current_links.keys() - old_links.keys())][:50]
                result["new_protocols"] = sorted({p for values in current_links.values() for p in values}
                                                 - {p for values in old_links.values() for p in values})
                result["limited"] |= reference["truncated"]
            return result

    @router.put("/network-review/inventory")
    def inventory(sid: int, body: InventoryDocument):
        entries = parse_inventory(body)
        with engine.begin() as conn:
            session(conn, sid, True)
            save_settings(conn, sid, inventory=entries)
        return {"count": len(entries)}

    @router.put("/network-review/reference")
    def reference(sid: int, body: Reference, request: Request):
        with engine.begin() as conn:
            session(conn, sid, True)
            if body.reference_id is not None:
                if body.reference_id == sid:
                    raise HTTPException(422, "Başka bir yakalama seçin.")
                accounts.require_capture_access(conn, request.state.account, body.reference_id)
                session(conn, body.reference_id, True)
            save_settings(conn, sid, reference_id=body.reference_id)
        return {"reference_id": body.reference_id}

    @router.get("/devices/{device_id}/directional-traffic")
    def directional_traffic(sid: int, device_id: int, include_hidden: bool = False):
        p = packets.c
        scope = queries.packet_query(sid, include_hidden, include_device_names=False, device_id=device_id)
        def metrics(column):
            selected = column == device_id
            return (func.sum(case((selected, 1), else_=0)),
                    func.sum(case((selected, p.length), else_=0)))
        with engine.connect() as conn:
            session(conn, sid, True)
            sent, sent_bytes, received, received_bytes = conn.execute(scope.with_only_columns(
                *metrics(p.src_device_id), *metrics(p.dst_device_id),
            )).one()
        return {"sent": sent or 0, "sent_bytes": sent_bytes or 0,
                "received": received or 0, "received_bytes": received_bytes or 0}

    @router.get("/capture-visibility")
    def capture_visibility(sid: int, include_hidden: bool = False):
        p = packets.c
        names = (p.src_device_id, p.dst_device_id, p.details["ethernet_broadcast"].as_boolean().label("broadcast"))
        scope = queries.packet_query(sid, include_hidden, include_device_names=False)
        with engine.connect() as conn:
            session(conn, sid, True)
            values = conn.execute(scope.with_only_columns(*names).order_by(p.id).limit(4001)).all()
        values, limited = values[:4000], len(values) > 4000
        broadcast = sum(bool(row.broadcast) for row in values)
        with_pair = sum(bool(row.src_device_id and row.dst_device_id) for row in values)
        return {"packets": len(values), "broadcast": broadcast, "with_device_pair": with_pair, "limited": limited,
                "restricted_signal": len(values) >= 20 and with_pair / len(values) < .2}

    return router
