import json
from datetime import datetime
from io import BytesIO
from zoneinfo import ZoneInfo

import dpkt
from conftest import LocalTestClient as TestClient
from sqlalchemy import event, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import Engine
from sqlalchemy.sql import Select

from wirequarry.demo import DEVICES, packet
from wirequarry import queries
from wirequarry.main import create_app
from wirequarry.models import connect, device_observations, http_transactions, packets
from test_import_service import upload, wait


def test_final_page_count_and_out_of_range(monkeypatch):
    from sqlalchemy import create_engine, literal, select, union_all

    calls = []
    count = queries.count_rows
    def counted(conn, stmt):
        calls.append(1)
        return count(conn, stmt)
    monkeypatch.setattr(queries, "count_rows", counted)
    rows = union_all(*(select(literal(i).label("id")) for i in range(4))).subquery()
    with create_engine("sqlite://").connect() as conn:
        stmt = select(rows).order_by(rows.c.id)
        assert queries.page(conn, stmt, 2, 2)["total"] == 4
        assert queries.page(conn, stmt, 2, 3)["total"] == 4
        assert queries.page(conn, stmt.where(rows.c.id < 0), 1, 2)["total"] == 0
        assert queries.page(conn, stmt, 1, 2, count=False)["total"] is None
        assert not calls
        assert queries.page(conn, stmt, 1, 2)["has_more"]
        assert queries.page(conn, stmt, 3, 2)["total"] == 4
        assert len(calls) == 2


def test_finding_filters_materialize_once_in_postgres():
    for value in (True, False):
        for stmt in (queries.packet_query(1, has_sensitive_findings=value),
                     queries.http_query(1, False, has_sensitive_findings=value)):
            sql = str(stmt.compile(dialect=postgresql.dialect()))
            assert sql.count("active_finding_packets AS MATERIALIZED") == 1
        assert sql.count("filtered_http_transactions AS MATERIALIZED") == 1


def test_flow_risk_and_sensitive_findings_filters_use_visible_packets(tmp_path):
    capture = BytesIO()
    writer = dpkt.pcap.Writer(capture)
    request = b"GET / HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic Zml4dHVyZTp1bml0LW9ubHk=\r\n\r\n"
    writer.writepkt(packet(DEVICES[1], DEVICES[5], dpkt.tcp.TCP(sport=48101, dport=80, data=request)), ts=100)
    for source, port, payload in ((1, 48102, b"contact=person@example.test"), (2, 48103, b"ordinary traffic")):
        writer.writepkt(packet(DEVICES[source], DEVICES[5], dpkt.udp.UDP(sport=port, dport=8000, data=payload)), ts=101)

    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("flow-filters.pcap", capture.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}"

        def flows(**params):
            response = client.get(route + "/flows", params=params)
            assert response.is_success, response.text
            return response.json()

        rows = {item["src_port"]: item for item in flows()["items"]}
        auth, email, plain = (rows[port] for port in (48101, 48102, 48103))
        assert [item["risk_level"] for item in (auth, email, plain)] == ["high", "low", "low"]
        assert [item["has_sensitive_findings"] for item in (auth, email, plain)] == [True, True, False]
        assert flows(risk_level=["high", "medium"], has_sensitive_findings=True)["items"] == [auth]
        assert flows(risk_level="low", has_sensitive_findings=True, device_ids=[email["src_device_id"]])["items"] == [email]
        assert flows(has_sensitive_findings=False)["items"] == [plain]
        for table, conditions, expected in [
            ("flows", {"risk_level": ["low"], "has_sensitive_findings": True}, 1),
            ("flows", {"has_sensitive_findings": False}, 1),
            ("devices", {}, 3),
            ("devices", {"column_filters": {"mac": "not-a-mac"}}, 0),
            ("alerts", {"state": ["closed"]}, 0),
        ]:
            request = {"format": "json", "traffic": {"table": table, **conditions}}
            assert client.post(route + "/export", json={**request, "preview": True}).json()["count"] == expected
            assert len(client.post(route + "/export", json=request).json()) == expected
        assert client.post(route + "/export", json={"format": "json", "packet_ids": [], "preview": True}).json()["count"] == 0
        scoped = client.get(route + "/sensitive-data", params={"flow_id": email["id"]}).json()
        assert scoped["total"] == 1 and scoped["items"][0]["finding"]["rule_id"] == "PII-001"
        assert client.get(route + "/sensitive-data", params={"flow_id": plain["id"]}).json()["total"] == 0
        first_page = flows(has_sensitive_findings=True, page_size=1)
        assert first_page["total"] == 2 and first_page["has_more"]
        assert flows(has_sensitive_findings=True, page_size=1, page=2)["items"] != first_page["items"]
        assert client.get(route + "/flows", params={"risk_level": "unknown"}).status_code == 422

        def packet_page(**params):
            response = client.get(route + "/packets", params=params)
            assert response.is_success, response.text
            return response.json()

        all_packets = packet_page(include_sensitive_findings=True)["items"]
        assert [item["has_sensitive_findings"] for item in all_packets] == [True, True, False]
        assert packet_page(has_sensitive_findings=True, count_only=True) == {"total": 2}
        assert packet_page(has_sensitive_findings=True, page_size=1, page=2)["items"] == [all_packets[1]]
        assert packet_page(has_sensitive_findings=False, protocol="UDP")["items"] == [all_packets[2]]
        assert packet_page(has_sensitive_findings=True, after_id=all_packets[0]["id"], count_only=True) == {"total": 1}
        assert packet_page(has_sensitive_findings=False, flow_id=auth["id"])["total"] == 0
        export = client.post(route + "/export", json={"format": "json", "has_sensitive_findings": True})
        assert [item["id"] for item in export.json()] == [item["id"] for item in all_packets[:2]]

        findings = {row["finding"]["rule_id"]: row for row in client.get(route + "/sensitive-data").json()["items"]}
        auth_packet = findings["AUTH-001"]["packet_id"]
        assert client.patch(f"{route}/packets/{auth_packet}/visibility", json={"hidden": True}).is_success
        assert flows(has_sensitive_findings=True, include_hidden=True)["items"] == [email]
        email_finding = findings["PII-001"]
        assert client.patch(f"{route}/sensitive-data/{email_finding['detection_id']}/status", json={
            "packet_id": email_finding["packet_id"], "status": "false_positive",
        }).is_success
        assert flows(has_sensitive_findings=True)["total"] == 0
        assert flows(has_sensitive_findings=False)["total"] == 3
        for value, expected in ((True, 0), (False, 2)):
            scope = {"format": "json", "traffic": {"table": "flows", "has_sensitive_findings": value}}
            assert client.post(route + "/export", json={**scope, "preview": True}).json()["count"] == expected
            assert len(client.post(route + "/export", json=scope).json()) == expected
        assert packet_page(has_sensitive_findings=True, include_hidden=True, count_only=True) == {"total": 0}
        assert packet_page(has_sensitive_findings=False)["total"] == 2
        flow_scope = {"flow_id": email["id"]}
        assert client.get(route + "/sensitive-data", params=flow_scope).json()["total"] == 0
        history = client.get(route + "/sensitive-data", params={**flow_scope, "review_status": "false_positive"})
        assert history.json()["total"] == 1


def test_flow_export_preview_computes_flow_filter_once_without_device_lookups(tmp_path, capture):
    # The SQLite fixture checks results, but only PostgreSQL can inline this CTE.
    # Inspect the PostgreSQL form without depending on machine-specific timings.
    statements = []

    def record(conn, clause, multiparams, params, execution_options):
        if isinstance(clause, Select):
            sql = str(clause.compile(dialect=postgresql.dialect()))
            if "sum(packets.captured_length)" in sql:
                statements.append(sql)

    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        event.listen(Engine, "before_execute", record)
        try:
            for value in (True, False):
                response = client.post(f"/sessions/{sid}/export", json={
                    "format": "csv", "preview": True,
                    "traffic": {"table": "flows", "has_sensitive_findings": value},
                })
                assert response.is_success
        finally:
            event.remove(Engine, "before_execute", record)
    assert len(statements) == 2
    for sql in statements:
        for scope in ("active_finding_packets", "visible_finding_flows", "export_flow_ids"):
            assert sql.count(f"{scope} AS MATERIALIZED") == 1
        assert "device_observations" not in sql


def test_unscanned_capture_is_not_a_negative_result(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}"
        with connect(tmp_path / "packetlens.sqlite3").begin() as conn:
            conn.exec_driver_sql("UPDATE sessions SET sensitive_scan_version=0")
        for table in ("flows", "packets", "http"):
            assert client.get(f"{route}/{table}").is_success
            for value in (False, True):
                condition = {"has_sensitive_findings": value}
                assert client.get(f"{route}/{table}", params=condition).status_code == 409
                scope = {"flows": {"traffic": {"table": "flows", **condition}},
                         "packets": condition, "http": {"web": condition}}[table]
                for preview in (False, True):
                    assert client.post(route + "/export", json={
                        "format": "json", "preview": preview, **scope,
                    }).status_code == 409


def test_search_every_table_before_pagination(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        session = upload(client, capture)
        assert wait(client, session)["status"] == "ready"
        route = f"/sessions/{session}"
        time_zone = ZoneInfo("Europe/Istanbul")

        def matching(table, search="", **columns):
            response = client.get(f"{route}/{table}", params={
                "filter": search, "column_filters": json.dumps(columns), "time_zone": time_zone.key,
            })
            assert response.status_code == 200, response.text
            return response.json()["items"]

        first = matching("packets")[0]
        flow = matching("flows")[0]
        item = matching("http")[0]
        alert = matching("alerts")[0]
        clock = datetime.fromtimestamp(first["ts"], time_zone).strftime("%H:%M:%S")
        assert matching("packets", ts=clock, dst_mac=first["dst_mac"], length=f'{first["length"]} B') == [first]
        assert matching("packets", id=f'#{first["id"]}', source=f'{first["src_ip"]}:{first["src_port"]}',
                        destination=first["dst_ip"], src_mac=first["src_mac"], app_protocol="HTTP") == [first]
        assert first in matching("packets", first["dst_mac"])
        assert matching("packets", "WireGuard") == []
        assert matching("packets", src_mac=first["src_mac"], dst_mac="00:00:00:00:00:00") == []
        assert matching("packets", "%") == []
        hidden_response = client.get(f"{route}/packets", params={
            "include_hidden": True, "column_filters": json.dumps({"info": "Transport data"}),
        })
        assert [p["app_protocol"] for p in hidden_response.json()["items"]] == ["WireGuard"]

        assert matching("flows", id=f'#{flow["id"]}', source=flow["src_ip"], destination=flow["dst_ip"],
                        app_protocol="HTTP", packets=str(flow["packets"]), bytes=f'{flow["bytes"]} B',
                        risk_level="YÜKSEK") == [flow]
        assert flow in matching("flows", f'{flow["bytes"]} B')

        repository = connect(tmp_path / "packetlens.sqlite3")
        with repository.begin() as conn:
            conn.execute(update(http_transactions).where(http_transactions.c.id == item["id"]).values(flags=["direct_ip"]))
        repository.dispose()
        item = matching("http")[0]
        assert matching("http", ts=clock, method="GET", host="example.test", url="/status",
                        status_code="200", flags="ŞÜPHELİ URL") == [item]
        assert matching("http", "Suspicious URL") == [item]
        assert matching("alerts", severity="High", ts=clock, description="plaintext authentication",
                        app_protocol="HTTP", flow_id=f'#{alert["flow_id"]}') == [alert]
        assert matching("alerts", f'#{alert["flow_id"]}') == [alert]
        assert client.get(f"{route}/packets", params={"column_filters": '{"host":"example.test"}'}).status_code == 422
        assert client.get(f"{route}/packets", params={"column_filters": '{"dst_mac":7}'}).status_code == 422
        assert client.get(f"{route}/packets", params={"time_zone": "NoSuchZone"}).status_code == 422
        exported = client.post(f"{route}/export", json={
            "format": "json", "column_filters": {"dst_mac": first["dst_mac"], "ts": clock}, "time_zone": time_zone.key,
        })
        assert exported.json() == [first]


def test_device_table_filters_aggregated_rows_and_keeps_sidebar_api(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        session = upload(client, capture)
        assert wait(client, session)["status"] == "ready"
        devices = f"/sessions/{session}/devices"
        scoped = client.get(devices, params={"protocol": "HTTP"}).json()
        assert len(scoped) == 2
        device = scoped[1]
        zone = ZoneInfo("Europe/Istanbul")
        seen = datetime.fromtimestamp(device["last_seen"], zone).strftime("%H:%M:%S")
        params = {"protocol": "HTTP", "page_size": 1, "time_zone": zone.key}

        first = client.get(f"{devices}/table", params=params).json()
        assert first["items"] == scoped[:1] and first["total"] == 2 and first["has_more"]
        second = client.get(f"{devices}/table", params={**params, "page": 2}).json()
        assert second["items"] == [device] and not second["has_more"]

        columns = {"mac": device["mac"].upper(), "ip_addresses": device["ip_addresses"][0], "last_seen": seen,
                   "packet_count": str(device["packet_count"]), "risk_score": f'{device["risk_score"]}/100'}
        matched = client.get(f"{devices}/table", params={**params, "column_filters": json.dumps(columns)}).json()
        assert matched["items"] == [device] and matched["total"] == 1 and matched["column_filters_applied"]
        assert client.get(f"{devices}/table", params={
            **params, "filter": device["mac"], "column_filters": '{"app_protocol":"HTTP"}',
        }).json()["items"] == [device]
        assert client.get(f"{devices}/table", params={"column_filters": '{"invalid":"value"}'}).status_code == 422
        assert client.get(f"{devices}/table", params={"protocol": "WireGuard"}).json()["total"] == 0
        assert client.get(f"{devices}/table", params={"protocol": "WireGuard", "include_hidden": True}).json()["total"] > 0


def test_device_profile_survives_restart_and_new_capture(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        session = upload(client, capture)
        assert wait(client, session)["status"] == "ready"
        root = f"/sessions/{session}"
        original = next(d for d in client.get(f"{root}/devices").json() if d["risk_score"] > 0)
        profile = {"custom_name": "Ofis Telefonu", "custom_type": "phone"}
        url = f'{root}/devices/{original["id"]}'
        updated = client.patch(url, json={**profile, "custom_name": " Ofis Telefonu "})
        assert updated.status_code == 200 and updated.json() == profile
        assert client.patch(url, json={"custom_type": "unsupported"}).status_code == 422
        assert client.patch(f'{root}/devices/99999', json=profile).status_code == 404

        second = upload(client, capture)
        assert wait(client, second)["status"] == "ready"

    with TestClient(create_app(tmp_path)) as client:
        for session in (session, second):
            route = f"/sessions/{session}"
            columns = {"name": "OFİS", "device_type": "Telefon"}
            matches = client.get(f"{route}/devices/table", params={"column_filters": json.dumps(columns)}).json()["items"]
            item, = matches
            assert item["id"] == original["id"] and item["custom_name"] == profile["custom_name"]
            assert item["device_type"] == "phone" and item["detected_type"] == original["device_type"]
            assert item["risk_score"] == original["risk_score"]
        assert client.patch(url, json={"custom_name": None, "custom_type": None}).status_code == 200
        item = next(d for d in client.get(f"{root}/devices").json() if d["id"] == original["id"])
        assert item["custom_name"] is None and item["device_type"] == original["device_type"]


def test_device_filter_uses_packet_endpoints_for_packets_and_flows(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        session = upload(client, capture)
        assert wait(client, session)["status"] == "ready"
        root = f"/sessions/{session}"
        all_packets = client.get(f"{root}/packets", params={"include_hidden": True}).json()["items"]
        first_http, response = [item for item in all_packets if item["app_protocol"] == "HTTP"]
        source, target = first_http["src_device_id"], first_http["dst_device_id"]
        wireguard = next(item for item in all_packets if item["app_protocol"] == "WireGuard")
        other_device = wireguard["src_device_id"]
        assert other_device not in (source, target)

        def items(table, device_id, **scope):
            result = client.get(f"{root}/{table}", params={"device_id": device_id, **scope})
            assert result.status_code == 200, result.text
            return result.json()["items"]

        for device in (source, target):
            assert items("packets", device, protocol="HTTP") == [first_http, response]
            assert [flow["id"] for flow in items("flows", device, protocol="HTTP")] == [first_http["stream_id"]]
        assert items("flows", other_device) == []
        assert [flow["id"] for flow in items("flows", other_device, include_hidden=True)] == [wireguard["stream_id"]]

        selected = [source, target, source, other_device]
        scoped_packets = [p for p in all_packets if source in (p["src_device_id"], p["dst_device_id"])
                          or other_device in (p["src_device_id"], p["dst_device_id"])]
        reply = client.get(f"{root}/flows", params={"device_ids": selected, "include_hidden": True, "page_size": 1})
        assert reply.status_code == 200, reply.text
        expected_flows = {p["stream_id"] for p in all_packets if set(selected) & {p["src_device_id"], p["dst_device_id"]}}
        assert {first_http["stream_id"], wireguard["stream_id"]} <= expected_flows
        assert reply.json()["total"] == len(expected_flows) and reply.json()["has_more"]
        packet_scope = {"device_ids": [source, other_device, source], "include_hidden": True}
        scoped_page = client.get(f"{root}/packets", params={**packet_scope, "page_size": 1}).json()
        assert scoped_page["total"] == len(scoped_packets) and scoped_page["items"] == scoped_packets[:1]
        assert client.get(f"{root}/packets", params={**packet_scope, "count_only": True}).json() == {
            "total": len(scoped_packets),
        }
        assert client.get(f"{root}/packets", params={**packet_scope, "count_only": True, "after_id": scoped_packets[0]["id"]}).json() == {
            "total": len(scoped_packets) - 1,
        }
        assert [f["id"] for f in client.get(f"{root}/flows", params={"device_ids": selected, "protocol": "HTTP"}).json()["items"]] == [
            first_http["stream_id"],
        ]
        export = client.post(f"{root}/export", json={"format": "json", "device_ids": [source, other_device], "include_hidden": True})
        assert export.status_code == 200
        assert {p["id"] for p in export.json()} == {p["id"] for p in scoped_packets}

        remaining = {"all_devices": True, "excluded_device_ids": [source, target], "include_hidden": True}
        assert client.get(f"{root}/packets", params={**remaining, "count_only": True}).json() == {"total": 1}
        assert [p["id"] for p in client.get(f"{root}/packets", params=remaining).json()["items"]] == [wireguard["id"]]
        assert [f["id"] for f in client.get(f"{root}/flows", params=remaining).json()["items"]] == [wireguard["stream_id"]]
        assert client.get(f"{root}/http", params=remaining).json()["total"] == 0
        assert client.get(f"{root}/alerts", params=remaining).json()["total"] == 0
        exported = client.post(f"{root}/export", json={"format": "json", **remaining})
        assert [p["id"] for p in exported.json()] == [wireguard["id"]]

        # A bidirectional flow can have a later frame with a different source MAC.
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            conn.execute(update(packets).where(packets.c.id == response["id"]).values(src_device_id=other_device))
        engine.dispose()
        assert [item["id"] for item in items("packets", other_device)] == [response["id"]]
        filtered = items("flows", other_device)
        assert [flow["id"] for flow in filtered] == [first_http["stream_id"]]
        assert other_device not in (filtered[0]["src_device_id"], filtered[0]["dst_device_id"])


def test_traffic_device_columns_display_and_filter_current_names(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        session = upload(client, capture)
        assert wait(client, session)["status"] == "ready"
        root = f"/sessions/{session}"

        def get(table, **params):
            response = client.get(f"{root}/{table}", params={"protocol": "HTTP", **params})
            assert response.status_code == 200, response.text
            return response.json()

        request, response = get("packets")["items"]
        sender, recipient = request["src_device_id"], request["dst_device_id"]
        engine = connect(tmp_path / "packetlens.sqlite3")
        o = device_observations.c
        with engine.begin() as conn:
            conn.execute(update(device_observations).where(
                o.session_id == session, o.device_id == sender, o.app_protocol == "HTTP",
            ).values(hostnames=["laptop.local"]))
            conn.execute(update(device_observations).where(
                o.session_id == session, o.device_id == recipient, o.app_protocol == "WireGuard",
            ).values(hostnames=["tunnel-device.local"]))
        engine.dispose()
        automatic = get("packets")["items"][0]
        assert automatic["src_device_name"] == "laptop"
        assert automatic["dst_device_name"] == request["dst_ip"]
        assert get("packets", include_hidden=True)["items"][0]["dst_device_name"] == "tunnel-device"

        custom_type = client.post('/device-types', json={"name": "Test Aygıtı", "name_en": "Test Appliance"}).json()["key"]
        for device, name, kind in ((sender, "OFİS Telefonu", "phone"), (recipient, "Test Sunucusu", custom_type)):
            assert client.patch(f"{root}/devices/{device}", json={"custom_name": name, "custom_type": kind}).status_code == 200

        packet = get(f"packets/{request['id']}", include_hex=False)
        assert packet["src_device"]["custom_name"] == "OFİS Telefonu" and packet["src_device"]["device_type"] == "phone"
        assert packet["dst_device"]["custom_name"] == "Test Sunucusu" and packet["dst_device"]["device_type"] == custom_type
        assert packet["dst_device"]["device_type_name_en"] == "Test Appliance"

        params = {"column_filters": json.dumps({"src_device_name": "ofis", "dst_device_name": "sunucusu"}), "page_size": 1}
        filtered = get("packets", **params)
        assert filtered["total"] == 1 and filtered["column_filters_applied"]
        assert [(item["id"], item["src_device_name"], item["dst_device_name"]) for item in filtered["items"]] == [
            (request["id"], "OFİS Telefonu", "Test Sunucusu")
        ]
        reverse = get("packets", column_filters=json.dumps({"dst_device_name": "ofis"}))
        assert [item["id"] for item in reverse["items"]] == [response["id"]]
        assert get("flows", **params)["items"][0]["id"] == request["stream_id"]
        assert get("flows", filter="ofis telefonu")["total"] == 1
        for scope, expected in [
            ({"traffic": {"table": "flows", "column_filters": json.loads(params["column_filters"])}}, 2),
            ({"traffic": {"table": "flows"}, "filter": "ofis telefonu"}, 2),
            ({"traffic": {"table": "flows", "column_filters": {"src_device_name": "Test Sunucusu"}}}, 0),
            ({"traffic": {"table": "flows"}, "column_filters": {"dst_device_name": "ofis"}}, 1),
            ({"column_filters": json.loads(params["column_filters"])}, 1),
        ]:
            body = {"format": "json", **scope}
            assert client.post(f"{root}/export", json={**body, "preview": True}).json()["count"] == expected
            assert len(client.post(f"{root}/export", json=body).json()) == expected
        assert get("flows", column_filters=json.dumps({"src_device_name": "Test Sunucusu"}))["total"] == 0
        exported = client.post(f"{root}/export", json={
            "format": "json", "column_filters": json.loads(params["column_filters"]),
        }).json()
        assert [item["id"] for item in exported] == [request["id"]]


def test_custom_device_types_follow_devices_across_captures_and_restart(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        scope = f"/sessions/{sid}"
        first, second = client.get(scope + "/devices").json()
        saved = client.post("/device-types", json={"name": " Fiber Ölçer ", "name_en": "Fiber Meter"})
        assert saved.status_code == 201
        option = saved.json()
        key = option["key"]
        assert option["name"] == "Fiber Ölçer" and option["name_en"] == "Fiber Meter" and not option["archived"]
        assert client.post("/device-types", json={"name": "FİBER ÖLÇER"}).status_code == 409
        assert client.post("/device-types", json={"name": "Ağ Aygıtı", "name_en": "Phone"}).status_code == 409
        assert client.post("/device-types", json={"name": "   "}).status_code == 422

        first_url, second_url = [scope + f"/devices/{item['id']}" for item in (first, second)]
        assert client.patch(first_url, json={"custom_type": key}).json()["custom_type"] == key
        renamed = client.put(f"/device-types/{key}", json={"name": "Optik Ölçüm", "name_en": "Optical Meter"})
        assert renamed.json()["key"] == key
        detail = client.get(first_url).json()
        assert detail["detected_type"] == first["device_type"]
        assert detail["device_type_name"] == "Optik Ölçüm" and detail["device_type_name_en"] == "Optical Meter"
        filtered = client.get(scope + "/devices/table", params={
            "column_filters": json.dumps({"device_type": "OPTİK ÖLÇÜM"}), "filter": "Optical Meter",
        }).json()
        assert [item["id"] for item in filtered["items"]] == [first["id"]]
        summary = client.get(scope + "/summary").json()
        assert summary["device_types"][key] == 1 and summary["device_type_labels"][key]["name_en"] == "Optical Meter"

        assert client.patch(f"/device-types/{key}", json={"archived": True}).json()["archived"] is True
        assert client.patch(second_url, json={"custom_type": key}).status_code == 409
        assert client.patch(first_url, json={"custom_name": "Optik cihaz", "custom_type": key}).status_code == 200
        assert client.get(first_url).json()["device_type_name"] == "Optik Ölçüm"
        other = upload(client, capture)
        assert wait(client, other)["status"] == "ready"

    with TestClient(create_app(tmp_path)) as client:
        entry = next(item for item in client.get("/device-types").json() if item["key"] == key)
        assert entry["archived"] and entry["name_en"] == "Optical Meter"
        assert client.get(f"/sessions/{other}/devices/{first['id']}").json()["custom_type"] == key
        assert client.patch(f"/device-types/{key}", json={"archived": False}).json()["archived"] is False
        assert client.patch(second_url, json={"custom_type": key}).status_code == 200
        assert client.patch(first_url, json={"custom_type": None}).status_code == 200
        assert client.get(first_url).json()["device_type"] == first["device_type"]


def test_device_type_names_are_required_in_the_selected_language(tmp_path):
    with TestClient(create_app(tmp_path)) as client:
        url = "/device-types"
        assert client.post(url, json={"language": "tr", "name_en": "Workshop Meter"}).json() == {
            "detail": "Türkçe ad zorunludur.",
        }
        assert client.post(url, json={"language": "en", "name": "Atölye Ölçeri", "name_en": "  "}).json() == {
            "detail": "İngilizce ad zorunludur.",
        }
        turkish = client.post(url, json={"language": "tr", "name": "Atölye Ölçeri"})
        assert turkish.status_code == 201 and turkish.json()["name_en"] is None
        english = client.post(url, json={"language": "en", "name_en": " Workshop Meter "})
        assert english.status_code == 201
        item = english.json()
        assert item["name"] == "" and item["name_en"] == "Workshop Meter"
        assert client.post(url, json={"language": "en", "name_en": "WORKSHOP METER"}).status_code == 409
        edited = client.put(f"{url}/{item['key']}", json={"language": "en", "name_en": "Workshop Counter"})
        assert edited.status_code == 200 and edited.json()["name_en"] == "Workshop Counter"


def test_bulk_device_types_use_table_scope_and_reject_stale_matches_atomically(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}/devices"
        scope = {"protocol": "HTTP", "filter": "HTTP", "column_filters": '{"ip_addresses":"192."}'}
        table = client.get(f"{root}/table", params={**scope, "page_size": 1}).json()
        assert table["total"] == 2 and len(table["items"]) == 1
        first, second = client.get(root, params={"protocol": "HTTP"}).json()
        first_id, second_id = first["id"], second["id"]
        assert client.patch(f"{root}/{first_id}", json={"custom_name": "Korunacak cihaz"}).status_code == 200
        bulk, filtered = f"{root}/bulk", f"{root}/bulk-selection"
        original = client.get(filtered, params=scope).json()
        assert original["count"] == 2
        partial = client.patch(filtered, params=scope, json={
            "token": original["token"], "excluded_ids": [second_id], "custom_type": "iot"})
        assert partial.json() == {"updated_count": 1}
        assert client.get(f"{root}/{first_id}").json()["custom_type"] == "iot"
        assert client.get(f"{root}/{second_id}").json()["custom_type"] is None
        explicit = client.patch(bulk, params=scope, json={"custom_type": "phone", "device_ids": [first_id, first_id]})
        assert explicit.json() == {"updated_count": 1}
        assert client.patch(bulk, params=scope, json={"custom_type": "iot", "device_ids": [first_id, 99999]}).status_code == 409
        assert client.patch(filtered, params=scope, json={"custom_type": "iot", "token": original["token"]}).status_code == 409
        assert client.get(f"{root}/{first_id}").json()["custom_type"] == "phone"
        assert client.get(f"{root}/{second_id}").json()["custom_type"] is None

        option = client.post("/device-types", json={"language": "en", "name_en": "Network Meter"}).json()
        key, key_url = option["key"], f"/device-types/{option['key']}"
        selection = client.get(filtered, params=scope).json()
        assert client.patch(key_url, json={"archived": True}).status_code == 200
        payload = {"custom_type": key, "token": selection["token"]}
        assert client.patch(filtered, params=scope, json=payload).status_code == 409
        assert client.patch(key_url, json={"archived": False}).status_code == 200
        assert client.patch(filtered, params=scope, json=payload).json() == {"updated_count": 2}
        updated = client.get(f"{root}/table", params={"column_filters": '{"device_type":"Network Meter"}'}).json()
        assert {row["id"] for row in updated["items"]} == {first_id, second_id}
        assert client.get(f"{root}/{first_id}").json()["custom_name"] == "Korunacak cihaz"

        snapshot = client.get(filtered, params=scope).json()
        assert client.patch(filtered, params=scope, json={"custom_type": None, "token": snapshot["token"]}).json() == {"updated_count": 2}
        assert client.get(f"{root}/{first_id}").json()["device_type"] == first["device_type"]
        assert client.get(filtered, params={"protocol": "WireGuard"}).json()["count"] == 0
        assert client.get(filtered, params={"protocol": "WireGuard", "include_hidden": True}).json()["count"] > 0
