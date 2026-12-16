import io
import time
from ipaddress import ip_address

import dpkt
from conftest import LocalTestClient as TestClient

from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry.models import alerts, connect, initialize, protocol_events
from test_import_service import upload, wait


def test_saved_alarm_priority_and_review_history(tmp_path, capture):
    app = create_app(tmp_path)
    with TestClient(app) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        url = f"/sessions/{sid}"
        catalog = client.get(f"{url}/alert-rules").json()
        assert len(catalog["builtin"]) == 217 and catalog["custom"] == []
        assert sum(rule["supported"] for rule in catalog["builtin"]) == 178
        assert sum(rule["enabled"] for rule in catalog["builtin"]) == 79
        rule_body = {
            "name": "Local HTTP", "severity": "low",
            "conditions": [
                {"field": "app_protocol", "operator": "equals", "value": "http"},
                {"field": "length", "operator": "gte", "value": "1"},
            ],
        }
        response = client.post(f"{url}/alert-rules", json=rule_body)
        assert response.status_code == 201, response.text
        rule = response.json()
        listed = client.get(f"{url}/alerts").json()["items"]
        assert [item["severity"] for item in listed] == ["high", "low"]
        numbers = [row["alert_number"] for row in listed]
        assert len(set(numbers)) == 2 and all(n.isdigit() and len(n) == 16 for n in numbers)
        for params in ({"filter": numbers[0]}, {"filter": "#"+numbers[0]},
                       {"column_filters": '{"alert_number":"'+numbers[0]+'"}'}):
            assert client.get(f"{url}/alerts", params=params).json()["items"] == [listed[0]]
        built_in_explanation = listed[0]["explanation"]
        assert all(built_in_explanation[f"{field}_{language}"] for field in ("summary", "impact", "solution")
                   for language in ("tr", "en"))
        assert "plaintext" in built_in_explanation["summary_en"]
        assert "okunabilir" in built_in_explanation["impact_tr"]
        custom = listed[1]
        assert custom["saved_rule_id"] == rule["id"] and custom["match_count"] == 2
        assert set(custom["explanation"].values()) == {""}
        assert client.get(f"{url}/alerts", params={"filter": "Eklenmemiş"}).json()["items"] == [custom]
        caption = "Review HTTP request and response traffic."
        caption_tr = "HTTP istek ve yanıt trafiğini inceleyin."
        rule_url = f"{url}/alert-rules/{rule['id']}"
        assert client.patch(rule_url, json={**rule_body, "description": caption_tr, "impact": "İstek verileri açığa çıkabilir.",
                                            "solution": "Uç noktayı doğrulayın."}).status_code == 200
        assert client.patch(rule_url, json={**rule_body, "description_en": caption,
                                            "solution_en": "Verify the endpoint."}).status_code == 200
        matches = client.get(f"{url}/alerts", params={"column_filters": '{"description":"request and response"}'}).json()["items"]
        custom, = matches
        assert custom["saved_rule_id"] == rule["id"]
        assert custom["explanation"] == {
            "summary_tr": caption_tr, "impact_tr": "İstek verileri açığa çıkabilir.", "solution_tr": "Uç noktayı doğrulayın.",
            "summary_en": caption, "impact_en": "", "solution_en": "Verify the endpoint.",
        }
        assert client.get(f"{url}/flows/{custom['flow_id']}").json()["id"] == custom["flow_id"]
        assert client.get(f"{url}/http", params={"protocol": "NetBIOS"}).json()["items"] == []

        detail = f"{url}/alerts/{custom['id']}"
        snapshot = client.get(f"{url}/alerts/bulk-selection", params={"state": "open"}).json()
        viewed = client.patch(detail, json={"action": "view"}).json()
        assert viewed["status"] == "viewed"
        assert client.patch(detail, json={"action": "view"}).json() == viewed
        assert client.get(f"{url}/alerts/bulk-selection", params={"state": "open"}).json() == snapshot
        assert client.get(f"{url}/alerts?state=viewed").json()["items"] == [viewed]
        assert client.get(f"{url}/alerts?state=new").json()["total"] == 1
        overview = client.get(f"{url}/summary").json()
        assert overview["alert_states"]["viewed"] == 1 and overview["alerts"]["low"] == 1
        assert client.patch(f"{url}/alerts/bulk", json={"alert_ids": [custom["id"]], "action": "view"}).status_code == 422
        for action in ("hide", "close", "false_positive"):
            assert client.patch(detail, json={"action": action}).status_code == 409
        assert client.patch(detail, json={"reviewed": True}).status_code == 422
        reviewed = client.patch(detail, json={"action": "review"}).json()
        assert reviewed["status"] == "in_review" and reviewed["explanation"] == custom["explanation"]
        assert client.patch(detail, json={"action": "view"}).json()["status"] == "in_review"
        assert client.patch(detail, json={"action": "review"}).status_code == 409
        assert client.patch(detail, json={"action": "hide"}).status_code == 409
        assert [item["id"] for item in client.get(f"{url}/alerts?state=in_review").json()["items"]] == [custom["id"]]
        assert client.patch(detail, json={"action": "close"}).json()["status"] == "closed"
        assert client.patch(detail, json={"action": "false_positive"}).status_code == 409
        assert client.get(f"{url}/alerts?state=open").json()["total"] == 1
        assert client.get(f"{url}/summary").json()["alert_states"]["closed"] == 1
        assert client.patch(detail, json={"action": "hide"}).json()["hidden"]
        assert len(client.get(f"{url}/alerts").json()["items"]) == 1
        assert client.get(f"{url}/summary").json()["alerts"]["low"] == 0
        assert client.get(f"{url}/summary").json()["alert_states"]["hidden"] == 1
        assert client.get(f"{url}/alerts?state=hidden").json()["items"][0]["status"] == "closed"
        reopened = client.patch(detail, json={"action": "view"}).json()
        assert reopened["status"] == "closed" and reopened["hidden"]

        assert not client.put(rule_url, json={"enabled": False}).json()["enabled"]
        assert not client.get(f"{url}/alerts?state=hidden").json()["items"]
        assert client.put(rule_url, json={"enabled": True}).json()["enabled"]
        updated = client.patch(detail, json={"action": "reveal"}).json()
        assert updated["status"] == "closed" and not updated["hidden"]
        built_in = f"{url}/alerts/{listed[0]['id']}"
        assert client.patch(built_in, json={"action": "review"}).json()["status"] == "in_review"
        assert client.patch(built_in, json={"action": "false_positive"}).json()["status"] == "false_positive"
        assert client.patch(built_in, json={"action": "view"}).json()["status"] == "false_positive"
        for action in ("hide", "close", "review"):
            assert client.patch(built_in, json={"action": action}).status_code == 409
        notes_url = f"{url}/alert-rules/builtin/{listed[0]['rule']}"
        changes = {"summary_tr": "Düzenlenmiş alarm açıklaması", "solution_tr": "  "}
        patched = client.patch(notes_url, json=changes)
        assert patched.status_code == 200
        assert patched.json() == {**built_in_explanation, **changes, "solution_tr": ""}
        matches = client.get(f"{url}/alerts", params={
            "column_filters": '{"description":"Düzenlenmiş alarm açıklaması"}',
        }).json()["items"]
        edited, = matches
        assert edited["id"] == listed[0]["id"] and edited["status"] == "false_positive"
        assert edited["explanation"] == patched.json()
        assert client.patch(notes_url, json={"solution_en": "New response procedure."}).json()["solution_tr"] == ""
        assert client.patch(f"{url}/alert-rules/builtin/dns_hostlist_match", json={"impact_en": "DNS impact."}).status_code == 200
        assert client.patch(rule_url, json={**rule_body, "solution_en": " "}).status_code == 200
        closed, = client.get(f"{url}/alerts?state=closed").json()["items"]
        assert closed["id"] == custom["id"] and closed["explanation"]["solution_en"] == ""
        assert closed["explanation"]["solution_tr"] == "Uç noktayı doğrulayın."
        assert closed["explanation"]["summary_en"] == caption
        summary = client.get(f"{url}/summary").json()
        assert summary["alerts"]["high"] == 0 and summary["alert_states"]["false_positive"] == 1

        sid2 = upload(client, capture)
        assert wait(client, sid2)["status"] == "ready"
        second = client.get(f"/sessions/{sid2}/alerts").json()["items"]
        assert second[1]["saved_rule_id"] == rule["id"] and second[1]["status"] == "new"
        assert client.patch(f"/sessions/{sid2}/alerts/{custom['id']}", json={"action": "hide"}).status_code == 404
        bad = {**rule_body, "conditions": [{"field": "dst_port", "operator": "contains", "value": "80"}]}
        assert client.post(f"{url}/alert-rules", json=bad).status_code == 422

    with TestClient(app) as client:
        assert client.get(f"{url}/alerts?state=closed").json()["items"][0]["id"] == custom["id"]
        assert client.get(f"{url}/alert-rules").json()["custom"][0]["id"] == rule["id"]
        builtin_catalog = client.get(f"{url}/alert-rules").json()
        saved_auth = next(item for item in builtin_catalog["builtin"] if item["key"] == listed[0]["rule"])
        assert saved_auth["explanation"]["solution_en"] == "New response procedure."
        dns = next(item for item in builtin_catalog["system"] if item["key"] == "dns_hostlist_match")
        assert dns["explanation"]["impact_en"] == "DNS impact."


def test_packet_hex_recovers_all_captured_bytes(tmp_path):
    payload = bytes(range(256)) * 79
    frame = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=49000, dport=9000, data=payload))
    capture = io.BytesIO()
    dpkt.pcap.Writer(capture).writepkt(frame, 1_796_362_200)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("large.pcap", capture.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        listed = client.get(f"/sessions/{sid}/packets").json()["items"][0]
        url = f"/sessions/{sid}/packets/{listed['id']}"
        detail = client.get(url).json()
        assert bytes.fromhex(detail["hex"]) == frame[:1024]
        restored = bytearray()
        for offset in range(0, len(frame), 8192):
            result = client.get(f"{url}/hex?offset={offset}&size=8192").json()
            assert result["offset"] == offset and result["captured_length"] == len(frame)
            restored.extend(bytes.fromhex(result["hex"]))
        assert restored == frame
        assert client.get(f"{url}/hex?offset={len(frame) + 1}").status_code == 416
        assert client.get(f"{url}/hex?size=65537").status_code == 422


def test_critical_alarm_is_first_and_counts_toward_active_risk(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}"
        rule = {
            "name": "Urgent HTTP", "severity": "critical",
            "conditions": [{"field": "app_protocol", "operator": "equals", "value": "HTTP"}],
        }
        assert client.post(f"{route}/alert-rules", json=rule).status_code == 201
        listed = client.get(f"{route}/alerts").json()["items"]
        assert [item["severity"] for item in listed] == ["critical", "high"]
        assert client.get(f"{route}/alerts?severity=critical").json()["items"] == listed[:1]
        assert client.get(f"{route}/alerts", params={"filter": "Kritik"}).json()["items"] == listed[:1]
        assert client.get(f"{route}/summary").json()["alerts"]["critical"] == 1
        initial_risk = max(device["risk_score"] for device in client.get(f"{route}/devices").json())
        alarm = f"{route}/alerts/{listed[0]['id']}"
        assert client.patch(alarm, json={"action": "review"}).status_code == 200
        assert client.patch(alarm, json={"action": "close"}).status_code == 200
        assert client.get(f"{route}/summary").json()["alerts"]["critical"] == 0
        remaining_risk = max(device["risk_score"] for device in client.get(f"{route}/devices").json())
        assert 0 < remaining_risk < initial_risk <= 100
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            conn.execute(alerts.update().where(alerts.c.id == listed[1]["id"]).values(match_count=8))
        engine.dispose()
        assert max(device["risk_score"] for device in client.get(f"{route}/devices").json()) > remaining_risk


def test_builtin_detector_settings_apply_to_new_imports(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        first = upload(client, capture)
        assert wait(client, first)["status"] == "ready"
        route = f"/sessions/{first}"
        setting = f"{route}/alert-rules/builtin"
        assert client.put(f"{setting}/TLS-010", json={"enabled": True}).status_code == 409
        saved = client.put(f"{setting}/AUTH-001", json={"enabled": False})
        assert saved.json() == {"key": "AUTH-001", "enabled": False}
        existing = client.get(f"{route}/alerts").json()["items"]
        assert any(row["rule"] == "AUTH-001" for row in existing)
    with TestClient(create_app(tmp_path)) as client:
        second = upload(client, capture)
        assert wait(client, second)["status"] == "ready"
        route = f"/sessions/{second}"
        assert not any(row["rule"] == "AUTH-001" for row in client.get(f"{route}/alerts").json()["items"])
        rules = client.get(f"{route}/alert-rules").json()["builtin"]
        auth = next(rule for rule in rules if rule["key"] == "AUTH-001")
        assert auth["supported"] and not auth["enabled"]


def test_reanalysis_preserves_alarm_states_and_packet_ids(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        route = f"{root}/alerts/reanalysis"
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            conn.execute(alerts.update().where(alerts.c.session_id == sid, alerts.c.rule == "AUTH-001")
                         .values(rule="cleartext_auth", status="closed", hidden=True))
        engine.dispose()
        rule = {"name": "Retained manual alarm", "severity": "low",
                "conditions": [{"field": "app_protocol", "operator": "equals", "value": "HTTP"}]}
        assert client.post(f"{root}/alert-rules", json=rule).status_code == 201
        prior = client.get(f"{root}/alerts?state=all").json()["items"]
        manual = next(row for row in prior if row["saved_rule_id"] is not None)
        for action in ("review", "false_positive"):
            assert client.patch(f"{root}/alerts/{manual['id']}", json={"action": action}).status_code == 200
        prior = {row["id"]: row for row in client.get(f"{root}/alerts?state=all").json()["items"]}
        before_packets = client.get(f"{root}/packets?include_hidden=true").json()
        assert client.put(f"{root}/alert-rules/builtin/HTTP-002", json={"enabled": True}).status_code == 200

        def scan():
            submitted = client.post(route)
            assert submitted.status_code == 202, submitted.text
            for _ in range(160):
                job = client.get(route).json()
                if job["status"] not in ("queued", "running", "merging"):
                    assert job["status"] == "completed", job
                    assert job["run_id"] == submitted.json()["run_id"]
                    return job
                time.sleep(.05)
            raise AssertionError("Reanalysis worker did not finish")

        first = scan()
        assert first["processed_packets"] == first["total_packets"] == 4 and first["added_alerts"] == 1
        found = client.get(f"{root}/alerts?state=all").json()["items"]
        assert {row["id"]: row for row in found if row["id"] in prior} == prior
        new, = [row for row in found if row["id"] not in prior]
        assert new["rule"] == "HTTP-002" and new["status"] == "new"
        second = scan()
        assert second["added_alerts"] == 0 and second["run_id"] != first["run_id"]
        assert client.get(f"{root}/alerts?state=all").json()["items"] == found
        assert client.get(f"{root}/packets?include_hidden=true").json() == before_packets
        assert len(client.get("/sessions").json()) == 1


def test_mitre_proxy_rules_replay_distinct_internal_and_external_observations(tmp_path):
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    internal = DEVICES[5]
    external = (internal[0], "1.1.1.1", "fixture.example.test")
    for offset, destination in enumerate((internal, external)):
        for count in range(3):
            request = b"CONNECT fixture.example.test:443 HTTP/1.1\r\nHost: fixture.example.test:443\r\n\r\n"
            writer.writepkt(packet(DEVICES[1], destination, dpkt.tcp.TCP(sport=51000 + count, dport=8080,
                seq=1, flags=dpkt.tcp.TH_ACK, data=request)), ts=1796362200 + offset * 10 + count)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("proxy-observations.pcap", output.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}"
        keys = {"MITRE-001": "T1090.001", "MITRE-002": "T1090.002"}
        catalog = {rule["key"]: rule for rule in client.get(route + "/alert-rules").json()["builtin"]}
        for key, mitre in keys.items():
            assert catalog[key]["mitre"] == mitre and catalog[key]["supported"] and not catalog[key]["enabled"]
            assert client.put(f"{route}/alert-rules/builtin/{key}", json={"enabled": True}).status_code == 200
        reanalysis = route + "/alerts/reanalysis"
        for expected in (2, 0):
            assert client.post(reanalysis).status_code == 202
            for _ in range(100):
                job = client.get(reanalysis).json()
                if job["status"] in ("completed", "failed"):
                    break
                time.sleep(.05)
            assert job["status"] == "completed" and job["added_alerts"] == expected
        records = [row for row in client.get(route + "/alerts").json()["items"] if row["rule"] in keys]
        assert {row["rule"] for row in records} == keys.keys() and len(records) == 2


def test_edit_saved_rule_reconciles_matches_across_sessions(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        routes = []
        for _ in range(2):
            sid = upload(client, capture)
            assert wait(client, sid)["status"] == "ready"
            routes.append(f"/sessions/{sid}")

        def custom_alerts(route):
            return [row for row in client.get(f"{route}/alerts?state=all").json()["items"]
                    if row["saved_rule_id"] is not None]

        route, other = routes
        rule = {"name": "HTTP", "severity": "low",
                "conditions": [{"field": "app_protocol", "operator": "equals", "value": "HTTP"}]}
        created = client.post(f"{route}/alert-rules", json=rule).json()
        rule_url = f"{route}/alert-rules/{created['id']}"
        before, = custom_alerts(route)
        other_before, = custom_alerts(other)
        for action in ("review", "close", "hide"):
            assert client.patch(f"{route}/alerts/{before['id']}", json={"action": action}).status_code == 200
        assert client.patch(f"{other}/alerts/{other_before['id']}", json={"action": "review"}).status_code == 200

        revised = {"name": "HTTP responses", "severity": "high",
                   "conditions": [{"field": "src_port", "operator": "equals", "value": "80"}]}
        result = client.patch(rule_url, json=revised)
        assert result.status_code == 200, result.text
        assert result.json() == {**revised, "id": created["id"], "enabled": True, "match_mode": "all",
                                 "description": "", "impact": "", "solution": "",
                                 "description_en": "", "impact_en": "", "solution_en": "",
                                 "rule_kind": "packet", "window_config": None, "event_key": None}
        for current_route, original in ((route, before), (other, other_before)):
            latest, = custom_alerts(current_route)
            assert latest["id"] == original["id"]
            assert latest["status"] == ("closed" if current_route == route else "in_review")
            assert latest["hidden"] == (current_route == route)
            assert latest["packet_id"] != original["packet_id"] and latest["match_count"] == 1
            assert latest["severity"] == "high" and latest["rule_name"] == "HTTP responses"

        client.put(rule_url, json={"enabled": False})
        revised["conditions"][0]["value"] = "65535"
        assert not client.patch(rule_url, json=revised).json()["enabled"]
        assert client.put(rule_url, json={"enabled": True}).json()["enabled"]
        assert custom_alerts(route) == custom_alerts(other) == []


def test_initialize_migrates_existing_alarm_rows(tmp_path):
    engine = connect(tmp_path / "legacy.sqlite3")
    with engine.begin() as conn:
        conn.exec_driver_sql("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY, session_id INTEGER, flow_id INTEGER, packet_id INTEGER,
                rule TEXT, severity TEXT, description TEXT, ts REAL,
                reviewed BOOLEAN DEFAULT 0, hidden BOOLEAN DEFAULT 0
            )
        """)
        conn.exec_driver_sql("INSERT INTO alerts (id, rule, severity) VALUES (1, 'legacy', 'high')")
        conn.exec_driver_sql("INSERT INTO alerts (id, reviewed, hidden) VALUES (2, 1, 0), (3, 0, 1)")
        conn.exec_driver_sql("""
            CREATE TABLE saved_alert_rules (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, severity TEXT NOT NULL, conditions JSON NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                description TEXT NOT NULL DEFAULT '', impact TEXT NOT NULL DEFAULT '', solution TEXT NOT NULL DEFAULT ''
            )
        """)
        conn.exec_driver_sql("""
            INSERT INTO saved_alert_rules (id, name, severity, conditions, description, impact, solution)
            VALUES (7, 'Existing', 'low', '[]', 'Original description', 'Önceki etki', 'Önceki çözüm'),
                   (8, 'Blank', 'low', '[]', '', '', '')
        """)
    initialize(engine)
    with engine.begin() as conn:
        notes = conn.exec_driver_sql("""
            SELECT description_en, impact_en, solution_en FROM saved_alert_rules ORDER BY id
        """).all()
        assert [tuple(note) for note in notes] == [("Original description", "Önceki etki", "Önceki çözüm"), ("", "", "")]
        conn.exec_driver_sql("UPDATE saved_alert_rules SET impact_en = '' WHERE id = 7")
    initialize(engine)
    with engine.connect() as conn:
        columns = {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(alerts)")}
        assert {"saved_rule_id", "reviewed", "hidden", "match_count", "status"} <= columns
        row = conn.exec_driver_sql("SELECT rule, severity, match_count FROM alerts WHERE id = 1").one()
        assert tuple(row) == ("legacy", "high", 1)
        assert [tuple(row) for row in conn.exec_driver_sql("SELECT status, hidden FROM alerts ORDER BY id")] == [
            ("new", 0), ("in_review", 0), ("closed", 1),
        ]
        rule = conn.exec_driver_sql("""
            SELECT match_mode, description, impact, solution, description_en, impact_en, solution_en
            FROM saved_alert_rules WHERE id = 7
        """).one()
        assert tuple(rule) == ("all", "Original description", "Önceki etki", "Önceki çözüm",
                               "Original description", "", "Önceki çözüm")
    engine.dispose()


def test_manual_rule_network_direction_lists_ranges_and_preview(tmp_path):
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    traffic = [
        ("192.168.1.14", "8.8.8.8", 48000, 8443),
        ("8.8.8.8", "192.168.1.14", 8443, 48000),
        ("192.168.1.14", "192.168.1.1", 48001, 8443),
        ("192.168.1.14", "8.8.8.8", 48002, 8080),
        ("fd12::1", "2606:4700:4700::1111", 48003, 8448),
        ("100.64.0.3", "8.8.8.8", 48004, 8443),
    ]
    for index, (source, dest, sport, dport) in enumerate(traffic):
        layer4 = dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_ACK)
        src, dst = ip_address(source), ip_address(dest)
        if src.version == 6:
            layer3 = dpkt.ip6.IP6(src=src.packed, dst=dst.packed, nxt=6, hlim=64, plen=len(layer4), data=layer4)
        else:
            layer3 = dpkt.ip.IP(src=src.packed, dst=dst.packed, p=6, ttl=64, data=layer4)
            layer3.len = len(layer3)
        eth = dpkt.ethernet.Ethernet(src=bytes.fromhex("020000000001"), dst=bytes.fromhex("020000000002"),
                                    type=0x86DD if src.version == 6 else 0x0800, data=layer3)
        writer.writepkt(bytes(eth), 1_796_362_200 + index)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("rules.pcap", output.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        rules_url = f"{root}/alert-rules"
        definition = {
            "conditions": [
                {"field": "direction", "operator": "equals", "value": "outbound"},
                {"field": "dst_port", "operator": "between", "value": "8440-8450"},
                {"field": "src_ip", "operator": "in_cidr", "value": "192.168.1.55/24, fd00::/8"},
                {"field": "dst_ip", "operator": "not_in_cidr", "value": "192.168.0.0/16, fd00::/8"},
            ],
        }
        response = client.post(rules_url + "/preview", json=definition)
        assert response.json() == {"matching_flows": 2, "matching_packets": 2}
        assert client.get(rules_url).json()["custom"] == []
        saved = client.post(rules_url, json={"name": "Outbound ports", "severity": "high", **definition}).json()
        assert saved["match_mode"] == "all"
        assert saved["conditions"][2]["value"] == "192.168.1.0/24,fd00::/8"
        current = [row for row in client.get(root + "/alerts?state=all").json()["items"] if row["saved_rule_id"] == saved["id"]]
        assert len(current) == 2
        old = current[0]
        assert client.patch(f"{root}/alerts/{old['id']}", json={"action": "review"}).status_code == 200

        edited = {"name": "Wider rule", "severity": "high", "match_mode": "any", "conditions": [
            {"field": "src_network", "operator": "equals", "value": "special"},
            {"field": "dst_port", "operator": "one_of", "value": "8443,8448"},
        ]}
        assert client.post(rules_url + "/preview", json=edited).json() == {"matching_flows": 4, "matching_packets": 4}
        rule_url = f"{rules_url}/{saved['id']}"
        assert client.patch(rule_url, json=edited).json()["match_mode"] == "any"
        edited.pop("match_mode")
        assert client.patch(rule_url, json=edited).json()["match_mode"] == "any"
        current = [row for row in client.get(root + "/alerts?state=all").json()["items"] if row["saved_rule_id"] == saved["id"]]
        assert len(current) == 4 and next(row for row in current if row["id"] == old["id"])["status"] == "in_review"
        for field, operator, value in [
            ("dst_ip", "in_cidr", "192.168.100.3/44"), ("dst_port", "between", "8100-8000"),
            ("src_port", "one_of", "80, 65536"), ("src_network", "equals", "outbound"),
        ]:
            invalid = {"conditions": [{"field": field, "operator": operator, "value": value}]}
            assert client.post(rules_url + "/preview", json=invalid).status_code == 422


def test_window_rule_counts_within_capture_windows_and_removes_stale_matches(tmp_path):
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    traffic = [(0, 1, 0), (1, 1, 0), (2, 1, 2), (10, 1, 0), (11, 1, 0), (12, 3, 0)]
    for offset, source, dest in traffic:
        frame = packet(DEVICES[source], DEVICES[dest], dpkt.tcp.TCP(sport=48000, dport=9000, flags=2))
        writer.writepkt(frame, 1_796_362_200 + offset)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("window.pcap", output.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        definition = {
            "name": "Window test", "severity": "medium", "description": "Tests distinct destinations",
            "rule_kind": "window", "conditions": [{"field": "flags", "operator": "equals", "value": "S"}],
            "window_config": {"seconds": 10, "metric": "unique_dst_ips", "threshold": 2, "group_by": "source_ip"},
        }
        url = f"{root}/alert-rules"
        assert client.post(url + "/preview", json=definition).json() == {
            "matching_packets": 3, "matching_flows": 1, "matching_windows": 1,
        }
        saved = client.post(url, json=definition).json()
        assert saved["description"] == definition["description"]
        items = client.get(f"{root}/alerts?state=all").json()["items"]
        matched, = [row for row in items if row["saved_rule_id"] == saved["id"]]
        assert matched["match_count"] == 3
        definition["window_config"]["threshold"] = 3
        assert client.patch(f"{url}/{saved['id']}", json=definition).status_code == 200
        assert all(row["saved_rule_id"] != saved["id"] for row in client.get(f"{root}/alerts?state=all").json()["items"])


def test_protocol_event_rule_backfills_old_capture_without_enabling_builtin(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        url = f"{root}/alert-rules"
        definition = {"name": "Basic observation", "severity": "low", "rule_kind": "event",
                      "event_key": "http_basic_auth", "conditions": []}
        assert client.post(url + "/preview", json=definition).json() == {"matching_packets": 1, "matching_flows": 1}
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            conn.execute(protocol_events.delete().where(protocol_events.c.session_id == sid))
        engine.dispose()
        saved = client.post(url, json=definition).json()
        assert client.post(url + "/preview", json=definition).json()["matching_packets"] == 0
        assert all(row["saved_rule_id"] != saved["id"] for row in client.get(root + "/alerts").json()["items"])

        def reanalyse():
            assert client.post(root + "/alerts/reanalysis").status_code == 202
            for _ in range(160):
                data = client.get(root + "/alerts/reanalysis").json()
                if data["status"] == "completed":
                    return data["added_alerts"]
                assert data["status"] != "failed"
                time.sleep(.05)
            raise AssertionError("Event reanalysis did not finish")

        assert reanalyse() == 1
        items = client.get(root + "/alerts").json()["items"]
        assert not any(item["rule"] == "AUTH-002" for item in items)
        match, = [row for row in items if row["saved_rule_id"] == saved["id"]]
        assert client.patch(f"{root}/alerts/{match['id']}", json={"action": "review"}).status_code == 200
        assert reanalyse() == 0
        assert client.get(root + "/alerts?state=in_review").json()["items"][0]["id"] == match["id"]


def test_removed_external_rule_labels_remain_in_alarm_history(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        builtin = {item["key"] for item in client.get(root + "/alert-rules").json()["builtin"]}
        assert {"RECON-011", "PROTO-003", "AUTH-010"} <= builtin
        assert not {"AUTH-008", "L2-004", "DNS-013", "IOC-001", "VOL-003"} & builtin
        assert client.put(root + "/alert-rules/builtin/IOC-001", json={"enabled": True}).status_code == 404
        old, = client.get(root + "/alerts").json()["items"]
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            conn.execute(alerts.update().where(alerts.c.id == old["id"]).values(rule="IOC-001", status="closed"))
        engine.dispose()
        result = client.get(root + "/alerts", params={"filter": "Known IOC Match"}).json()["items"]
        retained, = result
        assert retained["id"] == old["id"] and retained["status"] == "closed"
        assert retained["rule_name"] == "Bilinen IOC Eşleşmesi" and retained["name_en"] == "Known IOC Match"


def test_bulk_transitions_are_atomic_and_device_risk_exposes_observations(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        root = f"/sessions/{sid}"
        assert wait(client, sid)["status"] == "ready"
        condition = {"field": "app_protocol", "operator": "equals", "value": "HTTP"}
        assert client.post(root + "/alert-rules", json={
            "name": "Critical risk fixture", "severity": "critical", "conditions": [condition],
        }).status_code == 201
        open_alerts = client.get(root + "/alerts").json()["items"]
        critical, high = [item["id"] for item in open_alerts]
        packet_data = client.get(root + f"/packets/{open_alerts[0]['packet_id']}").json()
        device_url = root + f"/devices/{packet_data['src_device_id']}"
        scored = client.get(device_url).json()
        assert 0 < scored["risk_score"] <= 100 and "risk_breakdown" not in scored
        assert scored["risk_evidence"] == [{"severity": "critical", "count": 1}, {"severity": "high", "count": 1}]
        bulk = root + "/alerts/bulk"
        assert client.patch(bulk, json={"alert_ids": [critical, 999999], "action": "review"}).status_code == 404
        assert client.patch(root + f"/alerts/{critical}", json={"action": "review"}).status_code == 200
        assert client.patch(bulk, json={"alert_ids": [critical, high], "action": "close"}).status_code == 409
        listed = client.get(root + "/alerts?state=all").json()["items"]
        assert [row["status"] for row in listed] == ["in_review", "new"]
        assert client.patch(bulk, json={"alert_ids": [high, high], "action": "review"}).json() == {"updated_count": 1}
        assert client.patch(bulk, json={"alert_ids": [critical, high], "action": "close"}).json() == {"updated_count": 2}
        assert client.get(device_url).json()["risk_score"] == 0
        assert client.patch(bulk, json={"alert_ids": [critical, high], "action": "hide"}).json() == {"updated_count": 2}
        assert len(client.get(root + "/alerts?state=hidden").json()["items"]) == 2
        assert client.patch(bulk, json={"alert_ids": [critical, high], "action": "reveal"}).json() == {"updated_count": 2}
        assert client.get(root + "/alerts?state=hidden").json()["items"] == []


def test_filtered_bulk_selection_exceeds_one_page_and_checks_snapshot(tmp_path, capture):
    import json

    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        root = f"/sessions/{sid}"
        assert wait(client, sid)["status"] == "ready"
        item = client.get(root + "/alerts").json()["items"][0]
        evidence = client.get(root + f"/packets/{item['packet_id']}").json()
        extra = client.get(root + "/packets?protocol=WireGuard&include_hidden=true").json()["items"][0]
        base = dict(session_id=sid, flow_id=item["flow_id"], packet_id=item["packet_id"], ts=item["ts"],
                    rule="test_batch", severity="medium", description="Batch audit marker", status="new", hidden=False)
        store = connect(tmp_path / "packetlens.sqlite3")
        with store.begin() as conn:
            conn.execute(alerts.insert(), [base] * 1205)
            conn.execute(alerts.insert(), [
                {**base, "severity": "high"}, {**base, "description": "Batch excluded"},
                {**base, "status": "closed", "hidden": True},
                {**base, "flow_id": extra["stream_id"], "packet_id": extra["id"]},
            ])
        filters = {"state": "new", "severity": "medium", "filter": "audit", "protocol": "HTTP",
                   "device_ids": [evidence["src_device_id"], evidence["dst_device_id"]],
                   "time_zone": "Europe/Istanbul", "column_filters": json.dumps({"description": "audit marker"})}
        listing = client.get(root + "/alerts", params={**filters, "page_size": 50, "page": 5}).json()
        assert listing["total"] == 1205 and len(listing["items"]) == 50
        endpoint = root + "/alerts/bulk-selection"
        selected = client.get(endpoint, params=filters).json()
        assert selected["count"] == 1205 and selected["actions"] == ["review"]
        other_devices = {**filters, "device_ids": [999998, 999999]}
        assert client.get(root + "/alerts", params=other_devices).json()["total"] == 0
        assert client.get(endpoint, params=other_devices).json()["count"] == 0
        assert client.patch(endpoint, params=other_devices, json={"action": "review", "token": selected["token"]}).status_code == 409
        with_hidden = client.get(endpoint, params={**filters, "device_ids": [], "protocol": "", "include_hidden": True}).json()
        assert with_hidden["count"] == 1206
        assert client.patch(endpoint, params=filters, json={"action": "close", "token": selected["token"]}).status_code == 409
        with store.begin() as conn:
            conn.execute(alerts.insert(), base)
        assert client.patch(endpoint, params=filters, json={"action": "review", "token": selected["token"]}).status_code == 409
        assert client.get(root + "/alerts", params={**filters, "state": "in_review"}).json()["total"] == 0
        selected = client.get(endpoint, params=filters).json()
        assert selected["count"] == 1206
        excluded = listing["items"][0]["id"]
        partial = client.patch(endpoint, params=filters, json={
            "action": "review", "token": selected["token"], "excluded_ids": [excluded]})
        assert partial.json() == {"updated_count": 1205}
        assert [row["id"] for row in client.get(root + "/alerts", params=filters).json()["items"]] == [excluded]
        selected = client.get(endpoint, params=filters).json()
        reviewed = client.patch(endpoint, params=filters, json={"action": "review", "token": selected["token"]})
        assert reviewed.json() == {"updated_count": 1}, reviewed.text
        assert client.get(root + "/alerts", params=filters).json()["total"] == 0
        closed_ui_filters = {**filters, "state": "in_review"}
        confirmed = client.get(endpoint, params=closed_ui_filters).json()
        assert confirmed["actions"] == ["false_positive", "close"] and confirmed["count"] == 1206
        assert client.patch(endpoint, params=closed_ui_filters, json={"action": "close", "token": confirmed["token"]}).json() == {
            "updated_count": 1206,
        }
        with store.connect() as conn:
            actual = dict(conn.exec_driver_sql(
                "SELECT status || ':' || hidden, count(*) FROM alerts WHERE rule='test_batch' GROUP BY status, hidden",
            ).tuples().all())
        assert actual == {"closed:0": 1206, "closed:1": 1, "new:0": 3}
        store.dispose()
