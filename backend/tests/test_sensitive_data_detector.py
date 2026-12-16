"""Test sensitive exposure detection, masking, capture storage and throughput."""

import base64
import io
import json
import os
import random
from concurrent.futures import Future
from time import process_time, sleep

import dpkt
import pytest
from conftest import LocalTestClient as TestClient

from wirequarry import capture_rules, sensitive_data_detector, sensitive_scan
from wirequarry.capture import Frame, capture_frames, decode, masked_hex_slice
from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry.models import connect, initialize
from wirequarry.sensitive_data_detector import (
    SensitiveDataDetector, bitcoin_check, decode_candidates, detect_sensitive_data, email_check,
    ethereum_check, iban_check, jwt_check, luhn_check, payload_bytes, phone_check, tckn_check,
)
from test_import_service import upload, wait


def rule_ids(payload, profile, **metadata):
    """Return only the identifiers expected by classification assertions."""
    return {row["finding"]["rule_id"] for row in detect_sensitive_data(payload, profile=profile, **metadata)}


def run_scan(client, route, *, expected="completed", **plan):
    token = client.get(f"{route}/scan/plan").json()["confirmation_token"]
    response = client.post(f"{route}/scan", json={"confirmation_token": token, **plan})
    assert response.status_code == 202, response.text
    run_id = response.json()["run_id"]
    for _ in range(100):
        job = client.get(f"{route}/scan").json()
        if job["run_id"] == run_id and job["status"] in ("completed", "failed"):
            assert job["status"] == expected, job
            return job
        sleep(.05)
    pytest.fail("Capture scan did not complete")


def test_hex_encodings_and_source_offsets(stock_profile):
    raw = b"X: card=4111111111111111"
    assert payload_bytes("0x58:3a-20\n" + raw[3:].hex()) == raw
    assert "FIN-001" in rule_ids(raw.hex(" "), stock_profile)
    with pytest.raises(ValueError, match="complete byte pairs"):
        payload_bytes("abc")
    with pytest.raises(ValueError, match="Invalid hexadecimal"):
        payload_bytes("ab:ZZ")
    for enc, bom in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
        payload = bom + raw.decode("ascii").encode(enc)
        assert any(item.encoding == "utf-16" and item.confidence == 1 for item in decode_candidates(payload))
        row, = detect_sensitive_data(payload, profile=stock_profile)
        assert row["finding"]["match_offset"] == 2 + raw.index(b"4111") * 2
        assert row["finding"]["match_length"] == 32
    assert {item.encoding for item in decode_candidates(b"\xffhello")} == {"utf-8-replace", "latin-1", "ascii-printable"}


@pytest.mark.parametrize(("raw", "expected"), [
    (b"card=4111-1111-1111-1111", "FIN-001"), (b"card=5555 5555 5555 4444", "FIN-002"),
    (b"card=378282246310005", "FIN-003"), (b"card=6011111111111117", "FIN-004"),
    (b"TR33 0006 1005 1978 6457 8413 26", "FIN-006"), (b"DE89370400440532013000", "FIN-007"),
    (b"cvv=527", "FIN-008"), (b"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "FIN-009"),
    (b"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "FIN-010"),
    (b"10000000146", "ID-001"), (b"ssn=123-45-6789", "ID-002"), (b"pasaport=U12345678", "ID-003"),
    (b"ehliyet=289526", "ID-004"), (b"dob=2000-02-29", "ID-005"), (b"VKN=2948265172", "ID-006"),
    (b"Authorization: Bearer synthetic-value", "AUTH-002"),
    (b'Authorization: Digest realm="x", username="unit-user", response="synth"', "AUTH-003"),
    (b'{"password":"only-a-fixture"}', "AUTH-010"),
    (b"-----BEGIN OPENSSH PRIVATE KEY-----", "AUTH-012"),
    (b"AKIAQ7N28A5GX0SJ3K2P", "KEY-001"),
    (b"test@example.com", "PII-001"), (b"+90 532 200 15 90", "PII-002"),
    (b"phone=+12025550123", "PII-003"), (b"8.8.8.8", "PII-004"), (b"2001:db8::1", "PII-005"),
    (b"aa:bb:cc:dd:ee:ff", "PII-006"), (b"41.0123,29.0123", "PII-007"),
    (b"Mahallesi Sokak Yirmi", "PII-008"), (b"Cookie: theme=light; sid=fixture-session", "PII-009"),
    (b"Set-Cookie: auth=fixture-session; HttpOnly", "PII-010"),
    (b"postgresql://user:synthetic@db.invalid/test", "SYS-001"),
    (b"jdbc:postgresql://db.invalid/sample", "SYS-002"),
    (b"INSERT INTO accounts (login,password) VALUES (1,2)", "SYS-003"),
    (b"INSERT INTO accounts VALUES ('synthetic_record', 'synthetic_record')", "SYS-004"),
    (b"\\\\fileserver\\shared", "SYS-005"), (b"cn=analyst,dc=unit", "SYS-006"),
    (b"SECRET_KEY=synthetic!", "SYS-007"), (b"POSTGRES_PASSWORD=synthetic!", "SYS-008"),
])
def test_supported_signals(raw, expected, stock_profile):
    assert expected in rule_ids(raw, stock_profile)


@pytest.mark.parametrize(("raw", "protocol", "expected"), [
    (b"USER fixture-user", "FTP", "AUTH-004"),
    (b"password: fixture-only", "TELNET", "AUTH-005"),
    (b"PASS fixture-only", "POP3", "AUTH-006"),
    (b"2 LOGIN fixture-user fixture-only", "IMAP", "AUTH-007"),
    (b"AUTH PLAIN Zml4dHVyZQ==", "SMTP", "AUTH-008"),
])
def test_protocol_context(raw, protocol, expected, stock_profile):
    assert expected in rule_ids(raw, stock_profile, flow={"protocol": protocol})
    if protocol != "SMTP":
        assert expected not in rule_ids(raw, stock_profile, flow={"protocol": "HTTP"})


@pytest.mark.parametrize(("raw", "expected"), [
    (b"aws_secret=" + b"k7Pt9V0uS2Wd8JmR3QyZ4NhB5Cx1E6FaG/bH+iL=", "KEY-002"),
    (b"ghp_" + b"Q7m4p2J9r8N6c5S3t1V0L4F8h2X7z3B6k2D9", "KEY-003"),
    (b"glpat-" + b"synth_abcd0123456789X", "KEY-004"),
    (b"xoxb-900001-900002-synth", "KEY-005"),
    (b"AIza" + b"ABCDEF0123456789ABCDEF0123456789abc", "KEY-006"),
    (b"sk_test_" + b"DEMO01234567abcd987654321XYZ", "KEY-007"),
    (b"AC" + b"0123456789abcdef0123456789abcdef", "KEY-008"),
    (b"SG." + b"b" * 22 + b"." + b"Fixture" * 4, "KEY-009"),
    (b"AAAA" + b"B2c3D4e" + b":" + b"Fixture" * 20, "KEY-011"),
    (b"key-" + b"0123456789abcdef0123456789abcdef", "KEY-012"),
    (b"heroku_" + b"0123456789abcdef0123456789abcdef", "KEY-013"),
    (b"npm_" + b"Q7m4p2J9r8N6c5S3t1V0L4F8h2X7z3B6k2D9", "KEY-014"),
    (b"sk-proj-" + b"Q7m4p2J9r8N6c5S3t1V0L4F8h2X7z3B6k2D9", "KEY-015"),
    (b"apikey=" + base64.b64encode(bytes(range(18))), "KEY-016"),
])
def test_vendor_key_shapes_remain_masked(raw, expected, stock_profile):
    found = [row for row in detect_sensitive_data(raw, profile=stock_profile) if row["finding"]["rule_id"] == expected]
    assert len(found) == 1
    assert found[0]["finding"]["matched_value_masked"] == "[REDACTED]"
    assert raw.decode() not in json.dumps(found)


def test_checksums_validation_and_false_positive_controls(stock_profile):
    assert luhn_check("4111 1111 1111 1111") and not luhn_check("4111 1111 1111 1112")
    assert iban_check("GB82WEST12345698765432") and not iban_check("ZZ82WEST12345698765432")
    assert tckn_check("10000000146") and not tckn_check("10000000147")
    assert email_check("person@example.com") and not email_check("person@-invalid.com")
    assert phone_check("0532 200 15 90") and not phone_check("+91 532 200 15 90")
    assert bitcoin_check("1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
    assert not bitcoin_check("1BoatSLRHtKNngkdXEeobR76b53LETtpyU")
    assert ethereum_check("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert not ethereum_check("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD")
    assert not rule_ids(b"card=4111111111111112", stock_profile)
    assert not rule_ids(b"IPv4=192.168.1.5 api_key=abcdabcdabcdabcdabcd", stock_profile)
    assert not rule_ids(b"dob=2023-02-29 id=10000000147", stock_profile)
    fake, = detect_sensitive_data(b"test@example.com", profile=stock_profile)
    assert fake["finding"]["severity"] == "low"
    key, = detect_sensitive_data(b"AKIAQ7N28A5GX0SJ3K2P", profile=stock_profile)
    assert key["finding"]["severity"] == "critical"


@pytest.mark.parametrize("legacy", [False, True], ids=["fresh", "upgrade"])
def test_startup_seeds_capture_rules_and_preserves_settings_and_checksums(tmp_path, monkeypatch, legacy):
    database = os.environ.get("WIREQUARRY_DATABASE_URL") or tmp_path / "packetlens.sqlite3"
    engine = connect(database)
    seed = json.loads(capture_rules.SEED_FILE.read_text(encoding="utf-8"))
    defaults = {row["key"]: {field: row[field] for field in capture_rules.CaptureRuleInput.model_fields} for row in seed}
    existing = {}
    if legacy:
        initialize(engine)
        existing = {
            "FIN-001": defaults["FIN-001"] | {"name": "Edited card rule", "severity": "low"},
            "FIN-002": defaults["FIN-002"] | {"enabled": False},
            "CAP-FIXTURE": defaults["FIN-001"] | {"pattern": r"fixture=(\w+)"},
        }
        with engine.begin() as conn:
            for key, config in existing.items():
                capture_rules.save(conn, key, config)
            conn.exec_driver_sql("ALTER TABLE capture_regex_rules DROP COLUMN builtin_definition")

    def stored_rules():
        with TestClient(create_app(tmp_path)), engine.connect() as conn:
            return capture_rules.load(conn)

    try:
        stored = stored_rules()
        assert set(stored.settings) == defaults.keys() | existing.keys()
        assert {key: stored.settings[key] for key in existing} == existing
        assert list(stored.builtins) == list(defaults)
        assert stored_rules() == stored
        catalog = capture_rules.catalog(stored)
        assert len(catalog["builtin"]) == 64
        assert all("fixed_severity" not in rule for rule in catalog["builtin"])

        monkeypatch.setattr(capture_rules, "SEED_FILE", tmp_path / "missing-seed.json")
        monkeypatch.setenv("WIREQUARRY_DATA_DIR", str(tmp_path))
        detector = SensitiveDataDetector()

        def find(payload, key):
            return [row["finding"] for row in detector.scan(payload) if row["finding"]["rule_id"] == key]

        card, = find(b"card=4111111111111111", "FIN-001")
        assert "luhn" in card["validators_passed"]
        assert not find(b"card=4111111111111112", "FIN-001")
        iban, = find(b"TR33 0006 1005 1978 6457 8413 26", "FIN-006")
        assert "iban_mod97" in iban["validators_passed"]
        assert not find(b"TR33 0006 1005 1978 6457 8413 27", "FIN-006")
        email, = find(b"test@example.com", "PII-001")
        assert email["severity"] == "low"
        assert bool(find(b"card=5555555555554444", "FIN-002")) is not legacy
        if legacy:
            assert card["type_label"] == existing["FIN-001"]["name"]
            assert card["severity"] == existing["FIN-001"]["severity"]
            assert find(b"fixture=sample", "CAP-FIXTURE")
    finally:
        engine.dispose()


def test_credentials_masked_and_wrappers_preserve_wire_offsets(stock_profile):
    plain = b"fixture-person:m4sk-me-synthetic"
    encoded = base64.b64encode(plain)
    basic, = detect_sensitive_data(b"Authorization: Basic " + encoded, profile=stock_profile)
    finding = basic["finding"]
    assert finding["rule_id"] == "AUTH-001"
    assert "basic_structure" in finding["validators_passed"]
    assert finding["match_offset"] == len(b"Authorization: Basic ")
    assert finding["match_length"] == len(encoded)
    assert finding["matched_value_masked"] == "[REDACTED]"
    report = json.dumps(basic)
    assert plain.decode() not in report and encoded.decode() not in report
    assert plain.split(b":")[1].decode() not in report
    assert not rule_ids(b"Authorization: Basic " + base64.b64encode(b"no-delimiter"), stock_profile)

    secret = b"m4sk-me-synthetic"
    encoded_body = base64.b64encode(b"password=" + secret)
    wrapped, = detect_sensitive_data(b"  " + encoded_body, profile=stock_profile)
    assert wrapped["finding"]["match_offset"] == 2
    assert wrapped["finding"]["match_length"] == len(encoded_body)
    assert "base64_wrapper" in wrapped["finding"]["validators_passed"]
    assert secret.decode() not in json.dumps(wrapped)

    def segment(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    jwt = segment({"alg": "none"}) + "." + segment({"sub": "unit"}) + "."
    assert jwt_check(jwt) and "KEY-010" in rule_ids(jwt.encode(), stock_profile)
    assert not jwt_check("eyJvb3Bz.eyJzdWIiOiJ1bml0In0.")
    rng = random.Random(4096)
    assert not rule_ids(rng.randbytes(16).hex(), stock_profile)
    encrypted = rng.randbytes(1024)
    tls_record = b"\x17\x03\x03" + len(encrypted).to_bytes(2, "big") + encrypted
    assert not rule_ids(tls_record, stock_profile, flow={"protocol": "HTTPS"})


def test_large_payload_lru_duplicate_marking_and_worker_order(stock_profile):
    scanner = SensitiveDataDetector(cache_size=1, profile=stock_profile)
    value = b"4111111111111111"
    source = b"card=" + value
    one, = scanner.scan(b"&".join([source] * 3), packet_id=1)
    assert one["finding"]["occurrences_in_packet"] == 3 and one["finding"]["duplicate"]
    output = list(scanner.scan_many(((source, {"packet_id": index}) for index in (2, 3))))
    assert [item["packet_id"] for item in output] == [2, 3]
    assert all(item["finding"]["duplicate"] for item in output)
    clean = SensitiveDataDetector(profile=stock_profile)
    parallel = list(clean.scan_many(((source, {"packet_id": index}) for index in (1, 2, 3)), workers=2))
    assert [item["finding"]["duplicate"] for item in parallel] == [False, True, True]
    assert len({item["detection_id"] for item in parallel}) == 3

    payload = b"." * (530 * 1024) + b"password=between-edges" + b"." * (530 * 1024) + b"\n" + source
    last, = scanner.scan(payload, packet_id=4)
    assert last["finding"]["match_offset"] == len(payload) - len(value)
    assert "[REDACTED]" not in last["finding"]["matched_value_masked"]
    assert value.decode() not in json.dumps(last)


def test_masked_hex_masks_repeated_values_and_preserves_other_bytes(stock_profile):
    secret = b"fixture-private-value"
    other = b"fixture-different-value"
    payload = b"&".join([b"password=" + secret] * 135) + b"&password=" + other + b"&note=remaining"
    raw = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=48100, dport=8000, data=payload))
    frame = Frame(1_796_362_200, len(raw), 1, raw)
    start = len(raw) - len(payload)
    expected = raw.hex(" ").split()
    other_start = raw.index(other)
    expected[other_start:other_start + len(other)] = ["**"] * len(other)
    for index in range(135):
        position = start + index * (len(secret) + 10) + len(b"password=")
        expected[position:position + len(secret)] = ["**"] * len(secret)
    last_offset = payload.rfind(secret)
    result = masked_hex_slice(frame, None, len(raw), protocol="UDP", profile=stock_profile, focus_payload_offset=last_offset)
    assert result["hex"].split() == expected
    assert result["focus_offset"] == start + last_offset

    first = payload.index(secret)
    revealed = masked_hex_slice(frame, None, len(raw), protocol="UDP", profile=stock_profile,
                                reveal_span=(first, first + len(secret)))
    expected[start + first:other_start] = raw[start + first:other_start].hex(" ").split()
    assert revealed["hex"].split() == expected
    assert len(revealed["revealed_ranges"]) == 135

    block = b"-----BEGIN PRIVATE KEY-----\nsynthetic-fixture\n-----END PRIVATE KEY-----"
    mime = b"data\r\n" + block + b"\r\nkeep-visible"
    raw = packet(DEVICES[1], DEVICES[5], dpkt.tcp.TCP(sport=48100, dport=80, data=mime))
    result = masked_hex_slice(Frame(1_796_362_200, len(raw), 1, raw), 0, len(raw), protocol="HTTP", profile=stock_profile)
    tokens = result["hex"].split()
    begin = raw.index(block)
    assert tokens[begin:begin + len(block)] == ["**"] * len(block)
    assert tokens[-len(b"keep-visible"):] == list(b"keep-visible".hex(" ").split())

    payload = b"before selected-marker after"
    raw = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=48100, dport=8000, data=payload))
    frame = Frame(1_796_362_200, len(raw), 1, raw)
    start = len(b"before ")
    length = len(b"selected-marker")
    result = masked_hex_slice(frame, None, len(raw), protocol="UDP", profile=stock_profile, focus_payload_offset=start, focus_payload_length=length)
    focus = len(raw) - len(payload) + start
    expected = raw.hex(" ").split()
    expected[focus:focus + length] = ["**"] * length
    assert result["focus_offset"] == focus
    assert result["hex"].split() == expected
    with pytest.raises(ValueError, match="Finding range outside packet payload"):
        masked_hex_slice(frame, None, len(raw), protocol="UDP", profile=stock_profile, focus_payload_offset=start, focus_payload_length=len(payload))


def test_import_stores_only_masked_findings_and_respects_visibility(tmp_path, capture):
    credentials = base64.b64encode(b"fixture-client:fixture-secret")
    payload = (b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Padding: " + b"a" * 895
               + b"\r\nAuthorization: Basic " + credentials + b"\r\n\r\n")
    frame = packet(DEVICES[1], DEVICES[5], dpkt.tcp.TCP(sport=48100, dport=80, seq=1, flags=dpkt.tcp.TH_ACK, data=payload))
    buffer = io.BytesIO()
    writer = dpkt.pcapng.Writer(buffer) if capture[0].endswith("pcapng") else dpkt.pcap.Writer(buffer)
    writer.writepkt(frame, ts=1_796_362_200)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, (capture[0], buffer.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}/sensitive-data"
        result = client.get(route).json()
        assert result["scan_status"] == "stored"
        auth, = [row for row in result["items"] if row["finding"]["rule_id"] == "AUTH-001"]
        assert auth["flow"]["protocol"] == "HTTP" and auth["stream_id"] is not None
        assert auth["packet_type"] == "HTTP" and auth["transport"] == "TCP"
        assert auth["finding"]["matched_value_masked"] == "[REDACTED]"
        assert credentials.decode() not in json.dumps(result) and "fixture-secret" not in json.dumps(result)
        packet_id = auth["packet_id"]
        packet_url = f"/sessions/{sid}/packets/{packet_id}"
        details = client.get(packet_url, params={"include_hex": False}).json()
        assert "hex" not in details and details["captured_length"] == len(frame)
        focus = frame.index(credentials)
        redacted = client.get(f"{packet_url}/hex", params={
            "mask_payload": True, "focus_payload_offset": focus - (len(frame) - len(payload)), "size": 64,
        }).json()
        assert redacted["focus_offset"] == focus and redacted["offset"] == (focus // 64) * 64
        expected = frame.hex(" ").split()
        expected[focus:focus + len(credentials)] = ["**"] * len(credentials)
        assert focus < 1024 < focus + len(credentials)
        assert redacted["hex"].split() == expected[redacted["offset"]:redacted["offset"] + 64]
        tail = client.get(f"{packet_url}/hex", params={
            "mask_payload": True, "offset": focus - 2, "size": 5,
        }).json()
        assert tail["hex"].split() == frame[focus - 2:focus].hex(" ").split() + ["**"] * 3
        preview = client.get(packet_url).json()
        assert preview["hex"].split() == expected[:1024]
        full_hex = client.get(f"{packet_url}/hex").json()
        assert full_hex["hex"].split() == expected
        assert client.get(f"{packet_url}/hex", params={"mask_payload": False}).json() == full_hex
        evidence = f"/v1/evidence/{sid}/packet/{packet_id}/hex"
        assert client.get(evidence, params={"reveal_detection_id": auth["detection_id"]}).json() == full_hex
        assert client.get(route, params={"packet_id": packet_id, "category": "auth", "page_size": 1}).json()["items"] == [auth]
        stats = {"counts_by_type": [{"type": "http_basic", "category": "auth", "count": 1}]}
        filtered = client.get(route, params={
            "category": "auth", "data_type": "http_basic", "include_statistics": True, "page": 2, "page_size": 1,
        }).json()
        assert filtered["items"] == [] and filtered["total"] == 1 and filtered["counts_by_type"] == stats["counts_by_type"]
        assert client.get(route, params={"data_type": "http_basic", "packet_type": "TCP"}).json()["items"] == [auth]
        assert client.get(route, params={"data_type": "email", "include_statistics": True}).json()["counts_by_type"] == []
        assert client.get(route, params={"statistics_only": True}).json() == {**stats, "total": 1, "scan_status": "stored"}
        overview_params = {"statistics_only": True, "include_overview": True}
        overview = client.get(route, params=overview_params).json()["overview"]
        assert overview == {"packet_count": 1, "counts_by_severity": {
            level: int(level == auth["finding"]["severity"]) for level in ("critical", "high", "medium", "low")
        }}
        for endpoint in ("src_device_id", "dst_device_id"):
            for protocol in ("HTTP", "TCP"):
                scoped = client.get(route, params={
                    "device_ids": auth[endpoint], "category": "auth",
                    "severity": auth["finding"]["severity"], "packet_type": protocol,
                }).json()
                assert scoped["items"] == [auth]
        for params in ({"category": "financial"}, {"severity": "low"}, {"packet_type": "UDP"},
                       {"device_ids": 999999}, {"all_devices": True,
                                              "excluded_device_ids": [auth["src_device_id"], auth["dst_device_id"]]}):
            assert client.get(route, params=params).json()["total"] == 0
        assert client.patch(f"/sessions/{sid}/packets/{packet_id}/visibility", json={"hidden": True}).status_code == 200
        assert client.get(route).json()["total"] == 0
        assert client.get(route, params=overview_params).json()["overview"]["packet_count"] == 0
        assert client.get(route, params={**overview_params, "include_hidden": True}).json()["overview"]["packet_count"] == 0
        assert client.get(route, params={"packet_id": packet_id}).status_code == 404
        assert client.patch(f"/sessions/{sid}/packets/{packet_id}/visibility", json={"hidden": False}).status_code == 200
        rules_url = f"/sessions/{sid}/protocol-rules"
        assert client.put(rules_url, json={"protocol": "HTTP", "mode": "record_only"}).status_code == 200
        assert client.get(route, params=overview_params).json()["overview"]["packet_count"] == 0
        assert client.get(route, params={**overview_params, "include_hidden": True}).json()["overview"] == overview
        assert client.put(rules_url, json={"protocol": "HTTP", "mode": "full"}).status_code == 200
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            report, = conn.exec_driver_sql("SELECT result FROM sensitive_findings").one()
            assert credentials.decode() not in report and "[REDACTED]" in report
            conn.exec_driver_sql("DELETE FROM sensitive_findings")
            conn.exec_driver_sql("UPDATE sessions SET sensitive_scan_version=0")
        engine.dispose()
        assert client.get(route).json()["scan_status"] == "not_scanned"
        legacy = client.get(route, params={"packet_id": packet_id}).json()
        assert legacy["scan_status"] == "packet"
        assert legacy["items"][0]["finding"] == auth["finding"]
        assert client.get(route, params={"packet_id": packet_id, "data_type": "email"}).json()["items"] == []
        original_capture = (tmp_path / f"{sid}.frames").read_bytes()
        original_packets = client.get(f"/sessions/{sid}/packets").json()
        original_alarms = client.get(f"/sessions/{sid}/alerts").json()

        assert client.get(route + "/scan/plan").json()["confirmation_token"] is None
        for _ in range(2):
            completed = run_scan(client, route)
            assert completed["status"] == "completed"
            assert completed["processed_packets"] == completed["total_packets"] == 1
            assert completed["finding_count"] == 1 and completed["skipped_packets"] == 0
            stored = client.get(route).json()
            assert stored["scan_status"] == "stored"
            replayed, = stored["items"]
            assert replayed["packet_id"] == packet_id and replayed["finding"] == auth["finding"]
        assert client.get(f"/sessions/{sid}/packets").json() == original_packets
        assert client.get(f"/sessions/{sid}/alerts").json() == original_alarms
        assert (tmp_path / f"{sid}.frames").read_bytes() == original_capture

        reviewed = client.patch(f"{route}/{replayed['detection_id']}/status", json={"packet_id": packet_id, "status": "reviewed"})
        assert reviewed.status_code == 200
        stored = client.get(route).json()
        (tmp_path / f"{sid}.frames").write_bytes(original_capture[:1])
        run_scan(client, route, expected="failed")
        assert client.get(route).json() == stored


def test_reveal_all_marks_packet_findings_viewed_and_preserves_reviews(tmp_path):
    credentials = base64.b64encode(b"fixture-client:fixture-secret")
    email = b"analyst@example.test"
    payload = (b"GET /?email=" + email + b" HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic "
               + credentials + b"\r\n\r\n")
    buffer = io.BytesIO()
    writer = dpkt.pcap.Writer(buffer)
    frames = []
    for i, data in enumerate((payload, payload.split(b"Authorization:")[0] + b"\r\n")):
        frame = packet(DEVICES[1], DEVICES[5],
                       dpkt.tcp.TCP(sport=48100 + i, dport=80, seq=1, flags=dpkt.tcp.TH_ACK, data=data))
        frames.append(frame)
        writer.writepkt(frame, ts=1_796_362_200 + i)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("reveal-all.pcap", buffer.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}/sensitive-data"
        items = client.get(route).json()["items"]
        auth = next(item for item in items if item["finding"]["rule_id"] == "AUTH-001")
        packet_id = auth["packet_id"]
        other_packet = next(item["packet_id"] for item in items if item["packet_id"] != packet_id)
        hex_url = f"/sessions/{sid}/packets/{packet_id}/hex"
        focus = {"focus_payload_offset": auth["finding"]["match_offset"]}
        masked = client.get(hex_url, params=focus).json()
        assert masked["finding_count"] >= 2 and "**" in masked["hex"]
        assert client.post(f"/sessions/{sid}/packets/{other_packet}/hex/reveal-all").status_code == 409
        assert client.patch(f"{route}/{auth['detection_id']}/status",
                            json={"packet_id": packet_id, "status": "false_positive"}).status_code == 200

        response = client.post(hex_url + "/reveal-all", params=focus)
        assert response.status_code == 200 and response.headers["Cache-Control"] == "no-store"
        revealed = response.json()
        assert bytes.fromhex(revealed["hex"]) == frames[0]
        assert len(revealed["revealed_ranges"]) >= 2
        assert client.get(hex_url, params=focus).json() == masked
        for item in client.get(route).json()["items"]:
            expected = "unreviewed" if item["packet_id"] != packet_id else "viewed"
            if item["detection_id"] == auth["detection_id"]:
                expected = "false_positive"
            assert item["review_status"] == expected


def test_capture_rules_apply_on_replay_and_import_and_keep_previous_hex_mask(tmp_path):
    secret = b"ABC-1234"
    suffix = b"&note=visible"
    payload = b"reference=" + secret + b"&reference=" + secret + suffix
    frame = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=48100, dport=8000, data=payload))
    buffer = io.BytesIO()
    dpkt.pcap.Writer(buffer).writepkt(frame, ts=1_796_362_200)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("capture-rules.pcap", buffer.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        rules_url = f"/sessions/{sid}/capture-rules"
        findings_url = f"/sessions/{sid}/sensitive-data"
        catalog = client.get(rules_url).json()
        assert len(catalog["builtin"]) == 64 and catalog["custom"] == []
        builtin = next(rule for rule in catalog["builtin"] if rule["key"] == "AUTH-001")
        response = client.patch(f"{rules_url}/AUTH-001", json=builtin | {"severity": "low"})
        assert response.status_code == 200 and response.json()["severity"] == "low"
        status_url = f"{rules_url}/AUTH-001/enabled"
        for enabled in (False, False, True):
            changed = client.put(status_url, json={"enabled": enabled})
            assert changed.json() == {**response.json(), "enabled": enabled}
            assert changed.json() in client.get(rules_url).json()["builtin"]
        assert client.put(status_url, json={"enabled": "false"}).status_code == 422
        rule = {"name": "Service reference", "pattern": r"reference=(?<value>[A-Z]{3}-[0-9]{4})",
                "category": "system", "severity": "critical"}
        preview_url = f"{rules_url}/preview"
        sample = "Reference=ABC-1234\nreference=DEF-4321\nnote=visible"
        preview_pattern = "^" + rule["pattern"] + "$"
        preview = client.post(preview_url, json={"pattern": preview_pattern, "sample": sample,
                                                 "ignore_case": True, "multiline": True})
        assert preview.status_code == 200
        assert preview.headers["Cache-Control"] == "no-store"
        assert preview.json() == {"match_count": 2, "segments": [
            {"text": "Reference=", "masked": False}, {"text": "••••••••", "masked": True},
            {"text": "\nreference=", "masked": False}, {"text": "••••••••", "masked": True},
            {"text": "\nnote=visible", "masked": False},
        ]}
        assert client.post(preview_url, json={"pattern": preview_pattern, "sample": sample}).json() == {
            "match_count": 0, "segments": [],
        }
        # Even if the regex only matches an interior UTF-8 byte, the whole character is masked.
        unicode_preview = client.post(preview_url, json={"pattern": r"\x9f", "sample": "önce🙂sonra"})
        assert unicode_preview.json() == {"match_count": 1, "segments": [
            {"text": "önce", "masked": False}, {"text": "•", "masked": True}, {"text": "sonra", "masked": False},
        ]}
        assert client.get(rules_url).json()["custom"] == []
        for invalid in ("(", ".*"):
            assert client.post(rules_url, json=rule | {"pattern": invalid}).status_code == 422
            invalid_test = client.post(preview_url, json={"pattern": invalid, "sample": sample})
            assert invalid_test.status_code == 422 and "ABC-1234" not in invalid_test.text
        create = client.post(rules_url, json=rule)
        assert create.status_code == 201
        saved = create.json()
        custom_url = f"{rules_url}/{saved['key']}"
        def rescan():
            run_scan(client, findings_url)

        filters = {"data_type": saved["type"], "include_statistics": True}
        assert client.get(findings_url, params=filters).json()["items"] == []
        rescan()
        result = client.get(findings_url, params=filters | {"severity": "critical"}).json()
        item, = result["items"]
        assert item["finding"]["matched_value_masked"] == "[REDACTED]"
        assert item["finding"]["occurrences_in_packet"] == 2
        assert result["counts_by_type"] == [{"type": saved["type"], "type_label": rule["name"],
                                               "category": "system", "count": 1}]
        assert secret.decode() not in json.dumps(result)
        revised = rule | {"pattern": r"REFERENCE=(?<value>[A-Z]{3}-[0-9]{4})",
                          "name": "Edited reference", "severity": "high", "ignore_case": True}
        assert client.patch(custom_url, json=revised | {"enabled": False}).status_code == 200
        hex_url = f"/sessions/{sid}/packets/{item['packet_id']}/hex"
        hex_data = client.get(hex_url, params={"mask_payload": True, "focus_payload_offset": len(b"reference=")}).json()
        tokens = hex_data["hex"].split()
        assert hex_data["focus_offset"] == frame.index(secret)
        assert tokens[frame.index(secret):frame.index(secret) + len(secret)] == ["**"] * len(secret)
        assert tokens[frame.rindex(secret):frame.rindex(secret) + len(secret)] == ["**"] * len(secret)
        assert tokens[-len(suffix):] == suffix.hex(" ").split()
        reveal = client.get(hex_url, params={"reveal_detection_id": item["detection_id"]})
        assert reveal.status_code == 200 and reveal.headers["Cache-Control"] == "no-store"
        revealed = reveal.json()
        first, last = frame.index(secret), frame.rindex(secret)
        assert revealed["focus_offset"] == first and revealed["revealed_range"] == [first, first + len(secret)]
        assert revealed["revealed_ranges"] == [[first, first + len(secret)], [last, last + len(secret)]]
        tokens[first:first + len(secret)] = secret.hex(" ").split()
        tokens[last:last + len(secret)] = secret.hex(" ").split()
        assert revealed["hex"].split() == tokens
        outside_packet = client.get(hex_url, params={"reveal_detection_id": "00000000-0000-0000-0000-000000000001"})
        assert outside_packet.status_code == 404
        partial = client.get(hex_url, params={"reveal_detection_id": item["detection_id"], "offset": first + 2, "size": 2})
        assert partial.json()["hex"] == secret[2:4].hex(" ")
        second = client.get(hex_url, params={"reveal_detection_id": item["detection_id"], "offset": last, "size": len(secret)}).json()
        assert second["hex"] == secret.hex(" ") and second["revealed_ranges"] == [[last, last + len(secret)]]
        assert client.get(hex_url, params={"mask_payload": True}).json()["hex"] == hex_data["hex"]
        rescan()
        assert client.get(findings_url, params=filters).json()["items"] == []

        assert client.patch(custom_url, json=revised).status_code == 200
        rescan()
        edited, = client.get(findings_url, params=filters).json()["items"]
        assert edited["finding"]["type_label"] == revised["name"] and edited["finding"]["severity"] == "high"
        next_capture = upload(client, ("capture-rules-next.pcap", buffer.getvalue()))
        assert wait(client, next_capture)["status"] == "ready"
        next_items = client.get(f"/sessions/{next_capture}/sensitive-data", params=filters).json()["items"]
        assert len(next_items) == 1 and next_items[0]["finding"]["rule_id"] == saved["key"]
        assert client.get(f"/sessions/{next_capture}/capture-rules").json()["custom"][0]["name"] == revised["name"]


def test_sensitive_review_states_are_reset_by_confirmed_scan_for_shared_wire_spans(tmp_path):
    payload = base64.b64encode(b"reference=ABC-1234&reference=DEF-5678&token=fixture-only")
    frame = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=48100, dport=8000, data=payload))
    buffer = io.BytesIO()
    writer = dpkt.pcap.Writer(buffer)
    writer.writepkt(frame, ts=1_796_362_200)
    other = packet(DEVICES[2], DEVICES[6], dpkt.udp.UDP(sport=48102, dport=8000, data=b"contact=person@example.test"))
    writer.writepkt(other, ts=1_796_362_201)

    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("review-states.pcap", buffer.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}/sensitive-data"
        rule = client.post(f"/sessions/{sid}/capture-rules", json={
            "name": "Service reference", "pattern": "reference=(?<value>[A-Z]{3}-[0-9]{4})",
            "category": "system", "severity": "high",
        }).json()
        scope = {"data_type": rule["type"]}

        def scan():
            run_scan(client, route)
            return client.get(route, params=scope).json()["items"]

        def mark(item, status, expected=None):
            response = client.patch(f"{route}/{item['detection_id']}/status", json={
                "packet_id": item["packet_id"], "status": status,
            })
            assert response.status_code == 200 and response.json()["review_status"] == (expected or status)

        first, second = scan()
        # Both matches use the same encoded wire interval, but represent separate values.
        assert first["finding"]["match_offset"] == second["finding"]["match_offset"]
        assert first["finding"]["match_length"] == second["finding"]["match_length"] == len(payload)
        assert first["review_status"] == second["review_status"] == "unreviewed"
        summary = client.get(route, params=scope | {"statistics_only": True, "include_overview": True}).json()
        assert summary["total"] == summary["overview"]["counts_by_severity"]["high"] == 2
        assert summary["overview"]["packet_count"] == 1
        mark(first, "viewed")
        mark(first, "viewed")
        seen = client.get(route, params=scope | {"review_status": "viewed", "include_statistics": True}).json()
        assert seen["total"] == seen["counts_by_type"][0]["count"] == 1
        assert seen["items"][0]["detection_id"] == first["detection_id"]
        assert client.get(route, params=scope | {"review_status": ["viewed", "unreviewed"]}).json()["total"] == 2
        mark(first, "reviewed")
        mark(second, "false_positive")
        mark(first, "viewed", expected="reviewed")
        mark(second, "viewed", expected="false_positive")
        assert client.get(route, params=scope | {"review_status": "viewed"}).json()["total"] == 0

        # Exercise the previous schema with existing decisions before migrating it.
        engine = connect(tmp_path / "packetlens.sqlite3")
        with engine.begin() as conn:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            ddl = conn.exec_driver_sql("SELECT sql FROM sqlite_master WHERE name = 'sensitive_finding_reviews'").scalar_one()
            conn.exec_driver_sql("ALTER TABLE sensitive_finding_reviews RENAME TO current_reviews")
            conn.exec_driver_sql(ddl.replace("'viewed', ", ""))
            conn.exec_driver_sql("INSERT INTO sensitive_finding_reviews SELECT * FROM current_reviews")
            conn.exec_driver_sql("DROP TABLE current_reviews")
        initialize(engine)
        engine.dispose()
        combined_statuses = scope | {"review_status": ["reviewed", "false_positive"]}
        assert client.get(route, params=combined_statuses).json()["total"] == 2
        assert client.post(route + "/scan").status_code == 409
        assert client.get(route, params=combined_statuses).json()["total"] == 2

        replayed = scan()
        assert [item["review_status"] for item in replayed] == ["unreviewed", "unreviewed"]
        assert all(before["detection_id"] != after["detection_id"] for before, after in zip((first, second), replayed))
        mark(replayed[0], "viewed")
        for item, status in zip(replayed, ("reviewed", "false_positive")):
            mark(item, status)
        replayed = client.get(route, params=scope).json()["items"]
        for item in replayed:
            filters = scope | {"review_status": item["review_status"]}
            page = client.get(route, params=filters | {"include_statistics": True}).json()
            assert page["total"] == page["counts_by_type"][0]["count"] == 1
            assert page["items"] == [item]
            assert client.get(route, params=filters | {"statistics_only": True}).json()["total"] == 1

        mark(replayed[0], "unreviewed")
        items = client.get(route, params=scope).json()["items"]
        assert [item["review_status"] for item in items] == ["unreviewed", "false_positive"]

        combined = scope | {"category": "system", "severity": "high", "packet_type": "UDP", "device_ids": items[0]["src_device_id"]}
        preview_url = route + "/bulk-selection"
        snapshot = client.get(preview_url, params=combined).json()
        assert snapshot["count"] == 2
        item_id = items[0]["detection_id"]
        rejected = client.patch(route + "/bulk", params=combined, json={
            "status": "reviewed", "detection_ids": [item_id, "00000000-0000-0000-0000-000000000001"],
        })
        assert rejected.status_code == 409
        assert client.get(preview_url, params=combined).json() == snapshot
        updated = client.patch(route + "/bulk", params=combined, json={"status": "reviewed", "detection_ids": [item_id]})
        assert updated.status_code == 200 and updated.json() == {"updated_count": 1}
        rejected = client.patch(preview_url, params=combined, json={"status": "false_positive", "token": snapshot["token"]})
        assert rejected.status_code == 409

        reviewed = combined | {"review_status": "reviewed"}
        selection = client.get(preview_url, params=reviewed | {"page_size": 1}).json()
        assert selection["count"] == 1
        updated = client.patch(preview_url, params=reviewed, json={"status": "false_positive", "token": selection["token"]})
        assert updated.status_code == 200 and updated.json() == {"updated_count": 1}
        filtered = combined | {"review_status": "false_positive"}
        selection = client.get(preview_url, params=filtered | {"page_size": 1}).json()
        assert selection["count"] == 2
        updated = client.patch(preview_url, params=filtered, json={"status": "reviewed", "token": selection["token"]})
        assert updated.status_code == 200 and updated.json() == {"updated_count": 2}
        snapshot = client.get(preview_url, params=combined).json()
        email, = client.get(route, params={"data_type": "email"}).json()["items"]
        payload = {"status": "false_positive", "token": snapshot["token"]}
        rejected = client.patch(preview_url, params=combined, json={
            **payload, "excluded_detection_ids": [email["detection_id"]],
        })
        assert rejected.status_code == 409
        empty = client.patch(preview_url, params=combined, json={
            **payload, "excluded_detection_ids": [item["detection_id"] for item in items],
        })
        assert empty.status_code == 200 and empty.json() == {"updated_count": 0}
        assert client.get(preview_url, params=combined).json() == snapshot
        updated = client.patch(preview_url, params=combined, json={**payload, "excluded_detection_ids": [item_id]})
        assert updated.status_code == 200 and updated.json() == {"updated_count": 1}
        assert [item["review_status"] for item in scan()] == ["unreviewed", "unreviewed"]
        rejected = client.patch(preview_url, params=combined, json={"status": "false_positive", "token": snapshot["token"]})
        assert rejected.status_code == 409
        email, = client.get(route, params={"data_type": "email"}).json()["items"]
        assert email["review_status"] == "unreviewed"


def test_sensitive_scan_plan_limits_rules_and_requires_fresh_confirmation(tmp_path, monkeypatch):
    payload = b"contact=person@example.test&reference=OPS-9876&ticket=AUTH-9876"
    frame = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=48100, dport=8000, data=payload))
    capture = io.BytesIO()
    dpkt.pcap.Writer(capture).writepkt(frame, ts=1796362200)
    with TestClient(create_app(tmp_path)) as client:
        binary = capture.getvalue()
        sid = upload(client, ("scoped-rules.pcap", binary))
        assert wait(client, sid)["status"] == "ready"
        unaffected = upload(client, ("independent.pcap", binary))
        assert wait(client, unaffected)["status"] == "ready"
        route = f"/sessions/{sid}/sensitive-data"
        other = f"/sessions/{unaffected}/sensitive-data"

        def rule_ids_at(path):
            return {item["finding"]["rule_id"] for item in client.get(path).json()["items"]}

        assert rule_ids_at(route) == rule_ids_at(other) == {"PII-001"}
        catalog = f"/sessions/{sid}/capture-rules"
        manual = {"name": "Reference", "pattern": r"reference=(?<value>OPS-\d+)", "category": "system", "severity": "high"}
        reference = client.post(catalog, json=manual).json()["key"]
        ticket = client.post(catalog, json=manual | {"name": "Ticket", "pattern": r"ticket=(?<value>AUTH-\d+)",
                                                     "category": "auth"}).json()["key"]
        disabled = client.post(catalog, json=manual | {"name": "Disabled", "enabled": False}).json()["key"]
        options = client.get(route + "/scan/plan").json()
        token = options["confirmation_token"]
        assert token and disabled not in {item["key"] for item in options["rules"]}
        assert client.post(route + "/scan", json={"mode": "manual"}).status_code == 409
        assert rule_ids_at(route) == {"PII-001"}
        assert client.post(route + "/scan", json={"mode": "manual", "categories": ["pii"], "confirmation_token": token}).status_code == 422

        manual_scan = run_scan(client, route, mode="manual")
        assert manual_scan["plan"]["rule_count"] == 2 and rule_ids_at(route) == {reference, ticket}
        assert client.post(route + "/scan", json={"confirmation_token": token}).status_code == 409
        run_scan(client, route, categories=["pii", "system"])
        assert rule_ids_at(route) == {"PII-001", reference}
        run_scan(client, route, mode="single", rule_key="PII-001", categories=["pii"])
        assert rule_ids_at(route) == {"PII-001"}
        run_scan(client, route)
        assert rule_ids_at(route) == {"PII-001", reference, ticket}
        assert rule_ids_at(other) == {"PII-001"}
        selected = client.get(route).json()["items"][0]
        assert client.patch(f"{route}/{selected['detection_id']}/status", json={
            "packet_id": selected["packet_id"], "status": "reviewed",
        }).status_code == 200
        previous = client.get(route).json()

        def exhaust_budget(*args, **kwargs):
            raise TimeoutError

        def submit_inline(function, *args):
            completed = Future()
            completed.set_result(function(*args))
            return completed

        monkeypatch.setattr(sensitive_data_detector, "regex_value_spans", exhaust_budget)
        monkeypatch.setattr(client.app.state.pool, "submit", submit_inline)
        failed = run_scan(client, route, mode="manual", expected="failed")
        assert failed["error"] == sensitive_scan.MATCH_INCOMPLETE
        assert client.get(route).json() == previous


def test_synthetic_pcap_detection_quality_and_single_core_throughput(stock_profile):
    rng = random.Random(11)
    writer_buffer = io.BytesIO()
    writer = dpkt.pcap.Writer(writer_buffer)
    client, server = DEVICES[1], DEVICES[5]
    labels = {}
    positives = (
        (b"card_number=4111111111111111", "FIN-001"),
        (b"contact=fixture-user@example.test", "PII-001"),
        (b"Authorization: Basic Zml4dHVyZTp1bml0LW9ubHk=", "AUTH-001"),
        (b"AKIAQ7N28A5GX0SJ3K2P", "KEY-001"),
        (b"POSTGRES_PASSWORD=fixture-only", "SYS-008"),
        (b"VKN=2948265172", "ID-006"),
    )
    for index in range(1000):
        if index % 4 == 0:
            text, expected = positives[(index // 4) % len(positives)]
            labels[index] = expected
        elif index % 4 == 1:
            text = b"count=20 version=1.2 elapsed_ms=200 status=ok"
        elif index % 4 == 2:
            text = b"card=4111111111111112 ipv4=10.0.0.4 timestamp=2026-12-05"
        else:
            text = b"ordinary-message=" + rng.choice([b"completed", b"pending", b"retrying"])
        payload = text + f"\r\nfixture-row={index:04d}\r\n".encode() + b"." * (1000 - len(text))
        frame = packet(client, server, dpkt.udp.UDP(sport=40000, dport=40001, data=payload))
        writer.writepkt(frame, 1_796_362_200 + index)
    writer_buffer.seek(0)
    scanner = SensitiveDataDetector(cache_size=0, profile=stock_profile)
    started = process_time()
    results = [{row["finding"]["rule_id"] for row in scanner.scan_packet(decode(frame), index)}
               for index, frame in enumerate(capture_frames(writer_buffer))]
    seconds = process_time() - started
    rate = len(results) * 60 / seconds
    false_positive = sum(bool(rules) for index, rules in enumerate(results) if index not in labels) / (1000 - len(labels))
    false_negative = sum(expected not in results[index] for index, expected in labels.items()) / len(labels)
    print(f"1,000 PCAP packets, 1 KiB payload, no cache: {rate:,.0f} packets/min; FP {false_positive:.1%}; FN {false_negative:.1%}")
    assert rate >= 10_000
    assert false_positive < .05 and false_negative < .02
