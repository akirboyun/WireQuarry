import io
import struct
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dpkt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from conftest import LocalTestClient as TestClient

from wirequarry.analyzer import Packet
from wirequarry.anomaly_catalog import CATALOG, SUPPORTED
from wirequarry.catalog_limitations import LIMITATIONS
from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry.pcap_observations import PcapObservations
from wirequarry.pcap_rules import RULES
from wirequarry.tls_observations import TlsObservations
from test_import_service import upload, wait


def reanalyse(client, root):
    response = client.post(root + "/alerts/reanalysis")
    assert response.status_code == 202
    for _ in range(300):
        job = client.get(root + "/alerts/reanalysis").json()
        if job["status"] in ("completed", "failed"):
            assert job["status"] == "completed", job
            return job
        time.sleep(.04)
    raise AssertionError("reanalysis did not finish")


def test_all_catalog_rules_compile_on_import_and_rescan(tmp_path):
    control = io.BytesIO()
    writer = dpkt.pcap.Writer(control)
    base = 1_796_362_200
    for i in range(21):
        raw = dpkt.tcp.TCP(sport=48_000 + i, dport=1000 + i, seq=200 + i, flags=dpkt.tcp.TH_SYN)
        writer.writepkt(packet(*DEVICES[:2], raw), base + .01 * i)
    unusual = dpkt.tcp.TCP(sport=50000, dport=80, seq=50, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_FIN)
    writer.writepkt(packet(*DEVICES[:2], unusual), base + .25)
    modbus = bytes.fromhex("000100000006010600010002")
    normal = dpkt.tcp.TCP(sport=48000, dport=502, seq=300, flags=dpkt.tcp.TH_ACK, data=modbus)
    writer.writepkt(packet(*DEVICES[:2], normal), base + .5)
    invalid = dpkt.tcp.TCP(sport=48100, dport=502, seq=301, flags=dpkt.tcp.TH_ACK, data=modbus[:3])
    writer.writepkt(packet(*DEVICES[:2], invalid), base + .6)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("signals.pcap", control.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        item_by_rule = {item["key"]: item for item in client.get(root + "/alert-rules").json()["builtin"]}
        assert CATALOG.keys() - SUPPORTED == LIMITATIONS.keys()
        assert item_by_rule["L2-014"]["limitation_en"]
        assert item_by_rule["VOL-010"]["engine_kind"] == "packet"
        assert item_by_rule["LAT-012"]["engine_kind"] == "window"
        assert item_by_rule["IOT-003"]["engine_kind"] == "event"
        assert not any(item_by_rule[key]["enabled"] for key in RULES)
        for key in RULES:
            assert client.put(root + f"/alert-rules/builtin/{key}", json={"enabled": True}).status_code == 200
        assert reanalyse(client, root)["added_alerts"] == 4
        before = {item["rule"]: item for item in client.get(root + "/alerts").json()["items"]}
        keys = {"VOL-010", "LAT-012", "IOT-003", "IOT-009"}
        assert set(before) >= keys
        assert before["LAT-012"]["match_count"] == 21
        assert before["IOT-003"]["match_count"] == 1
        alert = before["IOT-003"]["id"]
        assert client.patch(root + f"/alerts/{alert}", json={"action": "review"}).status_code == 200
        assert reanalyse(client, root)["added_alerts"] == 0
        assert next(item for item in client.get(root + "/alerts").json()["items"] if item["id"] == alert)["status"] == "in_review"
        second = upload(client, ("new-signals.pcap", control.getvalue()))
        assert wait(client, second)["status"] == "ready"
        assert {item["rule"] for item in client.get(f"/sessions/{second}/alerts").json()["items"]} >= keys


def udp(data, source=54432, destination=53, *, reverse=False, ts=1, app="DNS"):
    return Packet(ts, len(data), 1, src_ip="8.8.8.8" if reverse else "192.168.1.2",
                  dst_ip="192.168.1.2" if reverse else "8.8.8.8", src_port=source, dst_port=destination,
                  protocol="UDP", app_protocol=app, payload=data)


def test_dnssec_and_amplification_require_visible_protocol_evidence():
    collector = PcapObservations({"DNS-008", "DOS-008"})
    question = dpkt.dns.DNS.Q(name="q.example", type=1)
    query = dpkt.dns.DNS(id=52, op=0, qd=[question])
    response = dpkt.dns.DNS(id=52, op=0x8000, qd=[question],
                           ar=[dpkt.dns.DNS.RR(type=41, name="", rdata=bytes.fromhex("000f00020006"))])
    a = udp(bytes(query))
    b = udp(bytes(response), 53, 54432, reverse=True, ts=2)
    collector.dns(a, dpkt.dns.DNS(a.payload), len(a.payload))
    mismatched = dpkt.dns.DNS(b.payload)
    mismatched.id = 17
    collector.dns(b, mismatched, 3000)
    assert b.protocol_events == {"dnssec_bogus"}
    collector.dns(b, dpkt.dns.DNS(b.payload), 3000)
    assert b.protocol_events == {"dnssec_bogus", "dns_amplification"}


def hs(kind, payload):
    return bytes([kind]) + len(payload).to_bytes(3, "big") + payload


def record(payload, kind=22):
    return struct.pack("!BBBH", kind, 3, 3, len(payload)) + payload


def tls_packet(data, *, server=False, ts=2_000_000_000, seq=100, stream="tls"):
    client, target = ("192.168.1.5", 49555), ("192.168.1.8", 443)
    source, dest = (target, client) if server else (client, target)
    return Packet(ts, len(data), 1, src_ip=source[0], dst_ip=dest[0], src_port=source[1], dst_port=dest[1],
                  protocol="TCP", payload=data, seq=seq, stream_key=stream)


def test_tls_uses_selected_version_and_visible_leaf_data():
    collector = TlsObservations({"tls_expired", "tls_short_cert", "tls_self_signed", "tls_legacy_version", "tls_weak_cipher"})
    hello = b"\x03\x02" + bytes(32) + b"\x00\x00\x05\x00"
    server = record(hs(2, hello))
    packet = tls_packet(server, server=True)
    collector.inspect(packet)
    assert packet.protocol_events == {"tls_legacy_version", "tls_weak_cipher"}
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "capture.example")])
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + timedelta(days=3))
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    listing = len(leaf).to_bytes(3, "big") + leaf
    raw = record(hs(11, len(listing).to_bytes(3, "big") + listing))
    first = tls_packet(raw[:40], server=True, seq=packet.seq + len(server))
    last = tls_packet(raw[40:], server=True, seq=first.seq + len(first.payload))
    collector.inspect(first)
    assert not first.protocol_events
    collector.inspect(last)
    assert last.protocol_events == {"tls_self_signed", "tls_short_cert", "tls_expired"}
    modern = tls_packet(record(hs(2, b"\x03\x03" + bytes(32) + b"\x00\x13\x01\x00\x00\x06\x00\x2b\x00\x02\x03\x04")),
                        server=True, stream="modern")
    collector.inspect(modern)
    assert not modern.protocol_events


def test_sample_is_kept_after_upload_and_can_be_hidden_and_restored(tmp_path, capture, monkeypatch):
    monkeypatch.setattr("wirequarry.main.demo_capture", lambda: capture[1])
    with TestClient(create_app(tmp_path)) as client:
        assert client.get("/workspace").json() == {"sessions": [], "sample_available": True, "has_own_capture": False, "tour_seen": False}
        demo = client.post("/sessions/demo").json()["session_id"]
        assert wait(client, demo)["status"] == "ready"
        assert client.get("/sessions").json()[0]["is_demo"] == 1
        invalid = client.post("/sessions/import", files={"file": ("broken.pcap", b"invalid")})
        assert invalid.status_code == 415
        assert client.get("/workspace").json()["sample_available"]
        real = upload(client, capture)
        assert client.get("/workspace").json()["has_own_capture"]
        assert wait(client, real)["status"] == "ready"
        assert [item["id"] for item in client.get("/sessions").json()] == [real, demo]
        assert client.post("/sessions/demo").json()["session_id"] == demo
        assert client.patch(f"/captures/{demo}/visibility", json={"hidden": True}).is_success
        assert client.post("/workspace/tour").is_success
    with TestClient(create_app(tmp_path)) as reopened:
        state = reopened.get("/workspace").json()
        assert state["sample_available"] is False and state["tour_seen"]
        assert [item["id"] for item in state["sessions"]] == [real]
        assert any(item["id"] == demo and item["hidden_at"] for item in reopened.get("/captures").json())
        assert reopened.post("/sessions/demo").status_code == 409
        assert reopened.patch(f"/captures/{demo}/visibility", json={"hidden": False}).is_success
        assert reopened.post("/sessions/demo").json()["session_id"] == demo
    assert (Path(tmp_path) / f"{demo}.frames").is_file()


def test_empty_admin_workspace_can_preload_the_sample_without_a_login(tmp_path, capture, monkeypatch):
    monkeypatch.setenv('WIREQUARRY_PREPARE_SAMPLE', '1')
    monkeypatch.setattr('wirequarry.main.demo_capture', lambda: capture[1])
    with TestClient(create_app(tmp_path)) as client:
        state = client.get('/workspace').json()
        assert not state['has_own_capture'] and not state['tour_seen']
        sample, = state['sessions']
        assert sample['is_demo'] == 1
        sid = sample['id']
        assert wait(client, sid)['status'] == 'ready'
        assert client.patch(f'/captures/{sid}/visibility', json={'hidden': True}).is_success
    with TestClient(create_app(tmp_path)) as client:
        assert client.get('/sessions').json() == []
        hidden, = client.get('/captures').json()
        assert hidden['id'] == sid and hidden['hidden_at']
