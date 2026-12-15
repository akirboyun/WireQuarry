from dataclasses import replace
from struct import pack, pack_into
from uuid import UUID

import dpkt

from wirequarry.analyzer import Packet
from wirequarry.http_inspector import HttpInspector
from wirequarry.traffic_risk_engine import TrafficRiskEngine


def test_scan_threshold_and_dedup():
    engine = TrafficRiskEngine()
    pkt = Packet(1, 54, 1, src_ip="192.168.0.1", dst_ip="192.168.0.2",
                 protocol="TCP", app_protocol="TCP", flags="S")
    assert not [alert for port in range(2000, 2040) for alert in engine.on_packet(replace(pkt, dst_port=port))]
    alerts = [alert for index in range(20, 61) for alert in engine.on_packet(
        replace(pkt, dst_port=2000 + index, dst_ip=f"192.168.0.{index}")
    )]
    assert [item["rule"] for item in alerts] == ["RECON-001"]


def test_passive_detection_rules():
    engine = TrafficRiskEngine(upload_threshold=12)
    arp = Packet(1, 70, 1, src_mac="02:00:00:00:00:01", src_ip="192.168.1.2", protocol="ARP", app_protocol="ARP")
    assert engine.on_packet(arp) == []
    assert engine.on_packet(replace(arp, src_mac="02:00:00:00:00:02"))[0]["rule"] == "L2-001"
    assert not engine.on_packet(replace(arp, ts=65))
    http = replace(arp, protocol="TCP", app_protocol="HTTP", payload=b"GET / HTTP/1.1\r\nAuthorization: Basic secret\r\n\r\n")
    signal = engine.on_packet(http)[0]
    assert signal["rule"] == "AUTH-001" and "secret" not in signal["description"]
    dns_payload = bytes(dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name="a" * 53 + ".test")]))
    dns = replace(arp, protocol="UDP", app_protocol="DNS", dst_port=53, payload=dns_payload)
    assert engine.on_packet(dns)[0]["rule"] == "DNS-001"
    out = replace(arp, dst_ip="8.8.8.8", dst_port=21111, protocol="TCP", app_protocol="TCP", payload=bytes(13))
    assert {item["rule"] for item in engine.on_packet(out)} == {"MISC-001", "EXF-001"}


def test_partial_http_headers_emit_protocol_observation():
    engine = TrafficRiskEngine(enabled_rules={"DNS-013", "AUTH-001"})
    payload = bytes(dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name="sample.test")]))
    packet = Packet(1, 64, 1, src_ip="192.168.1.2", protocol="UDP", app_protocol="DNS", payload=payload)
    assert engine.on_packet(packet) == []
    http = replace(packet, protocol="TCP", app_protocol="HTTP", stream_key="http-frame", seq=100,
                   payload=b"GET / HTTP/1.1\r\nAuthoriza")
    assert not engine.on_packet(http)
    last = replace(http, seq=100 + len(http.payload), payload=b"tion: Basic [placeholder]\r\n\r\n")
    alert, = engine.on_packet(last)
    assert alert["rule"] == "AUTH-001" and "[placeholder]" not in alert["description"]
    assert last.protocol_events == {"http_basic_auth"}


def test_truncated_dhcp_options_do_not_stop_detection():
    engine = TrafficRiskEngine()
    packet = Packet(1, 300, 1, src_ip="0.0.0.0", dst_ip="255.255.255.255",
                    src_port=68, dst_port=67, protocol="UDP", app_protocol="DHCP",
                    payload=bytes(dpkt.dhcp.DHCP(opts=[])) + b"\x0c")
    assert engine.on_packet(packet) == []


def test_passive_mac_and_link_volume():
    engine = TrafficRiskEngine(enabled_rules={"L2-004", "L2-007", "L2-008", "L2-016"})
    normal = Packet(1, 80, 1, src_mac="00:11:22:33:44:55", dst_mac="00:01:02:03:04:05")
    assert engine.on_packet(normal) == []
    local = replace(normal, src_mac="02:11:22:33:44:55")
    assert [row["rule"] for row in engine.on_packet(local)] == ["L2-016"]
    broadcast = replace(local, dst_mac="ff:ff:ff:ff:ff:ff")
    assert all(not engine.on_packet(broadcast) for _ in range(8))
    assert [row["rule"] for row in engine.on_packet(broadcast)] == ["L2-007"]
    multicast = replace(local, dst_mac="01:00:5e:00:00:01")
    assert all(not engine.on_packet(multicast) for _ in range(10000))
    assert [row["rule"] for row in engine.on_packet(multicast)] == ["L2-008"]
    assert engine.on_packet(replace(local, ts=121)) == []
    assert engine.on_packet(replace(normal, ts=121)) == []


def test_dns_subdomains_cname_depth_and_changing_answers():
    engine = TrafficRiskEngine(enabled_rules={"DNS-010", "DNS-018", "DNS-019"})
    request = Packet(1, 100, 1, src_ip="192.168.1.2", dst_ip="8.8.8.8", protocol="UDP", app_protocol="DNS")
    for index in range(101):
        query = dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name=f"host{index}.example.test")])
        rules = [row["rule"] for row in engine.on_packet(replace(request, payload=bytes(query)))]
        assert rules == (["DNS-010"] if index == 100 else [])
    response = replace(request, src_ip=request.dst_ip, dst_ip=request.src_ip)
    root = dpkt.dns.DNS.Q(name="a0.example.test")
    records = [dpkt.dns.DNS.RR(name=f"a{index}.example.test", type=dpkt.dns.DNS_CNAME,
                               cname=f"a{index + 1}.example.test", ttl=80) for index in range(6)]
    cycle = dpkt.dns.DNS.RR(name="a6.example.test", type=dpkt.dns.DNS_CNAME, cname=root.name, ttl=80)
    for answers in (records[:5], [*records, cycle]):
        message = dpkt.dns.DNS(qr=1, qd=[root], an=answers)
        assert engine.on_packet(replace(response, payload=bytes(message))) == []
    message = dpkt.dns.DNS(qr=1, qd=[root], an=records)
    assert [row["rule"] for row in engine.on_packet(replace(response, payload=bytes(message)))] == ["DNS-018"]
    for index in range(7):
        answer = dpkt.dns.DNS.RR(name=root.name, type=dpkt.dns.DNS_A, ip=bytes((192, 0, 2, index + 1)), ttl=20)
        message = dpkt.dns.DNS(qr=1, qd=[root], an=[answer])
        observed = replace(response, payload=bytes(message))
        assert [row["rule"] for row in engine.on_packet(observed)] == (["DNS-019"] if index == 6 else [])
        assert engine.on_packet(observed) == []


def test_nonstandard_ssh_and_outbound_archive_signals():
    engine = TrafficRiskEngine(enabled_rules={"PROTO-003", "EXF-014"})
    pkt = Packet(1, 80, 1, src_ip="192.168.1.2", dst_ip="8.8.8.8",
                 src_port=48000, dst_port=2222, protocol="TCP", app_protocol="TCP")
    banner = b"SSH-2.0-TestServer\r\n"
    assert engine.on_packet(replace(pkt, dst_port=22, payload=banner)) == []
    assert engine.on_packet(replace(pkt, payload=banner[:-1])) == []
    assert [row["rule"] for row in engine.on_packet(replace(pkt, payload=banner))] == ["PROTO-003"]
    signature = b"PK\x03\x04 example"
    assert engine.on_packet(replace(pkt, dst_ip="192.168.1.3", payload=signature)) == []
    assert engine.on_packet(replace(pkt, app_protocol="HTTPS", payload=signature)) == []
    assert [row["rule"] for row in engine.on_packet(replace(pkt, payload=signature))] == ["EXF-014"]


def test_syn_flood_uses_both_directions():
    pkt = Packet(1, 54, 1, src_ip="192.168.1.2", dst_ip="192.168.1.3", src_port=49152,
                 dst_port=443, protocol="TCP", flags="S")
    reply = replace(pkt, src_ip=pkt.dst_ip, dst_ip=pkt.src_ip, src_port=pkt.dst_port, dst_port=pkt.src_port, flags="SA")
    healthy = TrafficRiskEngine(enabled_rules={"DOS-001"})
    assert all(not healthy.on_packet(reply) for _ in range(1001))
    assert all(not healthy.on_packet(pkt) for _ in range(10001))
    unbalanced = TrafficRiskEngine(enabled_rules={"DOS-001"})
    assert all(not unbalanced.on_packet(pkt) for _ in range(10000))
    assert [row["rule"] for row in unbalanced.on_packet(pkt)] == ["DOS-001"]


def test_tcp_volume_needs_observations_and_complete_payload():
    engine = TrafficRiskEngine(enabled_rules={"VOL-005", "VOL-006", "VOL-007", "VOL-008", "VOL-009"})
    small = Packet(1, 64, 1, src_ip="192.168.1.2", protocol="TCP", flags="R")
    assert all(not engine.on_packet(small) for _ in range(9))
    assert {row["rule"] for row in engine.on_packet(small)} == {"VOL-005", "VOL-007", "VOL-008"}
    large = replace(small, src_ip="192.168.1.3", length=1440, flags="F", details={"capture_truncated": True})
    assert all(not engine.on_packet(large) for _ in range(9))
    assert {row["rule"] for row in engine.on_packet(large)} == {"VOL-006", "VOL-009"}


def test_tls_no_sni_requires_a_complete_client_hello():
    engine = TrafficRiskEngine(enabled_rules={"TLS-007"})
    inspector = HttpInspector()
    body = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00\x00\x00"
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
    pkt = Packet(1, 65, 1, src_ip="192.168.1.2", dst_ip="8.8.8.8", src_port=48000, dst_port=443,
                 protocol="TCP", app_protocol="HTTPS", seq=1, stream_key="tls", payload=record[:15])
    inspector.on_packet(pkt)
    assert engine.on_packet(pkt) == []
    final = replace(pkt, seq=16, payload=record[15:], details={})
    assert inspector.on_packet(final) == []
    assert [row["rule"] for row in engine.on_packet(final)] == ["TLS-007"]


def test_smb2_share_listing_needs_a_matching_server_service_binding():
    engine = TrafficRiskEngine(enabled_rules={"RECON-011"})
    interface = UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188").bytes_le
    transfer = UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le
    binding = pack("<HHIB3xHBB", 4280, 4280, 0, 1, 4, 1, 0) + interface + pack("<HH", 3, 0)
    binding += transfer + pack("<I", 2)

    def rpc(kind, body):
        return bytes((5, 0, kind, 3)) + pack("<IHHI", 16, 16 + len(body), 0, 1) + body

    def frame(pdu, pipe_id=None, *, ioctl=False):
        header = bytearray(64)
        header[:6] = b"\xfeSMB\x40\x00"
        pack_into("<H", header, 12, 11 if ioctl else 9)
        pipe = pipe_id or bytes(range(16))
        if ioctl:
            parameters = pack("<HHI16sIIIIIIII", 57, 0, 0x0011C017, pipe, 120, len(pdu), 0, 0, 0, 0, 1, 0)
        else:
            parameters = pack("<HHIQ16sIIHHI", 49, 112, len(pdu), 0, pipe, 0, 0, 0, 0, 0)
        payload = header + parameters + pdu
        return len(payload).to_bytes(4, "big") + payload

    pkt = Packet(1, 100, 1, src_ip="192.168.1.2", dst_ip="192.168.1.3", src_port=48000, dst_port=445,
                 protocol="TCP", stream_key="smb")
    opening = frame(rpc(11, binding))
    request = rpc(0, pack("<IHH", 4, 4, 15) + bytes(4))
    assert engine.on_packet(replace(pkt, stream_key="unbound", seq=1, payload=frame(request))) == []
    assert engine.on_packet(replace(pkt, seq=1, payload=opening[:22])) == []
    assert engine.on_packet(replace(pkt, seq=23, payload=opening[22:])) == []
    other_pipe = frame(request, b"another-pipe-id!")
    after_bind = 1 + len(opening)
    assert engine.on_packet(replace(pkt, seq=after_bind, payload=other_pipe)) == []
    observed = replace(pkt, seq=after_bind + len(other_pipe), payload=frame(request, ioctl=True))
    assert [row["rule"] for row in engine.on_packet(observed)] == ["RECON-011"]
    assert engine.on_packet(observed) == []
