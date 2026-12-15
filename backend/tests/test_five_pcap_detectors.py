import io
from base64 import b64encode
from collections import defaultdict
from struct import pack, pack_into

import dpkt
from conftest import LocalTestClient as TestClient

from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry.windows_observations import IWbemServices, NDR32, NTLM_SIGNATURE, SCMR
from test_import_service import upload, wait
from test_pcap_catalog import reanalyse

KEYS = {"AUTH-015", "DOS-005", "LAT-004", "LAT-006", "IOT-009"}


class Trace:
    def __init__(self):
        self.data = io.BytesIO()
        self.writer = dpkt.pcap.Writer(self.data)
        self.offsets = defaultdict(lambda: 8000)
        self.base = 1_796_362_200

    def tcp(self, source, target, src_port, dst_port, relative, body):
        direction = source, target, src_port, dst_port
        seq = self.offsets[direction]
        self.offsets[direction] += len(body)
        segment = dpkt.tcp.TCP(sport=src_port, dport=dst_port, seq=seq, flags=dpkt.tcp.TH_ACK, data=body)
        self.writer.writepkt(packet(DEVICES[source], DEVICES[target], segment), self.base + relative)

    def file(self):
        return "visible_protocol_observations.pcap", self.data.getvalue()


def rpc(kind, body, call=1, flags=3, privacy=False):
    trailer = b"\x0a\x06\0\0\0\0\0\0" + bytes(16) if privacy else b""
    header = b"\x05\0" + bytes((kind, flags)) + b"\x10\0\0\0"
    return header + pack("<HHI", 16 + len(body) + len(trailer), 16 if privacy else 0, call) + body + trailer


def bind(interface, version):
    return rpc(11, pack("<HHI", 4280, 4280, 0) + b"\x01\0\0\0" + b"\0\0\x01\0" +
               interface.bytes_le + pack("<HH", *version) + NDR32.bytes_le + pack("<I", 2))


def bind_ack(result=0):
    body = pack("<HHIH", 4280, 4280, 0, 0) + b"\0\0\x01\0\0\0"
    return rpc(12, body + pack("<HH", result, 0) + NDR32.bytes_le + pack("<I", 2))


def request(opnum, stub, privacy=False):
    return rpc(0, pack("<IHH", len(stub), 0, opnum) + stub, call=2, privacy=privacy)


def bstr(text):
    value = text.encode("utf-16-le")
    return pack("<III", len(text), len(value), len(text)) + value + bytes(-len(value) % 4)


def smb(op, message, body, response=False):
    head = bytearray(64)
    head[:6] = b"\xfeSMB\x40\0"
    pack_into("<H", head, 12, op)
    pack_into("<I", head, 16, int(response))
    pack_into("<Q", head, 24, message)
    pack_into("<IQ", head, 36, 1, 3)
    return (len(head) + len(body)).to_bytes(4, "big") + head + body


def smb_create(name, message):
    raw = name.encode("utf-16-le")
    body = bytearray(56)
    pack_into("<H", body, 0, 57)
    pack_into("<HH", body, 44, 120, len(raw))
    return smb(5, message, body + raw)


def smb_create_response(identifier, message):
    body = bytearray(88)
    pack_into("<H", body, 0, 89)
    body[64:80] = identifier
    return smb(5, message, body, True)


def smb_write(identifier, data, number):
    body = bytearray(48)
    pack_into("<HHI", body, 0, 49, 112, len(data))
    body[16:32] = identifier
    return smb(9, number, body + data)


def ntlm_challenge(challenge):
    return NTLM_SIGNATURE + pack("<I", 2) + bytes(12) + challenge + bytes(16)


def ntlm_authenticate(marker):
    response = marker * 16 + b"\x01\x01" + bytes(22) + bytes(8)
    content = bytearray(64)
    content[:8] = NTLM_SIGNATURE
    pack_into("<I", content, 8, 3)
    pack_into("<HHI", content, 20, len(response), len(response), 64)
    return content + response


def http_challenge(challenge):
    return (b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nWWW-Authenticate: NTLM "
            + b64encode(ntlm_challenge(challenge)) + b"\r\n\r\n")


def http_authenticate(marker):
    return (b"GET /test HTTP/1.1\r\nHost: capture.example\r\nAuthorization: NTLM "
            + b64encode(ntlm_authenticate(marker)) + b"\r\n\r\n")


def smb_session_setup(blob, message, response=False):
    prefix = bytearray(8 if response else 24)
    pack_into("<H", prefix, 0, 9 if response else 25)
    pack_into("<HH", prefix, 4 if response else 12, len(prefix) + 64, len(blob))
    return smb(1, message, prefix + blob, response)


def iec_command(qualifier):
    command = bytes((0, 0, 0, 0, 45, 1, 6, 0, 1, 0, 2, 0, 0, qualifier))
    return bytes((0x68, len(command))) + command


def write_observations(trace):
    # Inert tokens and protocol fields in an offline fixture, without credentials or executable content.
    trace.tcp(2, 1, 445, 40101, 1, smb_session_setup(ntlm_challenge(b"TESTCASE"), 10, response=True))
    trace.tcp(1, 0, 80, 40100, 2, http_challenge(b"TESTCASE"))
    trace.tcp(0, 1, 40100, 80, 3, http_authenticate(b"A"))
    trace.tcp(1, 2, 40101, 445, 4, smb_session_setup(ntlm_authenticate(b"B"), 11))
    trace.tcp(2, 1, 445, 40101, 5, smb_session_setup(ntlm_challenge(b"TESTCASE"), 11, response=True))
    trace.tcp(1, 2, 40101, 445, 6, smb_session_setup(ntlm_authenticate(b"A"), 12))

    trace.tcp(0, 2, 40200, 50000, 10, bind(IWbemServices, (0, 0)))
    trace.tcp(2, 0, 50000, 40200, 11, bind_ack())
    stub = bytes(32) + bstr("Win32_Process") + bstr("Create")
    trace.tcp(0, 2, 40200, 50000, 12, request(24, stub, privacy=True))
    trace.tcp(0, 2, 40200, 50000, 13, request(24, stub))

    binary, pipe = b"\x10" * 16, b"\x20" * 16
    trace.tcp(0, 2, 40300, 445, 20, smb_create("PSEXESVC.exe", 1))
    trace.tcp(2, 0, 445, 40300, 21, smb_create_response(binary, 1))
    trace.tcp(0, 2, 40300, 445, 22, smb_write(binary, b"MZ" + bytes(30), 2))
    trace.tcp(0, 2, 40300, 445, 23, smb_create("svcctl", 3))
    trace.tcp(2, 0, 445, 40300, 24, smb_create_response(pipe, 3))
    trace.tcp(0, 2, 40300, 445, 25, smb_write(pipe, bind(SCMR, (2, 0)), 4))
    other = "Unrelated\0".encode("utf-16-le")
    trace.tcp(0, 2, 40300, 445, 26, smb_write(pipe, request(12, bytes(20) + pack("<III", 10, 0, 10) + other), 5))
    service = "PSEXESVC\0".encode("utf-16-le")
    trace.tcp(0, 2, 40300, 445, 27, smb_write(pipe, request(12, bytes(20) + pack("<III", 9, 0, 9) + service), 6))

    trace.tcp(0, 2, 40400, 2404, 30, iec_command(0x81))  # Select only.
    command = iec_command(0x01)
    trace.tcp(0, 2, 40400, 2404, 31, command[:9])
    trace.tcp(0, 2, 40400, 2404, 32, command[9:])

    for index in range(102):
        trace.tcp(0, 2, 41000 + index, 80, 40, b"GET /test HTTP/1.1\r\nHost: capture.example\r\n")
    for index in range(102):
        trace.tcp(0, 2, 41000 + index, 80, 46, b"X-Capture: one\r\n")
    trace.tcp(0, 2, 41000, 80, 50, b"\r\n")  # Complete this header before the qualifying wave.
    for index in range(1, 102):
        trace.tcp(0, 2, 41000 + index, 80, 52, b"X-Status: two\r\n")


def test_five_protocol_observations_backfill_deduplicate_and_keep_review_status(tmp_path):
    trace = Trace()
    write_observations(trace)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, trace.file())
        root = f"/sessions/{sid}"
        assert wait(client, sid)["status"] == "ready"
        for key in KEYS:
            assert client.put(root + f"/alert-rules/builtin/{key}", json={"enabled": True}).status_code == 200
        assert reanalyse(client, root)["added_alerts"] == 5
        alarms = {row["rule"]: row for row in client.get(root + "/alerts").json()["items"]}
        assert set(alarms) >= KEYS
        assert all(alarms[key]["match_count"] == 1 for key in KEYS)
        expected_ts = {"AUTH-015": 6, "LAT-004": 13, "LAT-006": 27, "IOT-009": 32, "DOS-005": 52}
        assert all(alarms[key]["ts"] == trace.base + offset for key, offset in expected_ts.items())
        first = alarms["AUTH-015"]["id"]
        assert client.patch(root + f"/alerts/{first}", json={"action": "review"}).status_code == 200
        assert reanalyse(client, root)["added_alerts"] == 0
        assert {row["id"] for row in client.get(root + "/alerts?state=in_review").json()["items"]} == {first}
        http = client.get(root + "/http").json()["items"]
        assert any(tx["res_headers"].get("www-authenticate") == "NTLM [redacted]"
                   for tx in http if tx["res_headers"])
        second = upload(client, trace.file())
        assert wait(client, second)["status"] == "ready"
        assert {row["rule"] for row in client.get(f"/sessions/{second}/alerts").json()["items"]} >= KEYS
