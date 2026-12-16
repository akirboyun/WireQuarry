from secrets import token_hex
import io
from datetime import datetime, timezone

import dpkt
import pytest
from fastapi.testclient import TestClient

from wirequarry.demo import DEVICES, packet
from wirequarry import capture_rules, domain_categories, hostlists
from wirequarry.models import connect, initialize


TEST_PASSWORD = token_hex(20) + "Aa1!"
TEST_HEADERS = {"X-WireQuarry-Request": "1"}


@pytest.fixture(autouse=True)
def configured_test_admin(monkeypatch):
    monkeypatch.setenv("WIREQUARRY_ADMIN_PASSWORD", TEST_PASSWORD)


def sign_in(client, username="admin", password=TEST_PASSWORD):
    response = client.post("/auth/login", headers=TEST_HEADERS, json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response


class LocalTestClient(TestClient):
    def __init__(self, app, **kwargs):
        kwargs.setdefault("client", ("127.0.0.1", 50000))
        super().__init__(app, **kwargs)
        self.headers.update(TEST_HEADERS)

    def __enter__(self):
        client = super().__enter__()
        sign_in(client)
        return client


@pytest.fixture(scope="session")
def stock_profile(tmp_path_factory):
    engine = connect(tmp_path_factory.mktemp("capture-rule-profile") / "packetlens.sqlite3")
    try:
        initialize(engine)
        with engine.begin() as conn:
            capture_rules.seed_builtin_rules(conn)
            return capture_rules.profile(capture_rules.load(conn))
    finally:
        engine.dispose()


@pytest.fixture
def local_domain_categories(monkeypatch):
    def refresh(directory):
        checked_at = datetime.now(timezone.utc).isoformat()
        entries = [["ads.example.test", True, "shopping", "Fixture Catalog", domain_categories.ADGUARD]]
        hostlists.write_cache(directory / domain_categories.CACHE_NAME, {"entries": entries, "checked_at": checked_at})
        return domain_categories.Snapshot(checked_at, entries)

    monkeypatch.setattr(domain_categories, "refresh", refresh)


@pytest.fixture
def sample_frames():
    client, server, hidden_device = DEVICES[1], DEVICES[5], DEVICES[7]
    request = b"GET /status HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic ZGVtbw==\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    return [
        packet(client, server, dpkt.tcp.TCP(sport=48100, dport=80, seq=1, flags=dpkt.tcp.TH_ACK, data=request)),
        packet(server, client, dpkt.tcp.TCP(sport=80, dport=48100, seq=2, flags=dpkt.tcp.TH_ACK, data=response)),
        packet(hidden_device, server, dpkt.udp.UDP(sport=52001, dport=51820, data=b"\x04\0\0\0" + bytes(28))),
        packet(client, server, dpkt.udp.UDP(sport=52002, dport=443, data=b"\xc0\0\0\0\x01\0" + bytes(48))),
    ]


@pytest.fixture(params=["pcap", "pcapng"])
def capture(request, sample_frames):
    buffer = io.BytesIO()
    writer = dpkt.pcap.Writer(buffer) if request.param == "pcap" else dpkt.pcapng.Writer(buffer)
    for index, frame in enumerate(sample_frames):
        writer.writepkt(frame, ts=1_796_362_200 + .5 * index)
    return f"test.{request.param}", buffer.getvalue()
