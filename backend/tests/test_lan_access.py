import ssl

import pytest
from cryptography import x509
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from conftest import TEST_HEADERS, sign_in
from wirequarry.accounts import SECURE_COOKIE
from wirequarry.lan_server import network_address, network_certificate
from wirequarry.main import create_app
from wirequarry.models import connect, sessions

ADDRESS = "192.168.45.22"
ORIGIN = f"https://{ADDRESS}:8765"


def test_lan_auth_covers_api_and_websocket(tmp_path):
    with TestClient(create_app(tmp_path, lan_host=ADDRESS), base_url=ORIGIN, client=("192.168.45.36", 50000)) as client:
        for endpoint in ("/workspace", "/openapi.json", "/v1/cases"):
            response = client.get(endpoint)
            assert response.status_code == 401
        assert client.get("/workspace", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 401
        assert client.get("/workspace", auth=("wirequarry", "cached")).status_code == 401
        assert client.get("/workspace", headers={"Authorization": "Bearer case-key"}).status_code == 403
        assert client.get(f"http://{ADDRESS}:8765/workspace").status_code == 403
        assert client.get("/workspace", headers={"Host": "random.example"}).status_code == 400

        ws_url = f"wss://{ADDRESS}:8765/sessions/1/progress/ws"
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(ws_url, headers={"Origin": ORIGIN}):
                pass

        client.auth = ("wirequarry", "cached")
        assert client.get("/auth/me").json() == {"account": None}
        response = sign_in(client)
        assert response.status_code == 200
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.cookies.get(SECURE_COOKIE)
        assert all(flag in response.headers["Set-Cookie"].lower() for flag in ("secure", "httponly", "samesite=strict"))
        assert client.get("/workspace").status_code == 200
        assert client.get("/v1/cases").status_code == 200
        assert client.post("/sessions/demo", headers={**TEST_HEADERS, "Origin": "https://outside.example"}).status_code == 403
        assert client.post("/v1/webhooks/mac-lookup", headers=TEST_HEADERS).status_code == 404

        database = connect(tmp_path / "packetlens.sqlite3")
        with database.begin() as conn:
            conn.execute(sessions.insert().values(id=1, filename="fixture.pcap", status="ready", file_size=1))
        database.dispose()
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(ws_url, headers={"Origin": "https://outside.example"}):
                pass
        with client.websocket_connect(ws_url, headers={"Origin": ORIGIN}) as websocket:
            assert websocket.receive_json()["status"] == "ready"


def test_lan_loopback_requires_an_account_and_retired_mac_lookup_returns_404(tmp_path):
    with TestClient(create_app(tmp_path, lan_host=ADDRESS), base_url="https://127.0.0.1:8765",
                    client=("127.0.0.1", 50000)) as client:
        assert client.get("/workspace").status_code == 401
        path = "/v1/webhooks/mac-lookup"
        response = client.post(path, json={"mac": "00:1b:63:84:45:e6"})
        assert response.status_code == 404
        assert response.headers["Cache-Control"] == "no-store"
        assert client.get(path).status_code == 404
        assert client.post(path + "/", headers={"Authorization": "Bearer retired-key"}).status_code == 404
        sign_in(client)
        assert path not in client.get("/openapi.json").json()["paths"]
        assert "mac-lookup" not in client.get("/api-reference").text


def test_lan_certificate_matches_addresses_and_is_reused(tmp_path, monkeypatch):
    monkeypatch.delenv("WIREQUARRY_LAN_CERT", raising=False)
    monkeypatch.delenv("WIREQUARRY_LAN_KEY", raising=False)
    address = network_address(ADDRESS)
    cert, key, fingerprint = network_certificate(tmp_path, address)
    certificate = x509.load_pem_x509_certificate(cert.read_bytes())
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert address in names.get_values_for_type(x509.IPAddress)
    assert network_certificate(tmp_path, address) == (cert, key, fingerprint)
    assert key.stat().st_mode & 0o077 == 0
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    for bad in ("0.0.0.0", "127.0.0.1", "203.0.113.100"):
        with pytest.raises(ValueError):
            network_address(bad)
