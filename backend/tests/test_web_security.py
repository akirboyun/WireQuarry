import importlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from conftest import LocalTestClient, TEST_HEADERS, sign_in
from wirequarry import accounts
from wirequarry.main import create_app


def test_local_mode_uses_socket_peer_for_application_and_websocket(tmp_path):
    with TestClient(create_app(tmp_path), base_url="http://127.0.0.1", client=("192.168.1.55", 50000)) as client:
        assert client.get("/workspace").status_code == 403
        assert client.get("/workspace", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 403
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/sessions/1/progress/ws"):
                pass


def test_navigation_headers_csrf_and_validation_redaction(tmp_path):
    with LocalTestClient(create_app(tmp_path), base_url="http://127.0.0.1") as client:
        reply = client.get("/workspace")
        assert reply.status_code == 200 and reply.headers["X-Frame-Options"] == "DENY"
        assert reply.headers["Referrer-Policy"] == "no-referrer"
        if (Path(__file__).resolve().parents[2] / "frontend/dist").exists():
            assert "frame-ancestors 'none'" in client.get("/").headers["Content-Security-Policy"]
        for headers in ({"Origin": "https://127.0.0.1"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
            assert client.post("/sessions/demo", headers=headers).status_code == 403
        invalid = 'potentially sensitive validation payload'
        reply = client.post("/device-types", json={"name": {"unexpected": invalid}})
        assert reply.status_code == 422 and invalid not in reply.text


def test_chunked_multipart_body_is_bounded_before_import(tmp_path, monkeypatch):
    main = importlib.import_module("wirequarry.main")
    monkeypatch.setattr(main, "MAX_UPLOAD_BODY", 256)
    with LocalTestClient(create_app(tmp_path), base_url="http://127.0.0.1") as client:
        first = b'--fixture\r\nContent-Disposition: form-data; name="file"; filename="x.pcap"\r\n\r\n'
        reply = client.post("/sessions/import", content=iter((first, b"\x00" * 200, b"\r\n--fixture--\r\n")),
                            headers={"Content-Type": "multipart/form-data; boundary=fixture"})
        assert reply.status_code == 413
        assert not list(tmp_path.glob("*.upload"))
        assert not list(tmp_path.glob("incoming-*.tmp"))
        assert client.get("/captures").json() == []


def test_private_directory_and_app_session_expiration(tmp_path, monkeypatch):
    clock = [1_000_000_000]
    monkeypatch.setattr(accounts, "time", lambda: clock[0])
    tmp_path.chmod(0o755)
    app = create_app(tmp_path, lan_host="192.168.1.12")
    with TestClient(app, base_url="https://192.168.1.12", client=("192.168.1.13", 50000)) as client:
        assert tmp_path.stat().st_mode & 0o777 == 0o700
        sign_in(client)
        assert client.get("/workspace").status_code == 200
        clock[0] += accounts.SESSION_SECONDS + 1
        assert client.get("/workspace").status_code == 401
        credentials = {"username": "admin", "password": "wrong"}
        for _ in range(accounts.LOGIN_LIMIT):
            assert client.post("/auth/login", json=credentials, headers=TEST_HEADERS).status_code == 401
        reply = client.post("/auth/login", json=credentials, headers=TEST_HEADERS)
        assert reply.status_code == 429 and int(reply.headers["Retry-After"]) > 0


def test_domain_archive_expanded_size_is_bounded(monkeypatch):
    import gzip

    from wirequarry import domain_categories

    monkeypatch.setattr(domain_categories, "MAX_UT1_ARCHIVE", 32)
    with pytest.raises(ValueError, match="expanded size limit"):
        list(domain_categories.ut1_entries("shopping", "shopping", gzip.compress(b" " * 33)))
