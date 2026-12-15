from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from sqlalchemy import select
import pytest

from conftest import TEST_HEADERS, sign_in
from wirequarry import accounts as auth
from wirequarry.main import create_app
from wirequarry.models import accounts, connect, initial_setup, sessions


PEER = ("127.0.0.1", 50000)
NEW_PASSWORD = "river stone winter leaves"


def details(code):
    return dict(token=code, username="Setup-Operator", first_name="Jamie", last_name="Chen",
                email="Operator@example.org", password=NEW_PASSWORD, locale="en")


def test_setup_code_expiry_replacement_and_atomic_provisioning(tmp_path, monkeypatch):
    monkeypatch.delenv("WIREQUARRY_ADMIN_PASSWORD")
    db = connect(tmp_path / "packetlens.sqlite3")
    try:
        with TestClient(create_app(tmp_path), client=PEER, headers=TEST_HEADERS) as client:
            assert client.get("/auth/me").json() == {"account": None, "setup_required": True}
            assert client.get("/sessions").status_code == 401
            old_code = auth.issue_setup_code(db)
            code = auth.issue_setup_code(db)
            with db.connect() as conn:
                assert conn.scalar(select(initial_setup.c.digest)) == auth.digest(code)
            assert client.post("/auth/setup", json=details(old_code)).status_code == 403
            assert client.post("/auth/setup", json=details(code), headers={"Origin": "https://example.org"}).status_code == 403
            with db.begin() as conn:
                conn.execute(initial_setup.update().values(expires_at=0))
                sid = conn.execute(sessions.insert().values(
                    filename="saved.pcap", status="error", imported_at=auth.current_time(), file_size=0,
                )).inserted_primary_key[0]
            assert client.post("/auth/setup", json=details(code)).status_code == 403
            code = auth.issue_setup_code(db)
            assert client.post("/auth/setup", json={**details(code), "email": "invalid"}).status_code == 422
            with ThreadPoolExecutor(max_workers=2) as threads:
                # Use the active lifespan. Each competing request uses a distinct browser session.
                def submit_active(_):
                    request_client = TestClient(client.app, client=PEER, headers=TEST_HEADERS)
                    try:
                        return request_client.post("/auth/setup", json=details(code)).status_code
                    finally:
                        request_client.close()
                assert sorted(threads.map(submit_active, range(2))) == [201, 409]
            assert client.post("/auth/setup", json=details(code)).status_code == 409
            with pytest.raises(ValueError, match=auth.SETUP_CLOSED):
                auth.issue_setup_code(db)
            account = sign_in(client, "setup-operator", NEW_PASSWORD).json()["account"]
            with db.connect() as conn:
                record = conn.execute(select(accounts).where(accounts.c.id == account["id"])).mappings().one()
                assert record["role"] == "admin" and record["locale"] == "en"
                assert record["email"] == "operator@example.org" and not record["email_verified"]
                assert conn.scalar(select(sessions.c.owner_id).where(sessions.c.id == sid)) == account["id"]
                assert conn.scalar(select(initial_setup.c.key)) is None
        with TestClient(create_app(tmp_path), client=PEER, headers=TEST_HEADERS) as same_workspace:
            assert same_workspace.get("/auth/me").json() == {"account": None}
            assert sign_in(same_workspace, "setup-operator", NEW_PASSWORD).status_code == 200
    finally:
        db.dispose()


def test_setup_rejects_repeated_failed_attempts(tmp_path, monkeypatch):
    monkeypatch.delenv("WIREQUARRY_ADMIN_PASSWORD")
    with TestClient(create_app(tmp_path), client=PEER, headers=TEST_HEADERS) as client:
        for _ in range(12):
            assert client.post("/auth/setup", json=details("x" * 43)).status_code == 403
        limited = client.post("/auth/setup", json=details("y" * 43))
        assert limited.status_code == 429 and limited.headers["retry-after"]
