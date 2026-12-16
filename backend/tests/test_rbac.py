from secrets import token_hex
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unicodedata import normalize

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from conftest import LocalTestClient, TEST_HEADERS, TEST_PASSWORD, sign_in
from wirequarry import accounts as auth
from wirequarry.main import create_app
from wirequarry.models import accounts, account_audit, account_password_links, account_sessions, connect, initialize, sessions
from test_import_service import wait

PASSWORD = token_hex(20) + "Aa1!"
PEER = ("127.0.0.1", 50000)


def add_user(admin, app, username):
    result = admin.post("/auth/users", json={"username": username})
    assert result.status_code == 201, result.text
    client = TestClient(app, client=PEER, headers=TEST_HEADERS)
    assert client.get("/workspace").status_code == 401
    assert client.post("/auth/password-link", json={
        "token": result.json()["password_link"]["token"], "new_password": PASSWORD,
    }).status_code == 204
    assert not sign_in(client, username, PASSWORD).json()["account"]["must_change_password"]
    return result.json()["id"], client


def send_capture(client, fixture, name, **form):
    suffix = fixture[0].split(".")[-1]
    response = client.post("/sessions/import", files={"file": (f"{name}.{suffix}", fixture[1])}, data=form)
    assert response.status_code == 202, response.text
    sid = response.json()["session_id"]
    assert wait(client, sid)["status"] == "ready"
    return sid


def test_capture_ownership_across_analysis_routes_and_global_permissions(tmp_path, capture):
    app = create_app(tmp_path)
    with LocalTestClient(app) as admin:
        _, alice = add_user(admin, app, "alice")
        _, bob = add_user(admin, app, "bob")
        with closing(alice), closing(bob), closing(TestClient(app, client=PEER, headers=TEST_HEADERS)) as anonymous:
            for route in ("/workspace", "/captures", "/device-types", "/openapi.json", "/v1/cases", "/auth/users"):
                assert anonymous.get(route).status_code == 401
            assert anonymous.post("/sessions/demo").status_code == 401
            assert anonymous.post("/sessions/import", files={"file": (capture[0], capture[1])}).status_code == 401
            assert bob.get("/auth/users").status_code == 403
            assert bob.post("/auth/users", json={"username": "other"}).status_code == 403
            assert admin.post("/auth/users", json={"username": "other", "role": "admin"}).status_code == 422
            assert admin.post("/auth/users", json={"username": "  ALICE "}).status_code == 409
            assert not admin.get("/auth/users").text.count("password_hash")
            admin_id = admin.get("/auth/me").json()["account"]["id"]
            assert admin.delete(f"/auth/users/{admin_id}").status_code == 409

            left = send_capture(alice, capture, "alice-only")
            assert bob.get("/workspace").json() == {"sample_available": True, "sessions": [], "has_own_capture": False, "tour_seen": False}
            assert bob.get("/captures").json() == []
            right = send_capture(bob, capture, "bob-only")
            with admin.websocket_connect(f"/sessions/{left}/progress/ws") as ws:
                assert ws.receive_json()["status"] == "ready"
            with pytest.raises(WebSocketDisconnect):
                with bob.websocket_connect(f"/sessions/{left}/progress/ws"):
                    pass

            for client, expected in ((alice, {left}), (bob, {right}), (admin, {left, right})):
                assert {row["id"] for row in client.get("/sessions").json()} == expected
                assert {row["id"] for row in client.get("/captures").json()} == expected
            assert {row["owner"] for row in admin.get("/captures").json()} == {"alice", "bob"}
            assert "owner" not in alice.get("/captures").json()[0]
            assert alice.get("/workspace").json()["has_own_capture"]

            left_url, right_url = f"/sessions/{left}", f"/sessions/{right}"
            assert bob.get(left_url + "/web-classification").status_code == 404
            packet = alice.get(left_url + "/packets").json()["items"][0]
            packet_id, flow_id = packet["id"], packet["stream_id"]
            device = next(row for row in alice.get(left_url + "/devices").json() if row["id"] == packet["src_device_id"])
            device_id = device["id"]
            http_id = alice.get(left_url + "/http").json()["items"][0]["id"]
            for part in ("summary", "status", "progress", "packets", f"packets/{packet_id}", f"packets/{packet_id}/hex",
                         f"flows/{flow_id}", f"flows/{flow_id}/tcp/stream", f"flows/{flow_id}/tcp/graphs",
                         f"flows/{flow_id}/decode?protocol=HTTP", f"flows/{flow_id}/files", "http", f"http/{http_id}", "http/server-options", "http/method-options",
                         "domain-packets?domain=example.test", "domain-devices?domain=example.test", "alerts", "graph",
                         f"devices/{device_id}", "sensitive-data", "sensitive-data/scan", "protocol-rules"):
                assert bob.get(f"{left_url}/{part}").status_code == 404, part
            assert bob.get(f"/sessions/{left}.0/summary").status_code in (404, 422)
            assert bob.get(f"/captures/{left}/hidden-packets").status_code == 404
            assert bob.patch(f"/captures/{left}/visibility", json={"hidden": True}).status_code == 404
            assert bob.patch(f"{left_url}/packets/{packet_id}/visibility", json={"hidden": True}).status_code == 404
            assert bob.get(f"{right_url}/packets/{packet_id}/hex").status_code == 404
            assert bob.post(left_url + f"/flows/{flow_id}/files/1", json={"sha256": "0" * 64}).status_code == 404
            assert bob.post(left_url + "/export", json={"format": "pcapng"}).status_code == 404
            for view in ("devices", "flows", "packets", "timeline", "findings"):
                assert bob.get(left_url + "/iot?view=" + view).status_code == 404
            assert bob.post(left_url + "/alerts/reanalysis").status_code == 404
            assert bob.post("/sessions/import", files={"file": (capture[0], capture[1])},
                            data={"rules_session_id": left}).status_code == 404
            assert alice.post(left_url + "/export", json={"format": "pcapng"}).content.startswith(b"\x0a\x0d\x0d\x0a")
            assert alice.get(f"/v1/captures/{left}/protected-export").status_code == 200
            assert bob.get(f"/v1/captures/{left}/protected-export").status_code == 404
            assert bob.get(f"/v1/captures/{left}/flows/{flow_id}/diagnostics").status_code == 404
            assert bob.get(f"/v1/captures/{right}/compare/{left}").status_code == 404
            assert bob.get(f"/v1/evidence/{left}/packet/{packet_id}").status_code == 404
            assert bob.get(f"/v1/evidence/{right}/packet/{packet_id}").status_code == 404
            assert bob.post("/v1/cases", json={"name": "Mixed", "captures": [{"session_id": left}, {"session_id": right}]}).status_code == 404
            created = admin.post("/v1/cases", json={"name": "Mixed", "captures": [{"session_id": left}, {"session_id": right}]})
            case = f"/v1/cases/{created.json()['id']}"
            token = admin.post(case + "/access", json={"name": "Fixture", "role": "viewer"}).json()["token"]
            header = {"Authorization": f"Bearer {token}"}
            assert anonymous.get(case, headers=header).status_code == 401
            assert bob.get(case, headers=header).status_code == 404
            assert bob.get("/v1/cases").json() == []
            assert admin.get(case, headers=header).json()["role"] == "viewer"
            assert bob.post("/device-types", json={"name": "new type"}).status_code == 403
            assert bob.get(right_url + "/alert-rules").status_code == 403
            assert bob.get(right_url + "/capture-rules").status_code == 403
            assert bob.get("/libraries/hostlists").status_code == 403

            assert alice.patch(f"{left_url}/devices/{device_id}", json={"custom_name": "Alice private label", "custom_type": "phone"}).status_code == 200
            assert "Alice private label" in alice.get(left_url + "/packets").text
            assert "Alice private label" not in bob.get(right_url + "/devices").text
            assert "Alice private label" not in bob.get(right_url + "/packets").text
            assert "Alice private label" in admin.get(left_url + "/devices").text
            assert alice.put("/auth/filters", json=[{"name": "private", "query": "private value", "hidden": False}]).status_code == 200
            assert bob.get("/auth/filters").json() == []
            assert admin.get("/auth/filters").json() == []

            assert bob.get(f"{right_url}/summary").status_code == 200
            assert admin.get(f"{left_url}/packets/{packet_id}/hex").status_code == 200


def test_login_rotation_removal_and_legacy_capture_migration(tmp_path, monkeypatch):
    monkeypatch.delenv("WIREQUARRY_ADMIN_PASSWORD")
    db = connect(tmp_path / "packetlens.sqlite3")
    initialize(db)
    with db.begin() as conn:
        legacy_id = conn.execute(sessions.insert().values(
            filename="legacy.pcap", status="ready", total_packets=0, file_size=24,
        )).inserted_primary_key[0]
        password = "legacy temporary access phrase"
        auth.provision_admin(conn, auth.password_hash(password), must_change_password=True,
                             temporary_expires_at=int(auth.time()) + 3600)
    path = tmp_path / auth.FIRST_PASSWORD
    path.touch(mode=0o600)
    path.write_text(password)
    app = create_app(tmp_path)
    with TestClient(app, client=PEER, headers=TEST_HEADERS) as admin:
        assert path.stat().st_mode & 0o777 == 0o600
        password = path.read_text().strip()
        assert auth.valid_new_password(password)
        assert sign_in(admin, "admin", password).json()["account"]["must_change_password"]
        cookie = admin.cookies.get(auth.COOKIE)
        assert admin.get("/captures").status_code == 403
        assert admin.post("/auth/password", headers={"Origin": "https://example.test"},
                          json={"current_password": password, "new_password": TEST_PASSWORD}).status_code == 403
        assert admin.post("/auth/password", json={"current_password": password, "new_password": TEST_PASSWORD}).status_code == 200
        assert cookie != admin.cookies.get(auth.COOKIE) and not path.exists()
        assert admin.get("/captures").json()[0]["owner"] == "admin"
        assert admin.get("/workspace").json()["has_own_capture"]
        assert admin.get(f"/sessions/{legacy_id}/summary").status_code == 200

        removed_id, user = add_user(admin, app, "removed")
        with closing(user), closing(TestClient(app, client=PEER)) as other:
            with db.begin() as conn:
                sid = conn.execute(sessions.insert().values(
                    filename="keep.pcap", status="importing", file_size=24, owner_id=removed_id,
                )).inserted_primary_key[0]
            login_cookie = user.cookies.get(auth.COOKIE)
            other.cookies.set(auth.COOKIE, login_cookie)
            assert other.post("/auth/logout").status_code == 403
            assert other.get("/workspace").status_code == 200
            assert user.get(f"/sessions/{legacy_id}/summary").status_code == 404
            with user.websocket_connect(f"/sessions/{sid}/progress/ws") as websocket:
                assert websocket.receive_json()["status"] == "importing"
                assert admin.delete(f"/auth/users/{removed_id}").status_code == 204
                with pytest.raises(WebSocketDisconnect) as closed:
                    websocket.receive_json()
                assert closed.value.code == 1008
            assert user.get(f"/sessions/{sid}/summary").status_code == 401
            assert admin.get(f"/sessions/{sid}/status").status_code == 200
            assert user.post("/auth/login", json={"username": "removed", "password": PASSWORD}).status_code == 401
            new_id, recreated = add_user(admin, app, "removed")
            with closing(recreated):
                assert new_id != removed_id
                assert recreated.get("/captures").json() == []
                assert recreated.get(f"/sessions/{sid}/status").status_code == 404
                new_cookie = recreated.cookies.get(auth.COOKIE)
                assert recreated.post("/auth/logout").status_code == 204
                assert recreated.get("/workspace").status_code == 401
                assert other.get("/workspace", headers={"Cookie": f"{auth.COOKIE}={new_cookie}"}).status_code == 401
        with db.connect() as conn:
            assert conn.scalar(select(accounts.c.password_hash).where(accounts.c.id == removed_id)) == ""
            assert conn.scalar(select(accounts.c.password_hash).where(accounts.c.role == "admin")).startswith("$argon2id$")
            assert cookie not in conn.scalars(select(account_sessions.c.digest)).all()
            assert "remove_user" in conn.scalars(select(account_audit.c.action)).all()
    db.dispose()


def test_sample_history_and_demo_are_account_local(tmp_path):
    app = create_app(tmp_path)
    with LocalTestClient(app) as admin:
        _, first = add_user(admin, app, "first")
        _, second = add_user(admin, app, "second")
        with closing(first), closing(second):
            one = first.post("/sessions/demo")
            two = second.post("/sessions/demo")
            assert one.status_code == two.status_code == 202
            a, b = one.json()["session_id"], two.json()["session_id"]
            assert a != b and first.post("/sessions/demo").json()["session_id"] == a
            assert {row["id"] for row in first.get("/sessions").json()} == {a}
            assert {row["id"] for row in second.get("/sessions").json()} == {b}
            assert first.get(f"/sessions/{b}/status").status_code == 404
            assert second.get(f"/sessions/{a}/status").status_code == 404


def test_new_password_policy_keeps_existing_logins_working(tmp_path):
    previous_password = "oldpass!"
    database = connect(tmp_path / "packetlens.sqlite3")
    initialize(database)
    with database.begin() as conn:
        auth.provision_admin(conn, auth.password_hash(previous_password))
    database.dispose()

    with TestClient(create_app(tmp_path), client=PEER, headers=TEST_HEADERS) as admin:
        sign_in(admin, password=previous_password)
        invitation = admin.post("/auth/users", json={"username": "analyst"}).json()["password_link"]["token"]
        assert admin.post("/auth/users", json={"username": "blocked", "password": PASSWORD}).status_code == 422
        with closing(TestClient(admin.app, client=PEER, headers=TEST_HEADERS)) as user:
            for invalid in ("FourteenChars!", "abcdefgh ", "x" * 129):
                assert user.post("/auth/password-link", json={"token": invitation, "new_password": invalid}).status_code == 422
                assert admin.post("/auth/password", json={
                    "current_password": previous_password, "new_password": invalid,
                }).status_code == 422
            rejected = user.post("/auth/password-link", json={"token": invitation, "new_password": "123456789012345"})
            assert rejected.json() == {"detail": auth.BLOCKED_PASSWORD_MESSAGE}
            permanent = "geleceğin yeşil çiçekleri"
            assert user.post("/auth/password-link", json={"token": invitation, "new_password": permanent}).status_code == 204
            sign_in(user, "analyst", normalize("NFD", permanent))
        assert admin.post("/auth/password", json={
            "current_password": previous_password, "new_password": "blue clouds travel farther",
        }).status_code == 200


def test_admin_provisioning_and_cli_reset_require_the_new_policy(tmp_path, monkeypatch):
    database = connect(tmp_path / "packetlens.sqlite3")
    initialize(database)
    monkeypatch.setenv("WIREQUARRY_ADMIN_PASSWORD", "NoSymbol9")
    with pytest.raises(ValueError, match=auth.PASSWORD_POLICY_MESSAGE):
        auth.bootstrap(database, tmp_path)
    monkeypatch.setenv("WIREQUARRY_ADMIN_PASSWORD", "soft breeze across water")
    auth.bootstrap(database, tmp_path)
    database.dispose()

    monkeypatch.setenv("WIREQUARRY_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("sys.argv", ["accounts", "--reset-admin"])
    monkeypatch.setattr(auth, "getpass", lambda prompt: "NoSymbol9")
    with pytest.raises(SystemExit) as rejected:
        auth.main()
    assert rejected.value.code == 2
    monkeypatch.setattr(auth, "getpass", lambda prompt: "fresh ridge morning sun")
    auth.main()
    with TestClient(create_app(tmp_path), client=PEER, headers=TEST_HEADERS) as admin:
        sign_in(admin, password="fresh ridge morning sun")


def test_invitation_reset_statistics_and_retained_capture_ownership(tmp_path):
    app = create_app(tmp_path)
    with LocalTestClient(app) as admin, closing(TestClient(app, client=PEER, headers=TEST_HEADERS)) as user:
        created = admin.post("/auth/users", json={"username": "invited"}).json()
        user_id = created["id"]
        target = f"/auth/users/{user_id}"
        invitation = created["password_link"]["token"]
        assert invitation not in admin.get("/auth/users").text
        assert user.get(target + "/audit").status_code == 401
        assert user.post("/auth/password-link", headers={"Origin": "https://example.test"},
                         json={"token": invitation, "new_password": PASSWORD}).status_code == 403
        assert user.post("/auth/password-link", json={"token": invitation, "new_password": "123456789012345"}).status_code == 422
        assert user.post("/auth/password-link", json={"token": invitation, "new_password": PASSWORD}).status_code == 204
        assert user.get("/workspace").status_code == 401
        assert user.post("/auth/password-link", json={"token": invitation, "new_password": PASSWORD}).status_code == 400
        assert not sign_in(user, "invited", PASSWORD).json()["account"]["must_change_password"]
        assert user.get(target + "/captures").status_code == 403

        database = connect(tmp_path / "packetlens.sqlite3")
        with database.begin() as conn:
            for filename, status, packets, demo in (("ready.pcap", "ready", 77, 0), ("error.pcap", "error", 11, 0),
                                                  ("sample.pcap", "ready", 99, 1)):
                conn.execute(sessions.insert().values(filename=filename, status=status, file_size=24, total_packets=packets,
                                                      is_demo=demo, owner_id=user_id))
        row = next(row for row in admin.get("/auth/users").json() if row["id"] == user_id)
        assert row["last_login_at"] and row["active_sessions"] == 1
        assert (row["capture_count"], row["packet_count"]) == (1, 77)
        assert {row["filename"] for row in admin.get(target + "/captures").json()["items"]} == {"ready.pcap", "error.pcap"}
        assert user.post(target + "/password-link", json={"current_password": PASSWORD}).status_code == 403
        assert admin.post(target + "/password-link", json={"current_password": "wrong"}).status_code == 403

        def reset_link():
            response = admin.post(target + "/password-link", json={"current_password": TEST_PASSWORD})
            assert response.status_code == 200, response.text
            return response.json()["token"]

        replaced, link = reset_link(), reset_link()
        with database.connect() as conn:
            assert conn.scalar(select(account_password_links.c.digest)) == auth.digest(link)
        new = "trees along the shore"
        assert user.post("/auth/password-link", json={"token": replaced, "new_password": new}).status_code == 400
        assert user.get("/workspace").status_code == 200
        assert user.post("/auth/password-link", json={"token": link, "new_password": new}).status_code == 204
        assert user.get("/workspace").status_code == 401

        with closing(TestClient(app, client=PEER, headers=TEST_HEADERS)) as other:
            assert other.post("/auth/login", json={"username": "invited", "password": PASSWORD}).status_code == 401
            sign_in(other, "invited", new)
            assert admin.post(target + "/revoke-sessions").json()["revoked"] == 1
            assert other.get("/workspace").status_code == 401

        expired = reset_link()
        with database.begin() as conn:
            conn.execute(account_password_links.update().values(expires_at=1))
        assert user.post("/auth/password-link", json={"token": expired, "new_password": PASSWORD}).status_code == 400
        last = reset_link()
        assert admin.delete(target).status_code == 204
        assert user.post("/auth/password-link", json={"token": last, "new_password": PASSWORD}).status_code == 400
        assert user_id not in {r["id"] for r in admin.get("/auth/users").json()}
        archived = next(row for row in admin.get("/auth/users?include_removed=true").json() if row["id"] == user_id)
        assert archived["removed_at"] and archived["packet_count"] == 77
        assert {"login", "create_user", "complete_password_link", "issue_password_link", "remove_user", "revoke_sessions"} <= {
            event["action"] for event in admin.get(target + "/audit").json()["items"]
        }
        database.dispose()


def test_password_link_can_only_be_consumed_once_concurrently(tmp_path):
    app = create_app(tmp_path)
    with LocalTestClient(app) as admin:
        link = admin.post("/auth/users", json={"username": "new-owner"}).json()["password_link"]["token"]

        def redeem(password):
            with closing(TestClient(app, client=PEER, headers=TEST_HEADERS)) as client:
                return client.post("/auth/password-link", json={"token": link, "new_password": password}).status_code

        with ThreadPoolExecutor(max_workers=2) as runner:
            result = list(runner.map(redeem, ("quiet shades above town", "a path through wild clover")))
        assert sorted(result) == [204, 400]


def test_dynamic_password_policy(tmp_path):
    path = "/auth/users/password-policy"
    policy = dict(minimum=10, maximum=64, uppercase=True, lowercase=True, digit=True, special=True)
    body = {"policy": policy, "current_password": TEST_PASSWORD}
    with LocalTestClient(create_app(tmp_path)) as admin:
        with closing(TestClient(admin.app, client=PEER, headers=TEST_HEADERS)) as user:
            assert user.get("/auth/password-policy").json()["minimum"] == 15
            assert user.put(path, json=body).status_code == 401
            assert admin.put(path, json={**body, "current_password": "invalid"}).status_code == 403
            for bad in ({"minimum": 7}, {"maximum": 129}, {"minimum": 65}, {"digit": "false"}, {"other": True}):
                assert admin.put(path, json={**body, "policy": {**policy, **bad}}).status_code == 422
            invite = admin.post("/auth/users", json={"username": "analyst"}).json()["password_link"]["token"]
            assert admin.put(path, json=body).json() == policy
            for invalid in ("Alpha123!", "Alpha12345", "ALPHA1234!", "alpha1234!", "AlphaBeta!", "Alpha1234 ", "A1!"+"a"*62):
                assert user.post("/auth/password-link", json={"token": invite, "new_password": invalid}).status_code == 422
            good = "Örnek1234!"
            assert user.post("/auth/password-link", json={"token": invite, "new_password": good}).status_code == 204
            sign_in(user, "analyst", good)
            assert user.put(path, json=body).status_code == 403
            assert user.post("/auth/password", json={"current_password": good, "new_password": "a"*32}).status_code == 422
            assert admin.put("/auth/users/registration", json={"enabled": True, "captcha_mode": "off",
                "require_email_verification": False, "current_password": TEST_PASSWORD}).status_code == 204
            profile = {"username": "guest1", "email": "guest@example.test"}
            assert user.post("/auth/register", json={**profile, "password": "NoDigitsHere!"}).status_code == 422
            assert user.post("/auth/register", json={**profile, "password": good}).status_code == 201
    with LocalTestClient(create_app(tmp_path)) as admin:
        assert admin.get("/auth/password-policy").json() == policy
