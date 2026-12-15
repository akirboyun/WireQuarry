from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest
from altcha import Challenge, Payload, create_challenge, solve_challenge
from fastapi import HTTPException

from conftest import LocalTestClient, TEST_PASSWORD
from wirequarry import registration
from wirequarry.account_mail import MailSettings
from wirequarry.main import create_app


def test_registration_verification_and_concurrent_requests(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(MailSettings, "read", lambda: MailSettings(
        "smtp.fixture.test", 465, "tls", "mail@fixture.test", "", "", "https://wirequarry.fixture.test",
    ))
    monkeypatch.setattr(registration, "send_verification", lambda mail, email, locale, token: sent.append(token))
    with LocalTestClient(create_app(tmp_path)) as client:
        profile = {"first_name": "Deniz", "last_name": "Öztürk", "country": "Türkiye", "position": "Analist"}
        form = {"username": "beta-user", "email": "new-user@example.test", **profile}
        config = "/auth/users/registration"
        settings = {"enabled": True, "captcha_mode": "off", "current_password": TEST_PASSWORD}
        assert client.get("/auth/registration").json()["enabled"] is False
        assert client.post("/auth/register", json=form).status_code == 403
        assert client.put(config, json=settings).status_code == 204

        def simultaneous(path, payload):
            barrier = Barrier(2)

            def post():
                barrier.wait(timeout=5)
                return client.post(path, json=payload).status_code

            with ThreadPoolExecutor(2) as pool:
                return sorted(pool.map(lambda _: post(), range(2)))

        assert simultaneous("/auth/register", form) == [202, 202]
        assert len(sent) == 1
        credentials = {"username": form["username"], "password": "a unique fixture passphrase 269"}
        assert client.post("/auth/login", json=credentials).status_code == 401
        confirmation = {"token": sent[0], "new_password": credentials["password"]}
        policy = {"policy": {"special": True}, "current_password": TEST_PASSWORD}
        assert client.put("/auth/users/password-policy", json=policy).is_success
        assert client.post("/auth/register/confirm", json=confirmation).status_code == 422
        credentials["password"] += "!"
        confirmation["new_password"] = credentials["password"]
        assert simultaneous("/auth/register/confirm", confirmation) == [204, 400]
        saved, = [user for user in client.get("/auth/users").json() if user["username"] == form["username"]]
        assert {name: saved[name] for name in profile} == profile
        assert saved["email_verified"] is True
        assert client.post("/auth/register", json=form).status_code == 429
        pending_form = {"username": "second-user", "email": "second@example.test"}
        assert client.post("/auth/register", json=pending_form).status_code == 202
        assert client.put(config, json=settings | {"enabled": False}).status_code == 204
        assert client.post("/auth/register/confirm", json=confirmation | {"token": sent[-1]}).status_code == 403
        assert client.put(config, json=settings).status_code == 204
        assert client.post("/auth/register/confirm", json=confirmation | {"token": sent[-1]}).status_code == 400
        assert client.put(config, json=settings | {"enabled": False}).status_code == 204
        login = client.post("/auth/login", json=credentials)
        assert login.status_code == 200 and login.json()["account"]["role"] == "user"
        assert client.put(config, json=settings).status_code == 403


def test_login_throttle_and_captcha_scope(tmp_path, monkeypatch):
    observed = []

    def verify(secret, token, peer):
        observed.append((secret, token, peer))
        return {"success": True, "hostname": "testserver", "action": "login"}

    monkeypatch.setattr(registration, "siteverify", verify)
    with LocalTestClient(create_app(tmp_path)) as client:
        body = {"enabled": False, "captcha_mode": "login", "site_key": "fixture-key",
                "captcha_secret": "fixture-secret", "current_password": TEST_PASSWORD}
        assert client.put("/auth/users/registration", json=body).status_code == 204
        assert "captcha_secret" not in client.get("/auth/registration").json()
        credentials = {"username": "admin", "password": TEST_PASSWORD}
        assert client.post("/auth/login", json=credentials).status_code == 422
        assert client.post("/auth/login", json=credentials | {"captcha_token": "once"}).status_code == 200
        assert client.post("/auth/login", json=credentials | {"captcha_token": "once"}).status_code == 422
        assert len(observed) == 1
        for i in range(4):
            failure = client.post("/auth/login", json={
                "username": "admin", "password": "incorrect", "captcha_token": f"challenge-{i}",
            })
            assert failure.status_code == 401
        rejected = client.post("/auth/login", json=credentials | {"captcha_token": "another"},
                               headers={"CF-Connecting-IP": "8.8.8.8"})
        assert rejected.status_code == 429 and int(rejected.headers["Retry-After"]) > 0


def test_registration_without_smtp(tmp_path, monkeypatch):
    monkeypatch.setattr(MailSettings, "read", lambda: None)
    with LocalTestClient(create_app(tmp_path)) as client:
        settings = "/auth/users/registration"
        config = {"enabled": True, "captcha_mode": "off", "current_password": TEST_PASSWORD}
        assert client.get("/auth/registration").json()["require_email_verification"] is True
        assert client.put(settings, json=config).status_code == 409
        assert client.put(settings, json=config | {"require_email_verification": False}).status_code == 204
        assert client.get("/auth/registration").json()["require_email_verification"] is False
        credentials = {"username": "direct-user", "password": "a unique direct passphrase 759"}
        form = {**credentials, "email": "direct@example.test", "first_name": " İpek ", "last_name": "Yılmaz",
                "country": "Türkiye", "position": "Mühendis"}
        assert client.post("/auth/register", json=form | {"password": "short"}).status_code == 422
        assert client.post("/auth/register", json=form | {"position": "not\nprintable"}).status_code == 422
        barrier = Barrier(2)

        def register():
            barrier.wait(timeout=5)
            return client.post("/auth/register", json=form).status_code

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(lambda _: register(), range(2))) == [201, 409]
        users = client.get("/auth/users").json()
        direct, = [row for row in users if row["username"] == credentials["username"]]
        assert direct["email"] == form["email"] and direct["email_verified"] is False and direct["role"] == "user"
        assert (direct["first_name"], direct["last_name"], direct["country"], direct["position"]) == (
            "İpek", "Yılmaz", "Türkiye", "Mühendis",
        )
        monkeypatch.setattr(MailSettings, "read", lambda: MailSettings(
            "smtp.fixture.test", 465, "tls", "mail@fixture.test", "", "", "https://wirequarry.fixture.test",
        ))
        rejected = client.post(f"/auth/users/{direct['id']}/mail", json={"current_password": TEST_PASSWORD})
        assert rejected.status_code == 409 and "Doğrulanmamış" in rejected.json()["detail"]
        sent = []
        monkeypatch.setattr(registration, "send_verification", lambda mail, email, locale, token: sent.append(token))
        assert client.put(settings, json=config | {"require_email_verification": True}).status_code == 204
        assert client.post("/auth/register", json={"username": "email-owner", "email": form["email"]}).status_code == 202
        token, = sent
        assert client.post("/auth/register/confirm", json={
            "token": token, "new_password": "a separate verified passphrase 847",
        }).status_code == 204
        assert client.put(settings, json=config | {"enabled": False}).status_code == 204
        assert client.post("/auth/register", json=form).status_code == 403
        assert client.post("/auth/login", json=credentials).status_code == 200


def test_altcha_proof_scope_and_atomic_reuse(tmp_path, monkeypatch):
    def unexpected_external_call(*args):
        pytest.fail("ALTCHA must verify locally")

    monkeypatch.setattr(registration, "siteverify", unexpected_external_call)
    with LocalTestClient(create_app(tmp_path)) as client:
        assert client.get("/auth/captcha", params={"action": "login"}).status_code == 404
        settings = {"enabled": True, "captcha_mode": "both", "require_email_verification": False,
                    "current_password": TEST_PASSWORD}
        assert client.put("/auth/users/registration", json=settings).status_code == 204
        credentials = {"username": "admin", "password": TEST_PASSWORD}
        for token in ("", "not base64"):
            assert client.post("/auth/login", json=credentials | {"captcha_token": token}).status_code == 422

        def proof(action):
            response = client.get("/auth/captcha", params={"action": action})
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            challenge = Challenge.from_dict(response.json())
            solution = solve_challenge(challenge)
            assert solution is not None
            return Payload(challenge, solution).to_base64()

        register_proof = proof("registration")
        assert client.post("/auth/login", json=credentials | {"captcha_token": register_proof}).status_code == 422
        token = proof("login")
        form = {"username": "local-altcha", "email": "altcha@example.test",
                "password": "test account passphrase 275", "captcha_token": token}
        assert client.post("/auth/register", json=form).status_code == 422
        assert client.post("/auth/register", json=form | {"captcha_token": register_proof}).status_code == 201
        reformatted = b64encode(b" " + b64decode(token)).decode()
        barrier = Barrier(2)

        def login(encoded):
            barrier.wait(timeout=5)
            return client.post("/auth/login", json=credentials | {"captcha_token": encoded}).status_code

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(login, [token, reformatted])) == [200, 422]


def test_altcha_expired_signed_proof():
    key = b"fixture altcha signing key"
    challenge = create_challenge(
        "PBKDF2/SHA-256", 20, counter=1, hmac_secret=key, data={"action": "login"},
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )
    solution = solve_challenge(challenge)
    assert solution is not None
    with pytest.raises(HTTPException) as rejected:
        registration.verify_altcha(key, "login", Payload(challenge, solution).to_base64())
    assert rejected.value.status_code == 422
