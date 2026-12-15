"""Public registration, database-backed throttling, and CAPTCHA verification."""

import json
import logging
from datetime import datetime, timedelta, timezone
from secrets import randbelow, token_urlsafe
from time import time
from typing import Annotated, Literal
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request as OutboundRequest, build_opener

from altcha import Payload, create_challenge, verify_solution
from cryptography.fernet import InvalidToken
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, or_, select

from . import accounts as auth
from .account_mail import MailSettings, read_stored, valid_address
from .account_security import verify_factor
from .database import insert, serial_write
from .password_policy import PasswordPolicy, read_policy
from .models import password_policies, accounts, auth_rate_limits, registration_requests, registration_settings

DEFAULTS = {"enabled": False, "require_email_verification": True, "captcha_mode": "off",
            "captcha_provider": "altcha", "site_key": ""}
CLOSED = "Kayıtlar kapalı."
SETTINGS_CHANGED = "Kayıt ayarları değişti. Sayfayı yenileyin."
INVALID_LINK = "Kayıt bağlantısı geçersiz veya süresi dolmuş."
INVALID_CAPTCHA = "Güvenlik doğrulaması başarısız. Tekrar deneyin."
RATE_MESSAGE = "Çok fazla deneme. Daha sonra tekrar deneyin."
CaptchaMode = Literal["off", "login", "registration", "both"]
CaptchaAction = Literal["login", "registration"]
ALTCHA_TTL = 180
CaptchaToken = Annotated[str, Field(max_length=2048)]
PROFILE_FIELDS = {"first_name", "last_name", "country", "position"}
log = logging.getLogger(__name__)


class Registration(auth.AccountName):
    email: Annotated[str, Field(min_length=3, max_length=254)]
    first_name: Annotated[str, Field(max_length=80)] = ""
    last_name: Annotated[str, Field(max_length=80)] = ""
    country: Annotated[str, Field(max_length=80)] = ""
    position: Annotated[str, Field(max_length=120)] = ""
    password: auth.Password | None = None
    locale: Literal["tr", "en"] = "tr"
    captcha_token: CaptchaToken = ""

    @field_validator("email")
    @classmethod
    def email_address(cls, email):
        value = email.strip().lower()
        if not valid_address(value):
            raise ValueError("Invalid email")
        return value

    @field_validator("first_name", "last_name", "country", "position")
    @classmethod
    def clean_profile_text(cls, value):
        if not all(char.isprintable() for char in value):
            raise ValueError("Invalid profile text")
        return value.strip()


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    policy: PasswordPolicy
    current_password: auth.CurrentPassword
    code: auth.Code | None = None


class Settings(BaseModel):
    enabled: bool
    require_email_verification: bool | None = None
    captcha_mode: CaptchaMode
    captcha_provider: Literal["altcha", "turnstile"] | None = None
    site_key: Annotated[str, Field(max_length=256)] = ""
    captcha_secret: Annotated[str, Field(max_length=256)] = ""
    current_password: auth.CurrentPassword
    code: auth.Code | None = None


def reserve(engine, request, action, identity, *, replay=False):
    peer = request.client.host if request.client else ""
    rule = {
        "login": (900, 20, auth.LOGIN_LIMIT, auth.LOGIN_WINDOW),
        "setup": (120, 12, 12, 60),
        "register": (30, 6, 2, 600),
        "confirm": (120, 15, 5, 600),
        "captcha": (1200, 80, 1, 300),
        "captcha_challenge": (1200, 40, 1200, 60),
    }[action]
    now = int(auth.time())
    buckets = [
        (action + ":global", rule[0]),
        (action + ":peer:" + auth.digest(peer), rule[1]),
        (action + ":identity:" + auth.digest(identity), rule[2]),
    ]
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.exec_driver_sql("SELECT pg_advisory_xact_lock(572338731950782111)")
        else:
            serial_write(conn)
        limits = auth_rate_limits.c
        conn.execute(auth_rate_limits.delete().where(limits.expires_at <= now))
        for key, limit in buckets:
            row = conn.execute(select(limits.count, limits.expires_at).where(limits.key == key)).one_or_none()
            if row and row.count >= limit:
                if replay and key == buckets[-1][0]:
                    raise HTTPException(422, INVALID_CAPTCHA)
                raise HTTPException(429, RATE_MESSAGE, headers={"Retry-After": str(max(1, row.expires_at - now))})
            statement = insert(auth_rate_limits).values(key=key, count=1, expires_at=now + rule[3])
            conn.execute(statement.on_conflict_do_update(index_elements=[limits.key], set_={"count": limits.count + 1}))


def stored_settings(conn):
    row = conn.execute(select(registration_settings).where(registration_settings.c.key == "public")).mappings().one_or_none()
    if row is None:
        return DEFAULTS, ""
    config = {**DEFAULTS, **row["config"]}
    if "captcha_provider" not in row["config"] and config["site_key"]:
        config["captcha_provider"] = "turnstile"
    return config, row["captcha_secret"]


def require_open(conn):
    config = stored_settings(conn)[0]
    if not config["enabled"]:
        raise HTTPException(403, CLOSED)
    return config


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def siteverify(secret, token, peer):
    request = OutboundRequest("https://challenges.cloudflare.com/turnstile/v0/siteverify",
                              data=urlencode({"secret": secret, "response": token, "remoteip": peer}).encode(),
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
    with build_opener(NoRedirect()).open(request, timeout=5) as response:
        return json.loads(response.read(16384))


def captcha_policy(snapshot, action):
    settings, encrypted = snapshot
    if settings["captcha_mode"] in {action, "both"}:
        if settings["captcha_provider"] == "altcha":
            return ("altcha",)
        return ("turnstile", settings["site_key"], encrypted)
    return ()


def verify_altcha(key, action, token):
    try:
        payload = Payload.from_base64(token)
        params = payload.challenge.parameters
        if (params.data == {"action": action} and type(params.expires_at) is int
                and verify_solution(payload, key).verified):
            return params.nonce
    except (AttributeError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        pass
    raise HTTPException(422, INVALID_CAPTCHA)


def verify_captcha(service, request, action, token, snapshot=None):
    if snapshot is None:
        with service.engine.connect() as conn:
            snapshot = stored_settings(conn)
    policy = captcha_policy(snapshot, action)
    if not policy:
        return policy
    if not token:
        raise HTTPException(422, INVALID_CAPTCHA)
    if policy[0] == "altcha":
        nonce = verify_altcha(service.captcha_key, action, token)
        reserve(service.engine, request, "captcha", f"altcha:{nonce}", replay=True)
        return policy
    reserve(service.engine, request, "captcha", token, replay=True)
    try:
        secret = service.factor_cipher.decrypt(policy[2].encode()).decode()
        result = siteverify(secret, token, request.client.host if request.client else "")
    except (OSError, ValueError, InvalidToken):
        raise HTTPException(503, "Güvenlik doğrulaması geçici olarak kullanılamıyor.") from None
    if (not isinstance(result, dict) or result.get("success") is not True
            or result.get("action") != action or result.get("hostname") != request.url.hostname):
        raise HTTPException(422, INVALID_CAPTCHA)
    return policy


def conflicting_account(conn, username, email):
    match = accounts.c.username == username
    if email is not None:
        match = or_(match, (func.lower(accounts.c.email) == email) & accounts.c.email_verified.is_not(False))
    return conn.scalar(select(accounts.c.id).where(accounts.c.removed_at.is_(None), match).limit(1)) is not None


def create_account(conn, username, email, locale, password_hash, *, profile, email_verified):
    account_id = conn.execute(accounts.insert().values(
        username=username, email=email, locale=locale, password_hash=password_hash,
        role="user", created_at=auth.current_time(), email_verified=email_verified, **(profile or {}),
    ).returning(accounts.c.id)).scalar_one()
    auth.audit(conn, account_id, account_id, "self_registration")


def send_verification(mail, email, locale, token):
    link = f"{mail.public_url}/#kayit-onayla={token}"
    if locale == "en":
        mail.send(email, "Verify your WireQuarry email", f"Open this link within 30 minutes to create your account.\n\n{link}")
    else:
        mail.send(email, "WireQuarry e-posta adresini doğrula", f"Hesabını oluşturmak için bu bağlantıyı 30 dakika içinde aç.\n\n{link}")


def deliver_verification(engine, mail, email, locale, token, digest):
    try:
        send_verification(mail, email, locale, token)
    except HTTPException:
        log.warning("Registration verification email could not be submitted")
        with engine.begin() as conn:
            conn.execute(registration_requests.delete().where(registration_requests.c.digest == digest))


def router(service):
    routes = APIRouter(prefix="/auth", max_body_size=8192)
    admin = [Depends(auth.require_admin)]
    engine = service.engine

    @routes.get("/password-policy")
    def public_password_policy() -> PasswordPolicy:
        with engine.connect() as conn:
            return read_policy(conn)

    @routes.put("/users/password-policy", dependencies=admin)
    def update_password_policy(request: Request, body: PolicyUpdate) -> PasswordPolicy:
        encoded = service.verify_password(request, body.current_password)
        with engine.begin() as conn:
            serial_write(conn)
            actor = service.reauthenticated(request, conn, encoded)
            if actor["role"] != "admin":
                raise HTTPException(403, "Bu işlem için yönetici yetkisi gerekli.")
            verify_factor(conn, service, actor, body.code)
            rules = body.policy.model_dump()
            conn.execute(insert(password_policies).values(key="global", rules=rules)
                         .on_conflict_do_update(index_elements=[password_policies.c.key], set_={"rules": rules}))
            auth.audit(conn, actor["id"], actor["id"], "password_policy_saved")
        return body.policy

    @routes.get("/registration")
    def public_settings():
        with engine.connect() as conn:
            config, _ = stored_settings(conn)
        return {**config, "site_key": config["site_key"] if config["captcha_provider"] == "turnstile" else ""}

    @routes.get("/captcha")
    def altcha_challenge(request: Request, action: CaptchaAction):
        with engine.connect() as conn:
            snapshot = stored_settings(conn)
        if captcha_policy(snapshot, action) != ("altcha",) or (action == "registration" and not snapshot[0]["enabled"]):
            raise HTTPException(404, INVALID_CAPTCHA)
        reserve(engine, request, "captcha_challenge", action)
        return create_challenge(
            algorithm="PBKDF2/SHA-256", cost=1000, counter=512 + randbelow(1024),
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ALTCHA_TTL),
            data={"action": action}, hmac_secret=service.captcha_key,
        ).to_dict()

    @routes.get("/users/registration", dependencies=admin)
    def admin_settings():
        with engine.connect() as conn:
            config, encrypted = stored_settings(conn)
        return {**config, "site_key": config["site_key"] if config["captcha_provider"] == "turnstile" else "",
                "has_secret": config["captcha_provider"] == "turnstile" and bool(encrypted)}

    @routes.put("/users/registration", dependencies=admin, status_code=204)
    def update_settings(request: Request, body: Settings):
        encoded = service.verify_password(request, body.current_password)
        with engine.begin() as conn:
            serial_write(conn)
            actor = service.reauthenticated(request, conn, encoded)
            verify_factor(conn, service, actor, body.code)
            previous, encrypted = stored_settings(conn)
            require_email = previous["require_email_verification"] if body.require_email_verification is None else body.require_email_verification
            if body.enabled and require_email:
                mail = MailSettings.from_saved(read_stored(conn), service.factor_cipher)
                if not mail or not mail.public_url:
                    raise HTTPException(409, "Kayıtları açmak için SMTP ve genel uygulama adresi gerekli.")
            provider = body.captcha_provider or ("turnstile" if body.site_key else previous["captcha_provider"])
            key = previous["site_key"]
            if provider == "turnstile":
                key = body.site_key.strip()
                if body.captcha_secret:
                    encrypted = service.factor_cipher.encrypt(body.captcha_secret.strip().encode()).decode()
                if body.captcha_mode != "off" and (not key or not encrypted or
                        (previous["site_key"] != key and not body.captcha_secret)):
                    raise HTTPException(422, "Captcha site anahtarını ve gizli anahtarı girin.")
            values = {"config": {"enabled": body.enabled, "require_email_verification": require_email,
                                 "captcha_mode": body.captcha_mode, "captcha_provider": provider, "site_key": key},
                      "captcha_secret": encrypted}
            stmt = insert(registration_settings).values(key="public", **values)
            conn.execute(stmt.on_conflict_do_update(index_elements=[registration_settings.c.key], set_=values))
            if not body.enabled or not require_email:
                conn.execute(registration_requests.delete())
            auth.audit(conn, actor["id"], actor["id"], "registration_settings_saved")

    @routes.post("/register", status_code=202, responses={201: {"description": "Account created without email verification"}})
    def register(request: Request, body: Registration, background: BackgroundTasks, response: Response):
        with engine.connect() as conn:
            snapshot = stored_settings(conn)
            config = snapshot[0]
            if not config["enabled"]:
                raise HTTPException(403, CLOSED)
        require_email = config["require_email_verification"]
        reserve(engine, request, "register", (body.email if require_email else None) or body.username)
        if require_email == (body.password is not None):
            raise HTTPException(422, SETTINGS_CHANGED)
        profile = {name: value or None for name, value in body.model_dump(include=PROFILE_FIELDS).items()}
        verify_captcha(service, request, "registration", body.captcha_token, snapshot)
        if not require_email:
            with engine.connect() as conn:
                auth.require_new_password(conn, body.password, body.username)
            password_hash = service.calculate(auth.password_hash, body.password)
            with engine.begin() as conn:
                serial_write(conn)
                if require_open(conn) != config:
                    raise HTTPException(409, SETTINGS_CHANGED)
                if conflicting_account(conn, body.username, None):
                    raise HTTPException(409, "Bu kullanıcı adı kullanılıyor.")
                auth.require_new_password(conn, body.password, body.username)
                create_account(conn, body.username, body.email, body.locale, password_hash, profile=profile, email_verified=False)
            response.status_code = 201
            return
        token = token_urlsafe(32)
        digest = auth.digest(token)
        with engine.begin() as conn:
            serial_write(conn)
            if require_open(conn) != config:
                raise HTTPException(409, SETTINGS_CHANGED)
            mail = MailSettings.from_saved(read_stored(conn), service.factor_cipher)
            if not mail or not mail.public_url:
                raise HTTPException(503, "Kayıt e-postası geçici olarak kullanılamıyor.")
            pending = registration_requests.c
            now = int(time())
            conn.execute(registration_requests.delete().where(pending.expires_at <= now))
            if conflicting_account(conn, body.username, body.email):
                return
            created = conn.scalar(insert(registration_requests).values(
                email=body.email, username=body.username, locale=body.locale, digest=digest, expires_at=now + 1800,
                profile=profile,
            ).on_conflict_do_nothing(index_elements=[pending.email]).returning(pending.email))
            if created is None:
                return
        background.add_task(deliver_verification, engine, mail, body.email, body.locale, token, digest)

    @routes.post("/register/confirm", status_code=204)
    def confirm(request: Request, body: auth.PasswordLinkChange):
        digest = auth.digest(body.token)
        reserve(engine, request, "confirm", digest)
        pending = registration_requests.c
        match = select(registration_requests).where(pending.digest == digest, pending.expires_at > int(time()))
        with engine.connect() as conn:
            require_open(conn)
            row = conn.execute(match).mappings().one_or_none()
            if row is None:
                raise HTTPException(400, INVALID_LINK)
            auth.require_new_password(conn, body.new_password, row["username"])
        password_hash = service.calculate(auth.password_hash, body.new_password)
        with engine.begin() as conn:
            serial_write(conn)
            require_open(conn)
            row = conn.execute(select(registration_requests).where(
                pending.digest == digest, pending.expires_at > int(time()),
            )).mappings().one_or_none()
            if row is None or conflicting_account(conn, row["username"], row["email"]):
                raise HTTPException(400, INVALID_LINK)
            auth.require_new_password(conn, body.new_password, row["username"])
            create_account(conn, row["username"], row["email"], row["locale"], password_hash,
                           profile=row["profile"], email_verified=True)
            conn.execute(registration_requests.delete().where(pending.digest == digest))

    return routes
