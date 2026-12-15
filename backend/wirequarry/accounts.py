"""WireQuarry accounts, session cookies and capture ownership."""
import argparse
import logging
import os
from collections import OrderedDict
from datetime import datetime, timezone
from getpass import getpass
from hashlib import sha256
from hmac import digest as hmac_digest
from secrets import token_bytes, token_urlsafe
from threading import BoundedSemaphore, Lock
from time import monotonic, time
from typing import Annotated, Literal
from unicodedata import normalize

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import literal, or_, select
from .account_mail import valid_address
from .database import insert, serial_write
from .account_security import KEY_NAME, Code, MFA_INVALID, MFA_REQUIRED, factor_key, reset_factor, verify_factor

from .models import (account_audit, account_password_links, account_sessions, accounts, connect, device_profiles,
                     devices, initial_setup, initialize, investigation_cases, sessions, workspace_location)
from .password_policy import (BLOCKED_PASSWORD_MESSAGE as BLOCKED_PASSWORD_MESSAGE,
                              PASSWORD_POLICY_MESSAGE as PASSWORD_POLICY_MESSAGE,
                              MAX_PASSWORD_LENGTH, password_problem, read_policy)
from .workspace_lock import hold_workspace

COOKIE = "wirequarry_session"
SECURE_COOKIE = "__Host-wirequarry_session"
REQUEST_HEADER = "X-WireQuarry-Request"
FIRST_PASSWORD = "admin-initial-password"
SETUP_KEY = "admin"
SETUP_SECONDS = 30 * 60
SETUP_CLOSED = "İlk kurulum tamamlanmış."
SETUP_INVALID = "Kurulum kodu geçersiz veya süresi dolmuş."
SESSION_SECONDS = 8 * 3600
PASSWORD_LINK_SECONDS = 30 * 60
LOGIN_WINDOW = 60
LOGIN_LIMIT = 8
LOGIN_MESSAGE = "Kullanıcı adı veya parola yanlış."
SESSION_MESSAGE = "Oturum açmanız gerekiyor."
PASSWORD_MESSAGE = "Devam etmek için parolanızı değiştirin."
ACCOUNT_FIELDS = (accounts.c.id, accounts.c.username, accounts.c.role, accounts.c.must_change_password,
                  accounts.c.mfa_required, accounts.c.mfa_enabled)
PUBLIC_PATHS = frozenset({"/", "/index.html", "/favicon.svg", "/health", "/auth/me", "/auth/login", "/auth/password-link",
                          "/auth/password-policy", "/auth/registration", "/auth/register", "/auth/register/confirm", "/auth/captcha", "/auth/setup"})
AUTH_PATHS = frozenset({"/auth/password", "/auth/logout"})
login_log = logging.getLogger(__name__)

Username = Annotated[str, Field(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9._-]+$")]
Password = Annotated[str, Field(min_length=8, max_length=MAX_PASSWORD_LENGTH)]
CurrentPassword = Annotated[str, Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)]


class AccountName(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    username: Username

    @field_validator("username", mode="before")
    @classmethod
    def normalize(cls, value):
        return value.strip().lower() if isinstance(value, str) else value


class Credentials(AccountName):
    password: CurrentPassword
    code: Code | None = None
    captcha_token: Annotated[str, Field(max_length=2048)] = ""


class InitialAdministrator(AccountName):
    token: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
    password: Password
    email: Annotated[str, Field(min_length=3, max_length=254)]
    first_name: Annotated[str, Field(min_length=1, max_length=80)]
    last_name: Annotated[str, Field(min_length=1, max_length=80)]
    locale: Literal["tr", "en"]

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value):
        if isinstance(value, str):
            value = value.strip().lower()
        if not isinstance(value, str) or not valid_address(value):
            raise ValueError("Invalid email address")
        return value

    @field_validator("first_name", "last_name", mode="before")
    @classmethod
    def normalize_profile(cls, value):
        if not isinstance(value, str) or not value.isprintable():
            raise ValueError("Invalid profile text")
        return value.strip()


class PasswordLinkChange(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    token: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
    new_password: Password


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    current_password: CurrentPassword
    new_password: Password
    code: Code | None = None


class SavedFilter(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: Annotated[str, Field(min_length=1, max_length=40)]
    query: Annotated[str, Field(max_length=250)]
    hidden: bool


class FilterChange(BaseModel):
    previous: SavedFilter | None = None
    value: SavedFilter | None = None


SavedFilters = Annotated[list[SavedFilter], Field(max_length=100)]


def current_time():
    return datetime.now(timezone.utc).isoformat()


def valid_new_password(password):
    return password_problem(password, "admin") is None


def require_new_password(conn, password, username):
    if message := password_problem(password, username, read_policy(conn)):
        raise HTTPException(422, message)


def password_hash(password):
    normalized = normalize("NFC", password).encode()
    return Argon2id(salt=token_bytes(16), length=32, iterations=3, lanes=2, memory_cost=65536).derive_phc_encoded(normalized)


def password_matches(encoded, password):
    if not encoded:
        return False
    normalized = normalize("NFC", password)
    try:
        Argon2id.verify_phc_encoded(normalized.encode(), encoded)
        return True
    except InvalidKey:
        if normalized != password:  # Accounts created before NFC enforcement retain access.
            try:
                Argon2id.verify_phc_encoded(password.encode(), encoded)
                return True
            except (InvalidKey, ValueError):
                pass
    except ValueError:
        pass
    return False


def digest(token):
    return sha256(token.encode()).hexdigest()


def cookie_name(connection):
    return SECURE_COOKIE if connection.url.scheme in {"https", "wss"} else COOKIE


def session_digest(connection):
    value = connection.cookies.get(cookie_name(connection), "")
    return digest(value) if len(value) == 43 and value.isascii() else None


def browser_session(response, request, token):
    response.set_cookie(cookie_name(request), token, max_age=SESSION_SECONDS, httponly=True,
                        secure=cookie_name(request) == SECURE_COOKIE, samesite="strict")


def audit(conn, actor_id, target_id, action):
    conn.execute(account_audit.insert().values(actor_id=actor_id, target_id=target_id, action=action, at=current_time()))


def temporary_password_valid():
    expires = accounts.c.temporary_expires_at
    return or_(expires.is_(None), expires > int(time()))


def issue_password_link(conn, account_id):
    token = token_urlsafe(32)
    expires = int(time()) + PASSWORD_LINK_SECONDS
    values = {"digest": digest(token), "expires_at": expires}
    conn.execute(insert(account_password_links).values(account_id=account_id, **values)
                 .on_conflict_do_update(index_elements=[account_password_links.c.account_id], set_=values))
    return {"token": token, "expires_at": expires}


def revoke_sessions(conn, account_id):
    return conn.execute(account_sessions.delete().where(account_sessions.c.account_id == account_id)).rowcount


def set_password(conn, account_id, encoded):
    conn.execute(accounts.update().where(accounts.c.id == account_id).values(
        password_hash=encoded, must_change_password=False, temporary_expires_at=None,
    ))
    conn.execute(account_password_links.delete().where(account_password_links.c.account_id == account_id))
    revoke_sessions(conn, account_id)


def provision_admin(conn, encoded_password, *, username="admin", **profile):
    admin_id = conn.execute(accounts.insert().values(
        username=username, role="admin", created_at=current_time(), password_hash=encoded_password, **profile,
    )).inserted_primary_key[0]
    conn.execute(sessions.update().where(sessions.c.owner_id.is_(None)).values(owner_id=admin_id))
    conn.execute(investigation_cases.update().where(investigation_cases.c.owner_id.is_(None)).values(owner_id=admin_id))
    conn.execute(device_profiles.insert().from_select(
        ("owner_id", "device_id", "custom_name", "custom_type"),
        select(literal(admin_id), devices.c.id, devices.c.custom_name, devices.c.custom_type).where(
            devices.c.custom_name.is_not(None) | devices.c.custom_type.is_not(None)),
    ))
    audit(conn, admin_id, admin_id, "bootstrap")
    conn.execute(initial_setup.delete().where(initial_setup.c.key == SETUP_KEY))
    return admin_id


def admin_exists(conn):
    return conn.scalar(select(accounts.c.id).where(accounts.c.role == "admin")) is not None


def issue_setup_code(engine):
    token = token_urlsafe(32)
    with engine.begin() as conn:
        serial_write(conn)
        if admin_exists(conn):
            raise ValueError(SETUP_CLOSED)
        code = {"digest": digest(token), "expires_at": int(time()) + SETUP_SECONDS}
        conn.execute(insert(initial_setup).values(key=SETUP_KEY, **code).on_conflict_do_update(
            index_elements=[initial_setup.c.key], set_=code,
        ))
    return token


def bootstrap(engine, directory):
    with engine.begin() as conn:
        serial_write(conn)
        admin = conn.execute(select(accounts.c.id, accounts.c.must_change_password).where(accounts.c.role == "admin")).first()
        if admin is not None:
            if not admin.must_change_password:
                (directory / FIRST_PASSWORD).unlink(missing_ok=True)
            return
        configured = os.environ.get("WIREQUARRY_ADMIN_PASSWORD")
        if configured:
            if message := password_problem(configured, "admin", read_policy(conn)):
                raise ValueError(f"WIREQUARRY_ADMIN_PASSWORD: {message}")
            provision_admin(conn, password_hash(configured))


def access_scope(account, column):
    return True if account["role"] == "admin" else column == account["id"]


def require_capture_access(conn, account, sid):
    if conn.scalar(select(sessions.c.id).where(sessions.c.id == sid, access_scope(account, sessions.c.owner_id))) is None:
        raise HTTPException(404, "Oturum bulunamadı.")


def require_admin(request: Request):
    if request.state.account["role"] != "admin":
        raise HTTPException(403, "Bu işlem için yönetici yetkisi gerekli.")


class AccountService:
    def __init__(self, engine, directory):
        self.engine = engine
        self.directory = directory
        self.dummy_hash = None
        self.lock = Lock()
        self.hash_slots = BoundedSemaphore(2)
        self.attempts = OrderedDict()

    def initialize(self):
        bootstrap(self.engine, self.directory)
        self.factor_cipher = factor_key(self.directory, self.engine)
        self.captcha_key = hmac_digest((self.directory / KEY_NAME).read_bytes(), b"wirequarry-altcha-v2", "sha256")
        self.dummy_hash = password_hash(token_urlsafe(24))

    def authenticate(self, connection, *, conn=None):
        key = session_digest(connection)
        if key is None:
            return None
        s = account_sessions.c
        stmt = select(*ACCOUNT_FIELDS).join_from(accounts, account_sessions, accounts.c.id == s.account_id).where(
            s.digest == key, s.expires_at > int(time()), accounts.c.removed_at.is_(None),
            accounts.c.suspended_at.is_(None), temporary_password_valid(),
        )
        if conn is not None:
            row = conn.execute(stmt).mappings().one_or_none()
        else:
            with self.engine.connect() as local:
                row = local.execute(stmt).mappings().one_or_none()
        return dict(row) if row else None

    def current(self, connection, *, conn=None, temporary=False, allow_mfa_setup=False):
        account = self.authenticate(connection, conn=conn)
        if account is None:
            raise HTTPException(401, SESSION_MESSAGE)
        if not temporary and account["must_change_password"]:
            raise HTTPException(403, PASSWORD_MESSAGE)
        if not temporary and not allow_mfa_setup and account['mfa_required'] and not account['mfa_enabled']:
            raise HTTPException(403, MFA_REQUIRED)
        return account

    def limit_sensitive(self, request, action):
        return self.reserve_attempt(request.client.host if request.client else '', request.state.account['username'], action)

    def verify_password(self, request, current):
        self.limit_sensitive(request, 'reauthentication')
        with self.engine.connect() as conn:
            encoded = conn.scalar(select(accounts.c.password_hash).where(accounts.c.id == request.state.account['id']))
        if not self.calculate(password_matches, encoded, current):
            raise HTTPException(403, 'Mevcut parola yanlış.')
        return encoded

    def reauthenticated(self, request, conn, encoded, *, allow_mfa_setup=False):
        actor = self.current(request, conn=conn, allow_mfa_setup=allow_mfa_setup)
        current = conn.scalar(select(accounts.c.password_hash).where(accounts.c.id == actor['id']))
        if current != encoded:
            raise HTTPException(403, 'Mevcut parola yanlış.')
        return actor

    def authorized_stream(self, request, chunks):
        try:
            next_check = 0
            for chunk in chunks:
                if monotonic() >= next_check:
                    try:
                        self.current(request)
                    except HTTPException:
                        return
                    next_check = monotonic() + 1
                yield chunk
        finally:
            chunks.close()

    def reserve_attempt(self, peer, username, action="login"):
        keys = ((action, "peer", peer), (action, "account", username))
        now = monotonic()
        with self.lock:
            for key in keys:
                count, until = self.attempts.get(key, (0, now))
                if until > now and count >= LOGIN_LIMIT:
                    raise HTTPException(429, "Çok fazla giriş denemesi.", headers={"Retry-After": str(max(1, round(until - now)))})
            for key in keys:
                count, until = self.attempts.get(key, (0, now))
                self.attempts[key] = (count + 1, until) if until > now else (1, now + LOGIN_WINDOW)
                self.attempts.move_to_end(key)
            while len(self.attempts) > 4096:
                self.attempts.popitem(last=False)
        return keys

    def calculate(self, function, *args):
        if not self.hash_slots.acquire(blocking=False):
            raise HTTPException(429, "Çok fazla giriş denemesi.", headers={"Retry-After": "1"})
        try:
            return function(*args)
        finally:
            self.hash_slots.release()

    def issue(self, conn, account_id, request):
        conn.execute(account_sessions.delete().where(account_sessions.c.expires_at <= int(time())))
        token = token_urlsafe(32)
        agent = ''.join(char for char in request.headers.get('user-agent', '')[:240] if char.isprintable())
        conn.execute(account_sessions.insert().values(digest=digest(token), account_id=account_id,
                     expires_at=int(time()) + SESSION_SECONDS, created_at=current_time(), user_agent=agent or None))
        return token

    def router(self):
        from . import registration
        router = APIRouter(prefix="/auth", max_body_size=8192)

        @router.get("/me")
        def me(request: Request):
            account = self.authenticate(request)
            if account is None:
                with self.engine.connect() as conn:
                    if not admin_exists(conn):
                        return {"account": None, "setup_required": True}
            return {"account": account}

        @router.post("/setup", status_code=201)
        def setup(request: Request, response: Response, body: InitialAdministrator):
            registration.reserve(self.engine, request, "setup", digest(body.token))
            code = initial_setup.c
            matches = code.key == SETUP_KEY, code.digest == digest(body.token)
            with self.engine.connect() as conn:
                if admin_exists(conn):
                    raise HTTPException(409, SETUP_CLOSED)
                if conn.scalar(select(code.key).where(*matches, code.expires_at > int(time()))) is None:
                    raise HTTPException(403, SETUP_INVALID)
                require_new_password(conn, body.password, body.username)
            encoded_password = self.calculate(password_hash, body.password)
            with self.engine.begin() as conn:
                serial_write(conn)
                if admin_exists(conn):
                    raise HTTPException(409, SETUP_CLOSED)
                used = conn.scalar(initial_setup.delete().where(*matches, code.expires_at > int(time())).returning(code.key))
                if used is None:
                    raise HTTPException(403, SETUP_INVALID)
                if conn.scalar(select(accounts.c.id).where(
                    accounts.c.username == body.username, accounts.c.removed_at.is_(None),
                )) is not None:
                    raise HTTPException(409, "Bu kullanıcı adı kullanılıyor.")
                admin_id = provision_admin(conn, encoded_password, **body.model_dump(exclude={"token", "password"}))
                account = conn.execute(select(*ACCOUNT_FIELDS).where(accounts.c.id == admin_id)).mappings().one()
                token = self.issue(conn, admin_id, request)
            browser_session(response, request, token)
            return {"account": dict(account)}

        @router.post("/login")
        def login(request: Request, response: Response, body: Credentials):
            registration.reserve(self.engine, request, "login", body.username)
            captcha = registration.verify_captcha(self, request, "login", body.captcha_token)
            with self.engine.connect() as conn:
                row = conn.execute(select(*ACCOUNT_FIELDS, accounts.c.password_hash).where(
                    accounts.c.username == body.username, accounts.c.removed_at.is_(None),
                    accounts.c.suspended_at.is_(None), accounts.c.password_hash != "", temporary_password_valid(),
                )).mappings().one_or_none()
            valid = self.calculate(password_matches, row["password_hash"] if row else self.dummy_hash, body.password)
            if not valid or row is None:
                login_log.info("Account login rejected for %s", body.username)
                if row:
                    with self.engine.begin() as conn:
                        audit(conn, row['id'], row['id'], 'login_rejected')
                raise HTTPException(401, LOGIN_MESSAGE)
            try:
                with self.engine.begin() as conn:
                    serial_write(conn)
                    if registration.captcha_policy(registration.stored_settings(conn), "login") != captcha:
                        raise HTTPException(409, registration.SETTINGS_CHANGED)
                    still_valid = conn.execute(select(*ACCOUNT_FIELDS).where(
                        accounts.c.id == row["id"], accounts.c.removed_at.is_(None), accounts.c.password_hash == row["password_hash"],
                        accounts.c.suspended_at.is_(None), temporary_password_valid(),
                    )).mappings().one_or_none()
                    if still_valid is None:
                        raise HTTPException(401, LOGIN_MESSAGE)
                    factor = verify_factor(conn, self, still_valid, body.code, allow_recovery=True)
                    conn.execute(account_sessions.delete().where(account_sessions.c.digest == session_digest(request)))
                    token = self.issue(conn, row["id"], request)
                    if factor == 'recovery':
                        audit(conn, row['id'], row['id'], 'use_recovery_code')
                    audit(conn, row["id"], row["id"], "login")
            except HTTPException as error:
                if error.detail == MFA_INVALID:
                    with self.engine.begin() as conn:
                        audit(conn, row['id'], row['id'], 'mfa_rejected')
                raise
            browser_session(response, request, token)
            return {"account": dict(still_valid)}

        @router.post("/logout", status_code=204)
        def logout(request: Request, response: Response):
            with self.engine.begin() as conn:
                conn.execute(account_sessions.delete().where(account_sessions.c.digest == session_digest(request)))
            response.delete_cookie(cookie_name(request), httponly=True, secure=cookie_name(request) == SECURE_COOKIE, samesite="strict")

        @router.post("/password")
        def change_password(request: Request, response: Response, body: PasswordChange):
            actor = request.state.account
            self.reserve_attempt(request.client.host if request.client else "", actor["username"], "password")
            if normalize("NFC", body.current_password) == normalize("NFC", body.new_password):
                raise HTTPException(422, "Yeni parola mevcut paroladan farklı olmalı.")
            with self.engine.connect() as conn:
                require_new_password(conn, body.new_password, actor["username"])
                encoded = conn.scalar(select(accounts.c.password_hash).where(accounts.c.id == actor["id"]))
            if not self.calculate(password_matches, encoded, body.current_password):
                raise HTTPException(401, "Mevcut parola yanlış.")
            new_hash = self.calculate(password_hash, body.new_password)
            with self.engine.begin() as conn:
                serial_write(conn)
                actor = self.current(request, conn=conn, temporary=True)
                if conn.scalar(select(accounts.c.password_hash).where(accounts.c.id == actor['id'])) != encoded:
                    raise HTTPException(403, 'Mevcut parola yanlış.')
                verify_factor(conn, self, actor, body.code)
                require_new_password(conn, body.new_password, actor["username"])
                set_password(conn, actor["id"], new_hash)
                token = self.issue(conn, actor["id"], request)
                audit(conn, actor["id"], actor["id"], "change_password")
            if actor["role"] == "admin":
                (self.directory / FIRST_PASSWORD).unlink(missing_ok=True)
            browser_session(response, request, token)
            return {"account": {**actor, "must_change_password": False}}

        @router.post("/password-link", status_code=204)
        def redeem_password_link(request: Request, body: PasswordLinkChange):
            key = digest(body.token)
            self.reserve_attempt(request.client.host if request.client else "", key, "password_link")
            link = account_password_links.c
            account = accounts.c

            def available():
                return (link.digest == key, link.expires_at > int(time()), account.removed_at.is_(None), account.suspended_at.is_(None))

            with self.engine.connect() as conn:
                pending = conn.execute(select(account.id, account.password_hash, account.username).join_from(
                    account_password_links, accounts, account.id == link.account_id,
                ).where(*available())).first()
                invalid = "Parola bağlantısı geçersiz veya süresi dolmuş."
                if pending is None:
                    raise HTTPException(400, invalid)
                require_new_password(conn, body.new_password, pending.username)
            if pending.password_hash and self.calculate(password_matches, pending.password_hash, body.new_password):
                raise HTTPException(422, "Yeni parola mevcut paroladan farklı olmalı.")
            encoded = self.calculate(password_hash, body.new_password)
            with self.engine.begin() as conn:
                serial_write(conn)
                valid = conn.scalar(select(link.account_id).join_from(account_password_links, accounts,
                    account.id == link.account_id).where(*available(), account.password_hash == pending.password_hash))
                if valid is None:
                    raise HTTPException(400, invalid)
                require_new_password(conn, body.new_password, pending.username)
                set_password(conn, valid, encoded)
                audit(conn, valid, valid, "complete_password_link")

        @router.get("/filters")
        def read_filters(request: Request):
            with self.engine.connect() as conn:
                return conn.scalar(select(accounts.c.saved_filters).where(accounts.c.id == request.state.account["id"]))

        @router.patch("/filters", max_body_size=131072)
        def change_filter(request: Request, body: FilterChange):
            with self.engine.begin() as conn:
                serial_write(conn)
                actor = self.current(request, conn=conn)
                previous = body.previous.model_dump() if body.previous else None
                items = list(conn.scalar(select(accounts.c.saved_filters).where(accounts.c.id == actor["id"])) or [])
                if previous is not None and previous not in items:
                    raise HTTPException(409, "Filtre başka bir sekmede değişti. Liste yenilendi.")
                index = items.index(previous) if previous is not None else len(items)
                if previous is not None:
                    items.pop(index)
                if body.value:
                    value = body.value.model_dump()
                    if any(row["name"] == value["name"] for row in items):
                        raise HTTPException(409, "Bu filtre adı kullanımda.")
                    if len(items) >= 100:
                        raise HTTPException(422, "En fazla 100 filtre kaydedebilirsiniz.")
                    value["id"] = (previous or {}).get("id") or token_urlsafe(16)
                    items.insert(index, value)
                conn.execute(accounts.update().where(accounts.c.id == actor["id"]).values(saved_filters=items))
                return items

        @router.put("/filters", max_body_size=131072)
        def save_filters(request: Request, body: SavedFilters):
            saved = [item.model_dump() for item in body]
            with self.engine.begin() as conn:
                serial_write(conn)
                actor = self.current(request, conn=conn)
                conn.execute(accounts.update().where(accounts.c.id == actor["id"]).values(saved_filters=saved))
            return saved

        return router


def main():
    parser = argparse.ArgumentParser(description="WireQuarry yerel yönetici işlemleri.")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--reset-admin", action="store_true")
    action.add_argument("--issue-setup-code", action="store_true")
    parser.add_argument('--reset-mfa', action='store_true', help='Eski doğrulama anahtarını ve kurtarma kodlarını da iptal et.')
    args = parser.parse_args()
    if args.reset_mfa and not args.reset_admin:
        parser.error("--reset-mfa requires --reset-admin")

    directory, database = workspace_location()
    engine = connect(database)
    try:
        if args.issue_setup_code:
            try:
                print(issue_setup_code(engine))
            except ValueError as error:
                parser.error(str(error))
            return

        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with hold_workspace(directory):
            initialize(engine)
            with engine.connect() as conn:
                username = conn.scalar(select(accounts.c.username).where(accounts.c.role == "admin")) or "admin"
            password = getpass("Yeni yönetici parolası: ")
            with engine.connect() as conn:
                if message := password_problem(password, username, read_policy(conn)):
                    parser.error(message)
            if password != getpass("Parolayı doğrulayın: "):
                parser.error("Parola doğrulaması eşleşmeli.")
            encoded = password_hash(password)
            with engine.begin() as conn:
                serial_write(conn)
                admin = conn.scalar(select(accounts.c.id).where(accounts.c.role == "admin"))
                if admin is None:
                    provision_admin(conn, encoded)
                else:
                    set_password(conn, admin, encoded)
                    if args.reset_mfa:
                        reset_factor(conn, admin, required=True)
                        audit(conn, admin, admin, "reset_mfa")
                    audit(conn, admin, admin, "reset_admin")
            (directory / FIRST_PASSWORD).unlink(missing_ok=True)
    finally:
        engine.dispose()
    print("Yönetici parolası güncellendi.")


if __name__ == "__main__":
    main()
