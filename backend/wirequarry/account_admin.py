"""Administrator-only account lifecycle operations and usage statistics."""
from time import time
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select

from .account_mail import MailSettings, SETTINGS_KEY, configured_public_url, read_stored, valid_address, valid_relay_host
from .account_security import Code, reset_factor, verify_factor
from .database import insert, serial_write
from . import accounts as auth
from .models import account_audit, account_password_links, account_sessions, accounts, sessions, smtp_settings

AccountId = Annotated[int, Field(ge=1, le=2**63 - 1)]
Page = Annotated[int, Query(ge=1, le=100000)]
PageSize = Annotated[int, Query(ge=1, le=100)]


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    current_password: auth.CurrentPassword
    code: Code | None = None


class SMTPConfig(ResetRequest):
    host: Annotated[str, Field(min_length=1, max_length=253)]
    port: Annotated[int, Field(ge=1, le=65535, strict=True)]
    mode: Literal['tls', 'starttls']
    sender: Annotated[str, Field(max_length=254)]
    sender_name: Annotated[str, Field(max_length=120)] = ''
    username: Annotated[str, Field(max_length=254)] = ''
    smtp_password: Annotated[str, Field(max_length=1024)] = ''

    @field_validator('host')
    @classmethod
    def relay(cls, host):
        host = host.strip().lower().removesuffix('.')
        if not valid_relay_host(host):
            raise ValueError('Invalid SMTP relay')
        return host

    @field_validator('sender')
    @classmethod
    def address(cls, value):
        value = value.strip()
        if not valid_address(value):
            raise ValueError('Invalid sender address')
        return value

    @field_validator('username', 'sender_name')
    @classmethod
    def printable(cls, value):
        if not all(char.isprintable() for char in value):
            raise ValueError('Invalid SMTP account text')
        return value.strip()


class SMTPTest(ResetRequest):
    recipient: Annotated[str, Field(max_length=254)] = ''

    @field_validator('recipient')
    @classmethod
    def address(cls, value):
        value = value.strip()
        if value and not valid_address(value):
            raise ValueError('Invalid test recipient')
        return value


class Profile(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True, str_strip_whitespace=True)
    first_name: str = Field('', max_length=80)
    last_name: str = Field('', max_length=80)
    email: str = Field('', max_length=254)
    organization: str = Field('', max_length=120)
    country: str = Field('', max_length=80)
    position: str = Field('', max_length=120)
    locale: Literal['tr', 'en'] = 'tr'

    @field_validator('first_name', 'last_name', 'organization', 'country', 'position', mode='before')
    @classmethod
    def clean_text(cls, value):
        if isinstance(value, str) and any(not char.isprintable() and char != ' ' for char in value):
            raise ValueError('Invalid text')
        return value

    @field_validator('email')
    @classmethod
    def email_address(cls, value):
        if value and not valid_address(value):
            raise ValueError('Invalid email')
        return value


class CreateUser(Profile, auth.AccountName):
    mfa_required: bool = False


class ProfileEdit(Profile, ResetRequest):
    current_password: auth.CurrentPassword | None = None


class SecurityChange(ResetRequest):
    operation: Literal['suspend', 'activate', 'require_mfa', 'optional_mfa', 'reset_mfa']


PROFILE_NAMES = ('first_name', 'last_name', 'email', 'organization', 'country', 'position', 'locale')


def profile_values(body):
    return {name: getattr(body, name) or None for name in PROFILE_NAMES}


def managed_user(conn, user_id, *, active=False):
    account = accounts.c
    stmt = select(account).where(account.id == user_id)
    if active:
        stmt = stmt.where(account.removed_at.is_(None))
    user = conn.execute(stmt).one_or_none()
    if user is None:
        raise HTTPException(404, "Kullanıcı bulunamadı.")
    return user


def page(conn, stmt, offset, size):
    items = conn.execute(stmt.limit(size + 1).offset(offset)).mappings().all()
    return {"items": items[:size], "has_more": len(items) > size}


def router(service: auth.AccountService):
    routes = APIRouter(prefix="/auth/users", max_body_size=8192, dependencies=[Depends(auth.require_admin)])
    engine = service.engine
    account, capture, audit, login = accounts.c, sessions.c, account_audit.c, account_sessions.c

    def elevated(request, conn, encoded, code):
        actor = service.reauthenticated(request, conn, encoded)
        verify_factor(conn, service, actor, code)
        return actor

    def mail_settings(conn, *, required=False):
        settings = MailSettings.from_saved(read_stored(conn), service.factor_cipher)
        if required and not settings:
            raise HTTPException(409, 'SMTP yapılandırılmamış.')
        return settings

    @routes.get("")
    def users(include_removed: bool = False):
        uploads = select(capture.owner_id, func.count().label("capture_count"),
                         func.coalesce(func.sum(capture.total_packets), 0).label("packet_count")).where(
            func.coalesce(capture.is_demo, 0) == 0, capture.status == "ready",
        ).group_by(capture.owner_id).subquery()
        last_login = select(audit.at).where(audit.target_id == account.id, audit.action == "login"
                                          ).order_by(audit.id.desc()).limit(1).scalar_subquery()
        active_sessions = select(func.count()).where(login.account_id == account.id, login.expires_at > int(time()),
                                                     auth.temporary_password_valid()).scalar_subquery()
        stmt = select(*auth.ACCOUNT_FIELDS, account.created_at, account.removed_at, account.suspended_at,
                      account.email_verified, *(account[name] for name in PROFILE_NAMES),
                      last_login.label("last_login_at"), active_sessions.label("active_sessions"),
                      func.coalesce(uploads.c.capture_count, 0).label("capture_count"),
                      func.coalesce(uploads.c.packet_count, 0).label("packet_count")).outerjoin(
            uploads, uploads.c.owner_id == account.id).order_by(account.removed_at.is_not(None), account.role, account.username, account.id)
        if not include_removed:
            stmt = stmt.where(account.removed_at.is_(None))
        with engine.connect() as conn:
            return list(conn.execute(stmt).mappings())

    @routes.post("", status_code=201)
    def create_user(request: Request, body: CreateUser):
        with engine.begin() as conn:
            serial_write(conn)
            actor = service.current(request, conn=conn)
            if conn.scalar(select(account.id).where(account.username == body.username, account.removed_at.is_(None))):
                raise HTTPException(409, "Bu kullanıcı adı kullanımda.")
            row = conn.execute(accounts.insert().values(
                username=body.username, role="user", password_hash="", must_change_password=True,
                created_at=auth.current_time(), mfa_required=body.mfa_required, **profile_values(body),
            ).returning(*auth.ACCOUNT_FIELDS, account.created_at)).mappings().one()
            auth.audit(conn, actor["id"], row["id"], "create_user")
            return {**row, "password_link": auth.issue_password_link(conn, row["id"])}

    @routes.patch('/{user_id}')
    def update_profile(request: Request, user_id: AccountId, body: ProfileEdit):
        values = profile_values(body)
        for name in ('country', 'position'):
            if name not in body.model_fields_set:
                values.pop(name)
        with engine.connect() as conn:
            original = managed_user(conn, user_id, active=True).email
        if original != values['email'] and body.current_password is None:
            raise HTTPException(403, 'E-posta adresini değiştirmek için yönetici parolanızı girin.')
        encoded = service.verify_password(request, body.current_password) if body.current_password else None
        with engine.begin() as conn:
            serial_write(conn)
            actor = service.current(request, conn=conn)
            target = managed_user(conn, user_id, active=True)
            if target.email != values['email']:
                if encoded is None:
                    raise HTTPException(403, 'E-posta adresini değiştirmek için yönetici parolanızı girin.')
                actor = elevated(request, conn, encoded, body.code)
                values['email_verified'] = None if target.email_verified is None else False
                conn.execute(account_password_links.delete().where(account_password_links.c.account_id == user_id))
            conn.execute(accounts.update().where(account.id == user_id).values(**values))
            auth.audit(conn, actor['id'], user_id, 'update_profile')
        return values

    @routes.post('/{user_id}/security')
    def manage_security(request: Request, user_id: AccountId, body: SecurityChange):
        encoded = service.verify_password(request, body.current_password)
        with engine.begin() as conn:
            serial_write(conn)
            actor = elevated(request, conn, encoded, body.code)
            target = managed_user(conn, user_id, active=True)
            operation = body.operation
            if target.role == 'admin':
                raise HTTPException(409, 'Yönetici hesabının güvenliğini hesap menüsünden değiştirin.')
            if operation == 'reset_mfa':
                reset_factor(conn, user_id, required=target.mfa_required or target.mfa_enabled)
            elif operation in {'require_mfa', 'optional_mfa'}:
                conn.execute(accounts.update().where(account.id == user_id).values(mfa_required=operation == 'require_mfa'))
            else:
                conn.execute(accounts.update().where(account.id == user_id).values(
                    suspended_at=auth.current_time() if operation == 'suspend' else None))
            if operation == 'suspend':
                conn.execute(account_password_links.delete().where(account_password_links.c.account_id == user_id))
            if operation in {'suspend', 'require_mfa', 'reset_mfa'}:
                auth.revoke_sessions(conn, user_id)
            auth.audit(conn, actor['id'], user_id, operation)
        return {'updated': True}

    @routes.get('/events')
    def events(number: Page = 1, size: PageSize = 20, action: Annotated[str, Query(max_length=60)] = '',
               username: Annotated[str, Query(max_length=64)] = ''):
        actor = accounts.alias('actor')
        target = accounts.alias('target')
        stmt = select(audit.id, audit.action, audit.at, actor.c.username.label('actor'), target.c.username.label('target')).select_from(
            account_audit.join(actor, actor.c.id == audit.actor_id).join(target, target.c.id == audit.target_id)).order_by(audit.id.desc())
        if action:
            stmt = stmt.where(audit.action == action)
        if username.strip():
            name = username.strip().lower()
            stmt = stmt.where(actor.c.username.contains(name, autoescape=True) | target.c.username.contains(name, autoescape=True))
        with engine.connect() as conn:
            return page(conn, stmt, (number - 1) * size, size)

    @routes.get('/mail')
    def mail_status(request: Request):
        with engine.connect() as conn:
            stored = read_stored(conn)
            destination = managed_user(conn, request.state.account['id']).email
        base = {'test_destination': destination, 'links_enabled': bool(configured_public_url())}
        if stored:
            return {**base, **stored['config'], 'configured': True, 'source': 'panel',
                    'has_password': bool(stored['password_encrypted'])}
        settings = MailSettings.read()
        return {'configured': settings is not None, 'mode': settings.mode if settings else None,
                'links_enabled': bool(settings and settings.public_url), 'test_destination': destination,
                'host': settings.host if settings else '', 'port': settings.port if settings else None,
                'sender': settings.sender if settings else '', 'sender_name': settings.sender_name if settings else '',
                'username': settings.username if settings else '', 'has_password': bool(settings and settings.password),
                'source': ('panel' if settings.managed else 'environment') if settings else None}

    @routes.put('/mail', status_code=204)
    def save_mail(request: Request, body: SMTPConfig):
        encoded = service.verify_password(request, body.current_password)
        config = body.model_dump(include={'host', 'port', 'mode', 'sender', 'sender_name', 'username'})
        with engine.begin() as conn:
            serial_write(conn)
            actor = elevated(request, conn, encoded, body.code)
            stored = read_stored(conn)
            previous = stored['config'] if stored else None
            password = body.smtp_password
            encrypted = ''
            if body.username:
                if password:
                    encrypted = service.factor_cipher.encrypt(password.encode()).decode()
                elif previous and all(previous[key] == config[key] for key in ('host', 'port', 'mode', 'username')):
                    encrypted = stored['password_encrypted']
                if not encrypted:
                    raise HTTPException(422, 'SMTP sunucusu veya kullanıcı bilgisi için parola girin.')
            elif password:
                raise HTTPException(422, 'SMTP parolası kullanıyorsanız kullanıcı adı girin.')
            values = {'config': config, 'password_encrypted': encrypted}
            conn.execute(insert(smtp_settings).values(key=SETTINGS_KEY, **values).on_conflict_do_update(
                index_elements=[smtp_settings.c.key], set_=values))
            auth.audit(conn, actor['id'], actor['id'], 'smtp_settings_saved')

    @routes.post('/mail/test', status_code=204)
    def test_mail(request: Request, body: SMTPTest):
        encoded = service.verify_password(request, body.current_password)
        with engine.begin() as conn:
            serial_write(conn)
            actor = elevated(request, conn, encoded, body.code)
            settings = mail_settings(conn, required=True)
            recipient = body.recipient or managed_user(conn, actor['id']).email
            if not recipient:
                raise HTTPException(409, 'Önce hesaba geçerli bir e-posta adresi ekleyin.')
            auth.audit(conn, actor['id'], actor['id'], 'smtp_test_requested')
        try:
            settings.send(recipient, 'WireQuarry SMTP', 'WireQuarry SMTP bağlantısı çalışıyor. / WireQuarry SMTP is working.')
        except HTTPException:
            with engine.begin() as conn:
                auth.audit(conn, actor['id'], actor['id'], 'smtp_test_failed')
            raise
        with engine.begin() as conn:
            auth.audit(conn, actor['id'], actor['id'], 'smtp_test_sent')

    @routes.post('/{user_id}/mail', status_code=204)
    def send_account_link(request: Request, user_id: AccountId, body: ResetRequest):
        encoded = service.verify_password(request, body.current_password)
        with engine.begin() as conn:
            serial_write(conn)
            actor = elevated(request, conn, encoded, body.code)
            settings = mail_settings(conn, required=True)
            if not settings.public_url:
                raise HTTPException(409, 'Hesap e-postaları için WIREQUARRY_PUBLIC_URL ayarı gerekli.')
            target = managed_user(conn, user_id, active=True)
            if target.role == 'admin' or target.suspended_at:
                raise HTTPException(409, 'Bu hesaba parola bağlantısı gönderilemez.')
            if not target.email:
                raise HTTPException(409, 'Önce hesaba geçerli bir e-posta adresi ekleyin.')
            if target.email_verified is False:
                raise HTTPException(409, 'Doğrulanmamış e-posta adresine parola bağlantısı gönderilemez.')
            link = auth.issue_password_link(conn, user_id)
            auth.audit(conn, actor['id'], user_id, 'password_mail_requested')
        settings.send_link(target.email, target.locale, link['token'])
        with engine.begin() as conn:
            auth.audit(conn, actor['id'], user_id, 'password_mail_sent')

    @routes.get("/{user_id}/captures")
    def captures(user_id: AccountId, number: Page = 1, size: PageSize = 20):
        with engine.connect() as conn:
            managed_user(conn, user_id)
            stmt = select(capture.id, capture.filename, capture.status, capture.hidden_at,
                          capture.imported_at, capture.total_packets, capture.file_size).where(
                capture.owner_id == user_id, func.coalesce(capture.is_demo, 0) == 0,
            ).order_by(capture.id.desc())
            return page(conn, stmt, (number - 1) * size, size)

    @routes.get("/{user_id}/audit")
    def history(user_id: AccountId, number: Page = 1, size: PageSize = 20):
        with engine.connect() as conn:
            managed_user(conn, user_id)
            stmt = select(audit.id, audit.action, audit.at, account.username.label("actor")).join(
                accounts, account.id == audit.actor_id,
            ).where(audit.target_id == user_id).order_by(audit.id.desc())
            return page(conn, stmt, (number - 1) * size, size)

    @routes.post("/{user_id}/password-link")
    def reset_password(request: Request, user_id: AccountId, body: ResetRequest):
        encoded = service.verify_password(request, body.current_password)
        with engine.begin() as conn:
            serial_write(conn)
            actor = elevated(request, conn, encoded, body.code)
            target = managed_user(conn, user_id, active=True)
            if target.role == "admin":
                raise HTTPException(409, "Yönetici hesabının parolasını hesap menüsünden değiştirin.")
            if target.suspended_at:
                raise HTTPException(409, 'Bu hesaba parola bağlantısı gönderilemez.')
            result = auth.issue_password_link(conn, user_id)
            auth.audit(conn, actor["id"], user_id, "issue_password_link")
            return result

    @routes.post("/{user_id}/revoke-sessions")
    def close_sessions(request: Request, user_id: AccountId, body: ResetRequest | None = None):
        encoded = service.verify_password(request, body.current_password) if body else None
        with engine.begin() as conn:
            serial_write(conn)
            actor = service.current(request, conn=conn)
            if actor['mfa_enabled']:
                if not body:
                    raise HTTPException(403, 'Yönetici parolanızı ve doğrulama kodunu girin.')
                actor = elevated(request, conn, encoded, body.code)
            target = managed_user(conn, user_id, active=True)
            if target.role == "admin":
                raise HTTPException(409, "Yönetici oturumunu hesap menüsünden kapatın.")
            count = auth.revoke_sessions(conn, user_id)
            auth.audit(conn, actor["id"], user_id, "revoke_sessions")
            return {"revoked": count}

    @routes.delete("/{user_id}", status_code=204)
    def remove_user(request: Request, user_id: AccountId, body: ResetRequest | None = None):
        encoded = service.verify_password(request, body.current_password) if body else None
        with engine.begin() as conn:
            serial_write(conn)
            actor = service.current(request, conn=conn)
            if actor['mfa_enabled']:
                if not body:
                    raise HTTPException(403, 'Yönetici parolanızı ve doğrulama kodunu girin.')
                actor = elevated(request, conn, encoded, body.code)
            target = managed_user(conn, user_id, active=True)
            if target.role == "admin":
                raise HTTPException(409, "Yönetici hesabı kaldırılamaz.")
            conn.execute(accounts.update().where(account.id == user_id)
                         .values(removed_at=auth.current_time(), password_hash="", temporary_expires_at=None))
            conn.execute(account_password_links.delete().where(account_password_links.c.account_id == user_id))
            auth.revoke_sessions(conn, user_id)
            reset_factor(conn, user_id, required=False)
            auth.audit(conn, actor["id"], user_id, "remove_user")

    return routes
