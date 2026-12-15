"""Authenticator enrollment, recovery and browser session controls."""
import base64
import hmac
import io
import os
import re
from hashlib import sha256
from secrets import token_bytes
from time import time
from typing import Annotated
from urllib.parse import quote, urlencode

import qrcode
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from qrcode.image.svg import SvgPathFillImage
from sqlalchemy import select

from .database import insert, serial_write
from .models import account_factors, account_sessions, accounts, smtp_settings

Code = Annotated[str, Field(min_length=1, max_length=64)]
MFA_CHALLENGE = "İkinci doğrulama kodunu girin."
MFA_INVALID = "Doğrulama kodu geçersiz veya kullanılmış."
MFA_REQUIRED = "Devam etmek için iki adımlı doğrulamayı kurun."
KEY_NAME = "account-factor.key"


def factor_key(directory, engine):
    path = directory / KEY_NAME
    if not path.exists():
        with engine.connect() as conn:
            enrolled = conn.scalar(select(account_factors.c.account_id).limit(1)) is not None
            smtp_secret = conn.scalar(select(smtp_settings.c.key).where(smtp_settings.c.password_encrypted != '').limit(1))
            if enrolled or smtp_secret is not None:
                raise RuntimeError("The account encryption key is missing. Restore it from the workspace backup.")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(Fernet.generate_key())
    return Fernet(path.read_bytes())


def factor_row(conn, account_id):
    return conn.execute(select(account_factors).where(account_factors.c.account_id == account_id)).mappings().one_or_none()


def digits(secret, step):
    mac = hmac.digest(secret, step.to_bytes(8, 'big'), 'sha1')
    offset = mac[-1] & 15
    return f"{(int.from_bytes(mac[offset:offset + 4], 'big') & 0x7fffffff) % 1_000_000:06d}"


def check_step(cipher, factor, code):
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    try:
        secret = cipher.decrypt(factor['secret'].encode())
    except InvalidToken:
        raise HTTPException(503, "İkinci doğrulama şu anda kullanılamıyor.") from None
    step = int(time()) // 30
    for candidate in (step, step - 1, step + 1):
        if factor['last_step'] is None or candidate > factor['last_step']:
            if hmac.compare_digest(digits(secret, candidate), code):
                return candidate
    return None


def recovery_digest(code):
    return sha256(code.encode()).hexdigest()


def recovery_codes():
    return ['-'.join(re.findall('....', token_bytes(12).hex().upper())) for _ in range(10)]


def verify_factor(conn, service, account, supplied, *, allow_recovery=False):
    if not account['mfa_enabled']:
        return None
    if not supplied:
        raise HTTPException(403, MFA_CHALLENGE)
    table = account_factors.c
    row = factor_row(conn, account['id'])
    if row is None or row['pending_until'] is not None:
        raise HTTPException(503, "İkinci doğrulama şu anda kullanılamıyor.")
    code = supplied.strip().upper()
    statement = account_factors.update().where(table.account_id == account['id'])
    if (step := check_step(service.factor_cipher, row, code)) is not None:
        conn.execute(statement.values(last_step=step))
        return 'totp'
    if allow_recovery and re.fullmatch('[0-9A-F-]+', code):
        key = recovery_digest(code.replace('-', ''))
        if any(hmac.compare_digest(key, item) for item in row['recovery']):
            conn.execute(statement.values(recovery=[item for item in row['recovery'] if item != key]))
            return 'recovery'
    raise HTTPException(403, MFA_INVALID)


def reset_factor(conn, account_id, *, required):
    conn.execute(account_factors.delete().where(account_factors.c.account_id == account_id))
    conn.execute(accounts.update().where(accounts.c.id == account_id).values(mfa_enabled=False, mfa_required=required))


def session_reference(key):
    return sha256(key.encode()).hexdigest()


def router(service):
    from . import accounts as auth

    class Verification(BaseModel):
        model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
        current_password: auth.CurrentPassword
        code: Code | None = None

    class Confirm(BaseModel):
        model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
        code: Code

    routes = APIRouter(prefix='/auth/security', max_body_size=8192)

    @routes.get('')
    def status(request: Request):
        account = request.state.account
        with service.engine.connect() as conn:
            row = factor_row(conn, account['id']) if account['mfa_enabled'] else None
        return {'enabled': account['mfa_enabled'], 'required': account['mfa_required'],
                'recovery_remaining': len(row['recovery']) if row else 0}

    @routes.post('/enroll')
    def enroll(request: Request, body: Verification):
        expected_hash = service.verify_password(request, body.current_password)
        secret = token_bytes(20)
        encoded = base64.b32encode(secret).decode()
        now = int(time())
        with service.engine.begin() as conn:
            serial_write(conn)
            actor = service.reauthenticated(request, conn, expected_hash, allow_mfa_setup=True)
            if actor['mfa_enabled']:
                raise HTTPException(409, 'İki adımlı doğrulama zaten açık.')
            values = {'secret': service.factor_cipher.encrypt(secret).decode(), 'pending_until': now + 600,
                      'last_step': None, 'recovery': []}
            conn.execute(insert(account_factors).values(account_id=actor['id'], **values).on_conflict_do_update(
                index_elements=[account_factors.c.account_id], set_=values))
        uri = f"otpauth://totp/WireQuarry:{quote(actor['username'], safe='')}?" + urlencode({'secret': encoded, 'issuer': 'WireQuarry'})
        image = io.BytesIO()
        qrcode.make(uri, image_factory=SvgPathFillImage, box_size=5).save(image)
        return {'secret': encoded, 'qr': 'data:image/svg+xml;base64,' + base64.b64encode(image.getvalue()).decode()}

    @routes.post('/confirm')
    def confirm(request: Request, body: Confirm):
        service.limit_sensitive(request, 'mfa_enrollment')
        codes = recovery_codes()
        with service.engine.begin() as conn:
            serial_write(conn)
            actor = service.current(request, conn=conn, allow_mfa_setup=True)
            row = factor_row(conn, actor['id'])
            if actor['mfa_enabled'] or not row or not row['pending_until'] or row['pending_until'] <= int(time()):
                raise HTTPException(409, 'Kurulumun süresi doldu. Yeniden başlatın.')
            step = check_step(service.factor_cipher, row, body.code.strip())
            if step is None:
                raise HTTPException(403, MFA_INVALID)
            conn.execute(account_factors.update().where(account_factors.c.account_id == actor['id']).values(
                pending_until=None, last_step=step, recovery=[recovery_digest(code.replace('-', '')) for code in codes]))
            conn.execute(accounts.update().where(accounts.c.id == actor['id']).values(mfa_enabled=True))
            conn.execute(account_sessions.delete().where(account_sessions.c.account_id == actor['id'],
                         account_sessions.c.digest != auth.session_digest(request)))
            auth.audit(conn, actor['id'], actor['id'], 'enable_mfa')
        return {'recovery_codes': codes}

    @routes.post('/recovery-codes')
    def replace_recovery(request: Request, body: Verification):
        expected_hash = service.verify_password(request, body.current_password)
        codes = recovery_codes()
        with service.engine.begin() as conn:
            serial_write(conn)
            actor = service.reauthenticated(request, conn, expected_hash)
            if not actor['mfa_enabled']:
                raise HTTPException(409, 'Önce iki adımlı doğrulamayı açın.')
            verify_factor(conn, service, actor, body.code)
            conn.execute(account_factors.update().where(account_factors.c.account_id == actor['id']).values(
                recovery=[recovery_digest(code.replace('-', '')) for code in codes]))
            auth.audit(conn, actor['id'], actor['id'], 'rotate_recovery_codes')
        return {'recovery_codes': codes}

    @routes.post('/disable', status_code=204)
    def disable(request: Request, body: Verification):
        expected_hash = service.verify_password(request, body.current_password)
        with service.engine.begin() as conn:
            serial_write(conn)
            actor = service.reauthenticated(request, conn, expected_hash)
            if not actor['mfa_enabled'] or actor['mfa_required']:
                raise HTTPException(409, 'Bu hesapta iki adımlı doğrulama kapatılamaz.')
            verify_factor(conn, service, actor, body.code)
            reset_factor(conn, actor['id'], required=False)
            conn.execute(account_sessions.delete().where(account_sessions.c.account_id == actor['id'],
                         account_sessions.c.digest != auth.session_digest(request)))
            auth.audit(conn, actor['id'], actor['id'], 'disable_mfa')

    @routes.get('/sessions')
    def list_sessions(request: Request):
        account_id = request.state.account['id']
        current = auth.session_digest(request)
        with service.engine.connect() as conn:
            rows = conn.execute(select(account_sessions).where(account_sessions.c.account_id == account_id,
                                account_sessions.c.expires_at > int(time())).order_by(account_sessions.c.expires_at.desc())).mappings()
            return [{'id': session_reference(row['digest']), 'is_current': row['digest'] == current,
                     'created_at': row['created_at'], 'expires_at': row['expires_at'], 'user_agent': row['user_agent']} for row in rows]

    @routes.delete('/sessions/{reference}', status_code=204)
    def close_session(request: Request, reference: Annotated[str, Field(pattern='^[a-f0-9]{64}$')]):
        current = auth.session_digest(request)
        with service.engine.begin() as conn:
            serial_write(conn)
            actor = service.current(request, conn=conn)
            rows = conn.scalars(select(account_sessions.c.digest).where(account_sessions.c.account_id == actor['id'],
                                account_sessions.c.expires_at > int(time()))).all()
            key = next((key for key in rows if key != current and hmac.compare_digest(session_reference(key), reference)), None)
            if key is None:
                raise HTTPException(404, 'Başka bir açık oturum bulunamadı.')
            conn.execute(account_sessions.delete().where(account_sessions.c.digest == key))
            auth.audit(conn, actor['id'], actor['id'], 'revoke_one_session')

    return routes
