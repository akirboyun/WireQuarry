from secrets import token_hex
import base64
from contextlib import closing

from fastapi.testclient import TestClient
from sqlalchemy import select

from conftest import LocalTestClient, TEST_HEADERS, TEST_PASSWORD
from wirequarry import account_security as security
from wirequarry.main import create_app
from wirequarry.models import account_factors, accounts, connect

PASSWORD = token_hex(20) + "Aa1!"
PEER = ('127.0.0.1', 50000)


def browser(app):
    return TestClient(app, client=PEER, headers=TEST_HEADERS)


def login(client, name='alex', code=None):
    return client.post('/auth/login', json={'username': name, 'password': PASSWORD, 'code': code})


def create_user(admin, app, required=True):
    response = admin.post('/auth/users', json={'username': 'alex', 'first_name': 'Alex', 'last_name': 'Kaya',
                          'organization': 'Network Lab', 'email': 'alex@example.test', 'locale': 'en', 'mfa_required': required})
    assert response.status_code == 201, response.text
    result = response.json()
    client = browser(app)
    assert client.post('/auth/password-link', json={'token': result['password_link']['token'], 'new_password': PASSWORD}).is_success
    return client, result['id']


def test_mfa_enrollment_one_time_codes_recovery_and_admin_reset(tmp_path, monkeypatch):
    app = create_app(tmp_path)
    clock = [int(security.time())]
    monkeypatch.setattr(security, 'time', lambda: clock[0])
    with LocalTestClient(app) as admin:
        user, identifier = create_user(admin, app)
        target = f'/auth/users/{identifier}'
        with closing(user), browser_client(app) as second:
            assert login(user).is_success
            assert user.get('/workspace').status_code == 403
            assert user.get('/auth/users/events').status_code == 403
            pending = user.post('/auth/security/enroll', json={'current_password': PASSWORD})
            assert pending.is_success, pending.text
            enrollment = pending.json()
            assert enrollment['qr'].startswith('data:image/svg+xml;base64,')
            assert base64.b64decode(enrollment['qr'].split(',')[1]).startswith(b'<')
            secret = base64.b32decode(enrollment['secret'])
            challenge = security.digits(secret, clock[0] // 30)
            confirmed = user.post('/auth/security/confirm', json={'code': challenge})
            assert confirmed.is_success, confirmed.text
            codes = confirmed.json()['recovery_codes']
            assert len(codes) == len(set(codes)) == 10
            assert user.get('/workspace').is_success
            assert user.post('/auth/security/disable', json={'current_password': PASSWORD, 'code': challenge}).status_code == 409
            missing = login(second)
            assert missing.status_code == 403 and missing.json()['detail'] == security.MFA_CHALLENGE
            assert second.get('/auth/me').json()['account'] is None
            assert login(second, code=challenge).json()['detail'] == security.MFA_INVALID
            clock[0] += 30
            assert login(second, code=security.digits(secret, clock[0] // 30)).is_success
            sessions = user.get('/auth/security/sessions').json()
            other = next(item for item in sessions if not item['is_current'])
            assert user.delete('/auth/security/sessions/' + other['id']).is_success
            assert second.get('/workspace').status_code == 401
            assert login(second, code=codes[0]).is_success
            assert login(second, code=codes[0]).status_code == 403
            assert second.get('/auth/security').json()['recovery_remaining'] == 9
            with connect(tmp_path / 'packetlens.sqlite3').connect() as conn:
                factor = conn.execute(select(account_factors)).mappings().one()
                assert enrollment['secret'] not in factor['secret']
                assert codes[0] not in str(factor['recovery'])
                assert (tmp_path / security.KEY_NAME).stat().st_mode & 0o777 == 0o600
            assert admin.post(target + '/security', json={'operation': 'reset_mfa', 'current_password': TEST_PASSWORD}).is_success
            assert user.get('/workspace').status_code == second.get('/workspace').status_code == 401
            assert login(second).json()['account']['mfa_required'] is True
            assert second.get('/workspace').status_code == 403
        audit = admin.get('/auth/users/events?action=use_recovery_code').json()['items']
        assert len(audit) == 1 and audit[0]['target'] == 'alex'


def browser_client(app):
    return closing(browser(app))


def test_profile_suspension_email_and_legacy_sample_history(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setenv('WIREQUARRY_SMTP_HOST', 'relay.example.test')
    monkeypatch.setenv('WIREQUARRY_SMTP_FROM', 'wirequarry@example.test')
    monkeypatch.setenv('WIREQUARRY_PUBLIC_URL', 'https://wirequarry.example.test')
    monkeypatch.setattr('wirequarry.account_mail.MailSettings.send', lambda self, *args: sent.append(args))
    app = create_app(tmp_path)
    with LocalTestClient(app) as admin:
        admin_id = admin.get('/auth/me').json()['account']['id']
        with connect(tmp_path / 'packetlens.sqlite3').begin() as conn:
            conn.execute(accounts.update().where(accounts.c.id == admin_id).values(has_uploaded=True))
        workspace = admin.get('/workspace').json()
        assert workspace['sample_available'] and not workspace['has_own_capture']
        user, identifier = create_user(admin, app, required=False)
        target = f'/auth/users/{identifier}'
        credentials = {'current_password': TEST_PASSWORD}
        with closing(user):
            assert login(user).is_success
            body = {'first_name': 'Alex', 'last_name': 'Kaya', 'email': 'new@example.test', 'locale': 'en'}
            assert admin.patch(target, json=body).status_code == 403
            assert admin.patch(target, json={**body, **credentials}).is_success
            response = admin.post(target + '/mail', json=credentials)
            assert response.is_success, response.text
            address, title, message = sent[0]
            assert address == 'new@example.test' and title == 'Set your WireQuarry password'
            assert 'https://wirequarry.example.test/#hesap-parolasi=' in message
            assert admin.post(target + '/security', json={'operation': 'suspend', **credentials}).is_success
            assert user.get('/workspace').status_code == 401
            assert login(user).status_code == 401
            assert admin.post(target + '/mail', json=credentials).status_code == 409
            assert admin.post(target + '/security', json={'operation': 'activate', **credentials}).is_success
            assert login(user).is_success
            assert user.get('/auth/users/mail').status_code == 403
        result = next(row for row in admin.get('/auth/users').json() if row['id'] == identifier)
        assert result['last_name'] == 'Kaya' and result['email'] == 'new@example.test'
        assert 'password_hash' not in result


def test_smtp_submits_only_after_verified_tls(tmp_path, monkeypatch):
    import socket
    import ssl
    from datetime import datetime, timedelta, timezone
    from threading import Thread

    import pytest
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from wirequarry.account_mail import MailSettings

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
                   .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / 'fixture.crt', tmp_path / 'fixture.key'
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                         serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    monkeypatch.setenv('WIREQUARRY_SMTP_CA_FILE', str(cert_path))

    for mode in ('tls', 'starttls'):
        with socket.create_server(('127.0.0.1', 0)) as listener:
            listener.settimeout(4)
            received, errors = [], []

            def serve():
                try:
                    peer, _ = listener.accept()
                    peer.settimeout(4)
                    encrypted = mode == 'tls'
                    if encrypted:
                        peer = context.wrap_socket(peer, server_side=True)
                    peer.sendall(b'220 local fixture\r\n')
                    stream = peer.makefile('rb')
                    try:
                        while line := stream.readline():
                            command = line.split(maxsplit=1)[0].upper()
                            if command == b'EHLO':
                                peer.sendall(b'250-local fixture\r\n250 STARTTLS\r\n' if not encrypted else b'250 local fixture\r\n')
                            elif command == b'STARTTLS':
                                peer.sendall(b'220 start TLS\r\n')
                                stream.close()
                                peer = context.wrap_socket(peer, server_side=True)
                                stream = peer.makefile('rb')
                                encrypted = True
                            elif command in (b'MAIL', b'RCPT'):
                                assert encrypted
                                peer.sendall(b'250 OK\r\n')
                            elif command == b'DATA':
                                assert encrypted
                                peer.sendall(b'354 end with dot\r\n')
                                while (data := stream.readline()) != b'.\r\n':
                                    assert data
                                    received.append(data)
                                peer.sendall(b'250 accepted\r\n')
                            elif command == b'QUIT':
                                peer.sendall(b'221 closed\r\n')
                                return
                    finally:
                        stream.close()
                        peer.close()
                except Exception as error:
                    errors.append(error)

            worker = Thread(target=serve, daemon=True)
            worker.start()
            settings = MailSettings('localhost', listener.getsockname()[1], mode, 'sender@example.test',
                                    '', '', 'https://wirequarry.example.test')
            settings.send('recipient@example.test', 'TLS fixture', 'Synthetic email')
            worker.join(5)
            assert not worker.is_alive() and not errors
            assert b'To: recipient@example.test' in b''.join(received)
    monkeypatch.setenv('WIREQUARRY_SMTP_CA_FILE', str(tmp_path / 'missing.crt'))
    with pytest.raises(Exception, match='SMTP ayarlarını kontrol edin') as rejected:
        settings.send('recipient@example.test', 'TLS fixture', 'Synthetic email')
    assert rejected.value.status_code == 502


def test_admin_smtp_preferences_encrypt_credentials_and_require_reauthentication(tmp_path, monkeypatch):
    from wirequarry.models import smtp_settings

    messages = []
    monkeypatch.setenv('WIREQUARRY_PUBLIC_URL', 'https://wirequarry.example.test')
    monkeypatch.setenv('WIREQUARRY_SMTP_HOST', 'fallback.example.test')
    monkeypatch.setenv('WIREQUARRY_SMTP_FROM', 'sender@example.test')
    monkeypatch.setattr('wirequarry.account_mail.MailSettings.send', lambda settings, *message:
                        messages.append((settings.host, settings.password, *message)))
    app = create_app(tmp_path)
    endpoint = '/auth/users/mail'
    secret = 'synthetic-SMTP-password'
    credentials = {'current_password': TEST_PASSWORD}
    config = {'host': 'smtp.example.test', 'port': 587, 'mode': 'starttls',
              'sender': 'sender@example.test', 'sender_name': 'WireQuarry test',
              'username': 'mail-account', 'smtp_password': secret}
    with LocalTestClient(app) as admin:
        assert admin.get(endpoint).json()['source'] == 'environment'
        assert admin.put(endpoint, json=config).status_code == 422
        assert admin.put(endpoint, json={**config, 'current_password': 'wrong-password'}).status_code == 403
        assert admin.put(endpoint, json={**config, **credentials}).status_code == 204
        saved = admin.get(endpoint).json()
        assert saved['source'] == 'panel' and saved['links_enabled'] and saved['has_password']
        assert saved['host'] == config['host'] and saved['sender_name'] == config['sender_name']
        assert secret not in str(saved)
        db = connect(tmp_path / 'packetlens.sqlite3')
        with db.connect() as conn:
            row = conn.execute(select(smtp_settings)).mappings().one()
            assert row['password_encrypted'] and secret not in str(row)
        db.dispose()
        assert admin.put(endpoint, json={**config, **credentials, 'smtp_password': '', 'sender_name': 'New sender'}).is_success
        changed_host = admin.put(endpoint, json={**config, **credentials, 'smtp_password': '', 'host': 'other.example.test'})
        assert changed_host.status_code == 422
        assert admin.put(endpoint, json={**config, **credentials, 'host': '127.0.0.1'}).status_code == 422
        assert admin.put(endpoint, json={**config, **credentials, 'host': '169.254.169.254'}).status_code == 422
        assert admin.post(endpoint + '/test', json={**credentials, 'recipient': 'test@example.test'}).is_success
        assert messages[0][:3] == ('smtp.example.test', secret, 'test@example.test')
        user, _ = create_user(admin, app, required=False)
        with closing(user):
            assert login(user).is_success
            assert user.get(endpoint).status_code == user.put(endpoint, json={**config, **credentials}).status_code == 403
    with LocalTestClient(create_app(tmp_path)) as admin:
        saved = admin.get(endpoint).json()
        assert saved['sender_name'] == 'New sender' and saved['has_password']
        assert admin.post(endpoint + '/test', json={**credentials, 'recipient': 'test@example.test'}).is_success
        assert messages[-1][:3] == ('smtp.example.test', secret, 'test@example.test')


def test_old_tour_completion_does_not_skip_new_tour(tmp_path):
    with LocalTestClient(create_app(tmp_path)) as admin:
        db = connect(tmp_path / 'packetlens.sqlite3')
        with db.begin() as conn:
            conn.execute(accounts.update().where(accounts.c.role == 'admin').values(tour_seen=True, tour_version=2))
        db.dispose()
        assert not admin.get('/workspace').json()['tour_seen']
        assert admin.post('/workspace/tour').is_success
        assert admin.get('/workspace').json()['tour_seen']


def test_password_policy_requires_current_admin_factor(tmp_path, monkeypatch):
    clock = [int(security.time())]
    monkeypatch.setattr(security, "time", lambda: clock[0])
    with LocalTestClient(create_app(tmp_path)) as admin:
        auth = {"current_password": TEST_PASSWORD}
        secret = base64.b32decode(admin.post("/auth/security/enroll", json=auth).json()["secret"])
        assert admin.post("/auth/security/confirm", json={"code": security.digits(secret, clock[0] // 30)}).is_success
        url = "/auth/users/password-policy"
        body = {**auth, "policy": {"minimum": 22}}
        assert admin.put(url, json=body).status_code == 403
        assert admin.get("/auth/password-policy").json()["minimum"] == 15
        clock[0] += 30
        body["code"] = security.digits(secret, clock[0] // 30)
        assert admin.put(url, json=body).is_success
        assert admin.get("/auth/password-policy").json()["minimum"] == 22
        assert admin.put(url, json=body).status_code == 403
