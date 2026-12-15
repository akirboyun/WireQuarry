"""Mail submission through a configured TLS relay."""
import os
import re
import smtplib
import socket
import ssl
from dataclasses import dataclass
from email.headerregistry import Address
from email.message import EmailMessage
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from sqlalchemy import select

from .models import smtp_settings

ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}")
HOST_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
PRIVATE_RELAY_RANGES = tuple(map(ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')))
SETTINGS_KEY = 'smtp'
SUBMISSION_FAILURE = 'E-posta gönderilemedi. SMTP ayarlarını kontrol edin.'


def valid_address(value):
    return len(value) <= 254 and ADDRESS.fullmatch(value) and '..' not in value and not value.startswith('.') and '.@' not in value


def relay_address_allowed(value):
    address = ip_address(value)
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_multicast or address.is_link_local or address.is_loopback or address.is_unspecified or address.is_reserved:
        return False
    return address.is_global or any(address in network for network in PRIVATE_RELAY_RANGES)


def valid_relay_host(host):
    if '%' in host:
        return False
    try:
        return relay_address_allowed(host)
    except ValueError:
        return host not in {'localhost', 'localhost.localdomain'} and all(HOST_LABEL.fullmatch(label) for label in host.split('.'))


def relay_socket(host, port, timeout):
    # Resolve once and connect to that address. The caller still verifies the original TLS hostname.
    for family, kind, protocol, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if not relay_address_allowed(address[0]):
            continue
        connection = socket.socket(family, kind, protocol)
        try:
            connection.settimeout(timeout)
            connection.connect(address)
            return connection
        except OSError:
            connection.close()
            raise
    raise OSError('No permitted SMTP relay address')


class ManagedSMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        return relay_socket(host, port, timeout)


class ManagedSMTPSSL(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        with relay_socket(host, port, timeout) as connection:
            return self.context.wrap_socket(connection, server_hostname=self._host)


def configured_public_url():
    url = os.environ.get('WIREQUARRY_PUBLIC_URL', '').strip()
    try:
        origin = urlsplit(url)
        if (origin.scheme == 'https' and origin.hostname and not origin.username and not origin.password
                and not origin.query and not origin.fragment and origin.path in {'', '/'}
                and (origin.port is None or origin.port > 0) and not any(char.isspace() for char in url)):
            return url.rstrip('/')
    except ValueError:
        pass
    return ''


def read_stored(conn):
    return conn.execute(select(smtp_settings).where(smtp_settings.c.key == SETTINGS_KEY)).mappings().one_or_none()


@dataclass(frozen=True)
class MailSettings:
    host: str
    port: int
    mode: str
    sender: str
    username: str
    password: str
    public_url: str
    sender_name: str = ''
    managed: bool = False

    @classmethod
    def read(cls):
        def setting(name):
            return os.environ.get(f'WIREQUARRY_SMTP_{name}', '').strip()

        host, mode, sender = setting('HOST'), setting('MODE') or 'tls', setting('FROM')
        username, password = setting('USERNAME'), os.environ.get('WIREQUARRY_SMTP_PASSWORD', '')
        try:
            port = int(setting('PORT') or (465 if mode == 'tls' else 587))
            if not (host and valid_address(sender) and 0 < port <= 65535 and mode in {'tls', 'starttls'}
                    and bool(username) == bool(password)):
                return None
        except ValueError:
            return None
        return cls(host, port, mode, sender, username, password, configured_public_url())

    @classmethod
    def from_saved(cls, row, cipher):
        if not row:
            return cls.read()
        try:
            password = cipher.decrypt(row['password_encrypted'].encode()).decode() if row['password_encrypted'] else ''
        except (InvalidToken, UnicodeError):
            raise HTTPException(503, 'Kayıtlı SMTP parolası okunamadı.') from None
        return cls(**row['config'], password=password, public_url=configured_public_url(), managed=True)

    def send(self, destination, subject, body):
        if not valid_address(destination):
            raise HTTPException(409, 'Önce hesaba geçerli bir e-posta adresi ekleyin.')
        message = EmailMessage()
        message['From'] = Address(display_name=self.sender_name, addr_spec=self.sender)
        message['To'] = destination
        message['Subject'] = subject
        message.set_content(body)
        context = ssl.create_default_context()
        # Operators may trust a private enterprise CA without changing system trust.
        if ca := os.environ.get('WIREQUARRY_SMTP_CA_FILE'):
            try:
                context.load_verify_locations(cafile=ca)
            except OSError:
                raise HTTPException(502, SUBMISSION_FAILURE) from None
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            if self.mode == 'tls':
                client = ManagedSMTPSSL if self.managed else smtplib.SMTP_SSL
                relay = client(self.host, self.port, timeout=8, context=context)
            else:
                client = ManagedSMTP if self.managed else smtplib.SMTP
                relay = client(self.host, self.port, timeout=8)
            with relay:
                if self.mode == 'starttls':
                    relay.starttls(context=context)
                if self.username:
                    relay.login(self.username, self.password)
                relay.send_message(message)
        except (OSError, smtplib.SMTPException, UnicodeError):
            raise HTTPException(502, SUBMISSION_FAILURE) from None

    def send_link(self, recipient, locale, token):
        if not self.public_url:
            raise HTTPException(409, 'Hesap e-postaları için WIREQUARRY_PUBLIC_URL ayarı gerekli.')
        link = f'{self.public_url}/#hesap-parolasi={token}'
        if locale == 'en':
            subject = 'Set your WireQuarry password'
            message = f'Open the link to set your password. You can use it once within 30 minutes.\n\n{link}'
        else:
            subject = 'WireQuarry parolanızı belirleyin'
            message = f'Parolanızı belirlemek için bağlantıyı açın. Bağlantıyı 30 dakika içinde bir kez kullanabilirsiniz.\n\n{link}'
        self.send(recipient, subject, message)
