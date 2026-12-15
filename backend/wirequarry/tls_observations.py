"""Observations from visible TLS records. No decryption or active probes."""
import re
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache
from struct import unpack_from

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.oid import NameOID

from .analyzer import Recent
from .http_inspector import tls_client_hello

MAX_RECORD = 18432
MAX_HANDSHAKE = 128 * 1024
TLS_PORTS = {443, 465, 563, 636, 853, 989, 990, 993, 995, 8443}
WEAK_CIPHERS = frozenset({
    0x0003, 0x0004, 0x0005, 0x0008, 0x0009, 0x000A, 0x000B, 0x000C, 0x000D,
    0x000E, 0x000F, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016,
    0x0017, 0x0018, 0x0019, 0x001A, 0x001B, 0x0020, 0x0023, 0x0026, 0x0029,
    0x002B, 0x008A, 0x008B, 0x008E, 0x008F, 0x0092, 0x0093, 0xC002, 0xC003,
    0xC007, 0xC008, 0xC00C, 0xC00D, 0xC011, 0xC012, 0xC016, 0xC017,
})


@dataclass
class TcpBuffer:
    data: bytes = b""
    next_seq: int | None = None

    def feed(self, pkt):
        sequence, data = pkt.seq, pkt.payload
        if self.next_seq is not None:
            delta = (sequence - self.next_seq + 2**31) % 2**32 - 2**31
            if delta < 0:
                data = data[-delta:]
                if not data:
                    return False
            elif delta > 0:
                self.data = b""
        self.next_seq = (sequence + len(pkt.payload)) % 2**32
        self.data += data
        return True


@dataclass
class TlsDirection:
    records: TcpBuffer = field(default_factory=TcpBuffer)
    handshakes: bytes = b""
    protected: bool = False


@dataclass
class TlsStream:
    client: tuple | None = None
    server: tuple | None = None
    server_name: str | None = None
    negotiated: bool = False
    selected_version: tuple | None = None
    outcome: bool = False
    directions: dict = field(default_factory=dict)


def selected_parameters(body):
    if len(body) < 38 or body[0] != 3 or body[34] > 32:
        return None
    offset = 35 + body[34]
    if offset + 3 > len(body):
        return None
    version, cipher = tuple(body[:2]), unpack_from("!H", body, offset)[0]
    offset += 3
    if offset == len(body):
        return version, cipher
    if offset + 2 > len(body) or offset + 2 + unpack_from("!H", body, offset)[0] != len(body):
        return None
    offset += 2
    while offset + 4 <= len(body):
        tag, size = unpack_from("!HH", body, offset)
        offset += 4
        if offset + size > len(body):
            return None
        if tag == 43 and size == 2:
            version = tuple(body[offset:offset + 2])
        offset += size
    return (version, cipher) if offset == len(body) else None


def host_matches(host, name):
    host, name = host.lower().rstrip("."), name.lower().rstrip(".")
    if name.startswith("*."):
        return bool(re.fullmatch(r"[a-z0-9-]+\." + re.escape(name[2:]), host))
    return host == name


@lru_cache(maxsize=128)
def leaf_facts(der):
    try:
        certificate = x509.load_der_x509_certificate(der)
        try:
            names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
                x509.DNSName,
            )
        except x509.ExtensionNotFound:
            names = [attr.value for attr in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        verified = False
        if certificate.subject == certificate.issuer:
            try:
                certificate.verify_directly_issued_by(certificate)
                verified = True
            except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
                pass
        return (certificate.not_valid_after_utc.timestamp(),
                certificate.not_valid_after_utc - certificate.not_valid_before_utc < timedelta(days=7), names, verified)
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType, UnsupportedAlgorithm):
        return None


class TlsObservations:
    def __init__(self, enabled):
        self.events = enabled
        self.streams = Recent(512)
        self.fingerprints = Recent(8192)
        self.certificates = bool(enabled & {"tls_self_signed", "tls_expired", "tls_short_cert", "tls_name_mismatch"})

    def inspect(self, pkt):
        data = pkt.payload
        if not self.events or not data or pkt.seq is None:
            return
        known = pkt.stream_key in self.streams
        if not known and not (data[:1] in (b"\x15", b"\x16") and (len(data) == 1 or data[1] == 3)):
            return
        stream = self.streams.get_or_create(pkt.stream_key, TlsStream)
        origin = pkt.endpoint(True)
        direction = stream.directions.setdefault(origin, TlsDirection())
        buffer = direction.records
        expected = buffer.next_seq
        if not buffer.feed(pkt):
            return
        if expected is not None and 0 < (pkt.seq - expected) % 2**32 < 2**31:
            direction.handshakes = b""
        while len(buffer.data) >= 5:
            kind, major, minor, size = unpack_from("!BBBH", buffer.data)
            if kind not in (20, 21, 22, 23, 24) or major != 3 or minor > 4 or not 0 < size <= MAX_RECORD:
                buffer.data = b""
                direction.handshakes = b""
                return
            if len(buffer.data) < 5 + size:
                return
            fragment, buffer.data = buffer.data[5:5 + size], buffer.data[5 + size:]
            if kind == 22 and not direction.protected:
                self.handshake(stream, direction, origin, fragment, pkt)
            elif kind == 21 and not direction.protected and fragment[:1] == b"\x02" and len(fragment) == 2:
                if not stream.outcome and stream.client and origin != stream.client:
                    pkt.protocol_events.update(("tls_handshake_outcome", "tls_handshake_failure"))
                    stream.outcome = True
            elif kind == 20 and fragment == b"\x01":
                direction.protected = True
                direction.handshakes = b""
            elif kind == 23 and stream.negotiated:
                pkt.protocol_events.add("tls_application_record")
                direction.protected = True
                if not stream.outcome and origin == stream.server:
                    pkt.protocol_events.add("tls_handshake_outcome")
                    stream.outcome = True

    def handshake(self, stream, direction, origin, fragment, pkt):
        data = direction.handshakes + fragment
        while len(data) >= 4:
            size = int.from_bytes(data[1:4], "big")
            if size > MAX_HANDSHAKE:
                data = b""
                break
            if len(data) < size + 4:
                break
            kind, body = data[0], data[4:size + 4]
            if kind == 1 and size + 4 <= 65535:
                record = b"\x16\x03\x01" + (size + 4).to_bytes(2, "big") + data[:size + 4]
                if hello := tls_client_hello(record, fingerprint="tls_repeated_ja3" in self.events):
                    self.client_hello(stream, origin, hello, pkt)
            elif kind == 2 and (settings := selected_parameters(body)):
                version, cipher = settings
                stream.server, stream.negotiated, stream.selected_version = origin, True, version
                if version in ((3, 1), (3, 2)):
                    pkt.protocol_events.add("tls_legacy_version")
                if cipher in WEAK_CIPHERS:
                    pkt.protocol_events.add("tls_weak_cipher")
            elif kind == 11 and self.certificates and origin == stream.server and stream.selected_version <= (3, 3):
                self.certificate(stream, body, pkt)
            data = data[size + 4:]
        direction.handshakes = data

    def client_hello(self, stream, origin, hello, pkt):
        name = hello.server_name
        if stream.client is None:
            stream.client = origin
            pkt.protocol_events.add("tls_client_start")
            if hello.fingerprint:
                key = pkt.src_ip, hello.fingerprint, int(pkt.ts // 300)
                count = self.fingerprints.get_or_create(key, lambda: 0)
                if count <= 10:
                    self.fingerprints[key] = count + 1
                    if count == 10:
                        pkt.protocol_events.add("tls_repeated_ja3")
            if pkt.dst_port not in TLS_PORTS:
                pkt.protocol_events.add("tls_nonstandard_port")
        if stream.client == origin and name:
            if stream.server_name and stream.server_name.casefold() != name.casefold():
                pkt.protocol_events.add("tls_sni_changed")
            stream.server_name = name

    def certificate(self, stream, data, pkt):
        size, leaf = int.from_bytes(data[:3], "big"), int.from_bytes(data[3:6], "big")
        if len(data) < 6 or size != len(data) - 3 or not 0 < leaf <= size - 3:
            return
        if facts := leaf_facts(data[6:6 + leaf]):
            expires, short, names, self_signed = facts
            if expires < pkt.ts:
                pkt.protocol_events.add("tls_expired")
            if short:
                pkt.protocol_events.add("tls_short_cert")
            if self_signed:
                pkt.protocol_events.add("tls_self_signed")
            if stream.server_name and names and not any(host_matches(stream.server_name, name) for name in names):
                pkt.protocol_events.add("tls_name_mismatch")
