"""Non-disclosing context labels for both saved findings and fresh scans."""
import re

FIELD = re.compile(rb'(?i)(?:^|[^\w])["\']?(password|passwd|token|api[_-]?key|authorization|secret|'
                   rb'email|device[_-]?id|checksum|sha256|nonce|signature|ciphertext|iv|hash)["\']?\s*[:=]\s*["\']?\s*$')


def assessment(data, offset, length, protocol):
    """Label, never discard or reveal a detector hit."""
    if not (0 <= offset < offset + length <= len(data)):
        return 'unverified'
    prefix = data[max(0, offset - 80):offset]
    field = FIELD.search(prefix)
    value = data[offset:offset + length]
    if field and field[1].lower() in (b'checksum', b'sha256', b'nonce', b'signature', b'hash', b'iv',
                                     b'deviceid', b'device_id', b'device-id'):
        if re.fullmatch(rb'[a-fA-F0-9-]{8,128}', value):
            return 'identifier'
    if (field and field[1].lower() == b'ciphertext') or (
            protocol in ('TLS', 'HTTPS', 'QUIC') and not field and not data.startswith((b'GET ', b'POST ', b'HTTP/'))):
        return 'opaque'
    if field and value.isascii() and value.decode("ascii").isprintable():
        return 'field'
    return 'review'
