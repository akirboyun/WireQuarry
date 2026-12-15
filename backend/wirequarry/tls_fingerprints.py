"""Passive TCP TLS ClientHello JA4 fingerprinting."""
from hashlib import sha256

TLS_VERSIONS = {0x304: "13", 0x303: "12", 0x302: "11", 0x301: "10", 0x300: "s3", 0x002: "s2"}
JA4_VERSION = "tcp-ja4-v1"


def encode_list(values):
    return ",".join(f"{value:04x}" for value in values)


def first_alpn(value):
    if not value:
        return "00"
    if all(byte < 128 and chr(byte).isalnum() for byte in (value[0], value[-1])):
        return chr(value[0]) + chr(value[-1])
    return value.hex()[0] + value.hex()[-1]


def ja4_tcp(version, sni_present, ciphers, extensions, signatures=(), alpn=b""):
    a = f't{TLS_VERSIONS.get(version, "00")}{"d" if sni_present else "i"}{min(len(ciphers), 99):02}{min(len(extensions), 99):02}{first_alpn(alpn)}'
    b = sha256(encode_list(sorted(ciphers)).encode()).hexdigest()[:12] if ciphers else "0" * 12
    codes = encode_list(sorted(value for value in extensions if value not in (0, 16)))
    if codes and signatures:
        codes += "_" + encode_list(signatures)
    c = sha256(codes.encode()).hexdigest()[:12] if codes else "0" * 12
    return f"{a}_{b}_{c}"
