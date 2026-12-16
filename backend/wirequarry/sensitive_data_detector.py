"""Detect and report masked sensitive-data exposure in captured payloads."""

import base64
import hashlib
import ipaddress
import json
import logging
import re
import secrets
from collections import Counter, OrderedDict, deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import date
from functools import lru_cache
from math import log2
from multiprocessing import get_context
from time import thread_time
from uuid import uuid4

import ahocorasick
import regex
from Crypto.Hash import keccak
from schwifty import IBAN

log = logging.getLogger(__name__)
MAX_SCAN = 1024 * 1024
EDGE_SCAN = 100 * 1024
MAX_MATCHES = 128
MAX_BATCH_BYTES = 16 * 1024 * 1024
SCAN_VERSION = 1
PRINTABLE = bytes(value in b"\t\n\r" or 32 <= value < 127 for value in range(256))
HEX_SEPARATORS = re.compile(r"0[xX]|[\s:\-]+")
BASE64 = re.compile(rb"[A-Za-z0-9+/_-]+={0,2}")
BASE64URL = re.compile(rb"[A-Za-z0-9_-]+")
CARD_SEPARATORS = re.compile(r"[- ]")
LEVELS = ("low", "medium", "high", "critical")
POSITIVE = re.compile(rb"\b(?:password|passwd|secret|token|apikey|auth|login|credential|private|key|card|cvv|ssn)\b", re.I)
NEGATIVE = re.compile(rb"\b(?:example|test|demo|fake|dummy|sample|placeholder|xxx|yyy|0000|1234)\b", re.I)
EXAMPLE_DOMAIN = re.compile(rb"\b(?:example\.(?:com|net|org|test)|test\.com)\b", re.I)
MASK = "[REDACTED]"
PRIVATE_KEY_END = re.compile(rb"-----END (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----", re.I)
DIGEST_START = re.compile(rb"^[ \t]*(?:proxy-)?authorization:[ \t]*digest[ \t]+", re.I)
AUTH_COOKIE_VALUE = re.compile(rb"(?:^|[; \t])(?:session(?:id)?|auth|token|sid)=(?P<value>[^\s;,]+)", re.I)


def payload_bytes(payload: bytes | str) -> bytes:
    """Normalize raw bytes or separated hexadecimal notation."""
    if isinstance(payload, bytes):
        return payload
    if not isinstance(payload, str):
        raise TypeError("Expected bytes or a hexadecimal string")
    digits = HEX_SEPARATORS.sub("", payload)
    if len(digits) % 2:
        raise ValueError("Hex payload must contain complete byte pairs")
    try:
        return bytes.fromhex(digits)
    except ValueError:
        raise ValueError("Invalid hexadecimal payload") from None


def printability(data: bytes) -> float:
    """Return the fraction of bytes printable as ASCII or common whitespace."""
    return data.translate(PRINTABLE).count(b"\x01") / len(data) if data else 0.0


@dataclass(frozen=True, slots=True)
class DecodedText:
    """One interpretation of the payload and its text confidence."""

    encoding: str
    text: str
    confidence: float


def decode_candidates(payload: bytes | str) -> tuple[DecodedText, ...]:
    """Inspect available text decodings without changing on-wire offsets."""
    data = payload_bytes(payload)
    encodings = [("utf-8", "strict"), ("utf-8", "replace"), ("latin-1", "strict")]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encodings.append(("utf-16", "strict"))
    results = []
    for encoding, errors in encodings:
        try:
            text = data.decode(encoding, errors)
        except UnicodeDecodeError:
            continue
        readable = sum(char.isprintable() or char in "\t\n\r" for char in text)
        replacement = text.count("\ufffd")
        quality = (readable - replacement) / max(1, len(text))
        label = encoding if errors == "strict" else "utf-8-replace"
        weight = .78 if encoding == "latin-1" else .9 if errors == "replace" else 1
        results.append(DecodedText(label, text, round(max(0, quality * weight), 3)))
    ascii_text = bytes(value for value in data if PRINTABLE[value]).decode("ascii")
    results.append(DecodedText("ascii-printable", ascii_text, round(printability(data), 3)))
    return tuple(results)


def luhn_check(number: str) -> bool:
    """Validate a payment number with the Luhn check digit."""
    number = CARD_SEPARATORS.sub("", number)
    if not (number.isascii() and number.isdecimal() and 13 <= len(number) <= 19):
        return False
    total = 0
    for index, digit in enumerate(map(int, reversed(number))):
        value = digit * 2 if index % 2 else digit
        total += value - 9 if value > 9 else value
    return total % 10 == 0 and len(set(number)) > 1


def tckn_check(number: str) -> bool:
    """Validate both Turkish identity number check digits."""
    if not re.fullmatch(r"[1-9][0-9]{10}", number):
        return False
    digits = list(map(int, number))
    return (sum(digits[:9:2]) * 7 - sum(digits[1:9:2])) % 10 == digits[9] and sum(digits[:10]) % 10 == digits[10]


def iban_check(iban: str) -> bool:
    """Validate registry format, national length and the ISO mod-97 check."""
    try:
        IBAN(iban, validate_bban=False)
    except ValueError:
        return False
    return True


def base64_decode_safe(value: str | bytes) -> bytes | None:
    """Decode a bounded, syntactically valid base64 or base64url field."""
    try:
        encoded = value.encode("ascii") if isinstance(value, str) else value
        if len(encoded) > 8192 or not BASE64.fullmatch(encoded) or len(encoded.rstrip(b"=")) % 4 == 1:
            return None
        if b"=" in encoded and len(encoded) % 4:
            return None
        return base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        return None


def jwt_check(token: str) -> bool:
    """Check JWT structure and JSON fields without authenticating the token."""
    if not token.isascii():
        return False
    parts = token.encode("ascii").split(b".")
    if len(parts) != 3 or any(not BASE64URL.fullmatch(part) for part in parts[:2]):
        return False
    if parts[2] and (not BASE64URL.fullmatch(parts[2]) or base64_decode_safe(parts[2]) is None):
        return False
    try:
        header, body = (json.loads(base64_decode_safe(part) or b"") for part in parts[:2])
    except (ValueError, UnicodeError, RecursionError):
        return False
    return (isinstance(header, dict) and isinstance(header.get("alg"), str) and isinstance(body, dict)
            and (bool(parts[2]) or header["alg"].casefold() == "none"))


def email_check(value: str) -> bool:
    """Validate a conventional ASCII mailbox locally."""
    local, separator, domain = value.rpartition("@")
    return (bool(separator and local) and len(local) <= 64 and len(value) <= 254 and ".." not in local
            and local[0] != "." and local[-1] != "."
            and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                    for label in domain.split(".")))


def phone_check(value: str) -> bool:
    """Validate Turkish mobile numbering after removing display separators."""
    number = re.sub(r"[-\s()]", "", value)
    return bool(re.fullmatch(r"(?:\+90|0)5[0-9]{9}", number))


def entropy(value: str | bytes) -> float:
    """Compute Shannon entropy in bits per symbol."""
    size = len(value)
    return -sum((count / size) * log2(count / size) for count in Counter(value).values()) if size else 0.0


def bitcoin_check(value: str) -> bool:
    """Check Bitcoin mainnet Base58Check, Bech32 and Bech32m addresses."""
    if value.lower().startswith("bc1"):
        if value != value.lower() and value != value.upper():
            return False
        alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        payload = value.lower()[3:]
        if not 7 <= len(payload) <= 71 or any(char not in alphabet for char in payload):
            return False
        digits = [alphabet.index(char) for char in payload]
        version, program = digits[0], digits[1:-6]
        bits = 5 * len(program)
        if version > 16 or not 2 <= bits // 8 <= 40 or bits % 8 >= 5:
            return False
        if bits % 8 and program[-1] & ((1 << (bits % 8)) - 1):
            return False
        if version == 0 and bits // 8 not in {20, 32}:
            return False
        checksum = 1
        for digit in [3, 3, 0, 2, 3, *digits]:
            top = checksum >> 25
            checksum = ((checksum & 0x1FFFFFF) << 5) ^ digit
            for index, generator in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                if top & (1 << index):
                    checksum ^= generator
        return checksum == (1 if version == 0 else 0x2BC830A3)
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if any(char not in alphabet for char in value):
        return False
    number = 0
    for char in value:
        number = number * 58 + alphabet.index(char)
    leading = len(value) - len(value.lstrip("1"))
    raw = b"\0" * leading + number.to_bytes((number.bit_length() + 7) // 8, "big")
    return (len(raw) == 25 and raw[0] in {0, 5}
            and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:])


def ethereum_check(value: str) -> bool:
    """Validate the exact EIP-55 representation using Keccak-256."""
    if not re.fullmatch(r"0[xX][0-9a-fA-F]{40}", value):
        return False
    address = value[2:]
    digest = keccak.new(digest_bits=256, data=address.lower().encode("ascii")).hexdigest()
    return address == "".join(
        char.upper() if int(digit, 16) >= 8 else char for char, digit in zip(address.lower(), digest)
    )


def _valid_date(value: str) -> bool:
    """Check that a date exists on the calendar."""
    try:
        date(*map(int, re.split(r"[-/.]", value)))
    except ValueError:
        return False
    return True


def _valid_ssn(value: str) -> bool:
    """Reject reserved or impossible SSN number ranges."""
    area, group, serial = map(int, value.split("-"))
    return 0 < area < 900 and area != 666 and group > 0 and serial > 0


def _is_basic(value: str) -> bool:
    """Validate a Basic credential pair without emitting either field."""
    decoded = base64_decode_safe(value)
    return decoded is not None and b":" in decoded and all(value >= 32 and value != 127 for value in decoded)


def _public_ipv4(value: str) -> bool:
    """Identify routable unicast IPv4 addresses."""
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def _valid_ipv6(value: str) -> bool:
    """Verify a complete IPv6 address."""
    try:
        return ipaddress.IPv6Address(value) != ipaddress.IPv6Address("::")
    except ValueError:
        return False


def _valid_coordinates(value: str) -> bool:
    """Validate geographic coordinate bounds."""
    latitude, longitude = map(float, value.split(","))
    return abs(latitude) <= 90 and abs(longitude) <= 180


def _credential_uri(value: str) -> bool:
    """Require credential-bearing or a recognizable database connection URI."""
    host = value.split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
    return bool(host.strip("[]:") and re.search(r"[A-Za-z0-9]", host))


def _sufficient_entropy(value: str) -> bool:
    """Reject low-information generic credential candidates."""
    return entropy(value) >= 3.5


@dataclass(frozen=True, slots=True)
class Rule:
    """A compiled detector, with optional prefilter, protocol and validator."""

    id: str
    name: str
    pattern: re.Pattern | regex.Pattern
    severity: str
    validator: str
    hints: tuple[str, ...]
    scopes: tuple[str, ...]
    category: str
    label: str | None = None
    fixed_severity: bool = False


VALIDATORS = {
    "luhn": luhn_check, "iban_mod97": iban_check, "bitcoin_checksum": bitcoin_check, "eip55": ethereum_check,
    "tckn": tckn_check, "ssn_range": _valid_ssn, "calendar_date": _valid_date, "basic_structure": _is_basic,
    "base64_structure": lambda value: base64_decode_safe(value) is not None,
    "jwt_structure": jwt_check, "email_structure": email_check, "turkish_mobile": phone_check,
    "ipv4_global": _public_ipv4, "ipv6": _valid_ipv6, "coordinate_bounds": _valid_coordinates,
    "db_endpoint": _credential_uri, "entropy": _sufficient_entropy,
}


@lru_cache(maxsize=128)
def _make_prefilter(hints_by_rule):
    """Index fixed byte markers for the rules in this scan profile."""
    patterns = {}
    ungated = []
    for index, hints in enumerate(hints_by_rule):
        if not hints:
            ungated.append(index)
        for hint in hints:
            patterns.setdefault(hint, []).append(index)
    if not patterns:
        return None, tuple(ungated)
    automaton = ahocorasick.Automaton()
    for hint, indexes in patterns.items():
        automaton.add_word(hint, tuple(indexes))
    automaton.make_automaton()
    return automaton, tuple(ungated)


@dataclass(frozen=True, slots=True)
class RuleProfile:
    """Index the loaded native patterns and keep edited regexes on the bounded matcher."""

    native: tuple[Rule, ...]
    configured: tuple[Rule, ...] = ()
    prefilter: ahocorasick.Automaton | None = field(init=False, repr=False, compare=False)
    ungated: tuple[int, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        prefilter, ungated = _make_prefilter(tuple(rule.hints for rule in self.native))
        object.__setattr__(self, "prefilter", prefilter)
        object.__setattr__(self, "ungated", ungated)


RECOMMENDATIONS = {
    "financial": "Ödeme veya finansal verinin şifreli kanaldan aktarıldığını doğrulayın ve gereksiz veri alanlarını kaldırın.",
    "identity": "Kimlik alanlarının aktarım gereksinimini gözden geçirin, veriyi azaltın ve şifreli taşıma kullanın.",
    "auth": "Kimlik doğrulamayı şifreli kanala taşıyın. Açığa çıkan kimlik bilgilerini iptal edin veya yenileyin.",
    "apikey": "Etkinlik doğrulanırsa ilgili anahtarı iptal edin, erişim kayıtlarını inceleyin ve yeni anahtarı güvenli depoya alın.",
    "pii": "Kişisel verinin neden aktarıldığını inceleyin, gereksiz alanları kaldırın ve erişimi kısıtlayın.",
    "system": "Açığa çıkan yapılandırmayı inceleyin ve hassas ayarların ağda düz metin taşınmasını önleyin.",
}


@dataclass(frozen=True, slots=True)
class Hit:
    """A masked match and an ephemeral, keyed duplicate fingerprint."""

    rule: Rule
    offset: int
    length: int
    severity: str
    confidence: float
    mask: str
    entropy: float
    context: str
    checks: tuple[str, ...]
    signature: bytes
    repeats: int = 1


class RuleMatchingError(ValueError):
    """A rule could not finish checking the payload."""


def _encrypted_transport(data: bytes, protocol: str, printable: float) -> bool:
    """Recognize encrypted TLS records and large opaque transport payloads."""
    if len(data) >= 5 and data[0] in (20, 21, 23) and data[1] == 3 and data[2] <= 4:
        size = int.from_bytes(data[3:5], "big")
        if 0 < size <= 18_432 and (protocol in {"TLS", "HTTPS"} or size <= len(data) - 5):
            return True
    return len(data) >= 512 and printable < .55 and entropy(data[:4096]) > 7.5


def _sequential(value: bytes) -> bool:
    """Reject uniformly repeated and ascending/descending dummy values."""
    return len(set(value)) == 1 or (
        len(value) >= 6 and abs(value[1] - value[0]) == 1
        and all(right - left == value[1] - value[0] for left, right in zip(value, value[1:]))
    )


def _masked(rule: Rule, value: bytes) -> str:
    """Keep only a safe suffix for payment matching and mask every other value."""
    if rule.name == "credit_card" and not isinstance(rule.pattern, regex.Pattern):
        digits = re.sub(rb"\D", b"", value).decode("ascii")
        return f"{'*' * (len(digits) - 4)}{digits[-4:]}"
    return MASK


def _severity(rule: Rule, value: bytes, context: bytes) -> tuple[str, tuple[str, ...], float]:
    """Adjust risk and confidence from recognizable context and entropy."""
    score = LEVELS.index(rule.severity)
    confidence = .94 if rule.validator else .82
    notes = [rule.validator] if rule.validator else []
    if rule.id == "KEY-007" and value.startswith(b"pk_"):
        score = 1
        notes.append("public_identifier")
    if POSITIVE.search(context):
        score += 1
        confidence += .03
        notes.append("context_positive")
    if NEGATIVE.search(context) or EXAMPLE_DOMAIN.search(context):
        score -= 1
        confidence -= .16
        notes.append("context_example")
    strength = entropy(value)
    if rule.id.startswith("KEY-") and strength > 4.5:
        confidence += .03
        notes.append("entropy_high")
    level = rule.severity if rule.fixed_severity else LEVELS[max(0, min(3, score))]
    return level, tuple(notes), round(min(.99, confidence), 2)


def _fingerprint(key: bytes, rule: Rule, value: bytes) -> bytes:
    """Hash sensitive values with a per-run key for in-memory de-duplication."""
    if rule.name == "credit_card":
        value = re.sub(rb"\D", b"", value)
    elif rule.name == "iban":
        value = value.replace(b" ", b"").upper()
    return hashlib.blake2b(rule.name.encode("ascii") + b"\0" + value, digest_size=16, key=key).digest()


def regex_value_spans(pattern, data: bytes, *, timeout: float = .005):
    """Yield nonempty byte spans for the named value or the full match."""
    matches = pattern.finditer(data, timeout=timeout) if isinstance(pattern, regex.Pattern) else pattern.finditer(data)
    group = "value" if "value" in pattern.groupindex else 0
    for match in matches:
        start, end = match.span(group)
        if 0 <= start < end:
            yield start, end


def _matching_values(data: bytes, scopes: tuple[str, ...], profile: RuleProfile, *, strict=False):
    """Yield all validated matches with their byte positions in this text view."""
    candidates = set(profile.ungated)
    if profile.prefilter is not None:
        for _, active in profile.prefilter.iter(data.lower().decode("latin-1")):
            candidates.update(active)
    remaining = .015
    ordered_rules = (*profile.configured, *(profile.native[index] for index in sorted(candidates)))
    for rule in ordered_rules:
        if rule.scopes and not any(scope in scopes for scope in rule.scopes):
            continue
        custom = isinstance(rule.pattern, regex.Pattern)
        try:
            budget = min(.005, remaining) if custom else .005
            if budget <= 0:
                raise TimeoutError
            spans = regex_value_spans(rule.pattern, data, timeout=budget)
            while True:
                # Charge only CPU time used advancing the custom regex, not indexing or formatting results.
                started = thread_time() if custom else None
                try:
                    span = next(spans, None)
                finally:
                    if started is not None:
                        remaining -= thread_time() - started
                if span is None:
                    break
                start, end = span
                value = data[start:end].strip()
                if not value or value.lower() in {b"[redacted]", b"<redacted>"} or (not custom and _sequential(value)):
                    continue
                if rule.validator and not VALIDATORS[rule.validator](value.decode("ascii", "strict")):
                    continue
                yield rule, start, end, value
        except TimeoutError:
            if strict:
                raise RuleMatchingError("Capture rule exceeded its matching budget") from None
        except Exception as exc:
            if strict and custom:
                raise RuleMatchingError("Capture rule matching failed") from exc
            log.warning("Sensitive rule %s skipped a failure (%s)", rule.id, type(exc).__name__)


def _scan_text(data: bytes, key: bytes, scopes: tuple[str, ...], origin: int, profile: RuleProfile, stride: int = 1,
               *, strict=False):
    """Format bounded report hits from validated matches."""
    from .finding_context import assessment
    margin = 100 // stride
    for index, (rule, start, end, value) in enumerate(_matching_values(data, scopes, profile, strict=strict), 1):
        context = data[max(0, start - margin):min(len(data), end + margin)]
        severity, notes, confidence = _severity(rule, value, context)
        context_label = assessment(data, start, end - start, scopes[0])
        if context_label in ("identifier", "opaque"):
            # Keep masks, review keys and rule priorities intact for ambiguous values.
            confidence = min(confidence, .5)
            notes = (*notes, "context_" + context_label)
        elif context_label == "field":
            notes = (*notes, "plaintext_field")
        mask = _masked(rule, value)
        yield Hit(
            rule, origin + start * stride, (end - start) * stride, severity, confidence, mask,
            round(entropy(value), 2), f"… {rule.name}={mask} …", notes, _fingerprint(key, rule, value),
        )
        if index == MAX_MATCHES:
            return


def _payload_views(data: bytes, origin: int, utf16: str):
    """Yield text views and wire position mappings, including base64 wrappers."""
    if utf16:
        pad = 2 if origin == 0 else origin % 2
        first, second = data[pad::2], data[pad + 1::2]
        low, high = (first, second) if utf16 == "le" else (second, first)
        yield bytes(value if upper == 0 else 0 for value, upper in zip(low, high)), origin + pad, 2, None
        return
    yield data, origin, 1, None
    if len(data) > 8192 or printability(data) <= .2:
        return
    encoded = data.strip()
    if len(encoded) < 16:
        return
    decoded = base64_decode_safe(encoded)
    if not decoded or printability(decoded) < .8 or not POSITIVE.search(decoded):
        return
    yield decoded, origin + len(data) - len(data.lstrip()), 1, len(encoded)


def _scan_chunk(data: bytes, key: bytes, scopes: tuple[str, ...], origin: int, utf16: str, profile: RuleProfile, *, strict=False):
    """Produce bounded report hits from every supported text view."""
    for view, start, stride, wrapper_size in _payload_views(data, origin, utf16):
        if wrapper_size is None:
            yield from _scan_text(view, key, scopes, start, profile, stride, strict=strict)
        else:
            for hit in _scan_text(view, key, scopes, 0, profile, strict=strict):
                yield replace(hit, offset=start, length=wrapper_size, checks=(*hit.checks, "base64_wrapper"))


def masking_matches(data: bytes, protocol: str, src_port: int | None, dst_port: int | None,
                    profile: RuleProfile | None = None):
    """Yield mask intervals with the exact match span, if one can be isolated."""
    if profile is None:
        from .capture_rules import workspace_profile
        profile = workspace_profile(redact=True)
    scopes = (protocol.upper(), str(src_port), str(dst_port))
    utf16 = "le" if data.startswith(b"\xff\xfe") else "be" if data.startswith(b"\xfe\xff") else ""
    for view, origin, stride, wrapper_size in _payload_views(data, 0, utf16):
        for rule, start, end, _ in _matching_values(view, scopes, profile, strict=True):
            if wrapper_size is not None:
                yield (origin, origin + wrapper_size), None
                break
            match = origin + start * stride, origin + end * stride
            if isinstance(rule.pattern, regex.Pattern):
                yield match, match
                continue
            if rule.id in {"AUTH-012", "AUTH-013"}:
                closing = PRIVATE_KEY_END.search(view, end)
                end = closing.end() if closing else len(view)
            elif rule.id == "AUTH-003":
                line_start = view.rfind(b"\n", 0, start) + 1
                line_end = view.find(b"\n", end)
                header = DIGEST_START.match(view[line_start:start])
                start = line_start + (header.end() if header else 0)
                end = line_end if line_end >= 0 else len(view)
            elif rule.id in {"PII-009", "PII-010"}:
                line_end = view.find(b"\n", end)
                for cookie in AUTH_COOKIE_VALUE.finditer(view[end:line_end if line_end >= 0 else len(view)]):
                    cookie_start, cookie_end = cookie.span("value")
                    yield (origin + (end + cookie_start) * stride, origin + (end + cookie_end) * stride), None
            yield (origin + start * stride, origin + end * stride), match


def masking_ranges(data: bytes, protocol: str, src_port: int | None, dst_port: int | None,
                   profile: RuleProfile | None = None):
    """Yield every sensitive wire interval, including duplicate report hits."""
    for interval, _ in masking_matches(data, protocol, src_port, dst_port, profile):
        yield interval


def _unique_hits(hits):
    """Merge overlapping rules and retain one finding per value per packet."""
    distinct = {}
    spans = set()
    for hit in sorted(hits, key=lambda item: (item.offset, item.rule.id)):
        span = hit.signature, hit.offset, hit.length
        if span in spans:
            continue
        spans.add(span)
        current = distinct.get(hit.signature)
        if current is None:
            distinct[hit.signature] = hit
        else:
            distinct[hit.signature] = replace(current, repeats=current.repeats + 1)
    return tuple(distinct.values())[:MAX_MATCHES]


def _payload_batches(payloads):
    """Batch at most 10,000 inputs without accumulating jumbo payloads."""
    batch, size = [], 0
    for payload, metadata in payloads:
        length = len(payload)
        if batch and (len(batch) == 10_000 or size + length > MAX_BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append((payload, metadata))
        size += length
    if batch:
        yield batch


class SensitiveDataDetector:
    """Scan packets with a capture-local LRU and masked results only."""

    def __init__(self, *, cache_size: int = 1000, profile: RuleProfile | None = None, strict_matching: bool = False):
        if cache_size < 0:
            raise ValueError("cache_size must be non-negative")
        if profile is None:
            from .capture_rules import workspace_profile
            profile = workspace_profile()
        self._key = secrets.token_bytes(32)
        self._profile = profile
        self._strict_matching = strict_matching
        self._cache_size = cache_size
        self._cache = OrderedDict()
        self._seen = OrderedDict()

    def _inspect(self, data: bytes, protocol, src_port=None, dst_port=None):
        """Return immutable masked hits, separate from packet metadata."""
        protocol = (protocol or "").upper()
        if not data:
            return ()
        scopes = (protocol, str(src_port), str(dst_port))
        key = scopes, hashlib.blake2b(data, digest_size=16, key=self._key).digest()
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        utf16 = "le" if data.startswith(b"\xff\xfe") else "be" if data.startswith(b"\xfe\xff") else ""
        if _encrypted_transport(data, protocol, printability(data[:4096])):
            hits = ()
        else:
            chunks = ((0, data),) if len(data) <= MAX_SCAN else (
                (0, data[:EDGE_SCAN]), (len(data) - EDGE_SCAN, data[-EDGE_SCAN:]),
            )
            hits = _unique_hits(
                hit for offset, chunk in chunks for hit in _scan_chunk(
                    chunk, self._key, scopes, offset, utf16, self._profile, strict=self._strict_matching,
                )
            )
        if self._cache_size:
            self._cache[key] = hits
            if len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return hits

    def _format_hits(self, hits, packet_id=None, stream_id=None, timestamp=None, flow=None):
        """Bind findings to a packet and mark repeats within and across packets."""
        flow = flow or {}
        output = []
        for hit in hits:
            category = hit.rule.category
            repeated = hit.signature in self._seen and (packet_id is None or self._seen[hit.signature] != packet_id)
            self._seen[hit.signature] = packet_id
            self._seen.move_to_end(hit.signature)
            if len(self._seen) > 100_000:
                self._seen.popitem(last=False)
            credential = category in {"auth", "apikey"} or hit.rule.id in {"PII-009", "PII-010", "SYS-007", "SYS-008"}
            output.append({
                "detection_id": str(uuid4()), "packet_id": packet_id, "stream_id": stream_id, "timestamp": timestamp,
                "flow": dict.fromkeys(("src_ip", "dst_ip", "src_port", "dst_port", "protocol")) | {
                    field: flow[field] for field in ("src_ip", "dst_ip", "src_port", "dst_port", "protocol") if field in flow
                },
                "finding": {
                    "rule_id": hit.rule.id, "type": hit.rule.name, "category": category, "severity": hit.severity,
                    **({"type_label": hit.rule.label} if hit.rule.label is not None else {}),
                    "confidence": hit.confidence, "matched_value_masked": hit.mask, "matched_value_entropy": hit.entropy,
                    "match_offset": hit.offset, "match_length": hit.length, "context_snippet": hit.context,
                    "validators_passed": list(hit.checks), "validators_failed": [],
                    "duplicate": hit.repeats > 1 or repeated,
                    "occurrences_in_packet": hit.repeats,
                },
                "mitre": {
                    "technique": "T1040" if credential else None, "sub_technique": None,
                    "tactic": "Credential Access" if credential else None,
                },
                "recommendation": RECOMMENDATIONS[category],
            })
        return output

    def scan(self, payload: bytes | str, *, packet_id=None, stream_id=None, timestamp=None, flow=None) -> list[dict]:
        """Analyze one payload and return JSON-serializable, masked findings."""
        flow = flow or {}
        hits = self._inspect(payload_bytes(payload), flow.get("protocol"), flow.get("src_port"), flow.get("dst_port"))
        return self._format_hits(hits, packet_id, stream_id, timestamp, flow)

    def scan_packet(self, packet, packet_id=None):
        """Analyze only the decoded transport payload and bind its capture metadata."""
        if not packet.payload:
            return []
        return self.scan(packet.payload, packet_id=packet_id, timestamp=packet.ts, flow={
            "src_ip": packet.src_ip, "dst_ip": packet.dst_ip, "src_port": packet.src_port, "dst_port": packet.dst_port,
            "protocol": packet.app_protocol,
        })

    def scan_many(self, payloads, *, workers: int = 1):
        """Stream (payload, metadata) pairs, optionally using bounded process batches."""
        if workers < 1:
            raise ValueError("workers must be positive")
        if workers == 1:
            for payload, metadata in payloads:
                yield from self.scan(payload, **metadata)
            return
        with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"),
                                 initializer=_initialize_worker, initargs=(self._key, self._profile)) as pool:
            waiting = deque()
            for batch in _payload_batches(payloads):
                waiting.append(pool.submit(_inspect_batch, batch))
                if len(waiting) >= workers * 2:
                    for hits, metadata in waiting.popleft().result():
                        yield from self._format_hits(hits, **metadata)
            for pending in waiting:
                for hits, metadata in pending.result():
                    yield from self._format_hits(hits, **metadata)


def _initialize_worker(key, profile):
    """Share the scan profile and ephemeral fingerprint key with a batch worker."""
    global _worker_detector
    _worker_detector = SensitiveDataDetector(profile=profile)
    _worker_detector._key = key


def _inspect_batch(batch):
    """Evaluate a process batch and return masked hits in packet order."""
    output = []
    for payload, metadata in batch:
        flow = metadata.get("flow") or {}
        hits = _worker_detector._inspect(payload_bytes(payload), flow.get("protocol"), flow.get("src_port"), flow.get("dst_port"))
        output.append((hits, metadata))
    return output


def detect_sensitive_data(payload: bytes | str, *, profile: RuleProfile | None = None, **metadata) -> list[dict]:
    """Run a single scan with the workspace rules or an existing database profile."""
    return SensitiveDataDetector(profile=profile).scan(payload, **metadata)
