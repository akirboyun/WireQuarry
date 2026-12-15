import ipaddress
import math
import re
import struct
from collections import Counter, deque
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .analyzer import BaseAnalyzer, Recent
from .tls_fingerprints import ja4_tcp

HEADER_LIMIT = 16384
PREVIEW_SIZE = 512
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}
AUTH_CHALLENGE = re.compile(r"(^|,\s*)(NTLM|Negotiate)\s+([A-Za-z0-9+/]+={0,2})(?=\s*(?:,|$))", re.I)


@dataclass(frozen=True)
class ClientHello:
    server_name: str | None = None
    fingerprint: tuple | None = None
    ja4: str | None = None


def without_grease(values):
    return tuple(value for value in values if value & 0x0F0F != 0x0A0A or value >> 8 != value & 255)


def tls_client_hello(payload, fingerprint=False, with_ja4=False):
    handshake = bytearray()
    at = 0
    while at + 5 <= len(payload) and payload[at] == 22:
        size = int.from_bytes(payload[at + 3:at + 5], "big")
        if at + 5 + size > len(payload):
            break
        handshake.extend(payload[at + 5:at + 5 + size])
        at += 5 + size
        if len(handshake) >= 4:
            length = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + length:
                break
    try:
        limit = 4 + int.from_bytes(handshake[1:4], "big")
        if len(handshake) < 4 or handshake[0] != 1 or not 41 <= limit <= len(handshake):
            return None
        handshake = handshake[:limit]
        at = 38
        if handshake[4] != 3 or handshake[at] > 32:
            return None
        at += 1 + handshake[at]
        ciphers = struct.unpack_from("!H", handshake, at)[0]
        if ciphers < 2 or ciphers % 2:
            return None
        suites = without_grease(struct.unpack_from(f"!{ciphers // 2}H", handshake, at + 2)) if fingerprint or with_ja4 else ()
        version = int.from_bytes(handshake[4:6], "big")
        at += 2 + ciphers
        if not handshake[at]:
            return None
        at += 1 + handshake[at]
        if at == limit:
            return ClientHello(fingerprint=(version, suites, (), (), ()) if fingerprint else None,
                               ja4=ja4_tcp(version, False, suites, ()) if with_ja4 else None)
        if at + 2 + struct.unpack_from("!H", handshake, at)[0] != limit:
            return None
        at += 2
        server_name = None
        seen_sni, tags, groups, points = False, [], (), ()
        supported, signatures, alpn = (), (), b""
        while at + 4 <= limit:
            kind, size = struct.unpack_from("!HH", handshake, at)
            at += 4
            end = at + size
            if end > limit:
                return None
            if fingerprint or with_ja4:
                tags.append(kind)
            if with_ja4:
                data = handshake[at:end]
                if kind == 43 and size >= 3 and data[0] == size - 1 and data[0] % 2 == 0:
                    supported = without_grease(struct.unpack(f"!{data[0] // 2}H", data[1:]))
                elif kind == 13 and size >= 4 and int.from_bytes(data[:2], "big") == size - 2 and size % 2 == 0:
                    signatures = without_grease(struct.unpack(f"!{(size - 2) // 2}H", data[2:]))
                elif kind == 16 and size >= 3 and int.from_bytes(data[:2], "big") == size - 2 and data[2] <= size - 3:
                    alpn = bytes(data[3:3 + data[2]])
            if fingerprint:
                if kind == 10 and size >= 2:
                    count = int.from_bytes(handshake[at:at + 2], "big")
                    if count == size - 2 and count % 2 == 0:
                        groups = without_grease(struct.unpack_from(f"!{count // 2}H", handshake, at + 2))
                if kind == 11 and size >= 1 and handshake[at] == size - 1:
                    points = tuple(handshake[at + 1:end])
            if kind == 0:
                if seen_sni or size < 5 or struct.unpack_from("!H", handshake, at)[0] != size - 2:
                    return None
                seen_sni = True
                item = at + 2
                while item + 3 <= end:
                    name_type, count = struct.unpack_from("!BH", handshake, item)
                    item += 3
                    if not count or item + count > end:
                        return None
                    if name_type == 0:
                        if server_name is not None or count > 253:
                            return None
                        name = handshake[item:item + count].decode("ascii")
                        if not all(char.isalnum() or char in ".-_" for char in name):
                            return None
                        server_name = name
                    item += count
                if item != end:
                    return None
            at = end
        if at == limit:
            clean_tags = without_grease(tags)
            return ClientHello(server_name, (version, suites, clean_tags, groups, points) if fingerprint else None,
                               ja4_tcp(max(supported) if supported else version, seen_sni, suites, clean_tags, signatures, alpn)
                               if with_ja4 else None)
    except (IndexError, struct.error, UnicodeError):
        pass
    return None


def tls_sni(payload):
    hello = tls_client_hello(payload)
    return hello.server_name if hello else None


def url_flags(host, url):
    flags = []
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname or urlsplit("//" + (host or "")).hostname
        if hostname:
            try:
                ipaddress.ip_address(hostname)
                flags.append("direct_ip")
            except ValueError:
                pass
        path = parsed.path
    except ValueError:
        path = url
    if len(path) > 180:
        flags.append("long_path")
    token = max(path.split("/"), key=len, default="")
    if len(token) >= 32:
        entropy = -sum((n / len(token)) * math.log2(n / len(token)) for n in Counter(token).values())
        if entropy >= 4.2:
            flags.append("high_entropy")
    return flags


@dataclass
class Direction:
    buf: bytes = b""
    segments: deque | None = None
    next_seq: int | None = None
    body: int = 0
    chunked: bool = False
    chunk_end: bool = False
    trailers: bool = False
    close_delimited: bool = False
    done: bool = False
    preview_for: dict | None = None
    preview_field: str = ""
    preview_bytes: bytes = b""
    artifact: object = None

    def finish_artifact(self, complete):
        if self.artifact is not None:
            self.artifact.finish(complete)
            self.artifact = None

    def discard(self):
        self.finish_artifact(False)
        self.buf = b""
        if self.segments is not None:
            self.segments.clear()

    def consume(self, size):
        self.buf = self.buf[size:]
        if self.segments is None:
            return ()
        frames = []
        while size and self.segments:
            frame, length = self.segments.popleft()
            frames.append(frame)
            if length > size:
                self.segments.appendleft((frame, length - size))
                break
            size -= length
        return frames


@dataclass
class Conversation:
    directions: dict = field(default_factory=dict)
    pending: deque = field(default_factory=lambda: deque(maxlen=32))


def add_preview(state, data, updates):
    if state.preview_for is not None and len(state.preview_bytes) < PREVIEW_SIZE and data:
        state.preview_bytes += data[:PREVIEW_SIZE - len(state.preview_bytes)]
        state.preview_for[state.preview_field] = state.preview_bytes.decode("utf-8", "replace").replace("\0", "\ufffd")
        updates.append(state.preview_for)


def consume_body(state, updates, evidence, artifacts=None):
    """Consume a bounded preview while retaining HTTP message boundaries."""
    def consume(size, body=False):
        data = state.buf[:size] if body and state.artifact is not None else b""
        frames = state.consume(size)
        if state.artifact is not None:
            state.artifact.add(data, frames)
        if evidence is not None and state.preview_for is not None and frames:
            evidence.append((state.preview_for, frames))

    if state.close_delimited:
        if state.preview_for is not None:
            state.preview_for["res_size"] += len(state.buf)
            updates.append(state.preview_for)
        add_preview(state, state.buf, updates)
        consume(len(state.buf), body=True)
        return False
    while state.buf:
        if state.body:
            count = min(state.body, len(state.buf))
            add_preview(state, state.buf[:min(count, PREVIEW_SIZE)], updates)
            consume(count, body=True)
            state.body -= count
            if state.body:
                return False
            state.chunk_end = state.chunked
            if not state.chunked:
                state.finish_artifact(True)
                state.preview_for = None
        elif state.chunk_end:
            if len(state.buf) < 2:
                return False
            if not state.buf.startswith(b"\r\n"):
                state.done = True
                state.discard()
                return False
            consume(2)
            state.chunk_end = False
        elif state.trailers:
            separator = state.buf.find(b"\r\n\r\n")
            if not state.buf.startswith(b"\r\n") and separator < 0:
                if len(state.buf) > HEADER_LIMIT:
                    state.done = True
                    state.discard()
                return False
            end = 2 if state.buf.startswith(b"\r\n") else separator + 4
            if artifacts is not None and end > 2 and not artifacts.valid_trailers(state.buf[:end - 4]):
                if state.artifact is not None:
                    state.artifact.status = "unsupported"
                state.discard()
                state.done = True
                return False
            consume(end)
            state.finish_artifact(True)
            state.trailers, state.chunked, state.preview_for = False, False, None
        elif state.chunked:
            end = state.buf.find(b"\r\n")
            if end == -1 and len(state.buf) < 128:
                return False
            field = state.buf[:end].split(b";", 1)[0]
            if end < 1 or end > 128 or not field or any(char not in b"0123456789abcdefABCDEF" for char in field):
                state.done = True
                state.discard()
                return False
            state.body = int(field, 16)
            if state.artifact is not None:
                state.artifact.declare_chunk(state.body)
            consume(end + 2)
            state.trailers = state.body == 0
            if state.body and state.preview_for is not None:
                key = "req_size" if state.preview_field == "req_preview" else "res_size"
                state.preview_for[key] += state.body
                updates.append(state.preview_for)
        else:
            return True
    return False


def proxy_authority(value):
    try:
        target = urlsplit("//" + value)
        return bool(target.hostname and target.port and target.username is None and not (target.path or target.query or target.fragment))
    except ValueError:
        return False


class HttpInspector(BaseAnalyzer):
    def __init__(self, slow=None, ntlm=None):
        self.streams = Recent(1024)
        self.slow = slow
        self.ntlm = ntlm

    def on_packet(self, pkt, events=None, *, frame_id=None, evidence=None, artifacts=None):
        if self.slow and pkt.protocol == "TCP" and any(flag in pkt.flags for flag in "FR"):
            self.slow.clear(pkt.stream_key)
        if pkt.protocol != "TCP" or pkt.app_protocol not in ("HTTP", "HTTPS"):
            return []
        if not pkt.payload and (artifacts is None or not any(flag in pkt.flags for flag in "FR")):
            return []
        reliable = not (pkt.details.get("capture_truncated") or pkt.details.get("ip_fragmented"))
        if self.slow and pkt.stream_key not in self.streams and len(self.streams) == self.streams.limit:
            self.slow.clear(next(iter(self.streams)))
        stream = self.streams.get_or_create(pkt.stream_key, Conversation)
        state = stream.directions.setdefault(pkt.endpoint(True), Direction())
        if state.done:
            return []
        if artifacts is not None and "R" in pkt.flags:
            for direction in stream.directions.values():
                direction.finish_artifact(False)
            return []
        if artifacts is not None and not pkt.payload:
            if state.artifact is not None:
                state.artifact.add(b"", (frame_id,))
                state.finish_artifact(state.close_delimited and pkt.seq == state.next_seq and "F" in pkt.flags
                                      and "R" not in pkt.flags)
            return []
        notifications = []
        data = pkt.payload
        if state.next_seq is not None and pkt.seq is not None:
            delta = ((pkt.seq - state.next_seq + 2**31) % 2**32) - 2**31
            if delta > 0:
                state.discard()
                state.body, state.preview_for = 0, None
                state.close_delimited = state.chunked = state.chunk_end = state.trailers = False
                if self.slow:
                    self.slow.clear(pkt.stream_key, pkt.endpoint(False))
            elif delta < 0:
                data = data[-delta:]
                if not data:
                    if (state.artifact is not None and state.close_delimited and "F" in pkt.flags
                            and (pkt.seq + len(pkt.payload)) % 2**32 == state.next_seq):
                        state.artifact.add(b"", (frame_id,))
                        state.finish_artifact(True)
                    return []
        if pkt.seq is not None:
            state.next_seq = (pkt.seq + len(pkt.payload)) % 2**32
        state.buf += data
        if evidence is not None or artifacts is not None:
            if state.segments is None:
                state.segments = deque()
            state.segments.append((frame_id, len(data)))
        if pkt.app_protocol == "HTTPS":
            if hello := tls_client_hello(state.buf[:HEADER_LIMIT], with_ja4=True):
                frames = state.consume(len(state.buf))
                state.done = True
                pkt.details["tls_client_hello"] = True
                pkt.details["ja4"] = hello.ja4
                if hello.server_name:
                    pkt.details["tls_sni"] = hello.server_name
                    item = {"method": "TLS", "url": "", "host": hello.server_name, "flags": [], "ts": pkt.ts}
                    if evidence is not None:
                        evidence.append((item, frames))
                    return [item]
                return []
            if len(state.buf) >= HEADER_LIMIT or state.buf[0] not in (20, 21, 22):
                state.done = True
                state.discard()
            return []
        while state.buf:
            if not consume_body(state, notifications, evidence, artifacts):
                break
            at = state.buf.find(b"\r\n\r\n")
            if at < 0 or at > HEADER_LIMIT:
                if len(state.buf) > HEADER_LIMIT:
                    state.discard()
                    if self.slow:
                        self.slow.clear(pkt.stream_key, pkt.endpoint(False))
                elif self.slow and reliable and not any(flag in pkt.flags for flag in "FR"):
                    self.slow.partial(pkt, state.buf)
                break
            if self.slow:
                self.slow.clear(pkt.stream_key, pkt.endpoint(False))
            header = state.buf[:at]
            if b"\0" in header:
                state.discard()
                state.done = True
                break
            parts = header.decode("iso-8859-1").split("\r\n")
            frames = state.consume(at + 4)
            start_line = parts.pop(0)
            start = start_line.split()
            if len(start) < 2:
                continue
            response = start[0].startswith("HTTP/") and len(start[1]) == 3 and start[1].isdigit()
            request = len(start) == 3 and start[2].startswith("HTTP/") and start[0].isascii() and start[0].isalpha()
            headers = {}
            basic, cookie_size = False, 0
            for line in parts:
                key, sep, value = line.partition(":")
                if sep:
                    key = key.strip().casefold()
                    if key in SECRET_HEADERS:
                        headers[key] = "[redacted]"
                        if self.ntlm and reliable and request and key == "authorization":
                            self.ntlm.inspect_http(pkt, value, response=False)
                        if events is not None:
                            if key == "authorization":
                                scheme, _, credential = value.strip().partition(" ")
                                basic |= scheme.casefold() == "basic" and bool(credential.strip())
                            elif key in ("cookie", "set-cookie"):
                                cookie_size += len(value.strip())
                    else:
                        value = value.strip()
                        if response and key in ("www-authenticate", "proxy-authenticate"):
                            if self.ntlm and reliable and key == "www-authenticate" and start[1] == "401":
                                for match in AUTH_CHALLENGE.finditer(value):
                                    self.ntlm.inspect_http(pkt, f"{match[2]} {match[3]}", response=True)
                            value = AUTH_CHALLENGE.sub(r"\1\2 [redacted]", value)
                        if key in headers and key != "content-length":
                            headers[key] += ", " + value
                        else:
                            headers[key] = value
            try:
                size = max(0, int(headers.get("content-length", "0")))
            except ValueError:
                size = 0
            chunked = headers.get("transfer-encoding", "").casefold().split(",")[-1].strip() == "chunked"
            if chunked:
                size = 0
            if response:
                status = int(start[1])
                item = stream.pending[0] if stream.pending else {"method": None, "url": "", "ts": pkt.ts}
                informational = 100 <= status < 200 and status != 101
                if stream.pending and not informational:
                    stream.pending.popleft()
                if informational:
                    if evidence is not None:
                        evidence.append((item, frames))
                    continue
                state.preview_field = "res_preview"
                state.close_delimited = False
                tunnel = item.get("method") == "CONNECT" and 200 <= status < 300
                if item.get("method") == "HEAD" or status in (101, 204, 304) or tunnel:
                    size, chunked = 0, False
                    state.done = status == 101 or tunnel
                else:
                    state.close_delimited = not chunked and "content-length" not in headers
                item.update(status_code=status, res_headers=headers, res_size=size,
                            res_line=start_line, response_ts=pkt.ts)
                if artifacts is not None:
                    artifact_status, stop = artifacts.framing(item, parts)
                    state.done |= stop
                    state.artifact = artifacts.start(item, frames, size, chunked, state.close_delimited, artifact_status)
                if events is not None:
                    events.append(dict(status=status, header_size=at + 4, cookie_size=cookie_size,
                                       request_method=item.get("method"), request_url=item.get("url", ""),
                                       request_type=item.get("req_headers", {}).get("content-type", "")))
            elif request:
                host = headers.get("host")
                if reliable and start[0] == "CONNECT" and proxy_authority(start[1]):
                    pkt.protocol_events.add("http_proxy_connect")
                flags = url_flags(host, start[1])
                item = dict(method=start[0], url=start[1], host=host, req_headers=headers,
                            req_size=size, ts=pkt.ts, flags=flags, req_line=start_line)
                if events is not None:
                    events.append(dict(method=start[0], url=start[1], host=host, body_size=size, basic=basic,
                                       header_size=at + 4, cookie_size=cookie_size,
                                       user_agent=headers.get("user-agent", ""), content_type=headers.get("content-type", "")))
                if artifacts is not None and (len(stream.pending) == stream.pending.maxlen
                                              or not artifacts.valid_request(start[2], parts, headers)):
                    for direction in stream.directions.values():
                        direction.discard()
                        direction.done = True
                    stream.pending.clear()
                    stream.directions.setdefault(pkt.endpoint(False), Direction()).done = True
                    break
                stream.pending.append(item)
                state.preview_field = "req_preview"
                if artifacts is not None:
                    state.artifact = artifacts.start_request(item, parts, size, chunked)
            else:
                continue
            state.preview_for, state.preview_bytes, state.body = item, b"", size
            state.chunked = chunked
            notifications.append(item)
            if evidence is not None:
                evidence.append((item, frames))
            if state.done:
                state.discard()
                break
        if artifacts is not None and state.artifact is not None and any(flag in pkt.flags for flag in "FR"):
            state.finish_artifact(state.close_delimited and "F" in pkt.flags and "R" not in pkt.flags)
        return notifications
