"""Recover the body of one stored plaintext HTTP response."""

import re
import struct
from email.message import Message
from hashlib import sha256
from urllib.parse import unquote, urlsplit

from starlette.responses import StreamingResponse

import dpkt
from sqlalchemy import select
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header

from .capture import Frame, decode
from .http_inspector import HttpInspector
from .models import hidden_packets, packets

MAX_FILE = 32 * 1024 * 1024
MAX_UPLOAD_BODY = 64 * 1024 * 1024
MAX_UPLOAD_PARTS = 256
MAX_UPLOAD_FILES = 64
MAX_PART_HEADERS = 8192
MULTIPART = "multipart/form-data"
MAX_REPLAY = 128 * 1024 * 1024
MAX_PACKETS = 100_000
MAX_EVIDENCE = 32
SEQUENCE_HISTORY = 64 * 1024
MAX_REORDER_PACKETS = 128
MAX_REORDER_BYTES = 2 * 1024 * 1024
FILENAME_LIMIT = 200
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])", re.I)
REQUEST_IDENTITY = ("method", "url", "host", "ts", "req_line")
IDENTITY = ("method", "url", "host", "ts", "status_code", "response_ts", "res_line")


def filename(transaction, headers, suffix=""):
    disposition = headers.get("content-disposition", "")
    extended = re.search(r"(?:^|;)\s*filename\*\s*=\s*UTF-8'[^']*'([^;]+)", disposition, re.I)
    regular = re.search(r'(?:^|;)\s*filename\s*=\s*(?:"([^"]*)"|([^;]+))', disposition, re.I)
    name = ""
    if extended and not re.search(r"%(?![0-9A-Fa-f]{2})", extended[1]):
        try:
            name = unquote(extended[1].strip(), errors="strict")
        except UnicodeDecodeError:
            pass
    if not name and regular:
        name = regular[1] or regular[2] or ""
    if not name:
        try:
            name = unquote(urlsplit(transaction.get("url") or "").path)
        except ValueError:
            name = ""
    return safe_filename(name, f"http-{transaction['id']}.bin", suffix)


def safe_filename(name, fallback, suffix=""):
    name = re.split(r"[/\\]", name)[-1].strip()
    name = re.sub(r"[^\w.() -]", "_", name).strip(". ")
    if WINDOWS_DEVICE.fullmatch(name.partition(".")[0].rstrip()):
        name = "_" + name
    if len(name.encode()) + len(suffix) > FILENAME_LIMIT:
        stem, separator, extension = name.rpartition(".")
        ending = separator + extension if separator and len(extension.encode()) <= 24 else ""
        base = stem if ending else name
        budget = FILENAME_LIMIT - len(ending.encode()) - len(suffix)
        name = base.encode()[:budget].decode(errors="ignore").rstrip(". ") + ending
    return (name or fallback) + suffix


def valid_headers(lines):
    return all(separator and HEADER_NAME.fullmatch(key)
               and all(char == "\t" or ord(char) >= 32 and ord(char) != 127 for char in value)
               for key, separator, value in (line.partition(":") for line in lines))


def content_lengths(lines):
    return [value.strip() for line in lines for key, _, value in [line.partition(":")]
            if key.casefold() == "content-length"]


def valid_content_length(lengths):
    return not lengths or (len(lengths) == 1 and bool(re.fullmatch(r"[0-9]{1,19}", lengths[0])))


def response_framing(record, lines):
    method, code = record.get("method"), record["status_code"]
    if method is None:
        return "missing_request", True
    if method == "CONNECT" and 200 <= code < 300:
        return "unsupported", True
    version = record["res_line"].split(maxsplit=1)[0]
    if version not in ("HTTP/1.0", "HTTP/1.1") or not 100 <= code <= 599 or not valid_headers(lines):
        return "unsupported", True
    if method == "HEAD" or code in (101, 204, 205, 304):
        return "empty", code == 101
    headers = record["res_headers"]
    lengths = content_lengths(lines)
    if ("transfer-encoding" in headers and
            (version == "HTTP/1.0" or headers["transfer-encoding"].casefold() != "chunked" or lengths)):
        return "unsupported", True
    if not valid_content_length(lengths):
        return "unsupported", True
    if (code == 206 or "content-range" in headers
            or headers.get("content-type", "").split(";", 1)[0].strip().casefold() == "multipart/byteranges"):
        return "partial", False
    return None, False


class FileDownload(StreamingResponse):
    """Release the file and reservation even if ASGI fails before sending a chunk."""

    def __init__(self, file, cleanup, **kwargs):
        self.cleanup = cleanup
        super().__init__(iter(lambda: file.read(64 * 1024), b""), **kwargs)

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.cleanup.close()


class Artifact:
    def __init__(self, transaction, headers, sink, name=None):
        self.sink = sink
        self.digest = sha256()
        self.size = 0
        self.frames = {}
        self.count = 0
        self.last_frame = None
        self.status = "incomplete"
        self.content_type = headers.get("content-type", "").split(";", 1)[0].strip()[:120]
        self.encoding = headers.get("content-encoding", "").strip().casefold()[:80]
        suffix = ".encoded" if self.encoding not in ("", "identity") else ""
        self.name = (filename(transaction, headers, suffix) if name is None
                     else safe_filename(name, f"http-{transaction['id']}.bin", suffix))

    def add(self, data, frames):
        for frame in frames:
            if frame == self.last_frame:
                continue
            self.last_frame = frame
            self.count += 1
            if len(self.frames) < MAX_EVIDENCE:
                self.frames[frame] = None
        if self.status != "incomplete" or not data:
            return
        self.size += len(data)
        if self.size > MAX_FILE:
            self.status = "too_large"
            return
        self.digest.update(data)
        if self.sink is not None:
            self.sink.write(data)

    def declare_chunk(self, size):
        if self.status == "incomplete" and self.size + size > MAX_FILE:
            self.status = "too_large"

    def finish(self, complete):
        if complete and self.status == "incomplete":
            self.status = "complete" if self.size else "empty"

    def result(self):
        return dict(status=self.status, filename=self.name, content_type=self.content_type,
                    content_encoding=self.encoding, size=self.size, packet_ids=list(self.frames),
                    packet_count=self.count, sha256=self.digest.hexdigest() if self.status == "complete" else None)


def multipart_type(headers):
    return (headers or {}).get("content-type", "").split(";", 1)[0].strip().casefold() == MULTIPART


def multipart_text(value):
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.decode("latin-1")


class MultipartUpload:
    """Hash file parts as the HTTP parser supplies decoded transfer chunks."""

    def __init__(self, transaction, boundary, sink, selected_part):
        self.transaction = transaction
        self.sink = sink
        self.selected_part = selected_part
        self.status = "incomplete"
        self.size = 0
        self.part = 0
        self.files = []
        self.frames = ()
        self.ended = False
        self.current = None
        self.parser = MultipartParser(boundary, {
            "on_part_begin": self.part_begin,
            "on_header_begin": self.header_begin,
            "on_header_field": lambda data, start, end: self.header_fragment(self.field, data[start:end]),
            "on_header_value": lambda data, start, end: self.header_fragment(self.value, data[start:end]),
            "on_header_end": self.header_end,
            "on_headers_finished": self.headers_finished,
            "on_part_data": self.part_data,
            "on_part_end": self.part_end,
            "on_end": self.end,
        })

    def part_begin(self):
        self.part += 1
        if self.part > MAX_UPLOAD_PARTS:
            raise ValueError("too_large")
        self.headers = {}
        self.header_size = 0

    def header_begin(self):
        self.field, self.value = bytearray(), bytearray()

    def header_fragment(self, buffer, data):
        self.header_size += len(data)
        if self.header_size > MAX_PART_HEADERS:
            raise ValueError("too_large")
        buffer.extend(data)

    def header_end(self):
        key = self.field.decode("latin-1").casefold()
        value = self.value.decode("latin-1").strip()
        if key in self.headers or not valid_headers([key + ":" + value]):
            raise ValueError("unsupported")
        self.headers[key] = value

    def headers_finished(self):
        disposition, options = parse_options_header(self.headers.get("content-disposition"))
        name = options.get(b"filename")
        if disposition != b"form-data" or not options.get(b"name"):
            raise ValueError("unsupported")
        if self.headers.get("content-type", "").casefold().startswith("multipart/"):
            raise ValueError("unsupported")
        if not name:
            return
        if len(self.files) >= MAX_UPLOAD_FILES:
            raise ValueError("too_large")
        sink = self.sink if self.part == self.selected_part else None
        self.current = Artifact(self.transaction, self.headers, sink, multipart_text(name))
        transfer = self.headers.get("content-transfer-encoding", "").casefold()
        if transfer not in ("", "binary", "8bit", "7bit"):
            self.current.status = "unsupported"
        self.current.add(b"", self.frames)

    def part_data(self, data, start, end):
        if self.current is not None:
            self.current.add(data[start:end], self.frames)

    def part_end(self):
        if self.current is not None:
            self.current.add(b"", self.frames)
            if self.current.status == "incomplete":
                self.current.status = "complete"  # A named zero-byte file is valid.
            self.files.append({"part": self.part, **self.current.result()})
            self.current = None

    def end(self):
        self.ended = True

    def add(self, data, frames):
        if not data or self.status != "incomplete":
            return
        self.size += len(data)
        if self.size > MAX_UPLOAD_BODY:
            self.status = "too_large"
            return
        if self.ended:
            return
        self.frames = frames
        try:
            self.parser.write(data)
        except MultipartParseError:
            self.status = "unsupported"
        except ValueError as error:
            self.status = "too_large" if str(error) == "too_large" else "unsupported"

    def declare_chunk(self, size):
        if self.size + size > MAX_UPLOAD_BODY:
            self.status = "too_large"

    def finish(self, complete):
        if complete and self.ended and self.status == "incomplete":
            self.status = "complete" if self.files else "empty"

    def result(self):
        if self.status != "complete":
            return {"status": self.status, "files": []}
        return {"status": "complete", "files": self.files}


class Replay:
    def __init__(self, transaction, sink, uploads=False, part=None):
        self.uploads = uploads
        self.part = part
        self.upload_status = "incomplete"
        self.request_seen = False
        self.transaction = transaction
        self.sink = sink
        self.artifact = None
        self.ambiguous = False
        self.inspector = HttpInspector()
        self.history = {}
        self.pending = []
        self.pending_bytes = 0

    def feed(self, packet, frame_id):
        stream = self.inspector.streams.get(packet.stream_key)
        direction = stream.directions.get(packet.endpoint(True)) if stream else None
        if (direction and direction.artifact and direction.next_seq is not None and packet.seq is not None
                and (packet.payload or "F" in packet.flags) and "R" not in packet.flags
                and sequence_distance(packet.seq, direction.next_seq) > 0):
            self.pending.append((packet, frame_id))
            self.pending_bytes += len(packet.payload)
            return len(self.pending) <= MAX_REORDER_PACKETS and self.pending_bytes <= MAX_REORDER_BYTES
        if not self.deliver(packet, frame_id):
            return False
        while self.pending and direction and direction.next_seq is not None:
            index = next((i for i, (queued, _) in enumerate(self.pending)
                          if queued.endpoint(True) == packet.endpoint(True)
                          and sequence_distance(queued.seq, direction.next_seq) <= 0), None)
            if index is None:
                break
            queued, queued_id = self.pending.pop(index)
            self.pending_bytes -= len(queued.payload)
            if not self.deliver(queued, queued_id):
                return False
        return True

    def deliver(self, packet, frame_id):
        if not consistent_segment(self.history, packet):
            return False
        self.inspector.on_packet(packet, frame_id=frame_id, artifacts=self)
        return True

    def start(self, record, frames, size, chunked, close_delimited, status):
        if self.uploads or any(record.get(key) != self.transaction.get(key) for key in IDENTITY):
            return None
        if self.artifact is not None:
            self.ambiguous = True
            return None
        artifact = self.artifact = Artifact(self.transaction, record["res_headers"], self.sink)
        artifact.add(b"", frames)
        if status is not None:
            artifact.status = status
        elif size > MAX_FILE:
            artifact.status = "too_large"
        elif not (size or chunked or close_delimited):
            artifact.status = "empty"
        return artifact if artifact.status == "incomplete" else None

    def start_request(self, record, lines, size, chunked):
        if not self.uploads or any(record.get(key) != self.transaction.get(key) for key in REQUEST_IDENTITY):
            return None
        if self.request_seen:
            self.ambiguous = True
            return None
        self.request_seen = True
        headers = record["req_headers"]
        message = Message()
        message["content-type"] = headers.get("content-type", "")
        boundaries = [value for key, value in message.get_params()[1:] if key == "boundary"]
        boundary = boundaries[0] if len(boundaries) == 1 and isinstance(boundaries[0], str) else ""
        if (not multipart_type(headers) or sum(line.partition(":")[0].casefold() == "content-type" for line in lines) != 1
                or not re.fullmatch(r"[0-9A-Za-z'()+_,./:=? -]{1,70}", boundary) or boundary.endswith(" ")
                or headers.get("content-encoding", "").casefold() not in ("", "identity")
                or headers.get("transfer-encoding", "").casefold() not in ("", "chunked")):
            self.upload_status = "unsupported"
        elif size > MAX_UPLOAD_BODY:
            self.upload_status = "too_large"
        elif size or chunked:
            self.artifact = MultipartUpload(self.transaction, boundary.encode("ascii"), self.sink, self.part)
            return self.artifact
        return None

    framing = staticmethod(response_framing)

    @staticmethod
    def valid_request(version, lines, headers):
        if version not in ("HTTP/1.0", "HTTP/1.1") or not valid_headers(lines):
            return False
        lengths = content_lengths(lines)
        if "transfer-encoding" not in headers:
            return valid_content_length(lengths)
        codings = [coding.strip().casefold() for coding in headers["transfer-encoding"].split(",")]
        return (version == "HTTP/1.1" and not lengths and codings[-1] == "chunked"
                and "chunked" not in codings[:-1] and all(HEADER_NAME.fullmatch(coding) for coding in codings))

    @staticmethod
    def valid_trailers(data):
        return valid_headers(data.decode("iso-8859-1").split("\r\n"))


def sequence_distance(current, reference):
    return (current - reference + 2**31) % 2**32 - 2**31


def consistent_segment(history, packet):
    """Detect contradictory retransmissions within the retained TCP window."""
    if not packet.payload or packet.seq is None:
        return True
    endpoint = packet.endpoint(True)
    previous_seq, previous = history.get(endpoint, (packet.seq, b""))
    offset = sequence_distance(packet.seq, previous_seq)
    left, right = max(offset, 0), min(offset + len(packet.payload), len(previous))
    if left < right and previous[left:right] != packet.payload[left - offset:right - offset]:
        return False
    end = offset + len(packet.payload)
    if end > len(previous):
        data = previous + packet.payload[len(previous) - offset:] if offset <= len(previous) else packet.payload
        tail = data[-SEQUENCE_HISTORY:]
        history[endpoint] = ((packet.seq + len(packet.payload) - len(tail)) % 2**32, tail)
    return True


def extract(conn, directory, sid, transaction, sink=None, *, uploads=False, part=None):
    if transaction["app_protocol"] != "HTTP":
        return {"status": "encrypted"}
    if uploads:
        if not multipart_type(transaction.get("req_headers")):
            return {"status": "no_upload", "files": []}
    elif transaction["response_ts"] is None or not transaction["res_line"]:
        return {"status": "no_response"}
    replay = Replay(transaction, sink, uploads, part)
    p = packets.c
    hidden = select(hidden_packets.c.packet_id).where(hidden_packets.c.packet_id == p.id).exists()
    stmt = select(p.id, p.ts, p.length, p.raw_ref, p.captured_length, p.linktype, hidden.label("hidden")).where(
        p.session_id == sid, p.stream_id == transaction["flow_id"],
    ).order_by(p.id).limit(MAX_PACKETS + 1)
    total = 0
    try:
        with (directory / f"{sid}.frames").open("rb") as raw:
            for index, row in enumerate(conn.execution_options(yield_per=500).execute(stmt)):
                if index >= MAX_PACKETS:
                    return {"status": "limit"}
                if row.raw_ref is None or not row.captured_length:
                    return {"status": "incomplete"}
                total += row.captured_length
                if total > MAX_REPLAY:
                    return {"status": "limit"}
                raw.seek(row.raw_ref)
                data = raw.read(row.captured_length)
                if len(data) != row.captured_length:
                    return {"status": "incomplete"}
                if row.hidden:
                    return {"status": "hidden"}
                if row.linktype is None:
                    return {"status": "incomplete"}
                try:
                    packet = decode(Frame(row.ts, row.length, row.linktype, data))
                except (dpkt.Error, ValueError, IndexError, struct.error):
                    return {"status": "incomplete"}
                if packet.protocol != "TCP":
                    continue
                if packet.payload and (packet.details.get("capture_truncated") or packet.details.get("ip_fragmented")):
                    return {"status": "incomplete"}
                packet.app_protocol = "HTTP"
                packet.stream_key = str(transaction["flow_id"])
                if not replay.feed(packet, row.id):
                    return {"status": "incomplete"}
    except FileNotFoundError:
        return {"status": "unavailable"}
    if replay.ambiguous:
        return {"status": "incomplete"}
    if replay.artifact is None:
        return {"status": replay.upload_status}
    return replay.artifact.result()
