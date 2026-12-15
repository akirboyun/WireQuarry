import asyncio
import gzip
import io
from contextlib import ExitStack
from hashlib import sha256

import dpkt
import pytest
from starlette.requests import ClientDisconnect
from conftest import LocalTestClient

from wirequarry import http_artifacts
from wirequarry.demo import DEVICES, packet
from wirequarry.main import HTTP_FILE_SLOTS, create_app
from test_import_service import upload, wait
from test_web_filters import client_hello

BODY = bytes(range(256)) * 4
REPLY = b"HTTP/1.1 200 OK\r\n"


def fixture_capture(extension="pcap"):
    output = io.BytesIO()
    writer = (dpkt.pcapng.Writer if extension == "pcapng" else dpkt.pcap.Writer)(output)
    client, server = DEVICES[1:3]
    ts = 1796362200

    def write(src, dst, sport, dport, data, seq, flags=dpkt.tcp.TH_ACK):
        nonlocal ts
        writer.writepkt(packet(src, dst, dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, flags=flags, data=data)), ts=ts)
        ts += 1

    def exchange(port, path, segments, *, method=b"GET", second=None, server_seq=100):
        request = method + b" /" + path + b" HTTP/1.1\r\nHost: files.example.test\r\n\r\n"
        if second:
            request += b"GET /" + second + b" HTTP/1.1\r\nHost: files.example.test\r\n\r\n"
        write(client, server, port, 80, request, 1)
        seq = server_seq
        for data, advance, flags in segments:
            write(server, client, 80, port, data, seq, flags)
            seq = (seq + advance) % 2**32

    ack = dpkt.tcp.TH_ACK
    fin = ack | dpkt.tcp.TH_FIN
    rst = ack | dpkt.tcp.TH_RST

    headers = (REPLY + b"Content-Length: 1024\r\nContent-Type: application/pdf\r\n"
               b"Content-Disposition: attachment; filename*=UTF-8''%C3%B6rnek.pdf\r\n\r\n")
    part = BODY[:410]
    exchange(51000, b"fixed", [(headers[:29], 29, ack), (headers[29:] + part, len(headers) - 29, ack),
                                (part, len(part), ack), (BODY[410:], len(BODY) - 410, ack)])
    first = REPLY + b"Transfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r"
    rest = b"\n2\r\nde\r\n0\r\nX-Trailer: yes\r\n\r\n" + REPLY + b"Content-Length: 3\r\n\r\nxyz"
    exchange(51001, b"chunked", [(first, len(first), ack), (rest, len(rest), ack)], second=b"next")
    for index, (path, data, flags) in enumerate((
        (b"short", REPLY + b"Content-Length: 5\r\n\r\nab", ack),
        (b"reset", REPLY + b"\r\nabc", rst),
        (b"missing-fin", REPLY + b"\r\nabc", ack),
        (b"partial", b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-2/20\r\nContent-Length: 3\r\n\r\nabc", ack),
        (b"duplicate-length", REPLY + b"Content-Length: 3\r\nContent-Length: 4\r\n\r\nabc", ack),
        (b"ambiguous", REPLY + b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", ack),
        (b"truncated-chunk", REPLY + b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", fin),
        (b"invalid-chunk", REPLY + b"Transfer-Encoding: chunked\r\n\r\nZZ\r\nabc", ack),
        (b"unsupported", REPLY + b"Transfer-Encoding: gzip\r\n\r\nabc", fin),
        (b"empty", b"HTTP/1.1 204 No Content\r\n\r\n", ack),
        (b"none", b"", ack),
        (b"too-large", REPLY + b"Content-Length: 33554433\r\n\r\nabc", ack),
    )):
        exchange(51100 + index, path, [(data, len(data), flags)] if data else [])
    exchange(51200, b"head", [(headers, len(headers), ack)], method=b"HEAD")
    data = REPLY + b"\r\nabc"
    exchange(51201, b"closed", [(data, len(data), ack), (b"", 0, fin)])
    data = REPLY + b"Content-Length: 6\r\n\r\nabc"
    exchange(51202, b"gap", [(data, len(data) + 2, ack), (b"def", 3, ack)])
    data = REPLY + b"Content-Length: 6\r\n\r\n"
    exchange(51203, b"conflict", [(data, len(data), ack), (b"abc", 0, ack), (b"xyzdef", 6, ack)])
    zipped = gzip.compress(BODY, mtime=0)
    data = (b"HTTP/1.1 100 Continue\r\n\r\n" + REPLY +
            f"Content-Encoding: gzip\r\nContent-Length: {len(zipped)}\r\n".encode() +
            b'Content-Disposition: attachment; filename="../../unsafe.bin"\r\n\r\n' + zipped)
    exchange(51204, b"encoded", [(data, len(data), ack)])
    data = REPLY + b"Content-Length: 9\r\n\r\nabc"
    exchange(51205, b"reordered", [(data, len(data) + 3, ack), (b"ghi", -3, ack), (b"def", 3, ack)])
    data = b"HTTP/1.0 200 OK\r\n\r\nabc"
    exchange(51206, b"fin-retransmit", [(data, 0, ack), (data, len(data), fin)])
    data = REPLY + b"Content-Length: 5\r\n\r\nabc"
    exchange(51207, b"wrap", [(data, len(data), ack), (b"de", 2, ack)], server_seq=2**32 - 14)
    for index, (path, data) in enumerate((
        (b"bad-trailer", REPLY + b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nno-field-name\r\n\r\n"),
        (b"huge-chunk", REPLY + b"Transfer-Encoding: chunked\r\n\r\n2000001\r\nabc"),
        (b"malformed-field", REPLY + b"Content-Length : 3\r\n\r\nabc"),
        (b"not-modified", b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\n\r\n"),
        (b"reset-content", b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n"),
        (b"not-found", b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabc"),
        (b"switch", b"HTTP/1.1 101 Switching Protocols\r\n\r\nother"),
    )):
        exchange(51300 + index, path, [(data, len(data), ack)])
    data = REPLY + b"Content-Length : 3\r\n\r\nabc" + REPLY + b"Content-Length: 3\r\n\r\nxyz"
    exchange(51350, b"invalid-before-next", [(data, len(data), ack)], second=b"unverified-next")
    raw = REPLY + b"Content-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
    write(server, client, 80, 51500, raw, 100)
    pipeline = b"".join(f"GET /queue-{i} HTTP/1.1\r\nHost: files.example.test\r\n\r\n".encode() for i in range(33))
    write(client, server, 51501, 80, pipeline[:1400], 1)
    write(client, server, 51501, 80, pipeline[1400:], 1401)
    write(server, client, 80, 51501, REPLY + b"Content-Length: 3\r\n\r\nabc", 10)
    same = b"GET /identical HTTP/1.1\r\nHost: files.example.test\r\n\r\n"
    write(client, server, 51502, 80, same + same, 1)
    first = REPLY + b"Content-Length: 3\r\n\r\nabc"
    second = REPLY + b"Content-Length: 3\r\n\r\nxyz"
    write(server, client, 80, 51502, first + second, 10)
    invalid = b"GET /invalid-request HTTP/1.1\r\nHost: files.example.test\r\nContent-Length: unknown\r\n\r\n"
    write(client, server, 51503, 80, invalid, 1)
    write(server, client, 80, 51503, first, 10)
    write(client, server, 51080, 443, client_hello(b"files.example.test"), 1)
    return f"http-files.{extension}", output.getvalue()


@pytest.mark.parametrize("extension", ["pcap", "pcapng"])
def test_http_file_replays_stored_capture(tmp_path, extension):
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, fixture_capture(extension))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}/http"
        items = client.get(root, params={"page_size": 100}).json()["items"]
        rows = {row["url"] or row["method"] or "orphan": row["id"] for row in items}
        identical = [row["id"] for row in items if row["url"] == "/identical"]
        assert len(identical) == 2
        for ref in identical:
            url = f"{root}/{ref}/file"
            assert client.get(url).json()["status"] == "incomplete"
            assert client.post(url).status_code == 409

        def endpoint(name):
            return f"{root}/{rows[name]}/file"

        for path, expected in {"/fixed": BODY, "/chunked": b"abcde", "/next": b"xyz", "/closed": b"abc",
                               "/encoded": gzip.compress(BODY, mtime=0), "/reordered": b"abcdefghi",
                               "/fin-retransmit": b"abc", "/wrap": b"abcde", "/not-found": b"abc"}.items():
            url = endpoint(path)
            info = client.get(url).json()
            assert info["status"] == "complete", (path, info)
            assert info["size"] == len(expected) and info["sha256"] == sha256(expected).hexdigest()
            assert info["packet_count"] >= 1 and info["packet_ids"]
            response = client.post(url, json={"sha256": info["sha256"]})
            assert response.status_code == 200 and response.content == expected
            assert response.headers["Content-Type"] == "application/octet-stream"
            assert response.headers["Content-Disposition"].startswith("attachment;")
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert response.headers["Cache-Control"] == "no-store"
        assert client.get(endpoint("/fixed")).json()["filename"] == "örnek.pdf"
        preview = client.get(f'{root}/{rows["/fixed"]}').json()["res_preview"]
        assert "\0" not in preview and "\ufffd" in preview
        assert client.get(endpoint("/encoded")).json()["filename"] == "unsafe.bin.encoded"

        for path, status in {"TLS": "encrypted", "orphan": "missing_request", "/queue-1": "incomplete", "/short": "incomplete", "/reset": "incomplete", "/missing-fin": "incomplete",
                             "/partial": "partial", "/duplicate-length": "unsupported", "/ambiguous": "unsupported",
                             "/truncated-chunk": "incomplete", "/invalid-chunk": "incomplete", "/unsupported": "unsupported",
                             "/empty": "empty", "/head": "empty", "/too-large": "too_large", "/none": "no_response",
                             "/gap": "incomplete", "/conflict": "incomplete", "/bad-trailer": "unsupported",
                             "/huge-chunk": "too_large", "/malformed-field": "unsupported", "/not-modified": "empty",
                             "/reset-content": "empty", "/switch": "empty", "/unverified-next": "incomplete",
                             "/invalid-request": "incomplete"}.items():
            url = endpoint(path)
            assert client.get(url).json()["status"] == status, path
            assert client.post(url).status_code == 409

        url = endpoint("/fixed")
        assert client.post(url, json={"sha256": "0" * 64}).status_code == 409
        assert client.post(url, json={"sha256": "invalid"}).status_code == 422
        pid = client.get(url).json()["packet_ids"][-1]
        assert client.patch(f"/sessions/{sid}/packets/{pid}/visibility", json={"hidden": True}).status_code == 200
        assert client.get(url, params={"include_hidden": True}).json()["status"] == "hidden"
        assert client.post(url, params={"include_hidden": True}).status_code == 409
        assert client.get(f"{root}/9223372036854775807/file").status_code == 404
        assert client.get(f"{root}/9223372036854775808/file").status_code == 422
        assert client.post(url, headers={"X-WireQuarry-Request": "0"}).status_code == 403
        cookies = list(client.cookies.jar)
        client.cookies.clear()
        assert client.get(url).status_code == 401
        assert client.post(url).status_code == 401
        for cookie in cookies:
            client.cookies.jar.set_cookie(cookie)


def test_large_replay_and_missing_frames(tmp_path, monkeypatch):
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, fixture_capture())
        assert wait(client, sid)["status"] == "ready"
        rows = {row["url"]: row["id"] for row in client.get(f"/sessions/{sid}/http").json()["items"]}
        url = f"/sessions/{sid}/http/{rows['/fixed']}/file"
        HTTP_FILE_SLOTS.acquire()
        HTTP_FILE_SLOTS.acquire()
        try:
            assert client.get(url).status_code == 429
            assert client.post(url).status_code == 429
        finally:
            HTTP_FILE_SLOTS.release()
            HTTP_FILE_SLOTS.release()
        with monkeypatch.context() as override:
            override.setattr(http_artifacts, "MAX_FILE", 4)
            chunked = f"/sessions/{sid}/http/{rows['/chunked']}/file"
            assert client.get(chunked).json()["status"] == "too_large"
            assert client.post(chunked).status_code == 409
        monkeypatch.setattr(http_artifacts, "MAX_PACKETS", 1)
        assert client.get(url).json()["status"] == "limit"
        (tmp_path / f"{sid}.frames").unlink()
        assert client.get(url).json()["status"] == "unavailable"


@pytest.mark.parametrize(("disposition", "expected"), [
    ('attachment; filename="../../safe.pdf"', "safe.pdf"),
    ('attachment; filename="CON.txt"', "_CON.txt"),
    ("attachment; filename*=UTF-8''%FF; filename=fallback.txt", "fallback.txt"),
    ("attachment; filename*=UTF-8''bad%Q1; filename=fallback.txt", "fallback.txt"),
    ("attachment; filename*=UTF-8''%2E%2E", "http-1.bin"),
])
def test_download_name_policy(disposition, expected):
    assert http_artifacts.filename({"id": 1}, {"content-disposition": disposition}) == expected


def test_utf8_filename_limit_preserves_extension_and_encoding_suffix():
    from urllib.parse import quote
    disposition = "attachment; filename*=UTF-8''" + quote("漢" * 120 + ".pdf")
    name = http_artifacts.filename({"id": 1}, {"content-disposition": disposition}, ".encoded")
    assert len(name.encode()) <= http_artifacts.FILENAME_LIMIT
    assert name.endswith(".pdf.encoded")


@pytest.mark.parametrize("disconnect_after_headers", [False, True])
def test_download_releases_file_on_client_disconnect(disconnect_after_headers):
    file = io.BytesIO(b"body")
    released = []
    stack = ExitStack()
    stack.callback(released.append, True)
    stack.callback(file.close)
    response = http_artifacts.FileDownload(file, stack)

    async def send(message):
        if not disconnect_after_headers or message["type"] == "http.response.body":
            raise BrokenPipeError

    async def receive():
        raise AssertionError("ASGI 2.4 uses the send error for disconnects")

    with pytest.raises(ClientDisconnect):
        asyncio.run(response({"type": "http", "asgi": {"spec_version": "2.4"}}, receive, send))
    assert file.closed and released == [True]
