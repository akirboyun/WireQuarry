import io
from hashlib import sha256

import dpkt
import pytest
from conftest import LocalTestClient

from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry import http_artifacts
from test_import_service import upload, wait

BOUNDARY = b"wq_form_boundary"
BINARY = bytes(range(256)) * 4 + b"\r\n--wq_form_boundarX\x00"
TEXT = b"unrelated text value"


def form(parts):
    return b"".join(b"--" + BOUNDARY + b"\r\n" + headers + b"\r\n\r\n" + value + b"\r\n"
                    for headers, value in parts) + b"--" + BOUNDARY + b"--\r\n"


def file_header(name):
    return b'Content-Disposition: form-data; name="files"; filename="' + name + b'"\r\nContent-Type: application/octet-stream'


def fixture_upload(extension="pcap"):
    output = io.BytesIO()
    writer = (dpkt.pcapng.Writer if extension == "pcapng" else dpkt.pcap.Writer)(output)
    client, server = DEVICES[1:3]
    stamp = 1796362200

    def write(data, seq, sport, response=False):
        nonlocal stamp
        addresses = (server, client) if response else (client, server)
        ports = (80, sport) if response else (sport, 80)
        writer.writepkt(packet(*addresses, dpkt.tcp.TCP(sport=ports[0], dport=ports[1], seq=seq,
                                                        flags=dpkt.tcp.TH_ACK, data=data)), ts=stamp)
        stamp += 1

    multi = form([(b'Content-Disposition: form-data; name="note"', TEXT),
                  (file_header("örnek.bin".encode()), BINARY),
                  (file_header(b"../../empty.txt"), b""),
                  (file_header(b"../same.bin"), b"second file"),
                  (file_header(b"same.bin"), b"third file"),
                  (file_header(b""), b"")])
    simple = form([(file_header(b"chunk.bin"), BINARY)])
    chunked = b"".join(f"{len(simple[i:i+37]):x}\r\n".encode() + simple[i:i+37] + b"\r\n"
                       for i in range(0, len(simple), 37)) + b"0\r\nX-End: yes\r\n\r\n"
    field_only = form([(b'Content-Disposition: form-data; name="note"', TEXT)])
    bad_encoding = form([(file_header(b"encoded.bin") + b"\r\nContent-Transfer-Encoding: base64", b"YWJj")])
    content_type = b'Content-Type: multipart/form-data; boundary="' + BOUNDARY + b'"\r\n'
    for index, (path, body, headers, declared, response) in enumerate((
        (b"/uploads", multi, content_type, None, True),
        (b"/chunked", chunked, content_type + b"Transfer-Encoding: chunked\r\n", -1, False),
        (b"/field", field_only, content_type, None, True),
        (b"/truncated", simple[:-9], content_type, len(simple), False),
        (b"/no-end", simple[:-9], content_type, None, False),
        (b"/bad-boundary", simple, b"Content-Type: multipart/form-data\r\n", None, True),
        (b"/encoded", bad_encoding, content_type, None, True),
        (b"/json", b"{}", b"Content-Type: application/json\r\n", None, True),
        (b"/oversize", b"x", content_type, 64 * 1024 * 1024 + 1, False),
        (b"/compressed", simple, content_type + b"Content-Encoding: gzip\r\n", None, False),
    )):
        port = 52000 + index
        sizing = b"" if declared == -1 else f"Content-Length: {len(body) if declared is None else declared}\r\n".encode()
        message = b"POST " + path + b" HTTP/1.1\r\nHost: upload.example.test\r\n" + headers + sizing + b"\r\n"
        write(message[:57], 1, port)
        write(message[57:] + body[:19], 58, port)
        seq = 1 + len(message)
        cuts = list(range(19, len(body), 73))
        if path == b"/uploads" and len(cuts) >= 2:
            cuts[:2] = cuts[:2][::-1]
        for at in cuts:
            write(body[at:at+73], seq + at, port)
        if response:
            write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", 50, port, True)
    return f"multipart-existing.{extension}", output.getvalue()


@pytest.mark.parametrize("extension", ["pcap", "pcapng"])
def test_recover_uploads_without_reimport(tmp_path, extension):
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, fixture_upload(extension))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}/http"
        rows = {row["url"]: row["id"] for row in client.get(root).json()["items"]}

        def endpoint(name):
            return f"{root}/{rows[name]}/uploads"

        url = endpoint("/uploads")
        info = client.get(url).json()
        assert info["status"] == "complete", info
        assert [row["filename"] for row in info["files"]] == ["örnek.bin", "empty.txt", "same.bin", "same.bin"]
        for item, expected in zip(info["files"], [BINARY, b"", b"second file", b"third file"], strict=True):
            digest = sha256(expected).hexdigest()
            assert item["sha256"] == digest and item["size"] == len(expected) and item["packet_ids"]
            reply = client.post(f'{url}/{item["part"]}', json={"sha256": digest})
            assert reply.status_code == 200 and reply.content == expected
            assert reply.headers["Content-Disposition"].startswith("attachment;")
            assert reply.headers["Content-Type"] == "application/octet-stream"
            assert TEXT not in reply.content
        assert client.post(f'{url}/2', json={"sha256": "0"*64}).status_code == 409
        assert client.post(f'{url}/1').status_code == 409
        assert client.post(f'{url}/257').status_code == 422
        assert client.post(url.replace('/uploads', '/file')).content == b"OK"

        chunked = endpoint("/chunked")
        item, = client.get(chunked).json()["files"]
        assert item["sha256"] == sha256(BINARY).hexdigest()
        assert client.post(f"{chunked}/1").content == BINARY
        encoded = endpoint("/encoded")
        assert client.get(encoded).json()["files"][0]["status"] == "unsupported"
        assert client.post(f"{encoded}/1").status_code == 409
        for name, status in {"/field": "empty", "/truncated": "incomplete", "/no-end": "incomplete",
                             "/bad-boundary": "unsupported", "/json": "no_upload", "/oversize": "too_large",
                             "/compressed": "unsupported"}.items():
            assert client.get(endpoint(name)).json() == {"status": status, "files": []}, name
            assert client.post(endpoint(name) + "/1").status_code == 409

        evidence = info["files"][0]["packet_ids"][-1]
        assert client.patch(f"/sessions/{sid}/packets/{evidence}/visibility", json={"hidden": True}).status_code == 200
        assert client.get(url, params={"include_hidden": True}).json()["status"] == "hidden"
        assert client.post(f"{url}/2", params={"include_hidden": True}).status_code == 409
        assert client.post(f"{url}/2", headers={"X-WireQuarry-Request": "0"}).status_code == 403


def test_upload_limits_apply_before_returning_file_bytes(tmp_path, monkeypatch):
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, fixture_upload())
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}/http"
        tx = next(row["id"] for row in client.get(root).json()["items"] if row["url"] == "/uploads")
        url = f"{root}/{tx}/uploads"
        with monkeypatch.context() as change:
            change.setattr(http_artifacts, "MAX_FILE", 11)
            parts = client.get(url).json()["files"]
            assert parts[0]["status"] == "too_large"
            assert client.post(f"{url}/2").status_code == 409
            assert client.post(f"{url}/3").content == b""
        monkeypatch.setattr(http_artifacts, "MAX_UPLOAD_PARTS", 2)
        assert client.get(url).json() == {"status": "too_large", "files": []}
