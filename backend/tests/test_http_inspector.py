import struct
from dataclasses import replace

from wirequarry.analyzer import Packet
from wirequarry.http_inspector import HttpInspector, tls_sni, url_flags


def test_split_request_response_and_redaction():
    inspector = HttpInspector()
    pkt = Packet(1, 0, 1, src_ip="192.168.2.2", dst_ip="192.168.2.3", src_port=1234, dst_port=80,
                 protocol="TCP", app_protocol="HTTP", seq=1, stream_key="one")
    start = b"GET / HTTP/1.1\r\nHo"
    rest = b"st: 192.168.2.3\r\nAuthorization: Basic secret\r\n\r\n"
    assert inspector.on_packet(replace(pkt, payload=start)) == []
    request = inspector.on_packet(replace(pkt, seq=len(start) + 1, payload=rest))[0]
    response_bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe"
    response = inspector.on_packet(replace(pkt, src_ip=pkt.dst_ip, dst_ip=pkt.src_ip,
                                          src_port=80, dst_port=1234, payload=response_bytes))[-1]
    assert request is response
    assert response["status_code"] == 200
    assert response["req_headers"]["authorization"] == "[redacted]"
    assert response["flags"] == ["direct_ip"]
    inspector.on_packet(replace(pkt, src_ip=pkt.dst_ip, dst_ip=pkt.src_ip, src_port=80,
                                dst_port=1234, seq=len(response_bytes) + 1, payload=b"llo"))
    assert response["res_preview"] == "hello"


def test_tls_sni_across_records():
    name = b"example.test"
    server_name = b"\0" + struct.pack("!H", len(name)) + name
    sni = struct.pack("!H", len(server_name)) + server_name
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    body = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body

    def record(data):
        return b"\x16\x03\x03" + struct.pack("!H", len(data)) + data

    assert tls_sni(record(handshake[:20]) + record(handshake[20:])) == "example.test"
    assert tls_sni(record(handshake[:20])) is None
    assert "long_path" in url_flags("example.test", "/" + "a" * 200)


def test_chunked_preview_then_pipelined_response():
    inspector = HttpInspector()
    base = Packet(1, 0, 1, src_ip="192.168.2.2", dst_ip="192.168.2.3", src_port=1234, dst_port=80,
                  protocol="TCP", app_protocol="HTTP", seq=1, stream_key="two")
    requests = inspector.on_packet(replace(base, payload=b"GET /one HTTP/1.1\r\n\r\nGET /two HTTP/1.1\r\n\r\n"))
    reply = replace(base, src_ip=base.dst_ip, dst_ip=base.src_ip, src_port=80, dst_port=base.src_port)
    first = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r"
    rest = b"\n2\r\nlo\r\n0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"
    inspector.on_packet(replace(reply, payload=first))
    inspector.on_packet(replace(reply, seq=len(first) + 1, payload=rest))
    assert requests[0]["res_preview"] == "hello" and requests[0]["res_size"] == 5
    assert requests[1]["status_code"] == 204


def test_request_body_and_close_delimited_response():
    inspector = HttpInspector()
    req = Packet(1.0, 0, 1, src_ip="192.168.2.2", dst_ip="192.168.2.3", src_port=1234, dst_port=80,
                 protocol="TCP", app_protocol="HTTP", seq=1, stream_key="body")
    body = b'{"device":"demo"}'
    request = inspector.on_packet(replace(req, payload=(
        b"POST /status HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: "
        + str(len(body)).encode() + b"\r\n\r\n" + body
    )))[0]
    reply = replace(req, ts=1.25, src_ip=req.dst_ip, dst_ip=req.src_ip, src_port=80, dst_port=1234)
    first = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst "
    inspector.on_packet(replace(reply, payload=first))
    inspector.on_packet(replace(reply, seq=len(first) + 1, payload=b"second"))
    assert request["req_line"] == "POST /status HTTP/1.1"
    assert request["req_preview"] == body.decode()
    assert request["res_line"] == "HTTP/1.0 200 OK"
    assert request["response_ts"] == 1.25
    assert request["res_size"] == len(b"first second")
    assert request["res_preview"] == "first second"


def test_initialize_upgrades_saved_http_rows(tmp_path):
    from sqlalchemy import inspect
    from wirequarry.models import connect, initialize

    engine = connect(tmp_path / "legacy.sqlite3")
    initialize(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("INSERT INTO sessions (id, filename, status, file_size) VALUES (1, 'old.pcap', 'ready', 12)")
        conn.exec_driver_sql("INSERT INTO flows (id, session_id, app_protocol, stream_key) VALUES (1, 1, 'HTTP', 'one')")
        conn.exec_driver_sql("DROP TABLE http_transactions")
        conn.exec_driver_sql("""
            CREATE TABLE http_transactions (
                id INTEGER PRIMARY KEY, flow_id INTEGER NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
                method TEXT, url TEXT, host TEXT, status_code INTEGER, req_headers JSON, res_headers JSON,
                req_size INTEGER, res_size INTEGER, ts REAL, req_preview TEXT, res_preview TEXT, flags JSON
            )
        """)
        conn.exec_driver_sql(
            "INSERT INTO http_transactions (flow_id, method, url, status_code, res_preview) "
            "VALUES (1, 'GET', '/legacy', 200, 'preserved')"
        )
    initialize(engine)
    initialize(engine)
    with engine.connect() as conn:
        columns = {item["name"] for item in inspect(conn).get_columns("http_transactions")}
        assert {"req_line", "res_line", "response_ts", "session_id"} <= columns
        assert tuple(conn.exec_driver_sql("SELECT url, status_code, res_preview, res_line, session_id FROM http_transactions").one()) == (
            "/legacy", 200, "preserved", None, 1,
        )
    engine.dispose()
