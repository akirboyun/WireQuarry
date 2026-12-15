import io
import time

import dpkt
from conftest import LocalTestClient as TestClient
from sqlalchemy import select

from wirequarry.capture import BadFrame, capture_frames
from wirequarry.main import create_app
from wirequarry.models import alerts, connect, packets


def wait(client, sid):
    for _ in range(100):
        progress = client.get(f"/sessions/{sid}/status").json()
        if progress["status"] != "importing":
            return progress
        time.sleep(.05)
    raise AssertionError("Import worker did not finish")


def upload(client, capture, prior=None):
    reply = client.post("/sessions/import", files={"file": capture},
                        data={"rules_session_id": str(prior)} if prior else None)
    assert reply.status_code == 202, reply.text
    return reply.json()["session_id"]


def test_graph_window_counts_http_messages_at_their_own_times(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        url = f"/sessions/{sid}"
        transaction, = client.get(f"{url}/http?protocol=HTTP").json()["items"]
        request_time, response_time = transaction["ts"], transaction["response_ts"]
        frames = client.get(f"{url}/packets?protocol=HTTP").json()["items"]
        assert [packet["ts"] for packet in frames] == [request_time, response_time]
        assert frames[0]["src_device_id"] == frames[1]["dst_device_id"]

        def edges(**bounds):
            reply = client.get(f"{url}/graph", params={"protocol": "HTTP", **bounds})
            assert reply.status_code == 200
            return [edge["data"] for edge in reply.json()["edges"]]

        for packet, bounds in (
            (frames[0], {"end": request_time}),
            (frames[1], {"start": response_time}),
        ):
            edge, = edges(**bounds)
            assert (edge["packet_count"], edge["byte_count"], edge["last_seen"]) == (1, packet["length"], packet["ts"])
        assert not edges(start=request_time + .1, end=response_time - .1)
        both, = edges(start=request_time, end=response_time)
        assert (both["packet_count"], both["last_seen"]) == (2, response_time)
        with connect(tmp_path / "packetlens.sqlite3").begin() as conn:
            conn.execute(alerts.insert(), [
                dict(session_id=sid, flow_id=frames[0]["stream_id"], packet_id=frames[0]["id"],
                     severity=level, rule="test_graph", ts=request_time)
                for level in ("medium", "critical")
            ])
        flagged, = edges(start=request_time, end=response_time)
        assert flagged["risk"] == "critical"
        assert flagged["packet_count"] == 2
        assert flagged["byte_count"] == sum(frame["length"] for frame in frames)
        for invalid in ({"start": response_time, "end": request_time}, {"start": "nan"}, {"end": "inf"}):
            assert client.get(f"{url}/graph", params=invalid).status_code == 422

        visibility_url = f"{url}/packets/{frames[1]['id']}/visibility"
        assert client.patch(visibility_url, json={"hidden": True}).status_code == 200
        assert edges() == edges(start=request_time, end=response_time) == edges(end=request_time)
        assert not edges(start=response_time)
        assert client.patch(visibility_url, json={"hidden": False}).status_code == 200
        assert edges()[0]["packet_count"] == 2


def test_import_api_visibility_and_exports(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        assert client.get('/openapi.json').json()['info']['title'] == 'WireQuarry'
        sid = upload(client, capture)
        route = f"/sessions/{sid}"
        assert wait(client, sid)["status"] == "ready"
        summary = client.get(route + "/summary").json()
        assert summary["total_packets"] == sum(bucket["packets"] for bucket in summary["timeline"]) == 2
        assert sum(summary["device_types"].values()) == summary["device_count"] == 2
        assert client.get(route + "/summary?include_hidden=true").json()["total_packets"] == 4
        for endpoint in ("packets", "flows", "http", "alerts", "devices", "graph", "summary"):
            body = client.get(route + "/" + endpoint)
            assert body.status_code == 200, (endpoint, body.text)
            assert "WireGuard" not in body.text and "QUIC" not in body.text
        http = client.get(route + "/http?protocol=HTTP").json()["items"][0]
        assert http["status_code"] == 200
        assert http["req_line"] == "GET /status HTTP/1.1"
        assert http["res_line"] == "HTTP/1.1 200 OK"
        assert http["response_ts"] - http["ts"] == 0.5
        assert http["req_headers"]["authorization"] == "[redacted]"
        assert http["res_preview"] == "OK"
        assert len(client.get(route + "/devices").json()) == 2
        assert client.get(route + "/packets?count=false&page_size=1").json()["total"] is None
        assert client.get(route + "/packets?count_only=true&include_hidden=true").json() == {"total": 4}
        options = client.get(route + "/devices/options?page_size=1").json()
        assert options["total"] == 2 and options["has_more"] and len(options["items"]) == 1
        device_id = options["items"][0]["id"]
        assert client.get(f"{route}/devices/{device_id}").json()["id"] == device_id
        hidden = client.get(route + "/packets?include_hidden=true&protocol=WireGuard").json()["items"][0]
        packet_url = route + "/packets/" + str(hidden["id"])
        assert client.get(packet_url).status_code == 404
        assert client.get(packet_url + "?include_hidden=true").json()["hex"]
        store = connect(tmp_path / "packetlens.sqlite3")
        with store.connect() as conn:
            assert conn.execute(select(packets.c.app_protocol).where(packets.c.session_id == sid)).scalars().all().count("WireGuard") == 1
            assert conn.exec_driver_sql("SELECT COUNT(*) FROM filtered_packets").scalar() == 2
        assert not (tmp_path / f"{sid}.upload").exists()
        with client.websocket_connect(route + "/progress/ws") as ws:
            assert ws.receive_json()["status"] == "ready"
        assert '"status": "ready"' in client.get(route + "/progress").text
        response = client.post(route + "/export", json={"format": "json", "filter": "WireGuard"})
        assert response.json() == []
        response = client.post(route + "/export", json={"format": "csv", "filter": "WireGuard", "include_hidden": True})
        assert response.text.count("\n") == 2 and "WireGuard" in response.text
        for form in ("pcap", "pcapng"):
            response = client.post(route + "/export", json={"format": form, "protocol": "WireGuard", "include_hidden": True})
            assert response.status_code == 200
            assert len(list(capture_frames(io.BytesIO(response.content)))) == 1
        response = client.post(route + "/export", json={"format": "pdf"})
        assert response.content.startswith(b"%PDF-")
        assert client.get(route + "/graph?start=1796362199&end=1796362201&min_packets=2").json()["edges"]
        for scope in ({}, {"start": 1796362199, "end": 1796362201}):
            scoped = client.get(route + "/graph", params={**scope, "device_id": device_id}).json()
            assert scoped["edges"] and all(str(device_id) in (edge["data"]["source"], edge["data"]["target"])
                                           for edge in scoped["edges"])
        assert client.get(route + "/graph?device_id=999999").status_code == 404
        whole = client.get(route + "/graph", params={"include_hidden": True}).json()
        pair = [int(whole["edges"][0]["data"][field]) for field in ("source", "target")]
        for limits in ({}, {"start": 1796362199, "end": 1796362202}):
            filtered = client.get(route + "/graph", params={"include_hidden": True, "device_ids": pair, **limits}).json()
            assert len(whole["edges"]) > len(filtered["edges"]) == 1
            assert {int(node["data"]["id"]) for node in filtered["nodes"]} == set(pair)
            excluded = client.get(route + "/graph", params={"include_hidden": True, "excluded_device_ids": [device_id], **limits}).json()
            assert len(excluded["edges"]) < len(whole["edges"])
            assert all(node["data"]["id"] != str(device_id) for node in excluded["nodes"])
        alone = client.get(route + "/graph", params={"device_ids": [device_id]}).json()
        assert len(alone["nodes"]) == 1 and alone["edges"] == []
        assert client.get(route + "/graph", params={"device_ids": [device_id, 999999]}).status_code == 404

        rule_url = route + "/protocol-rules"
        assert client.put(rule_url, json={"protocol": "wireguard", "mode": "full"}).status_code == 200
        assert client.get(route + "/summary").json()["total_packets"] == 3
        assert client.get(route + "/packets?protocol=WireGuard").json()["total"] == 1
        assert client.put(rule_url, json={"protocol": "WireGuard", "mode": "ignore"}).status_code == 200
        assert client.get(route + "/packets?protocol=WireGuard&include_hidden=true").json()["total"] == 0
        new = upload(client, capture, prior=sid)
        result = wait(client, new)
        assert result["status"] == "ready", result
        assert result["processed_packets"] == 3
        with store.connect() as conn:
            assert conn.execute(select(packets.c.app_protocol).where(packets.c.session_id == new)).scalars().all() == ["HTTP", "HTTP", "QUIC"]
        raw = list(capture_frames(io.BytesIO(capture[1])))
        assert (tmp_path / f"{new}.frames").read_bytes() == b"".join(raw[i].raw for i in (0, 1, 3))
        store.dispose()


def test_invalid_and_truncated_capture(tmp_path):
    with TestClient(create_app(tmp_path)) as client:
        assert client.post("/sessions/import", files={"file": ("x.txt", b"not-pcap")}).status_code == 415
        assert client.post("/sessions/import", headers={"Origin": "https://example.test"},
                           files={"file": ("x.pcap", b"not-pcap")}).status_code == 403
        assert client.post("/sessions/import", files={"file": ("x.pcap", b"not-pcap")}).status_code == 415
        assert client.get("/captures").json() == []
        invalid_version = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
        sid = upload(client, ("x.pcap", invalid_version))
        assert wait(client, sid)["status"] == "error"
        assert client.get(f"/sessions/{sid}/packets").status_code == 409
        buffer = io.BytesIO()
        writer = dpkt.pcap.Writer(buffer)
        writer.writepkt(b"x" * 20, 100)
        frames = list(capture_frames(io.BytesIO(buffer.getvalue()[:-5])))
        assert len(frames) == 1 and isinstance(frames[0], BadFrame)


def test_cancel_requested_before_worker(tmp_path, capture):
    from wirequarry.import_service import process_import
    from wirequarry.models import initialize, sessions

    repository = tmp_path / "packets.sqlite3"
    store = connect(repository)
    initialize(store)
    with store.begin() as connection:
        sid = connection.execute(sessions.insert().values(
            filename=capture[0], file_size=len(capture[1]), status="importing", cancel_requested=1,
        )).inserted_primary_key[0]
    upload_path = tmp_path / f"{sid}.upload"
    upload_path.write_bytes(capture[1])
    process_import(repository, tmp_path, sid)
    with store.connect() as connection:
        assert connection.scalar(select(sessions.c.status)) == "cancelled"
        assert connection.execute(select(packets)).all() == []
    assert not upload_path.exists() and not (tmp_path / f"{sid}.frames").exists()
    store.dispose()
