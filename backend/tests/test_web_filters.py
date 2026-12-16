import io
import json
import struct
from time import sleep

import dpkt
from conftest import LocalTestClient as TestClient

from wirequarry import hostlists, web_filters
from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry.models import connect, http_transaction_packets
from test_hostlists import FEED, WEB_URLS, wait_library
from test_import_service import upload, wait

AD_FILTER = """! Version: 1.0
||ads.example.test^
||ads.example.test/banner.js^
@@||ads.example.test/banner.js?allow=true|
||conditional.example.test^$image
"""
TRACKING_FILTER = """! Version: 1.0
||tracking.example.test^
||ads.example.test/collect^
"""


def client_hello(name):
    host = b"\0" + struct.pack("!H", len(name)) + name
    sni = struct.pack("!H", len(host)) + host
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    body = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def web_capture():
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    client, server = DEVICES[1:3]
    http = b"".join(b"GET " + path + b" HTTP/1.1\r\nHost: ADS.Example.Test:80\r\n\r\n" for path in (
        b"/banner.js?ad=1", b"/collect", b"/article",
    ))
    writer.writepkt(packet(client, server, dpkt.tcp.TCP(sport=51000, dport=80, flags=dpkt.tcp.TH_ACK, data=http)), ts=1796362200)
    tls = client_hello(b"ads.example.test")
    writer.writepkt(packet(client, server, dpkt.tcp.TCP(sport=51001, dport=443, flags=dpkt.tcp.TH_ACK, data=tls)), ts=1796362201)
    query = dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name="ads.example.test"), dpkt.dns.DNS.Q(name="ADS.example.test")])
    writer.writepkt(packet(client, server, dpkt.udp.UDP(sport=51002, dport=53, data=bytes(query))), ts=1796362202)
    return "web-matches.pcap", output.getvalue()


def test_web_filters_distinguish_request_rules_and_domain_rules():
    lists = web_filters.Snapshot("2026-12-05", [AD_FILTER, TRACKING_FILTER])
    host = "ads.example.test:80"
    domain, request = lists.match("HTTP", "GET", host, "/banner.js?ad=1")
    assert [row["category"] for row in domain] == ["ads"]
    assert request[0]["rule"] == "||ads.example.test/banner.js^"
    assert lists.match("HTTP", "GET", host, "/banner.js?allow=true") == ([], [])
    assert lists.match("HTTP", "GET", "conditional.example.test", "/photo") == ([], [])
    assert lists.match("HTTPS", "TLS", host, "/banner.js")[1] == []
    assert lists.match("HTTPS", "TLS", "notads.example.test", "") == ([], [])
    assert lists.match("HTTP", "GET", "proxy.example.test", "http://ads.example.test/collect")[1][0]["category"] == "tracking"


def test_http_server_options_and_selection_use_each_transaction(tmp_path):
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    workstation, server = DEVICES[1:3]
    requests = [
        b"GET /ip HTTP/1.1\r\nHost: 192.168.1.1:80\r\n\r\n",
        b"POST /same-flow HTTP/1.1\r\nHost: named.example.test\r\nContent-Length: 0\r\n\r\n",
        b"GET /missing-host HTTP/1.0\r\n\r\n",
    ]
    stream = b"".join(requests)
    frames = [
        packet(workstation, server, dpkt.tcp.TCP(sport=51000, dport=80, seq=1, flags=dpkt.tcp.TH_ACK, data=stream)),
        packet(workstation, server, dpkt.tcp.TCP(sport=51001, dport=443, seq=1, flags=dpkt.tcp.TH_ACK,
                                                data=client_hello(b"NAMED.example.test"))),
    ]
    for index, frame in enumerate(frames):
        writer.writepkt(frame, ts=1796362200 + index)

    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("web-servers.pcap", output.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}/http"
        all_rows = client.get(root).json()["items"]
        assert len(all_rows) == 4
        rows = {row["url"]: row for row in all_rows}
        assert rows["/ip"]["flow_id"] == rows["/same-flow"]["flow_id"]
        assert rows["/ip"]["server"] == "192.168.1.1"
        assert rows["/missing-host"]["server"] == server[1]
        options = client.get(root + "/server-options").json()["items"]
        assert {row["server"] for row in options} == {"192.168.1.1", "named.example.test", server[1]}
        assert client.get(root + "/server-options", params={"filter": "NAMED", "protocol": "HTTPS"}).json()["items"] == [
            {"server": "named.example.test"},
        ]
        excluded = client.get(root, params={"excluded_servers": "192.168.1.1", "page_size": 1}).json()
        assert excluded["total"] == 3 and excluded["has_more"]
        assert excluded["items"][0]["server"] != "192.168.1.1"
        selected = client.get(root, params={"servers": ["192.168.1.1", "named.example.test"], "protocol": "HTTP"}).json()
        assert {row["url"] for row in selected["items"]} == {"/ip", "/same-flow"}
        methods = client.get(root + "/method-options").json()["items"]
        assert {row["method"] for row in methods} == {"GET", "POST", "TLS"}
        tls, = [row for row in all_rows if row["method"] == "TLS"]
        tls_findings = client.get(f'{root}/{tls["id"]}/sensitive-data').json()
        assert tls_findings["scan_status"] == "stored" and tls_findings["items"] == []
        assert client.get(root + "/method-options", params={"filter": "post"}).json()["items"] == [{"method": "POST"}]
        post = client.get(root, params={"methods": "POST", "servers": "named.example.test"}).json()
        assert [row["url"] for row in post["items"]] == ["/same-flow"]
        no_post = client.get(root, params={"excluded_methods": "POST", "page_size": 1}).json()
        assert no_post["total"] == 3 and no_post["items"][0]["method"] != "POST"


def test_domain_details_scope_shared_connections_and_show_matching_packet_bytes(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETLENS_HOSTLIST_AUTO", "0")
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    workstation, server = DEVICES[1:3]
    tls_client, tls_server = DEVICES[3:5]
    first = b"GET /first HTTP/1.1\r\nHost: Main.example.test\r\nX-Contact: test@example.test\r\n\r\n"
    second = b"GET /second HTTP/1.1\r\nHost: sub.main.example.test\r\n\r\n"
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: 603\r\n\r\n" + b"A" * 600
    tail = b"ONE"
    other_answer = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nTWO"
    tls = client_hello(b"main.example.test")
    dns = dpkt.dns.DNS(id=2, qd=[dpkt.dns.DNS.Q(name="main.example.test")])
    frames = [
        packet(workstation, server, dpkt.tcp.TCP(sport=51000, dport=80, flags=dpkt.tcp.TH_ACK, seq=1, data=first[:24])),
        packet(workstation, server, dpkt.tcp.TCP(sport=51000, dport=80, flags=dpkt.tcp.TH_ACK, seq=25, data=first[24:])),
        packet(server, workstation, dpkt.tcp.TCP(sport=80, dport=51000, flags=dpkt.tcp.TH_ACK, seq=1, data=answer)),
        packet(server, workstation, dpkt.tcp.TCP(sport=80, dport=51000, flags=dpkt.tcp.TH_ACK, seq=1 + len(answer), data=tail)),
        packet(workstation, server, dpkt.tcp.TCP(sport=51000, dport=80, flags=dpkt.tcp.TH_ACK, seq=1 + len(first), data=second)),
        packet(server, workstation, dpkt.tcp.TCP(sport=80, dport=51000, flags=dpkt.tcp.TH_ACK, seq=1 + len(answer) + len(tail), data=other_answer)),
        packet(tls_client, tls_server, dpkt.tcp.TCP(sport=51001, dport=443, flags=dpkt.tcp.TH_ACK, seq=1, data=tls[:24])),
        packet(tls_client, tls_server, dpkt.tcp.TCP(sport=51001, dport=443, flags=dpkt.tcp.TH_ACK, seq=25, data=tls[24:])),
        packet(workstation, server, dpkt.udp.UDP(sport=51002, dport=53, data=bytes(dns))),
    ]
    for index, frame in enumerate(frames):
        writer.writepkt(frame, ts=1796362200 + index)

    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("domain-details.pcap", output.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        params = {"domain": "MAIN.example.test."}
        details = client.get(f"{root}/http", params=params).json()
        assert {(item["app_protocol"], item["observed_domain"]) for item in details["items"]} == {
            ("HTTP", "main.example.test"), ("HTTPS", "main.example.test"),
        }
        assert next(item for item in details["items"] if item["app_protocol"] == "HTTP")["url"] == "/first"
        graph = f"{root}/domain-devices"
        for _ in range(100):
            related = client.get(graph, params=params).json()
            if related["index_status"] != "indexing":
                break
            sleep(.02)
        assert related["indexed"] and related["index_status"] == "ready"
        assert related["total"] == 2
        route = f"{root}/domain-packets"
        scoped = client.get(route, params=params).json()
        assert scoped["index_status"] == "ready"
        selection = {"has_sensitive_findings": True}
        positive = client.get(f"{root}/http", params=selection).json()
        assert positive["total"] == 1
        assert [r["url"] for r in positive["items"]] == ["/first"]
        negative = client.get(f"{root}/http", params={"has_sensitive_findings": False}).json()
        assert {r["method"] for r in negative["items"]} == {"GET", "TLS"}
        assert negative["total"] == 2
        exported = client.post(f"{root}/export", json={"web": selection, "records": True, "format": "json"})
        assert {r["id"] for r in exported.json()} == {r["id"] for r in positive["items"]}
        captured = client.get(f"{root}/packets").json()["items"]
        ids = [item["id"] for item in captured]
        assert scoped["total"] == 7
        marked = client.get(route, params={**params, "include_sensitive_findings": True}).json()
        assert [row["id"] for row in marked["items"] if row["has_sensitive_findings"]] == [ids[1]]
        assert [item["id"] for item in scoped["items"]] == ids[:4] + ids[6:]
        http_ip, tls_ip = server[1], tls_server[1]
        options = client.get(f"{root}/http/server-options", params=params).json()["items"]
        assert {row["server"] for row in options} == {http_ip, tls_ip}
        chosen = client.get(f"{root}/http", params={**params, "servers": tls_ip}).json()
        assert [(row["app_protocol"], row["server_ip"]) for row in chosen["items"]] == [("HTTPS", tls_ip)]
        chosen = client.get(route, params={**params, "servers": tls_ip}).json()
        assert [row["id"] for row in chosen["items"]] == ids[6:8]
        excluded = client.get(route, params={**params, "excluded_servers": tls_ip}).json()
        assert [row["id"] for row in excluded["items"]] == ids[:4]
        excluded_web = client.get(f"{root}/http", params={**params, "excluded_servers": tls_ip}).json()
        assert [row["url"] for row in excluded_web["items"]] == ["/first"]
        assert [item["id"] for item in client.get(route, params={"domain": "sub.main.example.test"}).json()["items"]] == ids[4:6]
        filtered = client.get(route, params={**params, "protocol": "HTTP", "page_size": 1, "page": 4}).json()
        assert filtered["total"] == 4 and filtered["items"][0]["id"] == ids[3]
        column = client.get(route, params={**params, "column_filters": json.dumps({"id": str(ids[3])})}).json()
        assert column["column_filters_applied"] and [item["id"] for item in column["items"]] == [ids[3]]
        raw = client.get(f"{root}/packets/{ids[3]}/hex").json()
        assert bytes.fromhex(raw["hex"]) == frames[3]

        tls_device_ids = [captured[6][field] for field in ("src_device_id", "dst_device_id")]
        web_client = captured[0]["src_device_id"]
        graph_selections = [
            ({"device_ids": [tls_device_ids[0], 999999]}, {tls_device_ids[0]}),
            ({"device_ids": [tls_device_ids[0], web_client]}, {tls_device_ids[0], web_client}),
            ({"all_devices": True}, {tls_device_ids[0], web_client}),
            ({"all_devices": True, "excluded_device_ids": [web_client]}, {tls_device_ids[0]}),
            ({"device_ids": [999999]}, set()),
        ]
        for scope, expected in graph_selections:
            response = client.get(graph, params={**params, **scope}).json()
            assert response["total"] == len(expected)
            assert {item["device_id"] for item in response["items"]} == expected

        selections = [
            ({"device_ids": [captured[0]["dst_device_id"], 999999]}, ids[:4] + ids[8:], {"HTTP"}),
            ({"device_ids": [captured[0]["src_device_id"], tls_device_ids[1]]}, ids[:4] + ids[6:], {"HTTP", "HTTPS"}),
            ({"all_devices": True}, ids[:4] + ids[6:], {"HTTP", "HTTPS"}),
            ({"all_devices": True, "excluded_device_ids": tls_device_ids}, ids[:4] + ids[8:], {"HTTP"}),
            ({"device_ids": [999999]}, [], set()),
        ]
        for device_params, packet_ids, protocols in selections:
            scoped_params = {**params, **device_params}
            packets = client.get(route, params=scoped_params).json()
            assert packets["total"] == len(packet_ids)
            assert [item["id"] for item in packets["items"]] == packet_ids
            web = client.get(f"{root}/http", params=scoped_params).json()
            assert web["total"] == len(protocols)
            assert {item["app_protocol"] for item in web["items"]} == protocols

        findings = client.get(f"{root}/sensitive-data").json()["items"]
        assert findings
        for row in findings:
            assert client.patch(f"{root}/sensitive-data/{row['detection_id']}/status", json={
                "packet_id": row["packet_id"], "status": "false_positive",
            }).is_success
        assert client.get(f"{root}/http", params=selection).json()["total"] == 0
        assert client.get(f"{root}/http", params={"has_sensitive_findings": False}).json()["total"] == 3


def test_library_update_classifies_existing_capture_and_counts_packets(monkeypatch, tmp_path, local_domain_categories):
    versions = [AD_FILTER, TRACKING_FILTER]

    def download(url, limit):
        if url == hostlists.CATALOG_URL:
            return json.dumps({"filters": [FEED]})
        if url == FEED["downloadUrl"]:
            return "||unrelated.example.test^"
        return versions[WEB_URLS.index(url)]

    monkeypatch.setattr(hostlists, "download", download)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, web_capture())
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        route = f"{root}/http"
        original = client.get(f"{root}/alerts").json()
        assert client.get(route, params={"match": "domain"}).json()["total"] == 0
        assert client.post("/libraries/hostlists/update").status_code == 202
        result = wait_library(client, 1)
        assert not result["errors"] and len(result["web_sources"]) == 2
        domain = client.get(route, params={"match": "domain", "page_size": 1}).json()
        assert domain["total"] == 4 and len(domain["items"]) == 1
        items = client.get(route, params={"match": "request"}).json()["items"]
        assert {row["url"] for row in items} == {"/banner.js?ad=1", "/collect"}
        assert all(row["domain_packets"] == 3 for row in items)
        assert all([row[name] for name in ("http_packets", "https_packets", "dns_packets")] == [1, 1, 1] for row in items)
        secure, = client.get(route, params={"match": "domain", "protocol": "HTTPS"}).json()["items"]
        assert secure["domain_packets"] == 3 and not secure["request_matches"]
        assert client.get(route, params={"match": "request", "protocol": "HTTPS"}).json()["total"] == 0
        assert client.get(route, params={"column_filters": '{"domain_packets":"3"}'}).json()["total"] == 4
        assert client.get(f"{route}/{secure['id']}").json() == secure
        assert secure["category_tags"][0]["category"] == "shopping"
        assert client.get(route, params={"category": "shopping"}).json()["total"] == 4
        assert client.get(route, params={"category": "ads", "protocol": "HTTPS"}).json()["total"] == 1
        secure_packet = client.get(f"{root}/packets", params={"protocol": "HTTPS"}).json()["items"][0]
        subscribers = [secure_packet["src_device_id"], secure_packet["dst_device_id"], 999999]
        scoped = client.get(route, params={"category": "ads", "protocol": "HTTPS", "device_ids": subscribers}).json()
        assert scoped["items"] == [secure] and scoped["total"] == 1
        assert client.get(route, params={"device_ids": [999998, 999999]}).json()["total"] == 0
        assert client.get(f"{root}/summary").json()["web_categories"] == {"ads": 4, "tracking": 1, "shopping": 4}
        related = client.get(f"{root}/domain-devices", params={"domain": "ADS.example.test."}).json()
        assert related["indexed"] and related["total"] == 1 and related["domain"] == "ads.example.test"
        assert {k: related["items"][0][k] for k in ("http", "https", "dns", "packets")} == {
            "http": 1, "https": 1, "dns": 1, "packets": 3,
        }
        assert client.get(f"{root}/alerts").json() == original

        versions[0] = "! Version: 2.0\n||elsewhere.example.test^\n||elsewhere.example.test/another.js"
        assert client.post("/libraries/hostlists/update").status_code == 202
        assert not wait_library(client, 2)["errors"]
        assert client.get(route, params={"match": "domain"}).json()["total"] == 0
        remaining, = client.get(route, params={"match": "request"}).json()["items"]
        assert remaining["url"] == "/collect" and remaining["domain_packets"] == 3


def test_http_findings_follow_each_request_and_response_on_same_connection(tmp_path, monkeypatch):
    from wirequarry import web_domains
    monkeypatch.setattr(web_domains, "BATCH_SIZE", 2)
    trace = io.BytesIO()
    writer = dpkt.pcap.Writer(trace)
    a, b = DEVICES[1], DEVICES[5]
    request = b"GET /same HTTP/1.1\r\nHost: same.test\r\n"
    plain = b"HTTP/1.1 204 No Content\r\n\r\n"
    body = b"contact=person@example.test"
    messages = [
        (a, b, request + b"X-Contact: a@example.test\r\n\r\n"), (b, a, plain),
        (a, b, request + b"\r\n"), (b, a, plain),
        (a, b, request + b"\r\n"),
        (b, a, b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)), (b, a, body),
    ]
    seq = {a: 1, b: 1}
    for i, (source, target, payload) in enumerate(messages):
        sport, dport = (42351, 80) if source == a else (80, 42351)
        writer.writepkt(packet(source, target, dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq[source],
                        flags=dpkt.tcp.TH_ACK, data=payload)), 1_796_362_200 + i)
        seq[source] += len(payload)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ("same-domain.pcap", trace.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        url = root + "/http"
        positive = {"has_sensitive_findings": True}
        negative = {"has_sensitive_findings": False}
        for _ in range(100):
            result = client.get(url, params=positive).json()
            if result.get("index_status") != "indexing":
                break
            sleep(.03)
        first, clean, last = sorted(client.get(url).json()["items"], key=lambda r: r["ts"])
        assert [row["id"] for row in result["items"]] == [last["id"], first["id"]]
        assert [r["id"] for r in client.get(url, params=negative).json()["items"]] == [clean["id"]]
        assert client.get(url, params={**positive, "page_size": 1, "page": 2}).json()["items"] == [first]
        assert client.get(f"{url}/{clean['id']}/sensitive-data").json()["total"] == 0
        ids = [r["id"] for r in client.get(root + "/packets").json()["items"]]
        linked = client.post(root + "/export", json={"web": positive, "format": "json"}).json()
        assert [r["id"] for r in linked] == ids[:2] + ids[4:]
        assert client.patch(f"{root}/packets/{ids[-1]}/visibility", json={"hidden": True}).is_success
        assert client.get(url, params=positive).json()["items"] == [first]
        assert client.get(f"{url}/{last['id']}/sensitive-data").json()["total"] == 0
        with connect(tmp_path / "packetlens.sqlite3").begin() as conn:
            conn.execute(http_transaction_packets.delete().where(
                http_transaction_packets.c.transaction_id == clean["id"]))
        assert client.get(f"{url}/{clean['id']}/sensitive-data").json()["scope"] == "unresolved"
        assert client.get(url).json()["total"] == 3
        for condition in (positive, negative):
            rows = client.get(url, params=condition).json()["items"]
            assert clean["id"] not in {row["id"] for row in rows}
            output = client.post(root + "/export", json={"web": condition, "format": "json", "records": True})
            assert clean["id"] not in {row["id"] for row in output.json()}


def test_classification_progress_and_failed_commit_keep_previous_results(monkeypatch, tmp_path, local_domain_categories):
    from threading import Event
    from wirequarry import domain_categories, web_classification

    library = "/libraries/hostlists"
    endpoint = library + "/update?library=categories"
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, web_capture())
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        status = root + "/web-classification"
        assert client.post(endpoint).status_code == 202
        first = wait_library(client, 1)
        assert first["classification"] == dict(completed_captures=1, total_captures=1, failed_captures=0,
                                               processed_records=4, total_records=4)
        previous = client.get(status).json()
        assert previous["classification"] is None
        monkeypatch.setattr(domain_categories, "refresh", lambda _: domain_categories.Snapshot(
            "2026-01-01T00:00:00Z", [["ads.example.test", True, "news", "Test", domain_categories.ADGUARD]]))
        scanned, release = Event(), Event()
        original = web_classification.scan_rows

        def fail_before_commit(*args):
            original(*args)
            scanned.set()
            assert release.wait(8)
            raise RuntimeError("simulated failure")

        monkeypatch.setattr(web_classification, "scan_rows", fail_before_commit)
        try:
            assert client.post(endpoint).status_code == 202
            assert scanned.wait(8)
            state = client.get(library).json()
            assert state["library_updates"]["categories"]["state"] == "processing"
            assert state["classification"]["completed_captures"] == 0
            assert state["classification"]["processed_records"] == 4
            assert client.get(status).json()["classification"] == state["classification"]
        finally:
            release.set()
        failed = wait_library(client, first["finished"] + 1)
        assert failed["library_updates"]["categories"]["state"] == "error"
        assert failed["classification"]["failed_captures"] == 1
        assert client.get(status).json() == previous
        assert client.get(root + "/http").json()["items"][0]["category_tags"][0]["category"] == "shopping"
        monkeypatch.setattr(web_classification, "scan_rows", original)
        assert client.post(endpoint).status_code == 202
        retried = wait_library(client, failed["finished"] + 1)
        assert retried["library_updates"]["categories"]["state"] == "success"
        assert client.get(status).json()["revision"] != previous["revision"]
        assert client.get(root + "/http").json()["items"][0]["category_tags"][0]["category"] == "news"
