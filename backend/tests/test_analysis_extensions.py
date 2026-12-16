from io import BytesIO
import struct

import dpkt

from conftest import LocalTestClient
from wirequarry import capture_rules, sensitive_data_detector
from wirequarry.capture import capture_frames, decode
from wirequarry.demo import DEVICES, packet
from wirequarry.http_inspector import tls_client_hello
from wirequarry.main import create_app
from wirequarry.payload_review import context_for, mask_packet
from wirequarry.sensitive_data_detector import detect_sensitive_data
from test_import_service import upload, wait


def test_flow_metrics_and_network_reference_reuse(tmp_path, capture, monkeypatch):
    from wirequarry import queries

    with LocalTestClient(create_app(tmp_path, hostlist_auto=False)) as client:
        reference = upload(client, capture)
        assert wait(client, reference)["status"] == "ready"
        sid = upload(client, capture)
        assert wait(client, sid)["status"] == "ready"
        root = f"/sessions/{sid}"
        frames = client.get(root + "/packets?protocol=HTTP").json()["items"]
        metrics = client.post(root + "/analysis/features").json()["items"]
        row, = [item for item in metrics if item["stream_id"] == frames[0]["stream_id"]]
        assert row["packets"] == 2
        assert row["forward_bytes"] == frames[0]["length"]
        assert row["reverse_bytes"] == frames[1]["length"]
        assert row["bytes"] == sum(item["length"] for item in frames)

        path = root + "/network-review"
        assert client.put(path + "/reference", json={"reference_id": reference}).is_success
        calls = []
        original = queries.graph

        def record(conn, session_id, *args, **kwargs):
            calls.append(session_id)
            return original(conn, session_id, *args, **kwargs)

        monkeypatch.setattr(queries, "graph", record)
        comparison = client.get(path).json()
        assert comparison["new_links"] == comparison["new_protocols"] == []
        assert calls == [sid, reference]


def test_edge_evidence_and_visible_analytical_snapshot(tmp_path, capture):
    with LocalTestClient(create_app(tmp_path, hostlist_auto=False)) as client:
        sid = upload(client, capture)
        assert wait(client, sid)['status'] == 'ready'
        path = f'/sessions/{sid}'
        assert client.get(path + '/analysis/tools').status_code == 404
        assert client.post(path + '/analysis/zeek', json={}).status_code in (404, 405)
        schema = client.get('/openapi.json').json()['paths']
        assert '/sessions/{sid}/analysis/tools' not in schema
        assert '/sessions/{sid}/analysis/zeek' not in schema
        params = {'protocol': 'HTTP'}
        edge = client.get(path + '/graph', params=params).json()['edges'][0]['data']
        params.update(edge_a=int(edge['source']), edge_b=int(edge['target']))
        packets = client.get(path + '/packets', params=params).json()
        assert packets['total'] == edge['packet_count'] == 2
        sorted_packets = sorted(packets['items'], key=lambda item: item['ts'])
        start = sorted_packets[0]['ts']
        params.update(start=start, end=start)
        assert client.get(path + '/packets', params=params).json()['total'] == 1
        assert client.get(path + '/flows', params=params).json()['total'] == 1
        assert client.get(path + '/graph/transport', params=params).json() == {'clear': True, 'tls': False}
        clip = client.post(path + '/export', json={**params, 'format': 'pcapng'})
        assert [frame.ts for frame in capture_frames(BytesIO(clip.content))] == [start]
        evidence = f'/v1/evidence/{sid}/packet/{sorted_packets[0]["id"]}/pcapng'
        assert len(list(capture_frames(BytesIO(client.get(evidence).content)))) == 1
        assert client.get(path + '/packets', params={'edge_a': params['edge_a']}).status_code == 422

        body = {'backend': 'duckdb'}
        before = client.post(path + '/analysis/columnar', json=body).json()
        assert before['matches_sqlite']
        assert client.patch(path + f'/packets/{sorted_packets[0]["id"]}/visibility', json={'hidden': True}).is_success
        assert client.get(evidence).status_code == 404
        after = client.post(path + '/analysis/columnar', json=body).json()
        assert after['matches_sqlite']
        assert next(row['packets'] for row in after['items'] if row['app_protocol'] == 'HTTP') == 1


def test_structured_sensitive_context_and_length_preserving_output(stock_profile):
    auth = b'Zml4dHVyZTpteS1zYWZlLXRlc3Q='
    prefix = b'GET /status HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic '
    request = prefix + auth + b'\r\nX-Note: harmless\r\n\r\n'
    control = b'GET /status HTTP/1.1\r\nHost: localhost\r\nX-Note: harmless\r\n\r\n'
    assert 'http_basic' not in {hit['finding']['type'] for hit in detect_sensitive_data(control, profile=stock_profile, flow={'protocol': 'HTTP', 'dst_port': 80})}
    assert 'http_basic' in {hit['finding']['type'] for hit in detect_sensitive_data(request, profile=stock_profile, flow={'protocol': 'HTTP', 'dst_port': 80})}
    raw = packet(DEVICES[1], DEVICES[5], dpkt.tcp.TCP(sport=59000, dport=80, seq=10, data=request))
    data = mask_packet({'linktype': 1, 'length': len(raw), 'ts': 1, 'app_protocol': 'HTTP'}, raw, stock_profile)
    assert data is not None and len(data) == len(raw) and auth not in data
    ip = dpkt.ethernet.Ethernet(data).data
    assert bytes(ip.data.data) == prefix + bytes(len(auth)) + b'\r\nX-Note: harmless\r\n\r\n'
    pseudo = ip.src + ip.dst + struct.pack('!BBH', 0, ip.p, len(ip.data))
    assert dpkt.in_cksum(pseudo + bytes(ip.data)) == 0
    frame = next(capture_frames(BytesIO(single_frame(raw))))
    decoded = decode(frame)
    decoded.app_protocol = 'HTTP'
    assert context_for(decoded, len(prefix)) == 'http_header'


def test_masked_export_omits_timed_out_frame(monkeypatch):
    regex = capture_rules.compile_pattern(r"reference=\w+", False, False)
    rule = sensitive_data_detector.Rule("CAP-FIXTURE", "cap-fixture", regex, "medium", "", (), (), "system")
    profile = sensitive_data_detector.RuleProfile((), (rule,))
    blocked = b"reference=synthetic"
    control = b"ordinary text"
    spans = sensitive_data_detector.regex_value_spans

    def bounded(pattern, payload, *, timeout):
        if payload == blocked:
            raise TimeoutError
        return spans(pattern, payload, timeout=timeout)

    monkeypatch.setattr(sensitive_data_detector, "regex_value_spans", bounded)
    for payload, omitted in ((blocked, True), (control, False)):
        raw = packet(DEVICES[1], DEVICES[5], dpkt.udp.UDP(sport=59000, dport=8000, data=payload))
        row = {"linktype": 1, "length": len(raw), "ts": 1, "app_protocol": "UDP"}
        assert (mask_packet(row, raw, profile) is None) is omitted


def single_frame(raw):
    writer = BytesIO()
    dpkt.pcap.Writer(writer).writepkt(raw, ts=100)
    return writer.getvalue()


def test_tls_clienthello_ja4_and_visible_history(tmp_path):
    sni_name = b'example.test'
    sni_value = struct.pack('!HBH', 3 + len(sni_name), 0, len(sni_name)) + sni_name
    fields = [(0, sni_value), (43, bytes.fromhex('0403040303')), (16, bytes.fromhex('0003026832'))]
    extensions = b''.join(struct.pack('!HH', key, len(value)) + value for key, value in fields)
    body = bytes.fromhex('0303') + bytes(32) + bytes.fromhex('00000413010a0a0100')
    body += struct.pack('!H', len(extensions)) + extensions
    hello = b'\x01' + len(body).to_bytes(3, 'big') + body
    record = b'\x16\x03\x01' + struct.pack('!H', len(hello)) + hello
    fingerprint = tls_client_hello(record, with_ja4=True).ja4
    assert fingerprint == 't13d0103h2_0f2cb44170f4_b9a491fefe05'
    raw = packet(DEVICES[1], DEVICES[5], dpkt.tcp.TCP(sport=59000, dport=443, seq=10, data=record))
    with LocalTestClient(create_app(tmp_path, hostlist_auto=False)) as client:
        ids = [upload(client, ('ja4.pcap', single_frame(raw))) for _ in range(2)]
        for sid in ids:
            assert wait(client, sid)['status'] == 'ready'
            path = f'/sessions/{sid}/analysis/fingerprints'
            assert client.post(path).json()['added'] == 1
            assert client.post(path).json()['added'] == 0
        rows = client.get(path).json()['items']
        assert rows[0]['fingerprint'] == fingerprint
        assert rows[0]['captures'] == 2


def test_interval_cv_rule_produces_timing_evidence(tmp_path):
    trace = BytesIO()
    writer = dpkt.pcap.Writer(trace)
    for offset in range(6):
        raw = packet(DEVICES[1], DEVICES[5], dpkt.tcp.TCP(sport=59000, dport=9000, flags=dpkt.tcp.TH_SYN))
        writer.writepkt(raw, ts=1_796_362_200 + offset)
    with LocalTestClient(create_app(tmp_path, hostlist_auto=False)) as client:
        sid = upload(client, ('regular-intervals.pcap', trace.getvalue()))
        assert wait(client, sid)['status'] == 'ready'
        path = f'/sessions/{sid}'
        rule = {
            'name': 'Test regular interarrival', 'severity': 'medium', 'rule_kind': 'window',
            'conditions': [{'field': 'flags', 'operator': 'equals', 'value': 'S'}],
            'window_config': {'seconds': 10, 'metric': 'interval_cv', 'threshold': 10, 'group_by': 'source_ip'},
        }
        saved = client.post(path + '/alert-rules', json=rule)
        assert saved.is_success, saved.text
        alarms = client.get(path + '/alerts', params={'state': 'all'}).json()['items']
        matched, = [item for item in alarms if item['saved_rule_id'] == saved.json()['id']]
        timing = client.get(path + f'/alerts/{matched["id"]}/timing').json()['timing']
        assert timing['mean'] == 1.0
        assert timing['cv_percent'] == 0.0
        assert timing['samples'] == 5
        assert len(timing['packet_ids']) == 5


def test_ip_history_separates_interleaved_mac_observations(tmp_path):
    trace = BytesIO()
    writer = dpkt.pcap.Writer(trace)
    a, b = DEVICES[1], DEVICES[5]
    other = (DEVICES[2][0], a[1], DEVICES[2][2])
    for at, source in enumerate((a, a, other, a), start=100):
        raw = packet(source, b, dpkt.udp.UDP(sport=47000, dport=2000, data=b'observation'))
        writer.writepkt(raw, ts=at)
    with LocalTestClient(create_app(tmp_path, hostlist_auto=False)) as client:
        sid = upload(client, ('ip-history.pcap', trace.getvalue()))
        assert wait(client, sid)['status'] == 'ready'
        response = client.get(f'/sessions/{sid}/address-history', params={'ip': a[1]})
        assert response.is_success, response.text
        rows = response.json()['items']
        assert [(item['mac'], item['first_seen'], item['last_seen'], item['observations']) for item in rows] == [
            (a[0], 103, 103, 1), (other[0], 102, 102, 1), (a[0], 100, 101, 2),
        ]


def test_http_events_page_even_without_packet_events(tmp_path, capture):
    from sqlalchemy import select
    from wirequarry.models import connect, http_transactions, protocol_events

    app = create_app(tmp_path, hostlist_auto=False)
    with LocalTestClient(app) as client:
        sid = upload(client, capture)
        assert wait(client, sid)['status'] == 'ready'
        engine = connect(tmp_path / 'packetlens.sqlite3')
        try:
            with engine.begin() as conn:
                flow = conn.scalar(select(http_transactions.c.flow_id).where(http_transactions.c.session_id == sid).limit(1))
                conn.execute(protocol_events.delete().where(protocol_events.c.session_id == sid))
                conn.execute(http_transactions.insert(), [
                    {'flow_id': flow, 'session_id': sid, 'method': 'GET', 'ts': 1_796_362_220 + offset}
                    for offset in range(36)
                ])
        finally:
            engine.dispose()
        route = f'/sessions/{sid}/analysis/events'
        first = client.get(route).json()
        assert not first['has_more'] and first['web_has_more']
        assert len(first['items']) == 30
        second = client.get(route, params={'after': first['after'], 'web_after': first['web_after']}).json()
        assert not second['web_has_more'] and len(second['items']) == 7
        assert first['items'][-1]['transaction_id'] < second['items'][0]['transaction_id']


def test_dhcp_alert_history_and_requested_ip(tmp_path):
    trace = BytesIO()
    writer = dpkt.pcap.Writer(trace)
    for index, (mac, hostname) in enumerate([
        ("02:00:00:00:00:01", b"first"), ("02:00:00:00:00:02", b"other"),
        ("02:00:00:00:00:01", None), ("02:00:00:00:00:01", b"second")
    ]):
        opts = [(53, b"\x03"), (50, bytes([192, 0, 2, 43]))]
        if hostname:
            opts.append((12, hostname))
        payload = bytes(dpkt.dhcp.DHCP(chaddr=bytes.fromhex(mac.replace(":", "")), opts=opts))
        raw = packet((mac, "0.0.0.0", ""), ("ff:ff:ff:ff:ff:ff", "255.255.255.255", ""),
                     dpkt.udp.UDP(sport=68, dport=67, data=payload))
        writer.writepkt(raw, ts=1796362200 + index)
    with LocalTestClient(create_app(tmp_path, hostlist_auto=False)) as client:
        sid = upload(client, ("dhcp.pcap", trace.getvalue()))
        assert wait(client, sid)["status"] == "ready"
        base = f"/sessions/{sid}"
        alarms = client.get(base+"/alerts", params={"state":"all"}).json()["items"]
        alarm = next(a for a in alarms if a["rule"] == "DHCP-008")
        response = client.get(base+f'/alerts/{alarm["id"]}/timing').json()
        evidence = response["dhcp"]
        assert evidence["source_ip"] == "0.0.0.0"
        assert evidence["source_mac"] == evidence["client_mac"] == "02:00:00:00:00:01"
        assert evidence["message_type"] == "Request"
        assert evidence["requested_ip"] == "192.0.2.43"
        assert evidence["previous_hostname"] == "first"
        assert evidence["hostname"] == "second"
        assert evidence["previous_packet_id"] == alarm["packet_id"] - 3
