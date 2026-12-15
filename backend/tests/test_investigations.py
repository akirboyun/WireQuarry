from io import BytesIO

from conftest import LocalTestClient as TestClient

from wirequarry.capture import capture_frames, decode
from wirequarry.main import create_app
from test_import_service import upload, wait


def test_comparison_reports_and_protected_capture(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        left, right = [upload(client, capture) for _ in range(2)]
        for sid in (left, right):
            assert wait(client, sid)['status'] == 'ready'
        path = f'/v1/captures/{left}/compare/{right}'
        response = client.get(path)
        assert response.status_code == 200, response.text
        report = response.json()
        assert report['left']['packets'] > 0
        assert set(report['sections']) == {'devices', 'protocols', 'domains', 'services', 'alerts', 'dns', 'tls'}
        assert all(row['delta'] == 0 for section in report['sections'].values() for row in section['rows'])
        assert client.get(path, params={'start': 2, 'end': 1}).status_code == 422
        assert client.get(path, params={'format': 'pdf'}).content.startswith(b'%PDF')
        assert '<h1>' in client.get(path, params={'format': 'html'}).text
        item = report['sections']['protocols']['rows'][0]['left']['evidence']
        assert client.get(f'/v1/evidence/{left}/packet/{item["id"]}').json()['id'] == item['id']
        hex_path = f'/v1/evidence/{left}/packet/{item["id"]}/hex'
        expected = client.get(f'/sessions/{left}/packets/{item["id"]}/hex', params={'offset': 5, 'size': 8}).json()
        assert client.get(hex_path, params={'offset': 5, 'size': 8}).json() == expected
        assert client.get(hex_path, params={'offset': expected['captured_length'] + 1}).status_code == 416
        assert client.get(hex_path, params={'size': 65537}).status_code == 422
        ref = client.get(f'/sessions/{left}/packets', params={'protocol': 'HTTP'}).json()['items'][0]
        diag = client.get(f'/v1/captures/{left}/flows/{ref["stream_id"]}/diagnostics')
        assert diag.status_code == 200, diag.text
        assert diag.json()['packets']['tcp'] > 0
        result = client.get(f'/v1/captures/{left}/protected-export')
        masked = [decode(frame) for frame in capture_frames(BytesIO(result.content))]
        assert result.status_code == 200 and masked and all(not frame.payload for frame in masked)
        source = next(frame for frame in masked if frame.protocol == 'TCP')
        assert source.src_ip != ref['src_ip'] and source.src_mac != ref['src_mac']


def test_cases_scoped_roles_and_graph(tmp_path, capture):
    with TestClient(create_app(tmp_path)) as client:
        ids = [upload(client, capture) for _ in range(3)]
        assert all(wait(client, sid)['status'] == 'ready' for sid in ids)
        body = {'name': 'Baseline', 'captures': [{'session_id': sid, 'sensor': f'Point {sid}', 'offset_ms': sid} for sid in ids]}
        created = client.post('/v1/cases', json=body)
        assert created.status_code == 201, created.text
        uri = f'/v1/cases/{created.json()["id"]}'
        graph = client.get(uri + '/graph')
        assert graph.status_code == 200, graph.text
        assert [r['session_id'] for r in graph.json()['captures']] == ids
        assert any(len(row['links']) == 3 for row in graph.json()['assets'])
        reader = client.post(uri + '/access', json={'name': 'Analyst', 'role': 'viewer'}).json()
        reader_headers = {'Authorization': f'Bearer {reader["token"]}'}
        assert client.get(uri, headers=reader_headers).json()['role'] == 'viewer'
        compare = f'/v1/captures/{ids[0]}/compare/{ids[1]}?case_id={created.json()["id"]}'
        assert client.get(compare, headers=reader_headers).status_code == 200
        packet = graph.json()['assets'][0]['links'][0]
        hex_path = f'/v1/evidence/{packet["capture_id"]}/packet/{packet["id"]}/hex'
        scoped_hex = client.get(hex_path, params={'case_id': created.json()['id']}, headers=reader_headers)
        assert scoped_hex.status_code == 200 and scoped_hex.json()['hex']
        assert client.get(hex_path, headers=reader_headers).status_code == 401
        outside = upload(client, capture)
        assert wait(client, outside)['status'] == 'ready'
        outside_hex = f'/v1/evidence/{outside}/packet/{packet["id"]}/hex'
        assert client.get(outside_hex, params={'case_id': created.json()['id']}, headers=reader_headers).status_code == 403
        flow = client.get(f'/sessions/{ids[0]}/flows').json()['items'][0]
        related = f'/v1/evidence/{ids[0]}/flow/{flow["id"]}/packets'
        assert client.get(related, params={'case_id': created.json()['id']}, headers=reader_headers).json()['items']
        assert client.get(related, params={'case_id': created.json()['id'] + 1}, headers=reader_headers).status_code == 404
        assert client.get('/sessions', headers=reader_headers).status_code == 403
        assert client.put(uri, json=body, headers=reader_headers).status_code == 403
        assert client.get(uri + '/audit', headers=reader_headers).status_code == 403
        writer = client.post(uri + '/access', json={'name': 'Reviewer', 'role': 'editor'}).json()
        writer_headers = {'Authorization': f'Bearer {writer["token"]}'}
        assert client.put(uri, json={**body, 'name': 'Reviewed'}, headers=writer_headers).status_code == 200
        assert client.put(uri, json={**body, 'captures': body['captures'][:2]}, headers=writer_headers).status_code == 403
        assert client.delete(f'{uri}/access/{reader["id"]}').status_code == 200
        assert client.get(uri, headers=reader_headers).status_code == 403
        assert client.get(hex_path, params={'case_id': created.json()['id']}, headers=reader_headers).status_code == 403
        assert client.get(related, params={'case_id': created.json()['id']}, headers=reader_headers).status_code == 403
        entries = client.get(uri + '/audit').json()
        assert any(row['actor'] == 'Reviewer' and row['action'] == 'edit' for row in entries)
        assert reader['token'] not in client.get(uri + '/access').text


def test_http_related_packets_follow_transactions_on_a_shared_flow(tmp_path):
    import dpkt
    from wirequarry.demo import DEVICES, packet

    a, b = DEVICES[1], DEVICES[5]
    trace = BytesIO()
    writer = dpkt.pcap.Writer(trace)
    messages = [
        (a, b, b'POST /first HTTP/1.1\r\nHost: example.test\r\nX-Contact: first@example.test\r\nContent-Length: 4\r\n\r\nAB'),
        (a, b, b'CD'),
        (b, a, b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab'),
        (b, a, b'cd'),
        (a, b, b'GET /next HTTP/1.1\r\nHost: example.test\r\nX-Contact: second@example.test\r\n\r\n'),
        (b, a, b'HTTP/1.1 204 No Content\r\n\r\n'),
    ]
    seq = {a: 1, b: 1}
    for i, (source, target, payload) in enumerate(messages):
        sport, dport = (42351, 80) if source == a else (80, 42351)
        writer.writepkt(packet(source, target, dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq[source],
                        flags=dpkt.tcp.TH_ACK, data=payload)), 1_796_362_200 + i * .1)
        seq[source] += len(payload)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, ('related.pcap', trace.getvalue()))
        assert wait(client, sid)['status'] == 'ready'
        records = client.get(f'/sessions/{sid}/http').json()['items']
        first, second = sorted(records, key=lambda row: row['ts'])
        flow_path = f'/v1/evidence/{sid}/flow/{first["flow_id"]}/packets'
        packets = [row['id'] for row in client.get(flow_path).json()['items']]
        assert len(packets) == 6
        export = f'/sessions/{sid}/export'
        selection = {'format': 'json', 'web': {'methods': ['POST']}}
        assert client.post(export, json={**selection, 'preview': True}).json()['count'] == 4
        assert [row['id'] for row in client.post(export, json=selection).json()] == packets[:4]
        records = client.post(export, json={**selection, 'records': True}).json()
        assert [row['id'] for row in records] == [first['id']]
        assert 'req_headers' not in records[0]
        second_page = client.get(flow_path, params={'page': 2, 'page_size': 2}).json()
        assert [row['id'] for row in second_page['items']] == packets[2:4] and second_page['has_more']
        first_path = f'/v1/evidence/{sid}/http/{first["id"]}/packets'
        first_list = client.get(first_path).json()
        assert first_list['scope'] == 'transaction'
        assert [row['id'] for row in first_list['items']] == packets[:4]
        second_list = client.get(f'/v1/evidence/{sid}/http/{second["id"]}/packets').json()
        assert [row['id'] for row in second_list['items']] == packets[4:]
        findings_path = f'/sessions/{sid}/http/{first["id"]}/sensitive-data'
        findings = client.get(findings_path).json()
        assert findings["scope"] == "transaction"
        first_finding, = [row for row in findings["items"] if row["finding"]["rule_id"] == "PII-001"]
        assert first_finding["packet_id"] == packets[0] and first_finding["review_status"] == "unreviewed"
        assert "first@example.test" not in str(findings)
        second_findings = client.get(f'/sessions/{sid}/http/{second["id"]}/sensitive-data').json()
        second_finding, = [row for row in second_findings["items"] if row["finding"]["rule_id"] == "PII-001"]
        assert second_finding["packet_id"] == packets[4]
        assert client.get(f'/sessions/{sid}/http/999/sensitive-data').status_code == 404
        assert client.patch(f'/sessions/{sid}/packets/{packets[0]}/visibility', json={'hidden': True}).is_success
        assert [row['id'] for row in client.get(first_path).json()['items']] == packets[1:4]
        assert not any(row['packet_id'] == packets[0] for row in client.get(findings_path).json()['items'])


def test_api_reference_covers_the_schema_and_escapes_the_search(tmp_path):
    with TestClient(create_app(tmp_path)) as client:
        from wirequarry.api_reference import operations, reference_sources

        schema = client.get('/openapi.json').json()
        catalogue, _ = reference_sources()
        assert set(catalogue) == {f'{method} {path}' for method, path, _ in operations(schema)}
        guide = client.get('/api-reference')
        assert guide.is_success and guide.headers['content-type'].startswith('text/html')
        assert guide.text.count('<details open>') == len(catalogue) + 1  # WebSocket
        registration = client.get('/api-reference', params={'q': '/auth/register'}).text
        assert ('201 / 202' in registration or '202 / 201' in registration)
        assert 'Tek kullanımlık e-posta bağlantısını doğrular' in registration
        assert 'Örnek hata yanıtları' in registration
        assert '{"detail": "Parolada en az bir özel karakter olmalı."}' in registration
        errors = client.get('/api-reference', params={'lang': 'en', 'q': '/auth/register/confirm 422'}).text
        assert 'Example errors' in errors and 'Check the current requirements' in errors
        assert '/auth/register</code>' not in errors
        filtered = client.get('/api-reference', params={'lang': 'en', 'q': 'flow or http transaction'}).text
        assert '/v1/evidence/{sid}/{kind}/{rid}/packets' in filtered
        assert 'Paginate packets for a flow or HTTP transaction.' in filtered
        assert '/auth/login</code>' not in filtered
        search = client.get('/api-reference', params={'q': '<script>alert(1)</script>'})
        assert '&lt;script&gt;' in search.text and '<script>' not in search.text


def test_case_nat_clock_alignment_and_tcp_timing(tmp_path):
    import dpkt
    from wirequarry.demo import DEVICES, packet

    a, b = DEVICES[1], DEVICES[5]
    translated = (a[0], '198.51.100.4', a[2])

    def handshake(source, port, offset):
        trace = BytesIO()
        writer = dpkt.pcap.Writer(trace)
        writer.writepkt(packet(source, b, dpkt.tcp.TCP(sport=port, dport=80, seq=27, flags=2)), 1000 + offset)
        writer.writepkt(packet(b, source, dpkt.tcp.TCP(sport=80, dport=port, seq=100, ack=28, flags=18)), 1000.032 + offset)
        return 'tcp.pcap', trace.getvalue()

    with TestClient(create_app(tmp_path)) as client:
        left = upload(client, handshake(a, 12345, 0))
        right = upload(client, handshake(translated, 24567, 2))
        assert all(wait(client, sid)['status'] == 'ready' for sid in (left, right))
        one = client.get(f'/sessions/{left}/flows').json()['items'][0]
        diagnostics = client.get(f'/v1/captures/{left}/flows/{one["id"]}/diagnostics').json()
        assert diagnostics['handshake_samples'][0]['ms'] == 32
        body = {'name': 'Two points', 'captures': [
            {'session_id': left}, {'session_id': right, 'offset_ms': -2000, 'endpoint_aliases': [
                {'ip': translated[1], 'port': 24567, 'canonical_ip': a[1], 'canonical_port': 12345},
            ]},
        ]}
        result = client.post('/v1/cases', json=body)
        assert result.status_code == 201, result.text
        graph = client.get(f'/v1/cases/{result.json()["id"]}/graph').json()
        assert graph['total_path_matches'] == 1 and graph['path_matches'][0]['elapsed_ms'] == 0
        assert {p['capture_id'] for p in graph['path_matches'][0]['packets']} == {left, right}


def test_assistant_rejects_unverified_indexes_and_sends_no_capture_labels(monkeypatch):
    import json
    from wirequarry import investigation_assistant as assistant

    row = {'key': 'internal.example.test', 'label': 'internal.example.test', 'delta': 2, 'change': 'both',
           'latency_delta': None, 'left': None, 'right': {'evidence': {'capture_id': 1, 'kind': 'packet', 'id': 42}}}
    result = {'sections': {'domains': {'rows': [row]}}}

    class FakeModel:
        def open(self, request, timeout):
            assert b'internal.example.test' not in request.data
            assert request.full_url == 'http://127.0.0.1:11434/api/chat'
            picks = {'picks': [{'index': 1, 'reason': 'volume'}, {'index': 0, 'reason': 'latency'}, {'index': 0, 'reason': 'volume'}]}
            return BytesIO(json.dumps({'message': {'content': json.dumps(picks)}}).encode())

    monkeypatch.setattr(assistant, 'build_opener', lambda *args: FakeModel())
    assert assistant.prioritize(result, 'local-model') == [dict(row, section='domains', reason='volume')]


def test_comparison_measures_dns_reply_latency_and_exposes_tls_evidence(tmp_path):
    from socket import inet_aton

    import dpkt
    from wirequarry.demo import DEVICES, packet
    from test_web_filters import client_hello

    a, b = DEVICES[1], DEVICES[5]
    q = dpkt.dns.DNS.Q(name='baseline.example.test')
    query = dpkt.dns.DNS(id=123, qd=[q])
    reply = dpkt.dns.DNS(id=123, qr=1, qd=[q], an=[dpkt.dns.DNS.RR(name=q.name, ip=inet_aton('203.0.113.40'))])

    def trace(delay):
        output = BytesIO()
        writer = dpkt.pcap.Writer(output)
        writer.writepkt(packet(a, b, dpkt.udp.UDP(sport=45000, dport=53, data=bytes(query))), 1000)
        writer.writepkt(packet(b, a, dpkt.udp.UDP(sport=53, dport=45000, data=bytes(reply))), 1000 + delay)
        writer.writepkt(packet(a, b, dpkt.tcp.TCP(sport=44000, dport=443, flags=16, data=client_hello(b'baseline.example.test'))), 1001)
        return 'dns-and-tls.pcap', output.getvalue()

    with TestClient(create_app(tmp_path)) as client:
        left = upload(client, trace(.03))
        right = upload(client, trace(.07))
        assert all(wait(client, sid)['status'] == 'ready' for sid in (left, right))
        path = f'/v1/captures/{left}/compare/{right}'
        sections = client.get(path).json()['sections']
        row = sections['dns']['rows'][0]
        assert row['label'].endswith('203.0.113.40')
        assert row['latency_delta'] == 40 and row['left']['latency_ms'] == 30
        assert row['left']['evidence']['id'] != row['left']['request']['id']
        assert sections['tls']['rows'][0]['left']['kind'] == 'ja3'
        assert '40.000 ms' in client.get(path, params={'format': 'html'}).text
