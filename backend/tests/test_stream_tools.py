import io
import json
from hashlib import sha256

import dpkt
import pytest
from conftest import LocalTestClient
from sqlalchemy import select, update

from test_import_service import upload, wait
from wirequarry import stream_tools, transport_files
from wirequarry.analyzer import Packet
from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from wirequarry.models import connect, packets


FTP_BYTES = b'\x00\x01wirequarry-ftp\xff'
TFTP_BYTES = bytes(range(256)) * 2
PORT_HTTP = 9000
DNS_REQUEST = bytes(dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name='fixture.example', type=28)]))


def transport_fixture(extension='pcap'):
    out = io.BytesIO()
    writer = (dpkt.pcap.Writer if extension == 'pcap' else dpkt.pcapng.Writer)(out)
    client, server = DEVICES[1:3]
    ts = 1796300000

    def write(reverse, segment):
        nonlocal ts
        writer.writepkt(packet(*(server, client) if reverse else (client, server), segment), ts=ts)
        ts += .025

    def tcp(a, b, seq, data=b'', *, reverse=False, flags=dpkt.tcp.TH_ACK, ack=0):
        write(reverse, dpkt.tcp.TCP(sport=b if reverse else a, dport=a if reverse else b,
                                   seq=seq % 2**32, ack=ack % 2**32, flags=flags, data=data))

    def udp(a, b, data, reverse=False):
        write(reverse, dpkt.udp.UDP(sport=b if reverse else a, dport=a if reverse else b, data=data))

    def handshake(a, b, cs=10, ss=100, reverse=False):
        tcp(a, b, cs if not reverse else ss, flags=2, reverse=reverse)
        tcp(a, b, ss if not reverse else cs, flags=18, ack=(cs if not reverse else ss) + 1, reverse=not reverse)
        tcp(a, b, cs + 1 if not reverse else ss + 1, ack=(ss if not reverse else cs) + 1, reverse=reverse)

    handshake(50001, PORT_HTTP, 2**32 - 5, 200)
    req = b'GET /stream HTTP/1.1\r\nHost: fixture.example\r\nAuthorization: Basic c3RyZWFtc2VjcmV0\r\n\r\n'
    start = 2**32 - 4
    for left, right in [(0, 22), (45, len(req)), (22, 45), (45, len(req))]:
        tcp(50001, PORT_HTTP, start + left, req[left:right], ack=201)
    tcp(50001, PORT_HTTP, 201, b'HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nOK',
        reverse=True, ack=start + len(req))
    tcp(50001, PORT_HTTP, start + len(req) + 3, b'tail', ack=246)
    tcp(50001, PORT_HTTP, start + len(req) + 4, b'BAD', ack=246)

    handshake(50006, 9001)
    req = b'OPTIONS /other HTTP/1.1\r\nHost: fixture.example\r\n\r\n'
    tcp(50006, 9001, 11, req[:7])
    tcp(50006, 9001, 36, req[25:])
    tcp(50006, 9001, 18, req[7:25])
    tcp(50006, 9001, 101, b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK', reverse=True)

    handshake(50002, 80)
    tcp(50002, 80, 11, b'POST /filter HTTP/1.1\r\nHost: fixture.example\r\nContent-Length: 0\r\n\r\n')
    tcp(50002, 80, 101, b'HTTP/1.1 204 No Content\r\n\r\n', reverse=True)
    udp(50003, 53, DNS_REQUEST)
    udp(50003, 53, bytes(dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name='fixture.example', type=1)])))
    udp(50004, 9053, DNS_REQUEST)
    handshake(50005, 53)
    tcp(50005, 53, 11, len(DNS_REQUEST).to_bytes(2, 'big') + DNS_REQUEST)

    for sport, passive, upload_file, variant in (
        (51001, True, False, 'safe'), (51002, False, True, 'safe'), (51003, True, False, 'gap'),
        (51004, True, False, 'ASCII'), (51005, True, False, 'abort'), (51006, False, True, 'empty'),
        (51007, True, False, 'overlap'), (51008, True, False, 'restart'), (51009, False, False, 'epsv'),
    ):
        handshake(sport, 21)
        cseq, sseq = 11, 101

        def control(data, reverse=False):
            nonlocal cseq, sseq
            tcp(sport, 21, sseq if reverse else cseq, data, reverse=reverse)
            if reverse:
                sseq += len(data)
            else:
                cseq += len(data)

        control(b'220 test\r\n', True)
        control(b'TYPE A\r\n' if variant == 'ASCII' else b'TYPE I\r\n')
        control(b'200 type ok\r\n', True)
        data_port = sport + 3000
        if passive:
            control(b'PASV\r\n')
            control(f'227 Entering Passive Mode (127,0,0,1,{data_port // 256},{data_port % 256})\r\n'.encode(), True)
        elif variant == 'epsv':
            control(b'EPSV\r\n')
            control(f'229 Extended Passive Mode (|||{data_port}|)\r\n'.encode(), True)
        else:
            host = client[1].replace('.', ',')
            control(f'PORT {host},{data_port // 256},{data_port % 256}\r\n'.encode())
            control(b'200 PORT accepted\r\n', True)
        if variant == 'restart':
            control(b'REST 1\r\n')
            control(b'350 accepted\r\n', True)
        control((b'STOR ' if upload_file else b'RETR ') + b'../../ftp.bin\r\n')
        control(b'150 data\r\n', True)
        a, b = (sport + 1000, data_port) if passive or variant == 'epsv' else (data_port, 20)
        handshake(a, b, reverse=not (passive or variant == 'epsv'))
        src = 11 if upload_file else 101
        data = FTP_BYTES if variant != 'empty' else b''
        if data:
            tcp(a, b, src + 4, data[4:], reverse=not upload_file)
            if variant != 'gap':
                tcp(a, b, src, data[:4], reverse=not upload_file)
            if variant == 'overlap':
                tcp(a, b, src + 2, b'wrong', reverse=not upload_file)
        tcp(a, b, src + len(data), reverse=not upload_file, flags=17)
        control(b'426 aborted\r\n' if variant == 'abort' else b'226 complete\r\n', True)

    for sport, variant in ((52001, 'RRQ'), (52002, 'WRQ'), (52003, 'gap'), (52004, 'conflict'), (52005, 'noack'),
                           (52006, 'netascii'), (52007, 'options'), (52008, 'ambiguous'), (52009, 'error')):
        wrq = variant == 'WRQ'
        options = b'blksize\0' + b'8\0' if variant == 'options' else b''
        udp(sport, 69, (b'\0\2' if wrq else b'\0\1') + b'../tftp.bin\0' +
            (b'netascii' if variant == 'netascii' else b'octet') + b'\0' + options)
        server_port = sport + 4000
        if variant == 'error':
            udp(sport, server_port, b'\0\5\0\1Not found\0', True)
            continue
        if wrq:
            udp(sport, server_port, b'\0\4\0\0', True)
        if options:
            udp(sport, server_port, b'\0\6' + options, True)
            udp(sport, server_port, b'\0\4\0\0')
        udp(sport, server_port, b'\0\3\0\1' + (b'abcdabcd' if options else TFTP_BYTES), not wrq)
        if variant == 'ambiguous':
            udp(sport, server_port + 100, b'\0\3\0\1' + TFTP_BYTES, True)
        if variant == 'conflict':
            udp(sport, server_port, b'\0\3\0\1' + b'X' * 512, True)
        else:
            udp(sport, server_port, b'\0\3\0\1' + (b'abcdabcd' if options else TFTP_BYTES), not wrq)
        udp(sport, server_port, b'\0\4\0\1', wrq)
        block = 3 if variant == 'gap' else 2
        udp(sport, server_port, b'\0\3\0' + bytes([block]) + (b'last' if options else b''), not wrq)
        if variant != 'noack':
            udp(sport, server_port, b'\0\4\0' + bytes([block]), wrq)
    return f'transport-tools.{extension}', out.getvalue()


@pytest.mark.parametrize('extension', ['pcap', 'pcapng'])
def test_transport_from_saved_capture(tmp_path, extension):
    app = create_app(tmp_path)
    with LocalTestClient(app) as client:
        sid = upload(client, transport_fixture(extension))
        assert wait(client, sid)['status'] == 'ready'
        root = f'/sessions/{sid}'
        rows = client.get(root + '/flows', params={'page_size': 1000}).json()['items']
        flowmap = {(min(row['src_port'], row['dst_port']), max(row['src_port'], row['dst_port'])): row['id'] for row in rows}

        def base(peer, port):
            return f'{root}/flows/{flowmap[min(peer, port), max(peer, port)]}'

        url = base(50001, PORT_HTTP)
        snapshot = client.get(root + '/packets', params={'count_only': True}).json()['total']
        result = client.get(url + '/tcp/stream').json()
        chunks = result['directions'][0]['chunks']
        assert result['directions'][0]['conflict'] and chunks[1]['gap'] == 3
        assert 'GET /stream' in chunks[0]['text'] and 'c3RyZWFtc2VjcmV0' not in chunks[0]['text']
        assert bytes.fromhex(chunks[0]['hex']).decode() == chunks[0]['text'] and chunks[0]['packets']
        assert result['directions'][1]['chunks'][0]['text'].endswith('OK')
        graph = client.get(url + '/tcp/graphs').json()
        assert graph['metrics']['rtt'] and graph['metrics']['throughput']
        assert graph['metrics']['retransmissions'] and graph['metrics']['sequence']
        assert any(point['value'] == 3 for point in graph['metrics']['retransmissions'])
        # Conflicting stream is unsuitable as a complete request; clean HTTP remains decodable.
        clean = base(50002, 80)
        for params in [{'protocol': 'HTTP'}, {'protocol': 'HTTP', 'port': 80}]:
            result = client.get(clean + '/decode', params=params).json()
            assert any(r['method'] == 'POST' and r['status'] == 204 for r in result['flows'][0]['records']), result
        assert client.get(base(50002, 80) + '/decode', params={'protocol': 'HTTP', 'port': 65000}).json()['flows'] == []
        alt = base(50006, 9001)
        alternate = client.get(alt + '/decode', params={'protocol': 'HTTP', 'port': 9001}).json()['flows']
        assert alternate[0]['records'][0]['method'] == 'OPTIONS'
        assert alternate[0]['records'][0]['status'] == 200
        dns = base(50004, 9053)
        assert client.get(dns + '/decode', params={'protocol': 'DNS'}).json()['flows'][0]['records'][0]['question_types'] == ['AAAA']
        assert client.get(dns + '/decode', params={'protocol': 'TLS'}).status_code == 422
        assert client.get(dns + '/tcp/graphs').status_code == 422
        assert client.get(url + '/decode', params={'protocol': 'DNS', 'port': 65536}).status_code == 422
        assert client.get(url.replace(f'/sessions/{sid}/', f'/sessions/{sid+99}/') + '/tcp/stream').status_code == 404

        def count(settings, **params):
            reply = client.get(root + '/packets', params={'column_filters': json.dumps(settings), 'count_only': True, **params})
            assert reply.status_code == 200, reply.text
            return reply.json()['total']

        assert count({'tcp_flags': 'SYN + ACK'}) > 10
        assert count({'tcp_flags': 'SYN + ACK'}, protocol='DNS') == 1
        assert count({'http_method': 'POST', 'http_status': '204'}) == 2
        assert count({'http_method': 'GET', 'http_status': '204'}) == 0
        assert count({'dns_question_type': 'AAAA'}) == 2
        assert count({'dns_question_type': '1'}) == 1
        assert not count({'dns_question_type': 'AAA'})
        selected = client.post(root + '/export', json={'format': 'json', 'column_filters': {'dns_question_type': 'AAAA'}})
        assert selected.status_code == 200 and len(selected.json()) == 2

        def recovered(port, sport, expected, contents=None):
            url = base(sport, port) + '/files'
            item, = client.get(url).json()['files']
            assert item['status'] == expected, item
            if contents is None:
                assert client.post(url + '/1', json={}).status_code == 409
            else:
                digest = sha256(contents).hexdigest()
                assert item['sha256'] == digest and item['size'] == len(contents)
                assert '/' not in item['filename'] and len(item['packets']) >= 3
                result = client.post(url + '/1', json={'sha256': digest})
                assert result.status_code == 200 and result.content == contents, item
                assert result.headers['Content-Type'] == 'application/octet-stream'
                assert client.post(url + '/1', json={'sha256': '0' * 64}).status_code == 409
                assert client.post(url + '/1', json={'sha256': digest}, headers={'X-WireQuarry-Request': '0'}).status_code == 403
            return item

        for port, status, data in [(51001, 'complete', FTP_BYTES), (51002, 'complete', FTP_BYTES),
            (51003, 'incomplete', None), (51004, 'unsupported', None), (51005, 'incomplete', None),
            (51006, 'complete', b''), (51007, 'ambiguous', None), (51008, 'unsupported', None), (51009, 'complete', FTP_BYTES)]:
            recovered(21, port, status, data)
        for port, status, data in [(52001, 'complete', TFTP_BYTES), (52002, 'complete', TFTP_BYTES),
            (52003, 'incomplete', None), (52004, 'ambiguous', None), (52005, 'incomplete', None),
            (52006, 'unsupported', None), (52007, 'complete', b'abcdabcdlast'), (52008, 'ambiguous', None),
            (52009, 'incomplete', None)]:
            item = recovered(69, port, status, data)
            if port == 52001:
                evidence = item['packets'][-1]
                assert client.patch(f'{root}/packets/{evidence}/visibility', json={'hidden': True}).status_code == 200
                assert client.get(base(port, 69) + '/files', params={'include_hidden': True}).json()['files'][0]['status'] == 'incomplete'
        assert client.get(root + '/packets', params={'count_only': True}).json()['total'] == snapshot - 1


def test_dns_backfill_retains_historical_metadata(tmp_path):
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, transport_fixture())
        assert wait(client, sid)['status'] == 'ready'
        db = connect(tmp_path / 'packetlens.sqlite3')
        with db.begin() as conn:
            stmt = select(packets.c.id, packets.c.details).where(packets.c.app_protocol == 'DNS')
            for pid, details in conn.execute(stmt):
                conn.execute(update(packets).where(packets.c.id == pid).values(details={'legacy': True}))
        endpoint = f'/sessions/{sid}/packets'
        params = {'column_filters': json.dumps({'dns_question_type': 'AAAA'})}
        first = client.get(endpoint, params=params)
        assert first.status_code == 200 and first.json()['total'] == 2, first.text
        assert client.get(endpoint, params=params).json()['total'] == 2
        with db.connect() as conn:
            for _, details in conn.execute(stmt):
                assert details['legacy'] and 'dns_types' in details
        db.dispose()


def test_reassembly_partial_overlap_wrap_and_empty():
    group = [(1, Packet(0, 64, 1, seq=2**32-3, flags='S')),
             (2, Packet(2, 64, 1, seq=4, payload=b'gh')),
             (3, Packet(3, 64, 1, seq=2**32-2, payload=b'abcdef')),
             (4, Packet(4, 64, 1, seq=6, payload=b'zzz'))]
    chunks, conflict = stream_tools.reassemble(group)
    assert not conflict and bytes(chunks[0][1]) == b'abcdefghzzz'
    assert stream_tools.reassemble([]) == ([], False)
    transfer = transport_files.Transfer('x', 'download', 'TFTP', [1], chunks=[b'x' * (transport_files.MAX_FILE + 1)], reason='complete')
    transfer.finish(None)
    assert transfer.result(1)['status'] == 'limit'


def test_tls_client_hello_is_decoded_across_out_of_order_tcp_segments():
    import ssl

    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    context = ssl.create_default_context()
    session = context.wrap_bio(incoming, outgoing, server_hostname='tls.fixture.example')
    with pytest.raises(ssl.SSLWantReadError):
        session.do_handshake()
    payload = outgoing.read()
    flow = dict(id=1, src_ip='192.0.2.1', dst_ip='192.0.2.2', src_port=50000, dst_port=7443, protocol='TCP')
    fields = dict(src_ip=flow['src_ip'], dst_ip=flow['dst_ip'], src_port=50000, dst_port=7443, protocol='TCP')
    rows = [(1, Packet(0, 64, 1, seq=0, flags='S', **fields)),
            (2, Packet(1, 64, 1, seq=21, payload=payload[20:], **fields)),
            (3, Packet(2, 64, 1, seq=1, payload=payload[:20], **fields))]
    assert stream_tools.decode_as(flow, rows, 'TLS') == [{'server_name': 'tls.fixture.example', 'packets': [3]}]
    assert stream_tools.decode_as(flow, rows[:-1], 'TLS') == []


def test_graph_point_cap_preserves_range_and_total_retransmissions():
    flow = dict(src_ip='192.0.2.1', dst_ip='192.0.2.2', src_port=50000, dst_port=80)
    fields = dict(**flow, protocol='TCP', flags='A', ack=0, payload=b'1234')
    rows = [(i + 1, Packet(i / 100, 64, 1, seq=i * 4, **fields)) for i in range(4000)]
    rows += [(4001, Packet(40.1, 64, 1, seq=0, **fields))]
    graph = stream_tools.graph(flow, rows, limited=True)
    points = graph['metrics']['sequence']
    assert graph['limited'] and 'sequence' in graph['downsampled']
    assert len(points) == stream_tools.POINT_LIMIT and points[0]['packet'] == 1 and points[-1]['packet'] == 4001
    assert graph['retransmissions'] == [1, 0]
    assert sum(point['value'] for point in graph['metrics']['throughput']) == 16000
