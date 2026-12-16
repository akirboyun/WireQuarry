import io
import json
import struct
import zlib

import dpkt

from conftest import LocalTestClient
from test_import_service import upload, wait
from wirequarry.demo import packet
from wirequarry.main import create_app
from wirequarry.iot_protocols import discovery, delivery
from wirequarry.finding_context import assessment
from wirequarry.capture import Frame, decode

NODE = ('02:00:00:00:01:01', '192.0.2.5', 'node')
ALL = ('ff:ff:ff:ff:ff:ff', '255.255.255.255', 'all')
PEER = ('02:00:00:00:02:02', '192.0.2.6', 'peer')


def udp(body, port=6667, target=ALL):
    return packet(NODE, target, dpkt.udp.UDP(sport=5001, dport=port, data=body))


def frames():
    old = struct.pack('>IIII', 0x55aa, 0, 19, 24) + bytes(16)
    old += struct.pack('>II', zlib.crc32(old), 0xaa55)
    new = struct.pack('>IHIII', 0x6699, 0, 1, 19, 44) + bytes(44) + bytes.fromhex('00009966')
    return old, new


def capture_bytes():
    buf = io.BytesIO()
    writer = dpkt.pcap.Writer(buf)
    old, new = frames()
    req = b'GET /firmware/update.bin?x=private HTTP/1.1\r\nHost: test.invalid\r\n\r\n'
    res = b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc'
    arp = dpkt.arp.ARP(sha=bytes.fromhex(NODE[0].replace(':','')), tha=bytes(6))
    raw = bytes(dpkt.ethernet.Ethernet(src=arp.sha, dst=bytes([255])*6, type=0x806, data=arp))
    data = [udp(old), raw, udp(new), udp(b'not-tuya'), udp(b'none', 5012, ('01:00:5e:00:00:01','224.0.0.1','group')),
            packet(NODE, PEER, dpkt.tcp.TCP(sport=48501, dport=80, flags=16, seq=1, data=req)),
            packet(PEER, NODE, dpkt.tcp.TCP(sport=80, dport=48501, flags=16, seq=1, data=res))]
    for i, data in enumerate(data):
        writer.writepkt(data, 1700000000+i*20)
    return buf.getvalue()


def test_discovery_shapes():
    def identify(raw):
        return discovery(decode(Frame(1, len(raw), 1, raw)))
    old, new = frames()
    assert identify(udp(old)) == 'Tuya 55AA'
    assert identify(udp(new)) == 'Tuya 6699'
    assert identify(udp(new[:-1])) is None
    assert identify(udp(old[:-8]+bytes(4)+old[-4:])) is None
    assert identify(udp(old, target=(PEER[0], '8.8.8.8','remote'))) is None
    body = json.dumps({'result':{'device_model':'test','device_type':'SMART.TAPOPLUG'}}).encode()
    assert identify(udp(bytes(4)+len(body).to_bytes(2,'big')+bytes(10)+body, 20002)) == 'TP-Link'
    assert identify(udp(bytes(16)+body, 20002)) is None
    assert identify(udp(b'!1\x00\x20'+bytes(28), 54321)) == 'Xiaomi miIO'
    assert delivery(ALL[0], 113) == 'unknown'
    assert assessment(b'nonce=001122334455',6,12,'UDP') == 'identifier'
    assert assessment(b'token=001122334455',6,12,'HTTP') == 'field'
    assert assessment(b'ciphertext=abcd',11,4,'UDP') == 'opaque'


def test_iot(tmp_path):
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, ('iot.pcap', capture_bytes()))
        assert wait(client,sid)['status']=='ready'
        path = f'/sessions/{sid}/iot'
        result = client.get(path).json()
        assert result['common_macs'] == [NODE[0], PEER[0]]
        assert result['counts']==dict(broadcast=4,multicast=1,unicast=2,unknown=0)
        assert result['items'][0]['type']=='iot'
        device = next(d for d in client.get(f'/sessions/{sid}/devices').json() if d['mac']==NODE[0])
        assert device['device_type']=='iot'
        assert client.patch(f"/sessions/{sid}/devices/{device['id']}",
                            json={'custom_name':'Lab','custom_type':'phone'}).is_success
        edited = client.get(path).json()['items'][0]
        assert edited['type']=='phone' and edited['manual'] and edited['name']=='Lab'
        page = client.get(path+'?view=packets&delivery=broadcast&page_size=2&page=2').json()
        assert page['total']==4 and len(page['items'])==2
        assert all(r['dst']==ALL[0] for r in page['items'])
        assert sum(r['packets'] for r in client.get(path+'?view=flows').json()['items'])==7
        timeline = client.get(path+'?view=timeline&mac='+NODE[0]).json()['items']
        change, = [r for r in timeline if r['event']=='format']
        assert change['interval']==40 and change['previous']==timeline[0]['packet']
        http, = [r for r in timeline if r['event']=='firmware']
        assert http['status']==200 and http['response'] and 'private' not in str(http)
        file = client.get(f"/sessions/{sid}/http/{http['transaction']}/file").json()
        assert file['status']=='complete' and file['filename']=='update.bin' and file['size']==3
        assert client.get(path+'?mac=invalid').status_code==422
        assert client.get(path+'?view=findings').status_code==200
        hid = timeline[0]['packet']
        assert client.patch(f'/sessions/{sid}/packets/{hid}/visibility',json={'hidden':True}).is_success
        assert client.get(path+'?include_hidden=true').json()['counts']['broadcast']==3
        assert not any(r['event']=='format' for r in client.get(path+'?view=timeline').json()['items'])


def test_review_existing_masked_finding(tmp_path):
    buf = io.BytesIO()
    writer = dpkt.pcapng.Writer(buf)
    value = b'person@example.test'
    writer.writepkt(udp(b'email=' + value, 5012), 1700000000)
    with LocalTestClient(create_app(tmp_path)) as client:
        sid = upload(client, ('iot.pcapng', buf.getvalue()))
        assert wait(client, sid)['status'] == 'ready'
        url = f'/sessions/{sid}/iot?view=findings'
        response = client.get(url)
        assert response.is_success and value not in response.content
        assert any(item['event']=='field' for item in response.json()['items'])
        assert not client.get(url+'&delivery=unicast').json()['items']


def test_confidence_keeps_ambiguous_matches_masked(stock_profile):
    from wirequarry.sensitive_data_detector import SensitiveDataDetector
    detector = SensitiveDataDetector(profile=stock_profile)
    value = b'person@example.test'
    def finding(key):
        hits = detector.scan(key + b'=' + value, flow={'protocol': 'UDP'})
        assert value.decode() not in json.dumps(hits)
        return next(h['finding'] for h in hits if h['finding']['rule_id']=='PII-001')
    assert finding(b'ciphertext')['confidence'] < finding(b'email')['confidence']


def test_truncated_frames_phone_probes_ssdp_and_mdns():
    from wirequarry.iot_protocols import device_signal
    from wirequarry.device_identifier import DeviceIdentifier
    old, new = frames()
    for data in (old, new):
        for size in range(len(data)):
            raw = udp(data[:size])
            assert not discovery(decode(Frame(1, len(raw), 1, raw)))
    raw = udp(new, 7000)
    pkt = decode(Frame(1, len(raw), 1, raw))
    assert not device_signal(pkt, discovery(pkt))
    ssdp = udp(b'NOTIFY * HTTP/1.1\r\nUSN: uuid:test\r\nNT: upnp:rootdevice\r\n\r\n', 1900)
    assert discovery(decode(Frame(1, len(ssdp), 1, ssdp))) == 'SSDP'
    dns = bytes(dpkt.dns.DNS(id=0, qr=1, an=[
        dpkt.dns.DNS.RR(name='sensor.local', type=1, rdata=bytes([192, 0, 2, 5]))]))
    raw = udp(dns, 5353)
    pkt = decode(Frame(1, len(raw), 1, raw))
    pkt.app_protocol = 'mDNS'
    assert DeviceIdentifier().on_packet(pkt)[NODE[0]]['device_type'] == 'iot'
