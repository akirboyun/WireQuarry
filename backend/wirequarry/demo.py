import io
import random
import socket
from collections import defaultdict

import dpkt

DEMO_FILENAME = "ornek-ag-trafigi.pcap"

DEVICES = (
    ("b8:27:eb:00:00:01", "192.168.1.1", "gateway.local"),
    ("a4:83:e7:00:00:02", "192.168.1.14", "workstation.local"),
    ("3c:22:fb:00:00:03", "192.168.1.21", "macbook.local"),
    ("02:00:00:00:00:04", "192.168.1.36", "iphone.local"),
    ("02:00:00:00:00:05", "192.168.1.43", "camera.local"),
    ("02:00:00:00:00:06", "192.168.1.52", "fileserver.local"),
    ("02:00:00:00:00:07", "192.168.1.60", "printer.local"),
    ("02:00:00:00:00:08", "192.168.1.85", "sensor.local"),
)


def packet(source, dest, transport):
    src, sip, _ = source
    dst, dip, _ = dest
    protocol = {dpkt.tcp.TCP: 6, dpkt.udp.UDP: 17, dpkt.icmp.ICMP: 1}[type(transport)]
    network = dpkt.ip.IP(src=socket.inet_aton(sip), dst=socket.inet_aton(dip), p=protocol, ttl=64, data=transport)
    network.len = len(network)
    if protocol == 17:
        transport.ulen = len(transport)
    return bytes(dpkt.ethernet.Ethernet(src=bytes.fromhex(src.replace(":", "")), dst=bytes.fromhex(dst.replace(":", "")),
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=network))


def demo_capture(*, include_examples=True):
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    rng = random.Random(421)
    epoch = 1796362200
    seq = defaultdict(int)

    def tcp(a, b, sport, dport, payload):
        key = a[1], b[1], sport, dport
        segment = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq[key], flags=dpkt.tcp.TH_ACK, data=payload)
        seq[key] += len(payload)
        return packet(a, b, segment)

    for index, device in enumerate(DEVICES):
        dns = dpkt.dns.DNS(qr=1, an=[dpkt.dns.DNS.RR(name=device[2], ip=socket.inet_aton(device[1]))])
        writer.writepkt(packet(device, DEVICES[0], dpkt.udp.UDP(sport=5353, dport=5353, data=bytes(dns))), epoch + index * .01)
    shape = (.36, .46, .41, .73, .60, .92, .75, .98, 1.27, .80, 1.28, 1.04,
             1.45, .92, .70, 1.12, 1.70, 1.28, 1.52, .98, 1.22, .88, 1.13, .73)
    counts = [round(28_800 * density / sum(shape)) for density in shape]
    slots = ((bucket, offset / count) for bucket, count in enumerate(counts) for offset in range(count))
    for index, (bucket, fraction) in enumerate(slots):
        a = rng.choices(DEVICES, weights=(1, 23, 17, 10, 7, 6, 4, 3))[0]
        b = DEVICES[5] if a != DEVICES[5] and rng.random() < .28 else DEVICES[0]
        tick = epoch + (bucket + fraction) * 390
        selector = rng.random()
        if selector < .07:
            name = "a" * 56 + ".example" if index % 401 == 0 else "dashboard.example"
            raw = packet(a, b, dpkt.udp.UDP(sport=50102, dport=53, data=bytes(dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name=name)]))))
        elif selector < .11:
            raw = packet(a, b, dpkt.udp.UDP(sport=50102, dport=443, data=b"\xc0\0\0\0\x01\0" + bytes(96)))
        elif selector < .135:
            raw = packet(a, b, dpkt.udp.UDP(sport=50102, dport=51820, data=b"\x04\0\0\0" + bytes(108)))
        elif selector < .235:
            auth = b"Authorization: Basic ZGVtbzpkZW1v\r\n" if index % 257 == 0 else b""
            path = f"/status/{index % 16}".encode()
            raw = tcp(a, b, 32001, 80, b"GET " + path + b" HTTP/1.1\r\nHost: dashboard.example\r\n" + auth + b"\r\n")
            writer.writepkt(raw, tick)
            writer.writepkt(tcp(b, a, 80, 32001, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"), tick + .009)
            continue
        elif selector < .26:
            raw = packet(a, b, dpkt.icmp.ICMP(type=8, data=bytes(32)))
        elif selector < .29:
            raw = tcp(a, b, 40023, 22, b"SSH-2.0-WireQuarry-Demo\r\n")
        elif selector < .32:
            raw = packet(a, b, dpkt.udp.UDP(sport=50102, dport=123, data=bytes(48)))
        else:
            length = int((130 + rng.randrange(1050)) * (.5 + .35 * shape[bucket]))
            raw = tcp(a, b, 52431, 443, bytes(length))
        writer.writepkt(raw, tick)
    if not include_examples:
        return output.getvalue()
    # Fixed observations for the alarm catalog. The names and credentials are synthetic.
    exercise_time = epoch + len(shape) * 390
    client, server = DEVICES[1], DEVICES[5]
    query = dpkt.dns.DNS.Q(name='documentation-' + 'a' * 42 + '.example')
    lookup = dpkt.dns.DNS(id=421, qd=[query])
    answer = dpkt.dns.DNS(id=421, qr=1, qd=[query], an=[dpkt.dns.DNS.RR(
        name=query.name, ttl=5, ip=socket.inet_aton(server[1]),
    )])
    writer.writepkt(packet(client, server, dpkt.udp.UDP(sport=53101, dport=53, data=bytes(lookup))), exercise_time)
    writer.writepkt(packet(server, client, dpkt.udp.UDP(sport=53, dport=53101, data=bytes(answer))), exercise_time + .001)
    writer.writepkt(tcp(client, server, 32101, 80,
                        b'GET /example HTTP/1.1\r\nHost: dashboard.example\r\nAuthorization: Basic ZGVtbzpkZW1v\r\n\r\n'), exercise_time + .002)
    writer.writepkt(tcp(server, client, 80, 32101,
                        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'), exercise_time + .003)
    long_request = (b'GET /example?reference=' + b'a' * 2020 +
                    b' HTTP/1.1\r\nHost: dashboard.example\r\nUser-Agent: WireQuarry sample\r\n\r\n')
    writer.writepkt(tcp(client, server, 32102, 8080, long_request[:1000]), exercise_time + .004)
    writer.writepkt(tcp(client, server, 32102, 8080, long_request[1000:]), exercise_time + .005)
    writer.writepkt(tcp(server, client, 8080, 32102,
                        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'), exercise_time + .006)
    return output.getvalue()
