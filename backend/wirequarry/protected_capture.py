from hashlib import sha256
from hmac import digest
from ipaddress import ip_address
from secrets import token_bytes
from struct import pack

import dpkt
from sqlalchemy import select

from .exports import ng_block
from .investigation_analysis import packet_scope
from .models import packets


def address_map(key):
    issued, mapped = set(), {}

    def allocate(raw, namespace):
        address = namespace, raw
        if address in mapped:
            return mapped[address]
        for salt in range(2**17):
            hash_bytes = digest(key, namespace + raw + salt.to_bytes(4, 'big'), sha256)
            if namespace == b'4':
                value = bytes((198, 18 | (hash_bytes[0] & 1))) + hash_bytes[1:3]
            elif namespace == b'6':
                value = b'\xfd' + hash_bytes[:15]
            else:
                value = b'\x02' + hash_bytes[:5]
            if value not in issued:
                issued.add(value)
                mapped[address] = value
                return value
        raise ValueError('Too many distinct addresses for this export')

    return allocate


def export_rows(conn, sid):
    p = packets.c
    yield ng_block(0x0A0D0D0A, pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    yield ng_block(1, pack('<HHI', 1, 0, 65_535))
    mask = address_map(token_bytes(32))
    fields = (p.src_mac, p.dst_mac, p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol, p.flags, p.ts)
    start = None
    for row in conn.execute(select(*fields).where(*packet_scope(conn, sid, False),
                            p.protocol.in_(('TCP', 'UDP')), p.src_ip.is_not(None), p.dst_ip.is_not(None)).order_by(p.id)):
        source, target = ip_address(row.src_ip), ip_address(row.dst_ip)
        if source.version != target.version:
            continue
        ns = str(source.version).encode()
        ip_src, ip_dst = mask(source.packed, ns), mask(target.packed, ns)
        eth_src = mask(bytes.fromhex(row.src_mac.replace(':', '')), b'm') if row.src_mac else mask(source.packed, b'm')
        eth_dst = mask(bytes.fromhex(row.dst_mac.replace(':', '')), b'm') if row.dst_mac else mask(target.packed, b'm')
        ports = dict(sport=row.src_port or 0, dport=row.dst_port or 0)
        if row.protocol == 'TCP':
            flags = sum(bit for bit, char in zip((2, 16, 1, 4, 8, 32, 64, 128), 'SAFRPUEC') if char in (row.flags or ''))
            segment = dpkt.tcp.TCP(**ports, flags=flags, win=0)
            number = 6
        else:
            segment = dpkt.udp.UDP(**ports, ulen=8)
            number = 17
        if source.version == 4:
            ip = dpkt.ip.IP(src=ip_src, dst=ip_dst, p=number, ttl=64, data=segment)
            eth_type = dpkt.ethernet.ETH_TYPE_IP
        else:
            ip = dpkt.ip6.IP6(src=ip_src, dst=ip_dst, nxt=number, hlim=64, plen=len(segment), data=segment)
            eth_type = dpkt.ethernet.ETH_TYPE_IP6
        payload = bytes(dpkt.ethernet.Ethernet(src=eth_src, dst=eth_dst, type=eth_type, data=ip))
        if start is None:
            start = row.ts
        stamp = max(0, round((row.ts - start) * 1_000_000))
        yield ng_block(6, pack('<IIIII', 0, stamp >> 32, stamp & 0xFFFFFFFF, len(payload), len(payload)) + payload)
