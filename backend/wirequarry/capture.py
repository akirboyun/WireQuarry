import ipaddress
import struct
from dataclasses import dataclass

import dpkt

from .analyzer import Packet
from .protocol_tracker import classify
from .dns_fields import encoded_types, question_types
from .sensitive_data_detector import masking_matches

MAX_BLOCK = 32 * 1024 * 1024
NG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


@dataclass(slots=True)
class Frame:
    ts: float
    length: int
    linktype: int
    raw: bytes
    offset: int = 0


@dataclass(slots=True)
class BadFrame:
    offset: int
    message: str


def packet_bytes(directory, sid, offset, length):
    with (directory / f"{sid}.frames").open("rb") as raw:
        raw.seek(offset)
        return raw.read(length)


def exact(file, size):
    data = file.read(size)
    if len(data) != size:
        raise EOFError("Yakalama dosyası beklenenden önce sona erdi.")
    return data


def capture_frames(file):
    magic = file.read(4)
    if magic == NG_MAGIC:
        file.seek(0)
        yield from pcapng_frames(file)
        return
    if magic not in PCAP_MAGIC:
        raise ValueError("Geçersiz PCAP veya PCAPNG başlığı.")
    endian, resolution = PCAP_MAGIC[magic]
    try:
        major, _, _, _, _, linktype = struct.unpack(endian + "HHIIII", exact(file, 20))
    except EOFError as exc:
        raise ValueError("Eksik PCAP başlığı.") from exc
    if major != 2:
        raise ValueError("Desteklenmeyen PCAP sürümü.")
    while header := file.read(16):
        offset = file.tell() - len(header)
        try:
            if len(header) != 16:
                raise EOFError("Eksik paket başlığı.")
            sec, fraction, size, length = struct.unpack(endian + "IIII", header)
            if size > MAX_BLOCK:
                file.seek(size, 1)
                yield BadFrame(offset, "Paket uzunluğu sınırı aşıldı.")
                continue
            raw = exact(file, size)
        except EOFError as exc:
            yield BadFrame(offset, str(exc))
            break
        if size > length or fraction >= resolution:
            yield BadFrame(offset, "Geçersiz paket uzunluğu veya zaman damgası.")
            continue
        yield Frame(sec + fraction / resolution, length, linktype & 0xFFFF, raw, offset)


def pcapng_frames(file):
    interfaces = []
    endian = "<"
    initialized = False
    latest_timestamp = 0.0
    while header := file.read(8):
        offset = file.tell() - len(header)
        try:
            if len(header) != 8:
                raise EOFError("Eksik PCAPNG blok başlığı.")
            section = header[:4] == NG_MAGIC
            prefix = exact(file, 4) if section else b""
            if section:
                endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(prefix)
                if endian is None:
                    raise ValueError("Geçersiz PCAPNG bayt sırası.")
            kind, size = struct.unpack(endian + "II", header)
            remaining = size - 8 - len(prefix)
            if size % 4 or remaining < 4:
                raise ValueError("Geçersiz PCAPNG blok uzunluğu.")
            if size > MAX_BLOCK:
                if not initialized or section:
                    raise ValueError("PCAPNG bölüm başlığı çok büyük.")
                file.seek(remaining, 1)
                yield BadFrame(offset, "PCAPNG blok uzunluğu sınırı aşıldı.")
                continue
            data = prefix + exact(file, remaining)
        except (EOFError, ValueError) as exc:
            if not initialized:
                raise ValueError(str(exc)) from exc
            yield BadFrame(offset, str(exc))
            break
        if struct.unpack_from(endian + "I", data, len(data) - 4)[0] != size:
            if not initialized:
                raise ValueError("Geçersiz PCAPNG bölüm başlığı.")
            yield BadFrame(offset, "PCAPNG blok uzunlukları uyuşmuyor.")
            continue
        body = data[:-4]
        try:
            if section:
                if len(body) < 16 or struct.unpack_from(endian + "H", body, 4)[0] != 1:
                    raise ValueError("Desteklenmeyen PCAPNG sürümü.")
                interfaces.clear()
                latest_timestamp = 0.0
                initialized = True
            elif kind == 1:
                linktype, _, snaplen = struct.unpack_from(endian + "HHI", body)
                resolution, shift, at = 1e-6, 0, 8
                while at + 4 <= len(body):
                    code, length = struct.unpack_from(endian + "HH", body, at)
                    value = body[at + 4 : at + 4 + length]
                    if code == 0:
                        break
                    if code == 9 and len(value) == 1:
                        n = value[0]
                        resolution = 2.0 ** -(n & 127) if n & 128 else 10.0 ** -n
                    if code == 14 and len(value) == 8:
                        shift = struct.unpack(endian + "q", value)[0]
                    at += 4 + ((length + 3) & ~3)
                interfaces.append((linktype, snaplen, resolution, shift))
            elif kind in (2, 6):
                fmt = "HHIIII" if kind == 2 else "IIIII"
                fields = struct.unpack_from(endian + fmt, body)
                interface, high, low, captured, length = (fields[0], *fields[-4:])
                linktype, _, resolution, shift = interfaces[interface]
                if captured > length or captured > len(body) - 20:
                    raise ValueError("Geçersiz PCAPNG paket uzunluğu.")
                latest_timestamp = ((high << 32) + low) * resolution + shift
                yield Frame(latest_timestamp, length, linktype, body[20:20 + captured], offset)
            elif kind == 3:
                length, = struct.unpack_from(endian + "I", body)
                linktype, snaplen, _, _ = interfaces[0]
                captured = min(length, snaplen) if snaplen else length
                if captured > len(body) - 4:
                    raise ValueError("Eksik PCAPNG paketi.")
                yield Frame(latest_timestamp, length, linktype, body[4:4 + captured], offset)
        except (ValueError, struct.error, IndexError) as exc:
            if not initialized:
                raise ValueError(str(exc)) from exc
            yield BadFrame(offset, str(exc))


def mac(value):
    return value.hex(":") if len(value) == 6 else None


def decode(frame, *, locate_payload=False):
    packet = Packet(frame.ts, frame.length, frame.linktype)
    data = frame.raw
    network_offset = 0
    if frame.length > len(data):
        packet.details["capture_truncated"] = True
    if frame.linktype == 1:
        eth = dpkt.ethernet.Ethernet(data)
        if locate_payload:
            network_offset = eth.__hdr_len__ + sum(
                header.__hdr_len__ for name in ("vlan_tags", "mpls_labels") for header in getattr(eth, name, ())
            )
        packet.src_mac, packet.dst_mac = mac(eth.src), mac(eth.dst)
        if eth.dst == b"\xff" * 6:
            packet.details["ethernet_broadcast"] = True
        if len(getattr(eth, "vlan_tags", ())) > 1:
            packet.details["double_vlan"] = True
        data = eth.data
        if eth.type == 0x88CC and isinstance(data, bytes) and len(data) >= 6 and data[0] >> 1 == 1:
            packet.details["discovery"] = "LLDP"
        elif eth.dst == b"\x01\x00\x0c\xcc\xcc\xcc" and frame.raw[14:22] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
            packet.details["discovery"] = "CDP"
        if isinstance(data, dpkt.llc.LLC) and isinstance(data.data, dpkt.stp.STP):
            bpdu = data.data
            if eth.dst == b"\x01\x80\xc2\x00\x00\x00" and bpdu.proto_id == 0 and (bpdu.v, bpdu.type) in {(0, 0), (2, 2), (3, 2)}:
                packet.details.update(stp_root=bpdu.root_id.hex(), stp_bridge=bpdu.bridge_id.hex(), stp_port=bpdu.port_id)
        if isinstance(data, bytes) and eth.type in (0x0800, 0x86DD, 0x0806):
            raise ValueError("Eksik ağ katmanı başlığı.")
    elif frame.linktype in (0, 12, 101, 108, 228, 229):
        network_offset = 4 if frame.linktype in (0, 108) else 0
        payload = data[network_offset:]
        if not payload or payload[0] >> 4 not in (4, 6):
            raise ValueError("Geçersiz ham IP paketi.")
        data = dpkt.ip.IP(payload) if payload[0] >> 4 == 4 else dpkt.ip6.IP6(payload)
    elif frame.linktype in (113, 276):
        header_size = 16 if frame.linktype == 113 else 20
        network_offset = header_size
        if len(data) < header_size:
            raise ValueError("Eksik Linux cooked başlığı.")
        ethertype = int.from_bytes(data[14:16] if header_size == 16 else data[:2], "big")
        if header_size == 16 and data[4:6] == b"\0\x06":
            packet.src_mac = mac(data[6:12])
        if header_size == 20 and data[11] == 6:
            packet.src_mac = mac(data[12:18])
        decoder = {0x800: dpkt.ip.IP, 0x86DD: dpkt.ip6.IP6, 0x806: dpkt.arp.ARP}.get(ethertype)
        data = decoder(data[header_size:]) if decoder else b""
    else:
        packet.details["linktype"] = frame.linktype
    if isinstance(data, dpkt.arp.ARP):
        if frame.linktype != 1:
            packet.src_mac, packet.dst_mac = mac(data.sha), mac(data.tha)
        packet.details.update(arp_sender=mac(data.sha), arp_target=mac(data.tha))
        packet.src_ip, packet.dst_ip = str(ipaddress.ip_address(data.spa)), str(ipaddress.ip_address(data.tpa))
        packet.details["arp_op"] = data.op
        packet.protocol = "ARP"
    elif isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)):
        packet.src_ip, packet.dst_ip = str(ipaddress.ip_address(data.src)), str(ipaddress.ip_address(data.dst))
        transport = data.data
        packet.protocol = "IP"
        if isinstance(data, dpkt.ip.IP):
            fragmented = bool(data.mf or data.offset)
            transport_number = data.p
            hop_limit = data.ttl
        else:
            fragment = next((header for header in getattr(data, "all_extension_headers", ())
                             if isinstance(header, dpkt.ip6.IP6FragmentHeader)), None)
            fragmented = fragment is not None and bool(fragment.frag_off or fragment.m_flag)
            extensions = getattr(data, "all_extension_headers", ())
            transport_number = fragment.nxt if fragment is not None else extensions[-1].nxt if extensions else data.nxt
            hop_limit = data.hlim
        if 0 < hop_limit <= 16:
            packet.details["low_hop_limit"] = hop_limit
        if transport_number in (253, 254, 255):
            packet.details["experimental_ip_transport"] = True
        if fragmented:
            packet.details["ip_fragmented"] = True
        if isinstance(transport, dpkt.tcp.TCP):
            packet.protocol = "TCP"
            packet.seq = transport.seq
            packet.ack = transport.ack
            packet.flags = "".join(name for bit, name in ((2, "S"), (16, "A"), (1, "F"), (4, "R"), (8, "P"), (32, "U"), (64, "E"), (128, "C")) if transport.flags & bit)
        elif isinstance(transport, dpkt.udp.UDP):
            packet.protocol = "UDP"
        elif isinstance(transport, dpkt.icmp.ICMP):
            packet.protocol = "ICMP"
        elif isinstance(transport, dpkt.icmp6.ICMP6):
            packet.protocol = "ICMPv6"
        if packet.protocol in ("ICMP", "ICMPv6"):
            packet.details.update(icmp_type=transport.type, icmp_payload_size=max(0, len(transport) - 8),
                                  ip_length=data.len if isinstance(data, dpkt.ip.IP) else data.plen + 40)
        elif fragmented and transport_number in (1, 58):
            packet.protocol = "ICMP" if isinstance(data, dpkt.ip.IP) else "ICMPv6"
        if packet.protocol in ("TCP", "UDP"):
            packet.src_port, packet.dst_port = transport.sport, transport.dport
            packet.payload = bytes(transport.data)
            if locate_payload and packet.payload:
                ip_size = data.hl * 4 if isinstance(data, dpkt.ip.IP) else data.__hdr_len__ + sum(
                    header.length for header in data.all_extension_headers
                )
                transport_size = transport.off * 4 if packet.protocol == "TCP" else transport.__hdr_len__
                candidate = network_offset + ip_size + transport_size
                if frame.raw.startswith(packet.payload, candidate):
                    packet.payload_offset = candidate
                else:
                    first = frame.raw.find(packet.payload)
                    if first >= 0 and first == frame.raw.rfind(packet.payload):
                        packet.payload_offset = first
    packet.app_protocol = classify(packet.protocol, packet.src_port, packet.dst_port, packet.payload)
    if packet.app_protocol == "WireGuard" and packet.payload:
        packet.details["message_type"] = {1: "Handshake initiation", 2: "Handshake response", 3: "Cookie reply", 4: "Transport data"}.get(packet.payload[0])
    if packet.app_protocol == "QUIC" and packet.payload:
        packet.details["header"] = "Long" if packet.payload[0] & 128 else "Short"
    if packet.app_protocol in ("DNS", "mDNS") and not packet.details.get("ip_fragmented"):
        packet.details["dns_types"] = encoded_types(question_types(packet.payload, packet.protocol == "TCP"))
    return packet


def masked_hex_slice(frame, offset, size, *, protocol, focus_payload_offset=None, focus_payload_length=None, stored_spans=(),
                     profile=None, reveal_span=None, reveal_all=False):
    """Mask known sensitive intervals and locate the requested finding in the frame."""
    try:
        packet = decode(frame, locate_payload=True)
    except (dpkt.UnpackError, ValueError, IndexError, struct.error) as exc:
        raise ValueError("Cannot locate packet payload") from exc
    origin = packet.payload_offset
    reveal_ranges = set()
    value = None
    if reveal_span is not None:
        start, end = reveal_span
        if origin is None or not 0 <= start < end <= len(packet.payload):
            raise ValueError("Finding range outside packet payload")
        focus_payload_offset = start
        focus_payload_length = end - start
        value = packet.payload[start:end]
        reveal_ranges.add(reveal_span)
    if origin is None and (packet.payload or stored_spans or focus_payload_offset is not None):
        raise ValueError("Cannot locate packet payload")
    if reveal_all and any(not 0 <= start < end <= len(packet.payload) for start, end in stored_spans):
        raise ValueError("Finding range outside packet payload")
    focus = None
    if focus_payload_length is not None and (focus_payload_offset is None or focus_payload_length < 1
                                             or focus_payload_offset + focus_payload_length > len(packet.payload)):
        raise ValueError("Finding range outside packet payload")
    if focus_payload_offset is not None:
        if not 0 <= focus_payload_offset < len(packet.payload):
            raise ValueError("Finding offset outside packet payload")
        focus = origin + focus_payload_offset
    offset = offset if offset is not None else (focus // size) * size if focus is not None else 0
    chunk = frame.raw[offset:offset + size]
    tokens = chunk.hex(" ").split()
    if origin is not None:
        def remember_match(start, end):
            if value is not None and end - start == len(value) and 0 <= start < end <= len(packet.payload):
                if packet.payload[start:end] == value:
                    reveal_ranges.add((start, end))

        def mask(start, end):
            first = max(0, origin + start - offset)
            last = min(len(chunk), origin + min(end, len(packet.payload)) - offset)
            if first < last:
                if reveal_all:
                    reveal_ranges.add((start, min(end, len(packet.payload))))
                else:
                    tokens[first:last] = ["**"] * (last - first)

        for start, end in stored_spans:
            mask(start, end)
            remember_match(start, end)
        if focus_payload_length is not None:
            mask(focus_payload_offset, focus_payload_offset + focus_payload_length)
        for (start, end), match in masking_matches(packet.payload, protocol, packet.src_port, packet.dst_port, profile):
            mask(start, end)
            if match is not None:
                remember_match(*match)
    result = {"offset": offset, "size": len(chunk), "focus_offset": focus}
    if reveal_span is not None or reveal_all:
        visible_ranges = []
        for start, end in sorted(reveal_ranges):
            start, end = origin + start, origin + end
            first = max(0, start - offset)
            last = min(len(chunk), end - offset)
            if first < last:
                if not reveal_all:
                    tokens[first:last] = chunk[first:last].hex(" ").split()
                visible_ranges.append([start, end])
        if reveal_span is not None:
            result["revealed_range"] = [origin + bound for bound in reveal_span]
        result["revealed_ranges"] = visible_ranges
    return {**result, "hex": " ".join(tokens)}
