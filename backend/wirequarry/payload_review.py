"""Masked finding summaries and conservative, length-preserving share copies."""
import hashlib
import re
import struct
from collections import defaultdict
from secrets import token_bytes

import dpkt

from . import capture, sensitive_data_detector as detector

HTTP_START = re.compile(rb"(?:[A-Z]+ [^\r\n]+ HTTP/\d(?:\.\d)?|HTTP/\d(?:\.\d)? \d{3}[^\r\n]*)\r\n")
HEADER = re.compile(rb"[!#$%&'*+.^_`|~\w-]+:")
FORM_FIELD = re.compile(rb"(?:^|&)[\w.\[\]-]+=")
FORM_CONTENT_TYPE = re.compile(rb"^content-type:[ \t]*application/x-www-form-urlencoded[ \t]*(?:;|\r|$)", re.I | re.M)


def context_for(packet, offset):
    data = packet.payload
    if packet.app_protocol != "HTTP" or not HTTP_START.match(data):
        return "packet_text"
    headers_end = data.find(b"\r\n\r\n")
    if headers_end == -1:
        return "packet_text"
    if offset < headers_end:
        newline = data.rfind(b"\r\n", 0, offset)
        if newline >= 0:
            return "http_header" if HEADER.match(data[newline + 2:offset]) else "packet_text"
        if not data.startswith(b"HTTP/"):
            target_start = data.find(b" ") + 1
            target_end = data.find(b" ", target_start)
            query_start = data.find(b"?", target_start, target_end)
            if 0 <= query_start < offset < target_end:
                return "http_query"
        return "http_start_line"
    if FORM_CONTENT_TYPE.search(data[:headers_end]):
        field = data.rfind(b"&", headers_end + 4, offset)
        start = max(headers_end + 4, field)
        if FORM_FIELD.match(data[start:offset + 1]):
            return "http_form"
    return "http_body"


def group_findings(rows, raw):
    key = token_bytes(32)
    groups = {}
    retransmissions = defaultdict(set)
    for row in rows:
        result = row["result"]
        finding = result["finding"]
        packet = None
        start, size = finding["match_offset"], finding["match_length"]
        if row["raw_ref"] is not None and row["captured_length"] and row["linktype"] is not None:
            raw.seek(row["raw_ref"])
            try:
                packet = capture.decode(capture.Frame(row["ts"], row["length"], row["linktype"], raw.read(row["captured_length"])))
                packet.app_protocol = row["app_protocol"]
            except (ValueError, dpkt.UnpackError, IndexError, struct.error):
                pass
        if packet and packet.payload and 0 <= start < start + size <= len(packet.payload):
            value = packet.payload[start:start + size]
            digest = hashlib.blake2b(value, key=key, digest_size=20).digest()
        else:
            digest = result["detection_id"]
        mark = finding["rule_id"], digest
        group = groups.setdefault(mark, {"id": result["detection_id"], "type": finding["type"],
                                        "value": finding["matched_value_masked"], "first_packet": row["id"],
                                        "last_packet": row["id"], "contexts": set(), "packets": set(),
                                        "retransmissions": 0, "confidence": finding.get("confidence")})
        group["last_packet"] = row["id"]
        group["contexts"].add(context_for(packet, start) if packet else "packet_text")
        if packet and packet.seq is not None and isinstance(digest, bytes):
            sequence = row["stream_id"], packet.endpoint(True), (packet.seq + start) % 2**32, size
            if row["id"] not in group["packets"] and sequence in retransmissions[mark]:
                group["retransmissions"] += 1
            retransmissions[mark].add(sequence)
        group["packets"].add(row["id"])
    return sorted((
        {**group, "contexts": sorted(group["contexts"]), "packets": len(group["packets"])}
        for group in groups.values()
    ), key=lambda group: (-group["packets"], group["first_packet"]))


def mask_packet(row, data, profile):
    """Return a verified Ethernet/IP TCP/UDP frame or omit an unsupported frame."""
    if row["linktype"] != 1 or len(data) != row["length"] or len(data) < 34:
        return None
    try:
        packet = capture.decode(capture.Frame(row["ts"], row["length"], row["linktype"], data), locate_payload=True)
    except (ValueError, dpkt.UnpackError, IndexError, struct.error):
        return None
    if packet.protocol not in ("TCP", "UDP") or packet.details.get("ip_fragmented"):
        return None
    if packet.payload and packet.payload_offset is None:
        return None
    ip_start = 14
    ethertype = int.from_bytes(data[12:14], "big")
    while ethertype in (0x8100, 0x88A8):
        if len(data) < ip_start + 4:
            return None
        ethertype = int.from_bytes(data[ip_start + 2:ip_start + 4], "big")
        ip_start += 4
    frame = bytearray(data)
    if ethertype == 0x800 and len(data) >= ip_start + 20:
        transport = ip_start + (data[ip_start] & 15) * 4
        end = ip_start + int.from_bytes(data[ip_start + 2:ip_start + 4], "big")
        ip_protocol = data[ip_start + 9]
        pseudo = data[ip_start + 12:ip_start + 20] + struct.pack("!BBH", 0, ip_protocol, end - transport) if end >= transport else b""
    elif ethertype == 0x86DD and len(data) >= ip_start + 40:
        transport = ip_start + 40
        length = int.from_bytes(data[ip_start + 4:ip_start + 6], "big")
        end = transport + length
        ip_protocol = data[ip_start + 6]
        pseudo = data[ip_start + 8:ip_start + 40] + struct.pack("!I3xB", length, ip_protocol)
    else:
        return None
    checksum = transport + (16 if packet.protocol == "TCP" else 6)
    if ip_protocol != (6 if packet.protocol == "TCP" else 17) or not pseudo or not checksum + 2 <= end <= len(data):
        return None
    if packet.payload:
        offset = packet.payload_offset
        if offset < checksum + 2 or offset + len(packet.payload) != end:
            return None
        try:
            spans = detector.masking_ranges(packet.payload, row["app_protocol"], packet.src_port, packet.dst_port, profile)
            for first, last in spans:
                if not 0 <= first < last <= len(packet.payload):
                    return None
                frame[offset + first:offset + last] = bytes(last - first)
        except detector.RuleMatchingError:
            return None
    frame[checksum:checksum + 2] = b"\x00\x00"
    checksum_value = dpkt.in_cksum(pseudo + bytes(frame[transport:end]))
    frame[checksum:checksum + 2] = struct.pack("!H", checksum_value or 0xffff)
    return bytes(frame)
