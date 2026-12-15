"""Bounded passive observations used by the catalog rule matcher."""
import re
from collections import Counter
from dataclasses import dataclass, field
from ipaddress import ip_address
from math import log2
from struct import error, unpack_from
from urllib.parse import parse_qsl, unquote, urlsplit

import dpkt

from .analyzer import Recent
from .manual_conditions import address_class
from .pcap_rules import CATALOG_MATCHES
from .scada import ScadaCommands
from .slow_http import SlowHttp
from .smb_inspector import Stream as SmbStream
from .tls_observations import TcpBuffer, TlsObservations
from .transfer_observations import TransferObservations
from .windows_observations import NtlmRelay, SmbWindowsCalls, WmiCalls

BAD_PACKET = (dpkt.UnpackError, IndexError, ValueError, error)
DNS_EVENTS = {"dns_query", "dnssec_bogus", "dns_high_entropy", "dns_rebinding_signal", "dns_address_rotation", "dns_amplification"}
LOCAL_NAME_EVENTS = {"local_name_answer", "nbns_query"}
HTTP_EVENTS = {"http_login_failure", "visible_login_failure", "winrm_request", "http_sql_syntax",
               "http_script_markup", "http_parent_path", "http_shell_syntax"}
SMB_EVENTS = {"smb_write", "smb_admin_share"}
LOGIN_PATHS = {"login", "log-in", "signin", "sign-in", "authenticate"}
FORM_TYPES = {"application/x-www-form-urlencoded", "multipart/form-data"}
SHELL_SIGNAL = re.compile(r"(?:[;&|]|\r?\n)\s*(?:sh|bash|cmd|powershell|exec)\b", re.I)
SQL_SIGNAL = re.compile(r"\bunion\s+(?:all\s+)?select\b|['\"]\s+(?:or|and)\s+\d+\s*=\s*\d+", re.I)
ADMIN_SHARE = re.compile(r"^\\\\[^\\]+\\(?:ADMIN|[a-z])\$$", re.I)
BASE64_WORD = re.compile(rb"[A-Za-z0-9+/]+")
BASE64_LIMIT = 100004
# IANA unassigned ranges only. Private-use, experimental and deprecated codes retain their registrations.
ICMP_UNASSIGNED = {
    "ICMP": (range(1, 3), range(7, 8), range(44, 253)),
    "ICMPv6": (range(5, 100), range(102, 127), range(162, 200), range(202, 255)),
}
DHCP_UNASSIGNED = {84, 96, 110, 111, 115, 126, 127, 149, 160, *range(102, 108), *range(163, 175),
                   *range(178, 208), *range(214, 220), 222, 223}


def needed_events(rules):
    return {definition["event_key"] for key in rules & CATALOG_MATCHES.keys()
            for definition in CATALOG_MATCHES[key] if definition.get("event_key")}


def shannon(text):
    count = len(text)
    return -sum(n / count * log2(n / count) for n in Counter(text).values()) if count else 0


def dns_error_bogus(message):
    for rr in message.ar:
        if rr.type != 41:
            continue
        at = 0
        while at + 4 <= len(rr.rdata):
            kind, size = unpack_from("!HH", rr.rdata, at)
            at += 4
            if at + size > len(rr.rdata):
                break
            if kind == 15 and size >= 2 and rr.rdata[at:at + 2] == b"\0\x06":
                return True
            at += size
    return False


def dns_answer_set(message, question):
    aliases = {record.name.casefold(): record.cname.casefold() for record in message.an if record.type == 5}
    chain, name = set(), question.name.casefold()
    while name in aliases and name not in chain:
        chain.add(name)
        name = aliases[name]
    if name in chain:
        return frozenset()
    width = {1: 4, 28: 16}.get(question.type)
    return frozenset(
        record.rdata for record in message.an if record.type == question.type and record.cls == 1
        and record.name.casefold() == name and len(record.rdata) == width
    )


def dns_client_key(pkt, response, message, question):
    client, server = pkt.endpoint(not response), pkt.endpoint(response)
    return client, server, message.id, question.name.casefold(), question.type, question.cls


def tlv(data, offset=0):
    if offset + 2 > len(data):
        raise ValueError("Missing BER header")
    tag, size = data[offset], data[offset + 1]
    at = offset + 2
    if size & 128:
        width = size & 127
        if not 1 <= width <= 3 or at + width > len(data):
            raise ValueError("Invalid BER length")
        size, at = int.from_bytes(data[at:at + width], "big"), at + width
    if at + size > len(data):
        raise ValueError("Truncated BER value")
    return tag, data[at:at + size], at + size


def ber_fields(data):
    at = 0
    while at < len(data):
        tag, value, at = tlv(data, at)
        yield tag, value


def kerberos_rc4(data):
    try:
        kind, enclosed, end = tlv(data)
        seq, request, inner_end = tlv(enclosed)
        if kind != 0x6C or end != len(data) or seq != 0x30 or inner_end != len(enclosed):
            return False
        fields = dict(ber_fields(request))
        if fields.get(0xA1) != b"\x02\x01\x05" or fields.get(0xA2) != b"\x02\x01\x0c" or 0xA4 not in fields:
            return False
        seq, body, end = tlv(fields[0xA4])
        if seq != 0x30 or end != len(fields[0xA4]):
            return False
        return dict(ber_fields(body)).get(0xA8) == b"\x30\x03\x02\x01\x17"
    except ValueError:
        return False


def snmp_oids(data):
    try:
        sequence, body, end = tlv(data)
        version, value, at = tlv(body)
        community, _, at = tlv(body, at)
        pdu, fields, pdu_end = tlv(body, at)
        if (sequence != 0x30 or end != len(data) or pdu_end != len(body) or version != 2
                or value not in {b"\0", b"\1"} or community != 4 or pdu not in {0xA1, 0xA5}
                or (value == b"\0" and pdu == 0xA5)):
            return []
        at = 0
        for _ in range(3):
            kind, _, at = tlv(fields, at)
            if kind != 2:
                return []
        kind, variables, end = tlv(fields, at)
        if kind != 0x30 or end != len(fields):
            return []
        result, at = [], 0
        while at < len(variables) and len(result) < 256:
            kind, pair, at = tlv(variables, at)
            oid_tag, oid, end = tlv(pair)
            value_tag, value, value_end = tlv(pair, end)
            if kind != 0x30 or oid_tag != 6 or not 0 < len(oid) <= 128 or oid[-1] & 128:
                return []
            if value_tag != 5 or value or value_end != len(pair):
                return []
            result.append(oid)
        return result
    except ValueError:
        return []


def smb_commands(frame):
    while len(frame) >= 64 and frame[:6] == b"\xfeSMB\x40\x00":
        command, _, flags, next_command = unpack_from("<HHII", frame, 12)
        if next_command and not (64 <= next_command <= len(frame) - 64 and next_command % 8 == 0):
            return
        data = frame[:next_command] if next_command else frame
        if not flags & 1 and len(data) >= 72 and command == 3 and data[64:66] == b"\x09\x00":
            tflags, offset, size = unpack_from("<HHH", data, 66)
            if not tflags & 4 and size % 2 == 0 and size and 72 <= offset <= len(data) - size:
                try:
                    share = data[offset:offset + size].decode("utf-16-le")
                except UnicodeDecodeError:
                    share = ""
                if ADMIN_SHARE.fullmatch(share):
                    yield "smb_admin_share"
        elif not flags & 1 and len(data) >= 112 and command == 9 and data[64:66] == b"\x31\x00":
            offset, size = unpack_from("<HI", data, 66)
            if size and 112 <= offset <= len(data) - size:
                yield "smb_write"
        if not next_command:
            return
        frame = frame[next_command:]


def valid_modbus_write(body):
    if not body:
        return False
    function = body[0]
    if function == 5:
        return len(body) == 5 and body[3:] in (b"\xff\0", b"\0\0")
    if function == 6:
        return len(body) == 5
    if function == 22:
        return len(body) == 7
    if function in (15, 16) and len(body) >= 6:
        count = int.from_bytes(body[3:5], "big")
        expected = (count + 7) // 8 if function == 15 else 2 * count
        return 0 < count <= (1968 if function == 15 else 123) and expected == body[5] == len(body) - 6
    if function == 21 and len(body) >= 11 and body[1] == len(body) - 2:
        at = 2
        while at + 7 <= len(body):
            kind, _, _, count = unpack_from("!BHHH", body, at)
            if kind != 6 or not 0 < count <= 122:
                return False
            at += 7 + count * 2
        return at == len(body)
    if function == 23 and len(body) >= 12:
        reads, writes = int.from_bytes(body[3:5], "big"), int.from_bytes(body[7:9], "big")
        return 0 < reads <= 125 and 0 < writes <= 121 and writes * 2 == body[9] == len(body) - 10
    return False


def is_login(method, path, content_type):
    return (method == "POST" and path.rstrip("/").rsplit("/", 1)[-1].casefold() in LOGIN_PATHS
            and content_type.split(";", 1)[0].strip().casefold() in FORM_TYPES)


def http_target(url):
    try:
        result = urlsplit(url)
        return result.path, result.query
    except ValueError:
        return "", ""


@dataclass
class FtpLogin:
    directions: dict = field(default_factory=dict)
    pending: bool = False
    encrypted: bool = False


@dataclass
class TcpState:
    client: tuple
    client_ack: int
    server_ack: int | None = None
    established: bool = False
    ended: bool = False


@dataclass
class EncodedRun:
    next_seq: int | None = None
    length: int = 0
    alphabet: set = field(default_factory=set)
    reported: bool = False

    def reset(self):
        self.length = 0
        self.alphabet.clear()
        self.reported = False


@dataclass
class SsdpSearch:
    size: int
    deadline: float
    server: str | None
    received: int = 0
    seen: set = field(default_factory=set)


def http_request_events(event):
    path, query = http_target(event["url"])
    # Use printable defensive indicators in the request target, never store the target in the event.
    path, query = unquote(unquote(path)), unquote(unquote(query))
    if any(part == ".." for part in path.replace("\\", "/").split("/")):
        yield "http_parent_path"
    value = path + "?" + query
    if SQL_SIGNAL.search(value):
        yield "http_sql_syntax"
    if re.search(r"<\s*script(?:\s|/?>)", value, re.I):
        yield "http_script_markup"
    try:
        fields = parse_qsl(http_target(event["url"])[1], max_num_fields=256)
        if any(SHELL_SIGNAL.search(unquote(field)) for _, field in fields):
            yield "http_shell_syntax"
    except ValueError:
        pass
    if (event["method"] == "POST" and path.rstrip("/").casefold() == "/wsman"
            and event.get("content_type", "").split(";", 1)[0].strip().casefold() == "application/soap+xml"):
        yield "winrm_request"


class PcapObservations:
    def __init__(self, keys):
        self.events = needed_events(keys)
        self.dns_enabled = bool(self.events & DNS_EVENTS)
        self.http_enabled = bool(self.events & HTTP_EVENTS)
        self.local_names_enabled = bool(self.events & LOCAL_NAME_EVENTS)
        self.smb_enabled = bool(self.events & SMB_EVENTS)
        self.ftp_enabled = bool(self.events & {"ftp_login_failure", "visible_login_failure"})
        self.tls = TlsObservations({key for key in self.events if key.startswith("tls_")})
        self.transfers = TransferObservations(self.events)
        self.slow = SlowHttp() if "http_slow_headers" in self.events else None
        self.ntlm = NtlmRelay() if "ntlm_relay_chain" in self.events else None
        self.wmi = WmiCalls() if "wmi_process_create" in self.events else None
        psexec = "psexec_service_install" in self.events
        self.windows_smb = SmbWindowsCalls(self.ntlm, psexec) if self.ntlm or psexec else None
        self.scada = ScadaCommands() if "iec104_write" in self.events else None
        self.states = Recent(8192)
        self.dns_requests = Recent(8192)
        self.modbus = Recent(512)
        self.smb = Recent(128)
        self.ftp = Recent(512)
        self.tcp = Recent(65536)
        self.kerberos = Recent(256)
        self.encoded = Recent(1024)
        self.ssdp = Recent(2048)
        self.tcp_enabled = bool(self.events & {"tcp_open", "tcp_syn_ack", "tcp_established", "tcp_closed_observed"})

    def observe(self, pkt, http_events):
        events = self.events
        tags = pkt.protocol_events
        if not events:
            return
        if "stp_bpdu" in events and (root := pkt.details.get("stp_root")):
            tags.add("stp_bpdu")
            key = "stp", pkt.details["stp_bridge"], pkt.details["stp_port"]
            ts, previous = self.states.get_or_create(key, lambda: (pkt.ts, root))
            if pkt.ts >= ts:
                if pkt.ts - ts <= 60 and previous != root:
                    tags.add("stp_root_changed")
                self.states[key] = pkt.ts, root
        if "ip_unassigned_transport" in events and pkt.details.get("experimental_ip_transport"):
            tags.add("ip_unassigned_transport")
        if self.tcp_enabled and pkt.protocol == "TCP" and pkt.seq is not None and not pkt.details.get("ip_fragmented"):
            self.tcp_state(pkt)
        if pkt.details.get("capture_truncated") or pkt.details.get("ip_fragmented"):
            return
        if pkt.details.get("icmp_type") == {"ICMP": 8, "ICMPv6": 128}.get(pkt.protocol, -1):
            if "icmp_echo" in events:
                tags.add("icmp_echo")
            if "broadcast_echo" in events and pkt.protocol == "ICMP" and pkt.details.get("ethernet_broadcast"):
                tags.add("broadcast_echo")
        if "icmp_unassigned" in events and (kind := pkt.details.get("icmp_type")) is not None:
            if any(kind in span for span in ICMP_UNASSIGNED.get(pkt.protocol, ())):
                tags.add("icmp_unassigned")
        if "traceroute_ladder" in events and (hop := pkt.details.get("low_hop_limit")):
            self.traceroute(pkt, hop)
        if self.http_enabled:
            self.http(pkt, http_events)
        if not pkt.payload:
            return
        if "payload_high_entropy" in events and len(pkt.payload) >= 512 and shannon(pkt.payload) > 7.5:
            tags.add("payload_high_entropy")
        if pkt.protocol == "UDP":
            self.udp(pkt)
        elif pkt.protocol == "TCP" and pkt.seq is not None:
            if self.ftp_enabled and pkt.app_protocol == "FTP" and 21 in (pkt.src_port, pkt.dst_port):
                self.ftp_login(pkt)
            if self.smb_enabled and pkt.dst_port == 445:
                stream = self.smb.get_or_create(pkt.stream_key, SmbStream)
                for frame in stream.feed(pkt.seq, pkt.payload):
                    tags.update(smb_commands(frame))
            if "modbus_write" in events and pkt.dst_port == 502:
                self.modbus_tcp(pkt)
            if self.scada:
                self.scada.inspect(pkt)
            if self.wmi:
                self.wmi.inspect(pkt)
            if self.windows_smb:
                self.windows_smb.inspect(pkt)
            if "kerberos_rc4_request" in events and pkt.dst_port == 88:
                self.kerberos_tcp(pkt)
            if "base64_large" in events:
                self.base64_run(pkt)
            self.transfers.inspect(pkt)
            self.tls.inspect(pkt)

    def udp(self, pkt):
        events = self.events
        if self.local_names_enabled and (137 in (pkt.src_port, pkt.dst_port) or 5355 in (pkt.src_port, pkt.dst_port)):
            # The NBNS and LLMNR headers use the DNS layout. NBNS names are encoded as DNS labels.
            try:
                message = dpkt.dns.DNS(pkt.payload)
                if message.qr and message.an and pkt.src_port in (137, 5355):
                    pkt.protocol_events.add("local_name_answer")
                elif not message.qr and message.opcode == 0 and message.qd and pkt.dst_port == 137:
                    if any(record.type in (32, 33) and record.cls == 1 for record in message.qd):
                        pkt.protocol_events.add("nbns_query")
            except BAD_PACKET:
                pass
        if "snmp_walk" in events and pkt.dst_port == 161:
            if oids := snmp_oids(pkt.payload):
                key = "snmp", pkt.src_ip, pkt.dst_ip, int(pkt.ts // 60)
                seen = self.states.get_or_create(key, set)
                if len(seen) <= 100:
                    seen.update(oids)
                    if len(seen) > 100:
                        pkt.protocol_events.add("snmp_walk")
        if events & {"dhcp_decline", "dhcp_unassigned_option"} and (pkt.src_port, pkt.dst_port) in ((67, 68), (68, 67), (67, 67)):
            try:
                message = dpkt.dhcp.DHCP(pkt.payload)
                options = dict(message.opts)
                if message.magic == dpkt.dhcp.DHCP_MAGIC and len(options.get(53, b"")) == 1:
                    if message.op == 1 and pkt.dst_port == 67 and options[53] == b"\x04" and len(options.get(50, b"")) == 4:
                        pkt.protocol_events.add("dhcp_decline")
                    if options.keys() & DHCP_UNASSIGNED:
                        pkt.protocol_events.add("dhcp_unassigned_option")
            except BAD_PACKET:
                pass
        if "kerberos_rc4_request" in events and pkt.dst_port == 88 and kerberos_rc4(pkt.payload):
            pkt.protocol_events.add("kerberos_rc4_request")
        if ("ntp_monlist" in events and pkt.dst_port == 123 and len(pkt.payload) >= 8
                and pkt.payload[0] & 0xC7 == 7 and pkt.payload[2] == 3 and pkt.payload[3] in (20, 42)):
            pkt.protocol_events.add("ntp_monlist")
        if "memcached_amplification" in events and 11211 in (pkt.src_port, pkt.dst_port):
            self.memcached(pkt)
        if "ssdp_amplification" in events and (pkt.dst_port == 1900 or pkt.payload.startswith(b"HTTP/1.1 200 ")):
            self.ssdp_search(pkt)
        if "wireguard_handshake" in events and pkt.app_protocol == "WireGuard":
            self.wireguard(pkt)

    def wireguard(self, pkt):
        data = pkt.payload
        if len(data) == 148 and data[:4] == b"\x01\0\0\0":
            key = "wireguard", pkt.endpoint(True), pkt.endpoint(False), data[4:8]
            self.states.get_or_create(key, lambda: pkt.ts)
        elif len(data) == 92 and data[:4] == b"\x02\0\0\0":
            key = "wireguard", pkt.endpoint(False), pkt.endpoint(True), data[8:12]
            start = self.states.pop(key, None)
            if start is not None and 0 <= pkt.ts - start <= 30:
                pkt.protocol_events.add("wireguard_handshake")

    def ssdp_search(self, pkt):
        header, end, _ = pkt.payload.partition(b"\r\n\r\n")
        if not end or len(header) > 8192:
            return
        start, *lines = header.split(b"\r\n")
        fields = {name.strip().lower(): value.strip() for line in lines if b":" in line
                  for name, value in (line.split(b":", 1),)}
        target = fields.get(b"st")
        if not target or len(target) > 512:
            return
        if start == b"M-SEARCH * HTTP/1.1" and pkt.dst_port == 1900 and fields.get(b"man", b"").lower() == b'"ssdp:discover"':
            duration = fields.get(b"mx", b"1")
            if len(duration) > 2 or not duration.isdigit():
                return
            server = None if ip_address(pkt.dst_ip).is_multicast else pkt.dst_ip
            key = pkt.endpoint(True), target.lower()
            self.ssdp.get_or_create(key, lambda: None)
            self.ssdp[key] = SsdpSearch(len(pkt.payload), pkt.ts + min(5, max(1, int(duration))), server)
        elif start.startswith(b"HTTP/1.1 200 ") and fields.get(b"usn") and fields.get(b"location"):
            keys = [(pkt.endpoint(False), target.lower()), (pkt.endpoint(False), b"ssdp:all")]
            result = next((self.ssdp[key] for key in keys if key in self.ssdp and self.ssdp[key].deadline >= pkt.ts
                           and self.ssdp[key].server in (None, pkt.src_ip)), None)
            if result is not None and len(result.seen) < 256:
                response = pkt.src_ip, fields[b"usn"][:512]
                if response not in result.seen:
                    result.seen.add(response)
                    previous = result.received
                    result.received += len(pkt.payload)
                    if previous <= result.size * 10 < result.received:
                        pkt.protocol_events.add("ssdp_amplification")

    def tcp_state(self, pkt):
        flags, origin, key = pkt.flags, pkt.endpoint(True), pkt.stream_key
        state = self.tcp.get(key)
        if state is None and "S" in flags and all(flag not in flags for flag in "AFR"):
            self.tcp.get_or_create(key, lambda: TcpState(origin, (pkt.seq + 1 + len(pkt.payload)) % 2**32))
            pkt.protocol_events.add("tcp_open")
            return
        if state is None or state.ended:
            return
        self.tcp.move_to_end(key)
        if "R" in flags:
            state.ended = True
            pkt.protocol_events.add("tcp_handshake_end")
        elif "S" in flags and "A" in flags and "F" not in flags and origin != state.client:
            if pkt.ack == state.client_ack and state.server_ack is None:
                state.server_ack = (pkt.seq + 1 + len(pkt.payload)) % 2**32
                pkt.protocol_events.add("tcp_syn_ack")
        elif "A" in flags and "S" not in flags and origin == state.client and not state.established:
            if state.server_ack is not None and pkt.ack == state.server_ack and pkt.seq == state.client_ack:
                state.established = True
                pkt.protocol_events.update({"tcp_handshake_end", "tcp_established"})
        if state.established and ("F" in flags or "R" in flags):
            pkt.protocol_events.add("tcp_closed_observed")
            state.ended = True

    def traceroute(self, pkt, hop):
        echo = pkt.details.get("icmp_type") == {"ICMP": 8, "ICMPv6": 128}.get(pkt.protocol, -1)
        udp = pkt.protocol == "UDP" and 33434 <= pkt.dst_port <= 33534
        if not echo and not udp:
            return
        key = "trace", pkt.src_ip, pkt.dst_ip, pkt.protocol
        start, last, count, port = self.states.get_or_create(key, lambda: (pkt.ts, 0, 0, 0))
        if not 0 <= pkt.ts - start <= 5 or hop < last:
            start, last, count, port = pkt.ts, 0, 0, 0
        if hop == last:
            return
        if not last:
            count = int(hop <= 3)
        elif hop == last + 1 and (not udp or pkt.dst_port > port):
            count += 1 if count else 0
        else:
            start, count = pkt.ts, int(hop <= 3)
        self.states[key] = start, hop, count, pkt.dst_port
        if count == 4:
            pkt.protocol_events.add("traceroute_ladder")

    def dns(self, pkt, message, size):
        if not self.dns_enabled or pkt.details.get("capture_truncated") or pkt.details.get("ip_fragmented"):
            return
        tags, events = pkt.protocol_events, self.events
        if message.qr and "dnssec_bogus" in events and dns_error_bogus(message):
            tags.add("dnssec_bogus")
        if message.opcode != 0 or message.tc:
            return
        if not message.qr and message.qd:
            if "dns_query" in events:
                tags.add("dns_query")
            if "dns_high_entropy" in events and any(
                len(label) >= 20 and shannon(label.casefold()) > 3.5
                for question in message.qd for label in question.name.split(".")
            ):
                tags.add("dns_high_entropy")
        for question in message.qd[:16]:
            if "dns_amplification" in events and pkt.protocol == "UDP" and len(message.qd) == 1:
                key = dns_client_key(pkt, bool(message.qr), message, question)
                if not message.qr:
                    self.dns_requests.get_or_create(key, lambda: (pkt.ts, size))
                elif (request := self.dns_requests.pop(key, None)) and 0 <= pkt.ts - request[0] <= 10 and size > 50 * request[1]:
                    tags.add("dns_amplification")
            if not (message.qr and message.rcode == 0 and message.an and question.cls == 1 and question.type in (1, 28)):
                continue
            if self.events & {"dns_rebinding_signal", "dns_address_rotation"}:
                self.dns_rotation(pkt, question, dns_answer_set(message, question))

    def dns_rotation(self, pkt, question, answers):
        if not answers:
            return
        key = "rotation", pkt.dst_ip, question.name.casefold(), question.type, int(pkt.ts // 60)
        categories = frozenset(address_class(str(ip_address(value))) for value in answers)
        old, scopes, rotations, changes = self.states.get_or_create(key, lambda: (answers, categories, 0, 0))
        if answers == old:
            return
        rotations += 1
        changes += int(categories != scopes and (categories | scopes) >= {"local", "public"})
        self.states[key] = answers, categories, rotations, changes
        if rotations == 6:
            pkt.protocol_events.add("dns_address_rotation")
        if changes == 4 and categories != scopes:
            pkt.protocol_events.add("dns_rebinding_signal")

    def http(self, pkt, http_events):
        for event in http_events or ():
            if event.get("status") is None:
                pkt.protocol_events.update(set(http_request_events(event)) & self.events)
            elif event["status"] in (401, 403):
                path, _ = http_target(event["request_url"])
                if is_login(event["request_method"], unquote(path), event["request_type"]):
                    pkt.protocol_events.update({"http_login_failure", "visible_login_failure"})

    def ftp_login(self, pkt):
        state = self.ftp.get_or_create(pkt.stream_key, FtpLogin)
        if state.encrypted:
            return
        source = pkt.endpoint(True)
        buffer = state.directions.setdefault(source, TcpBuffer())
        if not buffer.feed(pkt):
            return
        while b"\r\n" in buffer.data:
            line, buffer.data = buffer.data.split(b"\r\n", 1)
            if pkt.dst_port == 21 and line.upper().startswith((b"USER ", b"PASS ", b"ACCT ")):
                state.pending = True
            elif pkt.src_port == 21 and line.startswith(b"234 "):
                state.encrypted = True
                return
            elif (pkt.src_port == 21 and state.pending and len(line) >= 4
                  and line[:3].isdigit() and line[3:4] == b" " and line[0:1] in (b"2", b"3", b"4", b"5")):
                if line.startswith(b"530 "):
                    pkt.protocol_events.update({"ftp_login_failure", "visible_login_failure"})
                state.pending = False
        if len(buffer.data) > 1024:
            buffer.data = b""

    def modbus_tcp(self, pkt):
        buffer = self.modbus.get_or_create(pkt.stream_key, TcpBuffer)
        if not buffer.feed(pkt):
            return
        while len(buffer.data) >= 7:
            _, protocol, size = unpack_from("!HHH", buffer.data)
            if protocol != 0 or not 2 <= size <= 254:
                buffer.data = b""
                return
            if len(buffer.data) < size + 6:
                return
            if valid_modbus_write(buffer.data[7:size + 6]):
                pkt.protocol_events.add("modbus_write")
            buffer.data = buffer.data[size + 6:]

    def kerberos_tcp(self, pkt):
        buffer = self.kerberos.get_or_create(pkt.stream_key, TcpBuffer)
        if not buffer.feed(pkt):
            return
        while len(buffer.data) >= 4:
            size = int.from_bytes(buffer.data[:4], "big")
            if not 8 <= size <= 65536:
                buffer.data = b""
                return
            if len(buffer.data) < size + 4:
                return
            if kerberos_rc4(buffer.data[4:size + 4]):
                pkt.protocol_events.add("kerberos_rc4_request")
            buffer.data = buffer.data[size + 4:]

    def base64_run(self, pkt):
        key = pkt.stream_key, pkt.endpoint(True)
        data = pkt.payload
        state = self.encoded.get(key)
        if state is None and not BASE64_WORD.search(data[-48:]):
            return
        state = self.encoded.get_or_create(key, EncodedRun)
        if state.next_seq is not None:
            delta = (pkt.seq - state.next_seq + 2**31) % 2**32 - 2**31
            if delta > 0:
                state.reset()
            elif delta < 0:
                data = data[-delta:]
                if not data:
                    return
        state.next_seq = (pkt.seq + len(pkt.payload)) % 2**32
        at = 0
        while True:
            match = BASE64_WORD.match(data, at)
            if match:
                run = match.group()
                state.length += len(run)
                if len(state.alphabet) < 24:
                    state.alphabet.update(run)
                if state.length >= BASE64_LIMIT and len(state.alphabet) >= 24 and not state.reported:
                    pkt.protocol_events.add("base64_large")
                    state.reported = True
                at = match.end()
            if at == len(data):
                return
            state.reset()
            following = BASE64_WORD.search(data, at + 1)
            if not following:
                return
            at = following.start()

    def memcached(self, pkt):
        if len(pkt.payload) <= 8:
            return
        identifier, sequence, total, reserved = unpack_from("!HHHH", pkt.payload)
        if not 0 <= sequence < total <= 1024 or reserved:
            return
        if pkt.dst_port == 11211 and total == 1 and pkt.payload[8:].startswith((b"get ", b"gets ", b"stats\r\n", b"stats ", b"\x80")):
            key = "cache", pkt.endpoint(True), pkt.endpoint(False), identifier
            self.states.get_or_create(key, lambda: (pkt.ts, len(pkt.payload) - 8, total, {}))
        elif pkt.src_port == 11211:
            key = "cache", pkt.endpoint(False), pkt.endpoint(True), identifier
            if key not in self.states:
                return
            ts, request_size, count, parts = self.states[key]
            if not 0 <= pkt.ts - ts <= 10 or parts and count != total:
                self.states.pop(key, None)
                return
            if not sequence and not pkt.payload[8:].startswith((b"VALUE ", b"STAT ", b"ITEM ", b"END\r\n", b"\x81")):
                self.states.pop(key, None)
                return
            parts.setdefault(sequence, len(pkt.payload) - 8)
            self.states[key] = ts, request_size, total, parts
            if len(parts) == total:
                self.states.pop(key, None)
                if sum(parts.values()) > 100 * request_size:
                    pkt.protocol_events.add("memcached_amplification")
