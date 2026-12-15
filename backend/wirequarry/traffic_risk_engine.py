import ipaddress
import math
import struct
from collections import Counter
from functools import lru_cache

import dpkt

from .analyzer import BaseAnalyzer, Recent
from .anomaly_catalog import CATALOG, DEFAULT_ENABLED, SUPPORTED
from .device_identifier import unicast
from .http_inspector import HttpInspector
from .pcap_observations import PcapObservations
from .smb_inspector import SmbInspector

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MIB = 1024**2
ENCRYPTED = {"HTTPS", "SSH", "WireGuard", "QUIC"}
EXTERNAL_TCP_PORTS = {
    21: "PROTO-009", 23: "PROTO-008", 389: "PROTO-017", 445: "PROTO-006",
    636: "PROTO-017", 1433: "PROTO-011", 3306: "PROTO-012", 3389: "PROTO-007",
    5432: "PROTO-013", 5900: "PROTO-010", 6379: "PROTO-014", 9200: "PROTO-016",
    27017: "PROTO-015",
}
SCAN_FLAGS = {"F": ("RECON-003", 20), "": ("RECON-004", 20),
              "FPU": ("RECON-005", 20), "A": ("RECON-006", 30)}
DNS_QUERY_TYPES = {16: ("DNS-004", 30), 33: ("DNS-016", 20), 12: ("DNS-017", 50)}
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}
VOLUME_RULES = frozenset(("VOL-005", "VOL-006", "VOL-007", "VOL-008", "VOL-009"))
LINK_VOLUME_RULES = frozenset(("L2-007", "L2-008"))
ARCHIVE_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")
SSH_VERSIONS = (b"SSH-2.0-", b"SSH-1.99-", b"SSH-1.5-")


@lru_cache(maxsize=8192)
def address_scope(value):
    if value is None:
        return None
    address = ipaddress.ip_address(value)
    if address.is_multicast or address.is_unspecified or address.is_loopback:
        return None
    if address.is_link_local:
        return "local"
    return "public" if address.is_global else "local" if address.is_private else None


def entropy(value):
    if not value:
        return 0
    size = len(value)
    return -sum(count / size * math.log2(count / size) for count in Counter(value).values())


def dns_alias_path(name, aliases):
    visited = set()
    while name in aliases and name not in visited:
        visited.add(name)
        name = aliases[name]
    return (name, len(visited)) if name not in visited else (None, 0)


class PacketSignals:
    def __init__(self, engine, packet):
        self.engine = engine
        self.pkt = packet
        self.source = packet.src_ip or packet.src_mac
        self.results = []

    def key(self, rule, scope, seconds):
        return rule, self.source if scope is None else scope, int(self.pkt.ts // seconds)

    def report(self, rule, scope=None, *, once=False):
        if rule not in self.engine.enabled:
            return
        definition = CATALOG[rule]
        cache = self.engine.static_reports if once else self.engine.reported
        key = (rule, scope) if once else self.key(rule, scope, definition["window_sec"] or 60)
        if not cache.get_or_create(key, lambda: False):
            cache[key] = True
            self.results.append(dict(rule=rule, severity=definition["severity"],
                                     description=definition["description"], ts=self.pkt.ts))

    def observe(self, event, rule, scope=None):
        self.pkt.protocol_events.add(event)
        self.report(rule, scope)

    def count(self, rule, limit, *, scope=None, amount=1):
        if rule not in self.engine.enabled:
            return
        key = self.key(rule, scope, CATALOG[rule]["window_sec"])
        total = self.engine.windows.get_or_create(key, lambda: 0) + amount
        self.engine.windows[key] = min(total, limit + 1)
        if total > limit:
            self.report(rule, scope)

    def distinct(self, rule, value, limit, *, scope=None):
        if value is None or rule not in self.engine.enabled:
            return
        key = self.key(rule, scope, CATALOG[rule]["window_sec"])
        seen = self.engine.windows.get_or_create(key, set)
        if len(seen) <= limit:
            seen.add(value)
        if len(seen) > limit:
            self.report(rule, scope)

    def ratio(self, rule, matched, limit, *, scope=None):
        if rule not in self.engine.enabled:
            return
        key = self.key(rule, scope, CATALOG[rule]["window_sec"])
        tally = self.engine.windows.get_or_create(key, lambda: [0, 0])
        tally[0] += int(matched)
        tally[1] += 1
        if tally[1] >= 10 and tally[0] / tally[1] > limit:
            self.report(rule, scope)


class TrafficRiskEngine(BaseAnalyzer):
    def __init__(self, upload_threshold=10 * MIB, enabled_rules=None):
        self.arp = Recent(8192)
        self.windows = Recent(32768)
        self.reported = Recent(32768)
        self.static_reports = Recent(65536)
        self.enabled = DEFAULT_ENABLED if enabled_rules is None else frozenset(enabled_rules) & SUPPORTED
        self.smb = SmbInspector()
        self.pcap = PcapObservations(self.enabled)
        self.measure_volume = bool(self.enabled & VOLUME_RULES)
        self.inspect_mac = "L2-016" in self.enabled
        self.measure_link_volume = bool(self.enabled & LINK_VOLUME_RULES)
        self.upload_threshold = upload_threshold
        self.http_fallback = None

    def on_packet(self, pkt, http_events=None):
        if not (pkt.src_ip or pkt.src_mac):
            return []
        signal = PacketSignals(self, pkt)
        self.layer2(signal)
        if self.measure_volume:
            self.volume(signal)
        if pkt.protocol == "TCP":
            self.tcp(signal)
        elif pkt.protocol == "UDP":
            signal.distinct("RECON-007", pkt.dst_port, 50)
            signal.count("DOS-002", 50000, scope=pkt.dst_ip or pkt.dst_mac)
        elif pkt.protocol in ("ICMP", "ICMPv6"):
            self.icmp(signal)

        if pkt.app_protocol == "DNS" and pkt.payload:
            self.dns(signal)
        elif pkt.app_protocol == "DHCP" and pkt.payload:
            self.dhcp(signal)
        elif pkt.app_protocol == "HTTP":
            if http_events is None:
                if self.http_fallback is None:
                    self.http_fallback = HttpInspector(self.pcap.slow, self.pcap.ntlm)
                http_events = []
                self.http_fallback.on_packet(pkt, http_events)
            for event in http_events:
                self.http(signal, event)

        if pkt.protocol == "TCP" and pkt.payload:
            self.cleartext(signal)
            if pkt.dst_port == 445 and self.smb.share_enumeration(pkt):
                signal.observe("smb_share_enum", "RECON-011", pkt.stream_key)
            self.ssh_banner(signal)
        if pkt.details.get("tls_client_hello") and not pkt.details.get("tls_sni"):
            signal.observe("tls_no_sni", "TLS-007", pkt.stream_key)
        if pkt.src_ip and pkt.dst_ip:
            self.network_scope(signal)
        if pkt.details.get("ip_fragmented"):
            signal.count("DOS-015", 5000, scope=pkt.dst_ip or pkt.dst_mac)
        if self.pcap.events:
            self.pcap.observe(pkt, http_events)
        return signal.results

    def layer2(self, signal):
        pkt = signal.pkt
        if pkt.details.get("double_vlan"):
            signal.report("L2-010")
        if self.inspect_mac and unicast(pkt.src_mac) and int(pkt.src_mac[:2], 16) & 2:
            signal.report("L2-016", pkt.src_mac, once=True)
        if self.measure_link_volume and pkt.src_mac and pkt.dst_mac:
            broadcast = pkt.dst_mac == "ff:ff:ff:ff:ff:ff"
            signal.ratio("L2-007", broadcast, .2, scope=pkt.src_mac)
            if not broadcast and int(pkt.dst_mac[:2], 16) & 1:
                signal.count("L2-008", 10000, scope=pkt.src_mac)
        if pkt.src_mac and pkt.src_ip and address_scope(pkt.src_ip) == "local":
            signal.distinct("L2-018", pkt.src_ip, 5, scope=pkt.src_mac)
        if pkt.protocol != "ARP" or not pkt.src_mac or not pkt.src_ip or pkt.src_ip == "0.0.0.0":
            return
        old_time, old_mac = self.arp.get_or_create(pkt.src_ip, lambda: (pkt.ts, pkt.src_mac))
        if pkt.ts >= old_time:
            if pkt.ts - old_time <= 60 and old_mac != pkt.src_mac:
                signal.report("L2-001")
            self.arp[pkt.src_ip] = (pkt.ts, pkt.src_mac)
        if pkt.src_ip == pkt.dst_ip:
            signal.count("L2-002", 100)
        if pkt.details.get("ethernet_broadcast"):
            signal.count("L2-003", 5000)
        arp_op = pkt.details.get("arp_op")
        if arp_op == 1:
            signal.count("L2-019", 2000)
        elif arp_op == 2:
            signal.count("L2-020", 2000)

    def tcp(self, signal):
        pkt = signal.pkt
        if pkt.flags in SCAN_FLAGS:
            rule, limit = SCAN_FLAGS[pkt.flags]
            signal.distinct(rule, pkt.dst_port, limit)
        if "R" in pkt.flags:
            signal.count("RECON-020", 3000)
        if "DOS-001" in self.enabled and "S" in pkt.flags and pkt.src_ip and pkt.dst_ip:
            reply = "A" in pkt.flags
            endpoint = pkt.endpoint(reply)
            tally = self.windows.get_or_create(signal.key("DOS-001", endpoint, 10), lambda: [0, 0])
            tally[1 if reply else 0] += 1
            if not reply and tally[0] > 10000 and tally[1] * 10 < tally[0]:
                signal.report("DOS-001", endpoint)
        if "S" not in pkt.flags or "A" in pkt.flags or not pkt.dst_ip or pkt.dst_port is None:
            return
        scan, burst = "RECON-001", "RECON-002"
        if scan in self.enabled or burst in self.enabled:
            counts = self.windows.get_or_create(
                signal.key("syn", None, 10), lambda: [0, set(), set()]
            )
            counts[0] += 1
            _, ports, ips = counts
            if len(ports) < 20:
                ports.add(pkt.dst_port)
            if len(ips) < 20:
                ips.add(pkt.dst_ip)
            if len(ports) >= 20 and len(ips) >= 20:
                signal.report(scan)
            if counts[0] >= 150 and len(ips) <= 5:
                signal.report(burst)
        if "RECON-019" in self.enabled and ":" not in pkt.dst_ip:
            signal.distinct("RECON-019", pkt.dst_ip, 253, scope=(signal.source, pkt.dst_ip.rsplit(".", 1)[0]))
        if pkt.dst_port in (4444, 5555, 31337, 1337):
            signal.report("C2-004")
        if address_scope(pkt.src_ip) == address_scope(pkt.dst_ip) == "local":
            if pkt.dst_port == 445:
                signal.distinct("LAT-001", pkt.dst_ip, 5)
            elif pkt.dst_port == 3389:
                signal.distinct("LAT-002", pkt.dst_ip, 3)
            elif pkt.app_protocol == "SSH":
                signal.distinct("LAT-003", pkt.dst_ip, 5)

    def dns(self, signal):
        pkt = signal.pkt
        payload = pkt.payload
        if pkt.protocol == "TCP":
            if len(payload) < 2 or len(payload) - 2 < int.from_bytes(payload[:2], "big"):
                return
            payload = payload[2:2 + int.from_bytes(payload[:2], "big")]
        try:
            message = dpkt.dns.DNS(payload)
        except (dpkt.UnpackError, ValueError, IndexError, struct.error):
            return
        if self.pcap.dns_enabled:
            self.pcap.dns(pkt, message, len(payload))
        if message.qr:
            scope = pkt.dst_ip or pkt.dst_mac
            signal.ratio("DNS-005", message.rcode == dpkt.dns.DNS_RCODE_NXDOMAIN, .5, scope=scope)
            if any(answer.ttl < 10 for answer in message.an):
                signal.report("DNS-015", scope)
            if not message.tc and message.rcode == 0 and (
                "DNS-019" in self.enabled or any(answer.type == dpkt.dns.DNS_CNAME for answer in message.an)
            ):
                self.dns_response(signal, message, scope)
            return
        signal.count("DNS-001", 100)
        signal.count("DNS-006", 10000, scope=pkt.dst_ip or pkt.dst_mac)
        for question in message.qd:
            name = question.name.lower().rstrip(".")
            if "DNS-010" in self.enabled and name.count(".") >= 2:
                label, parent = name.split(".", 1)
                signal.distinct("DNS-010", label, 100, scope=(signal.source, parent))
            label = max(map(len, name.split(".")), default=0)
            if label > 50:
                signal.report("DNS-001")
            if label > 40:
                signal.report("DNS-002")
            if "DNS-003" in self.enabled and entropy(name) > 3.5:
                signal.report("DNS-003")
            if question.type in (251, 252):
                signal.observe("dns_zone_transfer", "RECON-018")
            if question.type in DNS_QUERY_TYPES:
                rule, limit = DNS_QUERY_TYPES[question.type]
                signal.count(rule, limit)

    def dns_response(self, signal, message, client):
        aliases = {
            answer.name.lower().rstrip("."): answer.cname.lower().rstrip(".")
            for answer in message.an if answer.type == dpkt.dns.DNS_CNAME
        }
        addresses = {}
        if "DNS-019" in self.enabled:
            for answer in message.an:
                if (answer.type, len(answer.rdata)) in ((dpkt.dns.DNS_A, 4), (dpkt.dns.DNS_AAAA, 16)) and answer.ttl < 60:
                    owner = answer.name.lower().rstrip(".")
                    addresses.setdefault((owner, answer.type), set()).add(answer.rdata)
        for question in message.qd[:16]:
            name = question.name.lower().rstrip(".")
            target, depth = dns_alias_path(name, aliases)
            if depth > 5:
                signal.observe("dns_long_cname", "DNS-018", (client, name))
            if answers := addresses.get((target, question.type)):
                scope = client, name, question.type
                key = signal.key("DNS-019", scope, CATALOG["DNS-019"]["window_sec"])
                previous, changes = self.windows.get_or_create(key, lambda: (answers, 0))
                if previous != answers:
                    self.windows[key] = (answers, changes + 1)
                    if changes >= 5:
                        signal.report("DNS-019", scope)

    def ssh_banner(self, signal):
        pkt = signal.pkt
        if 22 in (pkt.src_port, pkt.dst_port) or not pkt.payload.startswith(SSH_VERSIONS):
            return
        line, end, _ = pkt.payload[:255].partition(b"\n")
        software = line.rstrip(b"\r").split(b"-", 2)[-1].split(b" ", 1)[0]
        if end and software and all(33 <= byte <= 126 for byte in software):
            signal.observe("ssh_nonstandard", "PROTO-003", pkt.stream_key or (signal.source, pkt.dst_ip, pkt.dst_port))

    def volume(self, signal):
        pkt = signal.pkt
        signal.ratio("VOL-005", pkt.length <= 96, .8)
        signal.ratio("VOL-006", pkt.length >= 1400, .5)
        if pkt.protocol in ("TCP", "UDP") and not (pkt.details.get("capture_truncated") or pkt.details.get("ip_fragmented")):
            signal.ratio("VOL-007", not pkt.payload, .9)
        if pkt.protocol == "TCP":
            signal.ratio("VOL-008", "R" in pkt.flags, .3)
            signal.ratio("VOL-009", "F" in pkt.flags, .3)

    def http(self, signal, event):
        status = event.get("status")
        if status is not None:
            scope = signal.pkt.src_ip or signal.pkt.src_mac
            for rule, matched, limit in (
                ("HTTP-010", status == 500, .3), ("HTTP-011", status in (401, 403), .5),
                ("HTTP-012", status == 404, .7),
            ):
                signal.ratio(rule, matched, limit, scope=scope)
        else:
            signal.count("DOS-004", 5000, scope=signal.pkt.dst_ip or signal.pkt.dst_mac)
            method, url = event["method"], event["url"]
            if signal.pkt.dst_port not in (None, 80):
                signal.report("PROTO-004")
            agent = event["user_agent"].casefold()
            if event["basic"]:
                signal.report("AUTH-001", signal.pkt.stream_key)
                signal.observe("http_basic_auth", "AUTH-002", signal.pkt.stream_key)
            if not agent:
                signal.report("HTTP-002")
            if any(tool in agent for tool in ("sqlmap", "nikto", "nmap")):
                signal.report("HTTP-003")
            if len(url) > 2000:
                signal.report("HTTP-004")
            if method not in HTTP_METHODS:
                signal.report("HTTP-013")
            if method == "POST" and event["body_size"] > MIB:
                signal.report("EXF-006")
            if method == "GET" and "HTTP-009" in self.enabled:
                query = url.partition("?")[2].partition("#")[0]
                if len(query) >= 32 and entropy(query) > 4.5:
                    signal.report("HTTP-009")
        if event["header_size"] > 8192:
            signal.report("HTTP-014")
        if event["cookie_size"] > 4096:
            signal.report("HTTP-015")

    def cleartext(self, signal):
        pkt = signal.pkt
        app, port = pkt.app_protocol, pkt.dst_port
        data = pkt.payload[:256].lower()
        if app == "FTP" and data.startswith((b"user ", b"pass ")):
            signal.report("AUTH-001", pkt.stream_key)
            signal.observe("ftp_cleartext_auth", "AUTH-003", pkt.stream_key)
        elif app == "Telnet" and b"password:" in data:
            signal.report("AUTH-001", pkt.stream_key)
            signal.report("AUTH-004", pkt.stream_key)
        elif port == 110 and data.startswith((b"user ", b"pass ")):
            signal.report("AUTH-005", pkt.stream_key)
        elif port == 143 and data.split(None, 2)[1:2] == [b"login"]:
            signal.report("AUTH-006", pkt.stream_key)
        elif port in (25, 587) and data.startswith(b"auth plain"):
            signal.report("AUTH-007", pkt.stream_key)

    def network_scope(self, signal):
        pkt = signal.pkt
        if pkt.app_protocol == "HTTPS" and pkt.dst_port not in (None, 443) and pkt.details.get("tls_sni"):
            signal.report("PROTO-005")
        if address_scope(pkt.src_ip) != "local" or address_scope(pkt.dst_ip) != "public":
            return
        if pkt.protocol == "TCP" and pkt.dst_port in EXTERNAL_TCP_PORTS:
            signal.report(EXTERNAL_TCP_PORTS[pkt.dst_port])
        if pkt.app_protocol in ("TCP", "UDP") and (pkt.dst_port or 0) >= 1024:
            signal.report("MISC-001")
        if not pkt.payload:
            return
        size = len(pkt.payload)
        signal.count("EXF-001", self.upload_threshold, amount=size)
        signal.count("EXF-007", 50 * MIB, scope=(signal.source, pkt.dst_ip), amount=size)
        signal.distinct("EXF-018", pkt.dst_ip, 20)
        if pkt.app_protocol in ENCRYPTED:
            signal.count("EXF-003", 5 * MIB, amount=size)
        elif "EXF-014" in self.enabled and pkt.payload.startswith(ARCHIVE_SIGNATURES):
            signal.report("EXF-014", pkt.stream_key)
        if pkt.app_protocol == "SSH":
            signal.count("EXF-010", 10 * MIB, amount=size)

    def dhcp(self, signal):
        pkt = signal.pkt
        try:
            message = dpkt.dhcp.DHCP(pkt.payload)
        except (dpkt.UnpackError, ValueError, IndexError, struct.error):
            return
        options = dict(message.opts)
        message_type = options.get(53, b"")
        if message_type == b"\x01":
            signal.count("DHCP-002", 1000, scope=pkt.dst_ip)
            signal.count("DHCP-003", 500, scope=pkt.dst_ip)
        if pkt.src_port == 67 and message_type:
            signal.ratio("DHCP-004", message_type == b"\x06", .2)
        if message_type in (b"\x01", b"\x03") and message.hln == 6 and 12 in options:
            hostname = options[12]
            if hostname:
                signal.distinct("DHCP-008", hostname, 1, scope=message.chaddr[:6])

    def icmp(self, signal):
        pkt = signal.pkt
        kind = pkt.details.get("icmp_type")
        v6 = pkt.protocol == "ICMPv6"
        scope = pkt.dst_ip or pkt.dst_mac
        if kind == (128 if v6 else 8):
            signal.count("ICMP-001", 2000)
            signal.count("RECON-016", 5000)
            rule = "RECON-008"
            if rule in self.enabled and pkt.dst_ip:
                counts = self.windows.get_or_create(signal.key(rule, None, 10), lambda: [0, set()])
                counts[0] += 1
                destinations = counts[1]
                if len(destinations) <= 20:
                    destinations.add(pkt.dst_ip)
                if counts[0] > 50 and len(destinations) > 20:
                    signal.report(rule)
        if kind == (137 if v6 else 5):
            signal.report("ICMP-006")
        if kind == (1 if v6 else 3):
            signal.count("ICMP-007", 3000)
        if (pkt.details.get("icmp_payload_size") or 0) > 500:
            signal.report("EXF-005")
        size = pkt.details.get("ip_length", pkt.length)
        if size > 1500:
            signal.report("ICMP-003")
        if size > 65000:
            signal.report("DOS-006")
        if pkt.details.get("ip_fragmented"):
            signal.report("ICMP-008")
        signal.count("DOS-003", 20000, scope=scope)
        if address_scope(pkt.src_ip) == address_scope(pkt.dst_ip) == "local":
            signal.count("LAT-015", 10000, scope=scope)
