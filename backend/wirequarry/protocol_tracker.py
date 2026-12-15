from enum import StrEnum

from sqlalchemy import exists, select

from .models import protocol_tracking_rules as rules


class Mode(StrEnum):
    FULL = "full"
    RECORD_ONLY = "record_only"
    IGNORE = "ignore"


DEFAULTS = {
    "WireGuard": (Mode.RECORD_ONLY, "Tünel trafiği"),
    "QUIC": (Mode.RECORD_ONLY, "Şifreli UDP trafiği"),
}
PROTOCOLS = (
    "ARP", "DHCP", "DNS", "FTP", "HTTP", "HTTPS", "ICMP", "ICMPv6", "mDNS",
    "NetBIOS", "NTP", "QUIC", "SSH", "TCP", "Telnet", "UDP", "WireGuard", "IP", "Ethernet",
)
CANONICAL = {name.casefold(): name for name in PROTOCOLS}
TCP_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 443: "HTTPS", 8080: "HTTP", 8443: "HTTPS"}
UDP_PORTS = {53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 5353: "mDNS"}


def classify(transport, src_port, dst_port, payload):
    ports = (dst_port, src_port)
    if transport == "UDP":
        if len(payload) >= 32 and payload[1:4] == b"\0\0\0":
            expected = {1: 148, 2: 92, 3: 64}.get(payload[0])
            if expected == len(payload) or (payload[0] == 4 and (51820 in ports or len(payload) % 16 == 0)):
                return "WireGuard"
        if 443 in ports and len(payload) >= 6 and payload[0] & 0x40:
            return "QUIC"
        return next((UDP_PORTS[p] for p in ports if p in UDP_PORTS), transport)
    if transport == "TCP":
        if payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"PATCH ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"TRACE ", b"HTTP/")):
            return "HTTP"
        if payload.startswith(b"\x16\x03"):
            return "HTTPS"
        return next((TCP_PORTS[p] for p in ports if p in TCP_PORTS), transport)
    return transport


class ProtocolTracker:
    def __init__(self, configured=None):
        self.modes = {name: mode for name, (mode, _) in DEFAULTS.items()}
        self.modes.update(configured or {})

    def mode(self, name):
        return self.modes.get(name, Mode.FULL)


def visible(session_id, protocol, include_hidden=False):
    blocked = [Mode.IGNORE] if include_hidden else [Mode.IGNORE, Mode.RECORD_ONLY]
    return ~exists(select(rules.c.id).where(
        rules.c.session_id == session_id, rules.c.protocol == protocol, rules.c.mode.in_(blocked)
    ))


def blocked_protocols(conn, session_id, include_hidden=False):
    modes = (Mode.IGNORE,) if include_hidden else (Mode.IGNORE, Mode.RECORD_ONLY)
    return conn.execute(select(rules.c.protocol).where(
        rules.c.session_id == session_id, rules.c.mode.in_(modes),
    ).order_by(rules.c.protocol)).scalars().all()
