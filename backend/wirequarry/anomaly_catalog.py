import json
from pathlib import Path

from .pcap_rules import RULES

# The supplied trigger strings are catalog metadata. The engine only uses named,
# implemented detectors and never interprets or executes a trigger string.
CATALOG = {
    rule["key"]: rule
    for rule in json.loads(Path(__file__).with_name("anomaly_catalog.json").read_text(encoding="utf-8"))
}
ENGLISH = json.loads(Path(__file__).with_name("anomaly_catalog.en.json").read_text(encoding="utf-8"))

# Labels used only for alerts saved before the rules were removed.
HISTORICAL_LABELS = {
    "L2-004": ("Bilinmeyen MAC Vendor", "Unknown MAC Vendor", "The MAC prefix is absent from the OUI database"),
    "DNS-013": ("Bilinen Zararlı Domain", "Known Malicious Domain", "Query for a domain on the IOC list"),
    "IOC-001": ("Bilinen IOC Eşleşmesi", "Known IOC Match", "An endpoint appears on the IOC list"),
    "IOC-002": ("Bilinen Zararlı IP", "Known Malicious IP Address", "A known malicious IP address was matched"),
    "IOC-003": ("Bilinen Zararlı Domain", "Known Malicious Domain", "A known malicious domain was matched"),
    "IOC-004": ("Bilinen Zararlı URL", "Known Malicious URL", "A known malicious URL was matched"),
}

SUPPORTED = frozenset("""
    L2-001 L2-002 L2-003 L2-007 L2-008 L2-010 L2-016 L2-018 L2-019 L2-020
    RECON-001 RECON-002 RECON-003 RECON-004 RECON-005 RECON-006 RECON-007 RECON-008
    RECON-011 RECON-016 RECON-018 RECON-019 RECON-020
    DNS-001 DNS-002 DNS-003 DNS-004 DNS-005 DNS-006 DNS-010 DNS-015 DNS-016 DNS-017 DNS-018 DNS-019
    AUTH-001 AUTH-002 AUTH-003 AUTH-004 AUTH-005 AUTH-006 AUTH-007
    EXF-001 EXF-003 EXF-005 EXF-006 EXF-007 EXF-010 EXF-014 EXF-018
    C2-004
    PROTO-003 PROTO-004 PROTO-005 PROTO-006 PROTO-007 PROTO-008 PROTO-009 PROTO-010
    PROTO-011 PROTO-012 PROTO-013 PROTO-014 PROTO-015 PROTO-016 PROTO-017
    DOS-001 DOS-002 DOS-003 DOS-004 DOS-006 DOS-015
    LAT-001 LAT-002 LAT-003 LAT-015
    TLS-007
    HTTP-002 HTTP-003 HTTP-004 HTTP-009 HTTP-010 HTTP-011 HTTP-012 HTTP-013 HTTP-014 HTTP-015
    DHCP-002 DHCP-003 DHCP-004 DHCP-008
    ICMP-001 ICMP-003 ICMP-006 ICMP-007 ICMP-008
    VOL-005 VOL-006 VOL-007 VOL-008 VOL-009
    MISC-001
""".split()) | frozenset(RULES)

# These detectors overlap the aggregate signal or are weak signals by themselves.
OPTIONAL = frozenset("""
    L2-007 L2-008 L2-016 RECON-011 DNS-010 DNS-019 EXF-014 DOS-001 TLS-007
    VOL-005 VOL-006 VOL-007 VOL-008 VOL-009
    DNS-002 DNS-003 DNS-015 AUTH-002 AUTH-003 AUTH-004 C2-004
    HTTP-002 HTTP-013
""".split()) | frozenset(RULES)

DEFAULT_ENABLED = frozenset(key for key in SUPPORTED - OPTIONAL if CATALOG[key]["enabled"])

LEGACY_KEYS = {
    "L2-001": "arp_conflict", "RECON-001": "port_scan", "RECON-002": "syn_burst",
    "DNS-001": "dns_tunnel_signal", "AUTH-001": "cleartext_auth",
    "MISC-001": "unusual_outbound_port", "EXF-001": "upload_volume",
}
