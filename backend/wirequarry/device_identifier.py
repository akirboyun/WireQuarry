import ipaddress
from functools import lru_cache

import dpkt

from .analyzer import BaseAnalyzer

TYPES = {"router": 5, "phone": 4, "iot": 3, "server": 2, "pc": 1, "unknown": 0}


@lru_cache(maxsize=1)
def oui_database():
    from scapy.data import MANUFDB
    return MANUFDB


@lru_cache(maxsize=8192)
def vendor_for(address):
    if int(address[:2], 16) & 2:
        return "Yerel MAC"
    vendor = oui_database()._get_manuf(address)
    return vendor if vendor != address else "Bilinmiyor"


def unicast(address):
    return bool(address and address != "00:00:00:00:00:00" and not int(address[:2], 16) & 1)


def local_ip(value):
    if value:
        ip = ipaddress.ip_address(value)
        if ip.is_private and not (ip.is_unspecified or ip.is_multicast or ip.is_loopback):
            return str(ip)
    return None


def clean_name(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    return "".join(char for char in raw.strip().rstrip(".")[:253] if char.isprintable())


class DeviceIdentifier(BaseAnalyzer):
    def on_packet(self, pkt):
        observations = {}
        for address, ip in ((pkt.src_mac, pkt.src_ip), (pkt.dst_mac, pkt.dst_ip)):
            if unicast(address):
                observations[address] = {"ip": local_ip(ip), "names": set(), "device_type": "unknown"}
        if pkt.src_mac in observations:
            source = observations[pkt.src_mac]
            if source["ip"]:
                source["device_type"] = "pc"
            elif pkt.src_ip and pkt.src_mac != pkt.dst_mac:
                source["device_type"] = "router"
        if pkt.dst_mac in observations and (pkt.dst_port in (80, 443, 22) or pkt.app_protocol == "HTTP"):
            observations[pkt.dst_mac]["device_type"] = "server" if pkt.dst_port in (80, 443, 22) else "unknown"
        try:
            if pkt.app_protocol == "DHCP":
                dhcp = dpkt.dhcp.DHCP(pkt.payload)
                client = dhcp.chaddr[:6].hex(":")
                if unicast(client):
                    info = observations.setdefault(client, {"ip": None, "names": set(), "device_type": "pc"})
                    if dhcp.yiaddr:
                        info["ip"] = local_ip(str(ipaddress.IPv4Address(dhcp.yiaddr)))
                    info["names"].update(clean_name(value) for code, value in dhcp.opts if code == 12)
                if pkt.src_port == 67 and pkt.src_mac in observations:
                    observations[pkt.src_mac]["device_type"] = "router"
            elif pkt.app_protocol == "mDNS" and pkt.src_mac in observations:
                dns = dpkt.dns.DNS(pkt.payload)
                observations[pkt.src_mac]["names"].update(
                    clean_name(record.name) for record in [*dns.an, *dns.ar] if record.type in (1, 28)
                )
            elif pkt.app_protocol == "NetBIOS" and pkt.src_mac in observations and pkt.src_port == 137:
                dns = dpkt.dns.DNS(pkt.payload)
                for record in dns.an:
                    encoded = record.name.split(".", 1)[0].encode("ascii", "ignore")
                    if len(encoded) == 32 and all(65 <= char <= 80 for char in encoded):
                        name = bytes((a - 65) * 16 + b - 65 for a, b in zip(encoded[::2], encoded[1::2]))
                        observations[pkt.src_mac]["names"].add(clean_name(name[:15]))
        except (dpkt.UnpackError, ValueError, AttributeError, IndexError):
            pass
        for info in observations.values():
            info["names"].discard("")
            names = " ".join(info["names"]).casefold()
            if any(label in names for label in ("iphone", "android", "pixel", "ipad", "galaxy")):
                info["device_type"] = "phone"
            elif any(label in names for label in ("camera", "sensor", "esp32", "printer", "thermostat")):
                info["device_type"] = "iot"
            elif any(label in names for label in ("router", "gateway", "access-point")):
                info["device_type"] = "router"
        return observations
