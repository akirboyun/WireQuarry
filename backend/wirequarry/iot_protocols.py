"""Passive recognition only. Never decrypt discovery data or contact a peer."""
import ipaddress
import json
import re
import zlib


def delivery(mac, linktype=1):
    if linktype != 1 or not mac or mac == '00:00:00:00:00:00':
        return 'unknown'
    if mac == 'ff:ff:ff:ff:ff:ff':
        return 'broadcast'
    return 'multicast' if int(mac[:2], 16) & 1 else 'unicast'


def local(address):
    if not address:
        return False
    ip = ipaddress.ip_address(address)
    return ip.is_multicast or ip.is_private or address == '255.255.255.255'


def discovery(pkt):
    if pkt.protocol != 'UDP' or not ({pkt.src_port, pkt.dst_port} & {6666, 6667, 7000, 20002, 54321, 1900}):
        return None
    if not local(pkt.src_ip) or not local(pkt.dst_ip):
        return None
    data = pkt.payload
    ports = (pkt.src_port, pkt.dst_port)
    if any(p in (6666, 6667, 7000) for p in ports):
        if (len(data) > 24 and data.startswith(bytes.fromhex('000055aa'))
                and data.endswith(bytes.fromhex('0000aa55'))
                and int.from_bytes(data[12:16], 'big') == len(data) - 16
                and zlib.crc32(data[:-8]) == int.from_bytes(data[-8:-4], 'big')):
            return 'Tuya 55AA'
        if (len(data) > 50 and data.startswith(bytes.fromhex('000066990000'))
                and data.endswith(bytes.fromhex('00009966'))
                and int.from_bytes(data[14:18], 'big') == len(data) - 22):
            return 'Tuya 6699'
    if 20002 in ports and 16 < len(data) <= 16384 and int.from_bytes(data[4:6], 'big') == len(data)-16:
        try:
            result = json.loads(data[16:].decode())['result']
            if (isinstance(result.get('device_model'), str) and result['device_model']
                    and str(result.get('device_type')).startswith(('SMART.', 'IOT.'))):
                return 'TP-Link'
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            return None
    if (54321 in ports and len(data) >= 32 and data[:2] == b'!1'
            and int.from_bytes(data[2:4], 'big') == len(data)
            and (len(data) == 32 or len(data) % 16 == 0)):
        return 'Xiaomi miIO'
    if 1900 in ports and data.startswith((b'NOTIFY * HTTP/1.1\r\n', b'HTTP/1.1 200 OK\r\n')):
        if re.search(rb'(?im)^usn:\s*uuid:', data[:4096]) and re.search(rb'(?im)^(nt|st):', data[:4096]):
            return 'SSDP'
    return None


def device_signal(pkt, kind):
    # A phone can send discovery probes. Never infer its type from those probes.
    if not kind:
        return False
    if kind.startswith('Tuya'):
        return pkt.dst_port in (6666, 6667) and delivery(pkt.dst_mac, pkt.linktype) in ('broadcast', 'multicast')
    return kind == 'TP-Link' or (kind == 'Xiaomi miIO' and pkt.src_port == 54321 and pkt.payload[8:12] != b'\xff'*4)


def infer(names, vendor, signals):
    labels = ' '.join(names).casefold()
    if any(word in labels for word in ('iphone', 'android', 'pixel', 'ipad', 'galaxy')):
        return 'phone'
    if any(word in labels for word in ('router', 'gateway', 'access-point')):
        return 'router'
    if (signals or any(word in labels for word in ('camera', 'sensor', 'esp32', 'printer', 'thermostat', 'smartplug'))
            or (any(word in (vendor or '').casefold() for word in ('tuya', 'espressif', 'shelly'))
                and any(word in labels for word in ('lwip', 'esp-', 'bulb', 'plug')))):
        return 'iot'
    if any(word in labels for word in ('macbook', 'desktop-', 'laptop-', 'imac')):
        return 'pc'
    return 'unknown'
