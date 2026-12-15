import socket

import dpkt

from wirequarry.analyzer import Packet
from wirequarry.device_identifier import DeviceIdentifier, vendor_for


def test_dhcp_and_vendor():
    pkt = Packet(3, 240, 1, src_mac="b8:27:eb:00:00:01", src_ip="192.168.2.1",
                 src_port=67, dst_port=68, app_protocol="DHCP")
    chaddr = bytes.fromhex("020000000001")
    pkt.payload = bytes(dpkt.dhcp.DHCP(chaddr=chaddr, yiaddr=int.from_bytes(socket.inet_aton("192.168.2.5"), "big"),
                                     opts=[(12, b"iphone-tester")]))
    items = DeviceIdentifier().on_packet(pkt)
    assert items["02:00:00:00:00:01"] == {"ip": "192.168.2.5", "names": {"iphone-tester"}, "device_type": "phone"}
    assert items[pkt.src_mac]["device_type"] == "router"
    assert "Raspberry Pi" in vendor_for(pkt.src_mac)
    assert vendor_for("02:00:00:00:00:01") == "Yerel MAC"


def test_arp_and_broadcast():
    pkt = Packet(3, 42, 1, src_mac="02:00:00:00:00:01", dst_mac="ff:ff:ff:ff:ff:ff",
                 src_ip="192.168.2.5", protocol="ARP", app_protocol="ARP")
    items = DeviceIdentifier().on_packet(pkt)
    assert list(items) == [pkt.src_mac]
    assert items[pkt.src_mac]["ip"] == pkt.src_ip
