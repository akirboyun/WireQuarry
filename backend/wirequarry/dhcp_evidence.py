"""Read DHCPv4 evidence from visible capture frames without changing IP endpoints."""
from ipaddress import IPv4Address
from struct import error as StructError

import dpkt

from . import queries
from .capture import Frame, decode
from .device_identifier import clean_name
from .models import packets

MESSAGES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK",
            6: "NAK", 7: "Release", 8: "Inform", 9: "ForceRenew", 10: "LeaseQuery"}


def read_message(raw, row):
    if row.raw_ref is None or not row.captured_length:
        return None
    raw.seek(row.raw_ref)
    data = raw.read(row.captured_length)
    if len(data) != row.captured_length:
        return None
    try:
        msg = dpkt.dhcp.DHCP(decode(Frame(row.ts, row.length, row.linktype, data)).payload)
        options = dict(msg.opts)
        kind = options.get(53, b"")
        if msg.magic != dpkt.dhcp.DHCP_MAGIC or len(kind) != 1:
            return None
        client = msg.chaddr[:6] if msg.hrd == 1 and msg.hln == 6 else None
        requested = options.get(50, b"")
        return (client, kind[0], clean_name(options.get(12, b"")) or None,
                str(IPv4Address(requested)) if len(requested) == 4 else None)
    except (dpkt.UnpackError, StructError, ValueError, IndexError, TypeError):
        return None


def evidence(conn, directory, sid, packet_id, hidden):
    p = packets.c
    cols = (p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length)
    scope = queries.packet_query(sid, hidden, protocol="DHCP")
    row = conn.execute(scope.where(p.id == packet_id).with_only_columns(
        *cols, p.src_mac, p.src_ip, scope.selected_columns.src_device_name,
        maintain_column_froms=True)).one_or_none()
    if not row:
        return None
    try:
        raw = (directory / f"{sid}.frames").open("rb")
    except FileNotFoundError:
        return None
    with raw:
        current = read_message(raw, row)
        if not current:
            return None
        client, kind, hostname, requested = current
        result = dict(source_name=row.src_device_name if row.src_device_name != row.src_ip else None,
                      source_mac=row.src_mac, source_ip=row.src_ip, requested_ip=requested,
                      client_mac=client.hex(":") if client else None, message_type=MESSAGES.get(kind, str(kind)),
                      hostname=hostname, previous_hostname=None, previous_packet_id=None)
        if not client or not any(client):
            return result
        # A DHCP relay can have a different Ethernet source. Match DHCP chaddr.
        history = queries.packet_query(sid, hidden, protocol="DHCP", include_device_names=False)
        history = history.where(p.id < row.id, p.dst_port == 67).with_only_columns(*cols).order_by(p.id.desc())
        for prior in conn.execute(history):
            message = read_message(raw, prior)
            if message and message[0] == client and message[1] in (1, 3) and message[2]:
                result.update(previous_hostname=message[2], previous_packet_id=prior.id)
                break
        return result
