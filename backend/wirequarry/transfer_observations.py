"""Passive accounting for observed plaintext SMTP and FTP transfers."""
import re
from dataclasses import dataclass, field
from ipaddress import ip_address

from .analyzer import Recent
from .tls_observations import TcpBuffer

FTP_TUPLE = re.compile(rb"(\d{1,3},){5}\d{1,3}")
FTP_EXTENDED = re.compile(rb"([!-~])\1\1(\d{1,5})\1")


def ftp_ports(line, client):
    command, _, argument = line.partition(b" ")
    if command in (b"227", b"PORT") and (match := FTP_TUPLE.search(argument)):
        parts = tuple(map(int, match[0].split(b",")))
        if all(value <= 255 for value in parts):
            if command == b"227" or bytes(parts[:4]) == ip_address(client).packed:
                return command == b"PORT", int.from_bytes(bytes(parts[4:]), "big")
    if command == b"229" and (match := FTP_EXTENDED.search(argument)):
        return False, int(match[2])
    if command == b"EPRT" and len(argument) > 1:
        fields = argument.split(argument[:1])
        if len(fields) == 5 and fields[1] in (b"1", b"2") and fields[2] == client.encode() and fields[3].isdigit():
            return True, int(fields[3])
    return None


def lines(buffer, pkt):
    expected = buffer.next_seq
    lost = expected is not None and 0 < (pkt.seq - expected) % 2**32 < 2**31
    if not buffer.feed(pkt):
        return False, ()
    complete = buffer.data.split(b"\r\n")
    buffer.data = complete.pop()
    if len(buffer.data) > 65536:
        buffer.data = b""
        lost = True
    return lost, complete


@dataclass
class FtpControl:
    plan: tuple | None = None
    transfer_key: tuple | None = None
    buffers: dict = field(default_factory=dict)
    secured: bool = False


@dataclass
class FtpData:
    started: float
    stream: str | None = None
    next_seq: int | None = None
    bucket: int | None = None
    count: int = 0


@dataclass
class SmtpConversation:
    buffers: dict = field(default_factory=dict)
    mode: str = ""
    octets: int = 0
    valid: bool = False


class TransferObservations:
    def __init__(self, events):
        self.ftp_enabled = "ftp_upload_large" in events
        self.smtp_enabled = "smtp_bulk_commit" in events
        self.ftp = Recent(512)
        self.uploads = Recent(1024)
        self.smtp = Recent(512)
        self.mail = Recent(8192)

    def inspect(self, pkt):
        if self.ftp_enabled:
            if 21 in (pkt.src_port, pkt.dst_port):
                self.ftp_control(pkt)
            elif self.uploads:
                self.ftp_data(pkt)
        if self.smtp_enabled and (pkt.src_port in (25, 587) or pkt.dst_port in (25, 587)):
            self.smtp_data(pkt)

    def ftp_control(self, pkt):
        from_client = pkt.dst_port == 21
        client, server = (pkt.src_ip, pkt.dst_ip) if from_client else (pkt.dst_ip, pkt.src_ip)
        if not client or not server:
            return
        control = self.ftp.get_or_create(pkt.stream_key, FtpControl)
        if control.secured:
            return
        buffer = control.buffers.setdefault(from_client, TcpBuffer())
        lost, complete = lines(buffer, pkt)
        if lost:
            self.uploads.pop(control.transfer_key, None)
            control.plan = control.transfer_key = None
        for line in complete:
            command = line.split(b" ", 1)[0].upper()
            if from_client and command in (b"PORT", b"EPRT") or not from_client and command in (b"227", b"229"):
                if plan := ftp_ports(line, client):
                    control.plan = plan if 0 < plan[1] <= 65535 else None
            elif from_client and command in (b"STOR", b"STOU") and control.plan:
                control.transfer_key = (*control.plan, client, server)
                self.uploads.get_or_create(control.transfer_key, lambda: None)
                self.uploads[control.transfer_key] = FtpData(pkt.ts)
                control.plan = None
            elif not from_client and (command == b"234" or command in (b"226", b"250") or command[:1] in (b"4", b"5")):
                self.uploads.pop(control.transfer_key, None)
                control.transfer_key = None
                if command == b"234":
                    control.secured = True
                    return

    def ftp_data(self, pkt):
        for active, port in ((True, pkt.src_port), (False, pkt.dst_port)):
            key = active, port, pkt.src_ip, pkt.dst_ip
            if key not in self.uploads:
                continue
            data = self.uploads[key]
            if pkt.ts < data.started or data.stream not in (None, pkt.stream_key):
                continue
            if data.stream is None and pkt.ts - data.started > 60:
                self.uploads.pop(key)
                continue
            data.stream = pkt.stream_key
            amount = len(pkt.payload)
            if data.next_seq is not None:
                overlap = (data.next_seq - pkt.seq + 2**31) % 2**32 - 2**31
                amount -= max(0, overlap)
            if amount <= 0:
                return
            data.next_seq = (pkt.seq + len(pkt.payload)) % 2**32
            bucket = int(pkt.ts // 60)
            if data.bucket != bucket:
                data.bucket, data.count = bucket, 0
            before = data.count
            data.count += amount
            if before <= 50_000_000 < data.count:
                pkt.protocol_events.add("ftp_upload_large")
            self.uploads.move_to_end(key)
            return

    def smtp_data(self, pkt):
        state = self.smtp.get_or_create(pkt.stream_key, SmtpConversation)
        if state.mode == "secured":
            return
        from_client = pkt.dst_port in (25, 587)
        buffer = state.buffers.setdefault(from_client, TcpBuffer())
        lost, complete = lines(buffer, pkt)
        if lost and state.mode in ("data", "commit", "wait"):
            state.valid = False
        for line in complete:
            command = line.upper()
            if from_client:
                if state.mode == "data":
                    if line == b".":
                        state.mode = "commit"
                    else:
                        state.octets += len(line) + 2 - int(line.startswith(b".."))
                elif command == b"DATA":
                    state.mode, state.octets, state.valid = "wait", 0, True
                elif command == b"STARTTLS":
                    state.mode = "starttls"
                elif command == b"RSET":
                    state.mode = ""
                continue
            if len(command) < 4 or command[3:4] != b" ":
                continue
            if state.mode == "starttls" and command.startswith(b"220 "):
                state.mode = "secured"
                return
            if state.mode == "wait" and command.startswith(b"354 "):
                state.mode = "data"
            elif state.mode == "commit":
                if state.valid and command.startswith(b"250 "):
                    key = pkt.dst_ip, pkt.src_ip, int(pkt.ts // 300)
                    item = self.mail.get_or_create(key, lambda: [0, 0, False])
                    item[0] += 1
                    item[1] += state.octets
                    if item[0] > 50 and item[1] > item[0] * 100_000 and not item[2]:
                        pkt.protocol_events.add("smtp_bulk_commit")
                        item[2] = True
                state.mode = ""
