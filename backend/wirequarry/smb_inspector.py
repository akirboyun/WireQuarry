"""Read-only recognition of share-enumeration requests in captured SMB2 traffic."""

from dataclasses import dataclass
from struct import unpack_from
from uuid import UUID

from .analyzer import Recent

SMB2_HEADER = 64
MAX_FRAME = 128 * 1024
SRVSVC = UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188")
PIPE_TRANSCEIVE = 0x0011C017


@dataclass
class Stream:
    data: bytes = b""
    next_seq: int | None = None

    def feed(self, sequence, data):
        end = (sequence + len(data)) % 2**32
        if self.next_seq is not None:
            delta = (sequence - self.next_seq + 2**31) % 2**32 - 2**31
            if delta < 0:
                data = data[-delta:]
                if not data:
                    return
            elif delta > 0:
                self.data = b""
        self.next_seq = end
        self.data += data
        while len(self.data) >= 4:
            size = int.from_bytes(self.data[:4], "big")
            if not 0 < size <= MAX_FRAME:
                self.data = b""
                return
            if len(self.data) < 4 + size:
                return
            frame, self.data = self.data[4:4 + size], self.data[4 + size:]
            yield frame


def smb2_parts(frame):
    while len(frame) >= SMB2_HEADER and frame[:6] == b"\xfeSMB\x40\x00":
        command, _, flags, next_command = unpack_from("<HHII", frame, 12)
        if next_command and not (SMB2_HEADER <= next_command <= len(frame) - SMB2_HEADER and next_command % 8 == 0):
            return
        yield command, flags, frame[:next_command] if next_command else frame
        if not next_command:
            return
        frame = frame[next_command:]


def smb_pipe_item(command, flags, part):
    if flags & 1 or len(part) < SMB2_HEADER + 48:
        return None
    structure = unpack_from("<H", part, SMB2_HEADER)[0]
    if command == 9 and structure == 49:
        offset, count = unpack_from("<HI", part, 66)
        file_id, minimum = part[80:96], 112
    elif command == 11 and len(part) >= 120 and structure == 57 and unpack_from("<I", part, 68)[0] == PIPE_TRANSCEIVE:
        offset, count = unpack_from("<II", part, 88)
        file_id, minimum = part[72:88], 120
    else:
        return None
    if count and minimum <= offset and offset + count <= len(part) and file_id != b"\xff" * 16:
        return (part[36:48], file_id), part[offset:offset + count]
    return None


def pipe_messages(frame):
    for command, flags, part in smb2_parts(frame):
        if item := smb_pipe_item(command, flags, part):
            yield item


def binding_contexts(pdu, endian, limit, interface=SRVSVC, version=(3, 0)):
    if limit < 28:
        return None
    at, contexts = 28, {}
    identifier = interface.bytes_le if endian == "<" else interface.bytes
    for _ in range(pdu[24]):
        if at + 24 > limit:
            return None
        context, syntaxes = unpack_from(endian + "HB", pdu, at)
        end = at + 24 + syntaxes * 20
        if not syntaxes or end > limit:
            return None
        contexts[context] = pdu[at + 4:at + 20] == identifier and unpack_from(endian + "HH", pdu, at + 20) == version
        at = end
    return contexts


class SmbInspector:
    def __init__(self):
        self.streams = Recent(128)
        self.pipes = Recent(2048)

    def share_enumeration(self, pkt):
        if pkt.dst_port != 445 or pkt.seq is None or pkt.details.get("ip_fragmented"):
            return False
        stream = self.streams.get_or_create(pkt.stream_key, Stream)
        matched = False
        for frame in stream.feed(pkt.seq, pkt.payload):
            for pipe, pdu in pipe_messages(frame):
                if len(pdu) < 24 or pdu[:2] != b"\x05\x00" or pdu[3] & 3 != 3:
                    continue
                if pdu[4:8] not in (b"\0\0\0\0", b"\x10\0\0\0"):
                    continue
                endian = "<" if pdu[4] == 0x10 else ">"
                size, auth = unpack_from(endian + "HH", pdu, 8)
                limit = size - auth - (8 if auth else 0)
                if size != len(pdu) or limit < 24:
                    continue
                key = (pkt.stream_key, pipe)
                if pdu[2] in (11, 14):
                    binding = binding_contexts(pdu, endian, limit)
                    if binding is None:
                        continue
                    contexts = self.pipes.get_or_create(key, set)
                    if pdu[2] == 11:
                        contexts.clear()
                    for context, srvsvc in binding.items():
                        contexts.discard(context)
                        if srvsvc and len(contexts) < 64:
                            contexts.add(context)
                elif pdu[2] == 0:
                    context, operation = unpack_from(endian + "HH", pdu, 20)
                    if operation == 15 and context in self.pipes.get(key, ()):
                        matched = True
        return matched
