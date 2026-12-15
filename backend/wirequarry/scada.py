"""Classify visible IEC 60870-5-104 activation requests."""
from .analyzer import Recent
from .tls_observations import TcpBuffer

# Command payload sizes with one 3-byte information object address.
COMMAND_SIZE = {45: 1, 46: 1, 47: 1, 48: 3, 49: 3, 50: 5, 51: 4}


def iec104_write(frame):
    # The APCI starts with two 15-bit sequence numbers (I-format).
    if len(frame) < 14 or frame[0] & 1 or frame[2] & 1:
        return False
    command, objects, cause = frame[4:7]
    if objects != 1 or cause != 6 or frame[8:10] == b"\0\0":
        return False
    time_tagged = 58 <= command <= 64
    untimed_type = command - 13 if time_tagged else command
    size = COMMAND_SIZE.get(untimed_type)
    if size is None or len(frame) != 13 + size + (7 if time_tagged else 0):
        return False
    # The select phase has bit 7 set on the command qualifier. Bitstrings have no qualifier.
    if untimed_type != 51 and frame[12 + size] & 0x80:
        return False
    if untimed_type in (46, 47) and frame[13] & 3 not in (1, 2):
        return False
    return True


class ScadaCommands:
    def __init__(self):
        self.buffers = Recent(256)

    def inspect(self, pkt):
        if pkt.dst_port != 2404:
            return
        buffer = self.buffers.get_or_create(pkt.stream_key, TcpBuffer)
        if not buffer.feed(pkt):
            return
        while len(buffer.data) >= 2:
            start, size = buffer.data[:2]
            if start != 0x68 or not 4 <= size <= 253:
                buffer.data = b""
                return
            if len(buffer.data) < size + 2:
                return
            packet, buffer.data = buffer.data[2:size + 2], buffer.data[size + 2:]
            if iec104_write(packet):
                pkt.protocol_events.add("iec104_write")
