"""Passive NTLM and Windows management observations in visible protocol messages."""
from base64 import b64decode
from binascii import Error
from dataclasses import dataclass, field
from hashlib import blake2s
from secrets import token_bytes
from struct import unpack_from
from uuid import UUID

from .analyzer import Recent
from .smb_inspector import Stream as SmbStream, binding_contexts, smb2_parts, smb_pipe_item
from .tls_observations import TcpBuffer

IWbemServices = UUID("9556dc99-828c-11cf-a37e-00aa003240c7")
SCMR = UUID("367abb81-9844-35f1-ad32-98f038001003")
NDR32 = UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
NTLM_SIGNATURE = b"NTLMSSP\0"
AUTH_WINDOW = 30
RPC_DREP = {b"\x10\0\0\0": "<", b"\0\0\0\0": ">"}
MAX_AUTH_TOKEN = 16_384


def http_ntlm_value(value):
    scheme, _, credential = value.strip().partition(" ")
    if scheme.lower() not in {"ntlm", "negotiate"} or not 0 < len(credential.strip()) <= MAX_AUTH_TOKEN:
        return None
    try:
        return b64decode(credential.strip(), validate=True)
    except (Error, ValueError):
        return None


def ntlm_message(blob):
    offset = blob.find(NTLM_SIGNATURE)
    if offset < 0:
        return None
    message = blob[offset:]
    if len(message) < 32:
        return None
    kind = unpack_from("<I", message, 8)[0]
    if kind == 2:
        challenge = message[24:32]
        return (kind, challenge) if any(challenge) else None
    if kind == 3 and len(message) >= 64:
        size, _, start = unpack_from("<HHI", message, 20)
        if size >= 48 and 64 <= start <= len(message) - size:
            response = message[start:start + size]
            # NTLMv2 client challenge version and reserved fields.
            if response[16:24] == b"\x01\x01\0\0\0\0\0\0" and response[40:44] == b"\0" * 4:
                return kind, response
    return None


class NtlmRelay:
    def __init__(self):
        self.challenges = Recent(8192)
        self.proofs = Recent(8192)
        self.key = token_bytes(32)

    def inspect_http(self, pkt, value, response):
        self.inspect(pkt, http_ntlm_value(value), response, "http")

    def inspect(self, pkt, blob, response, carrier):
        if not (blob and pkt.src_ip and pkt.dst_ip and pkt.src_ip != pkt.dst_ip):
            return
        message = ntlm_message(blob)
        client = pkt.endpoint(not response)
        server = pkt.endpoint(response)
        key = carrier, pkt.stream_key, client, server
        if not message:
            return
        kind, value = message
        if response and kind == 2:
            self.challenges.get_or_create(key, lambda: None)
            self.challenges[key] = pkt.ts, value
        elif not response and kind == 3:
            offered = self.challenges.pop(key, None)
            if offered is None or not 0 <= pkt.ts - offered[0] <= AUTH_WINDOW:
                return
            digest = blake2s(value, key=self.key, digest_size=16).digest()
            peers = self.proofs.get_or_create((offered[1], digest), lambda: Recent(16))
            for other, timestamp in peers.items():
                _, _, source, target = other
                if (0 <= pkt.ts - timestamp <= AUTH_WINDOW and
                        (source[0] == server[0] or target[0] == client[0]) and
                        len({source[0], target[0], client[0], server[0]}) == 3):
                    pkt.protocol_events.add("ntlm_relay_chain")
                    break
            peers.get_or_create(key, lambda: pkt.ts)


def rpc_header(pdu):
    if len(pdu) < 16 or pdu[:2] != b"\x05\0":
        return None
    endian = RPC_DREP.get(pdu[4:8])
    if endian is None:
        return None
    size, auth, call = unpack_from(endian + "HHI", pdu, 8)
    if size < 16 or size != len(pdu):
        return None
    limit = size
    if auth:
        trailer = size - auth - 8
        if trailer < 16:
            return None
        # The stub is encrypted at packet privacy. Never inspect those bytes.
        if pdu[trailer + 1] not in (1, 2, 3, 4, 5):
            return None
        limit = trailer - pdu[trailer + 2]
        if limit < 16:
            return None
    return endian, pdu[2], pdu[3], call, limit


def ack_contexts(pdu, endian, limit, offered):
    if limit < 30:
        return None
    address_len = unpack_from(endian + "H", pdu, 24)[0]
    offset = (26 + address_len + 3) & ~3
    if offset + 4 > limit:
        return None
    count = pdu[offset]
    offset += 4
    if count != len(offered) or offset + count * 24 > limit:
        return None
    syntax = NDR32.bytes_le if endian == "<" else NDR32.bytes
    return {key for index, (key, expected) in enumerate(offered.items()) if expected and
            pdu[offset + index * 24:offset + index * 24 + 2] == b"\0\0" and
            pdu[offset + index * 24 + 4:offset + index * 24 + 20] == syntax}


def rpc_request(pdu, header):
    endian, kind, flags, _, limit = header
    offset = 40 if flags & 0x80 else 24
    if kind != 0 or flags & 3 != 3 or limit <= offset:
        return None
    context, opnum = unpack_from(endian + "HH", pdu, 20)
    return context, opnum, pdu[offset:limit]


def wmi_process_create(stub, endian):
    codec = "utf-16-le" if endian == "<" else "utf-16-be"
    object_found = False
    for at in range(0, min(4096, len(stub) - 11), 4):
        maximum, byte_count, words = unpack_from(endian + "III", stub, at)
        if not 0 < words == maximum <= 1024 or words * 2 != byte_count or at + 12 + byte_count > len(stub):
            continue
        try:
            value = stub[at + 12:at + 12 + byte_count].decode(codec).rstrip("\0").casefold()
        except UnicodeDecodeError:
            continue
        if value.rsplit(":", 1)[-1] == "win32_process":
            object_found = True
        elif object_found and value == "create":
            return True
    return False


@dataclass
class RpcConversation:
    client: tuple | None = None
    directions: dict = field(default_factory=dict)
    offered: dict = field(default_factory=dict)
    accepted: set = field(default_factory=set)


class WmiCalls:
    def __init__(self):
        self.streams = Recent(512)

    def inspect(self, pkt):
        identity = pkt.stream_key
        payload = pkt.payload
        if identity not in self.streams and not (payload[:1] == b"\x05" and (len(payload) == 1 or payload[1] == 0)):
            return
        state = self.streams.get_or_create(identity, RpcConversation)
        origin = pkt.endpoint(True)
        buffer = state.directions.setdefault(origin, TcpBuffer())
        before = buffer.next_seq
        if not buffer.feed(pkt):
            return
        if before is not None and 0 < (pkt.seq - before) % 2**32 < 2**31:
            state.offered.clear()
            state.accepted.clear()
        while len(buffer.data) >= 16:
            order = RPC_DREP.get(buffer.data[4:8])
            if buffer.data[:2] != b"\x05\0" or order is None:
                buffer.data = b""
                return
            size = unpack_from(order + "H", buffer.data, 8)[0]
            if size < 16:
                buffer.data = b""
                return
            if len(buffer.data) < size:
                return
            pdu, buffer.data = buffer.data[:size], buffer.data[size:]
            if header := rpc_header(pdu):
                self.message(pkt, state, origin, pdu, header)

    def message(self, pkt, state, origin, pdu, header):
        endian, kind, flags, call, limit = header
        if flags & 3 != 3:
            return
        if kind in (11, 14) and (state.client is None or origin == state.client):
            offered = binding_contexts(pdu, endian, limit, IWbemServices, (0, 0))
            if offered is None or len(offered) > 64:
                return
            state.client = origin
            if kind == 11:
                state.accepted.clear()
                state.offered.clear()
            if len(state.offered) >= 16:
                state.offered.clear()
            state.offered[call] = offered
        elif kind in (12, 15) and origin != state.client and (offered := state.offered.pop(call, None)):
            if (accepted := ack_contexts(pdu, endian, limit, offered)) is not None:
                state.accepted.difference_update(offered.keys())
                state.accepted.update(accepted)
        elif origin == state.client and (request := rpc_request(pdu, header)):
            context, opnum, stub = request
            if context in state.accepted and opnum in (24, 25) and wmi_process_create(stub, endian):
                pkt.protocol_events.add("wmi_process_create")


def smb_security_blob(part, response):
    offset_at, structure, lowest = (68, 9, 72) if response else (76, 25, 88)
    if len(part) < lowest or unpack_from("<H", part, 64)[0] != structure:
        return None
    offset, size = unpack_from("<HH", part, offset_at)
    return part[offset:offset + size] if size and lowest <= offset <= len(part) - size else None


def smb_create_name(part):
    if len(part) < 120 or part[64:66] != b"\x39\x00":
        return None
    offset, size = unpack_from("<HH", part, 108)
    if not size or size % 2 or not 120 <= offset <= len(part) - size:
        return None
    try:
        return part[offset:offset + size].decode("utf-16-le").casefold().rsplit("\\", 1)[-1]
    except UnicodeDecodeError:
        return None


def scm_service_name(stub, endian):
    # NDR32 RCreateServiceW begins with a context handle and a conformant varying name.
    if len(stub) < 32:
        return None
    maximum, offset, length = unpack_from(endian + "III", stub, 20)
    if offset or not 1 <= length <= min(maximum, 257) or 32 + length * 2 > len(stub):
        return None
    try:
        name = stub[32:32 + length * 2].decode("utf-16-le" if endian == "<" else "utf-16-be")
    except UnicodeDecodeError:
        return None
    return name[:-1].casefold() if name.endswith("\0") else None


class SmbWindowsCalls:
    def __init__(self, ntlm, psexec):
        self.ntlm = ntlm
        self.psexec = psexec
        self.streams = Recent(256)
        self.opens = Recent(2048)
        self.files = Recent(2048)
        self.rpc = Recent(2048)
        self.uploads = Recent(2048)

    def inspect(self, pkt):
        if 445 not in (pkt.src_port, pkt.dst_port):
            return
        key = pkt.stream_key, pkt.endpoint(True)
        stream = self.streams.get_or_create(key, SmbStream)
        previous = stream.next_seq
        if previous is not None and 0 < (pkt.seq - previous) % 2**32 < 2**31:
            # File and RPC identifiers are connection-scoped. A gap may hide a handle reuse.
            for state in (self.opens, self.files, self.rpc):
                for old in [item for item in state if item[0] == pkt.stream_key]:
                    state.pop(old)
        for frame in stream.feed(pkt.seq, pkt.payload):
            for command, flags, part in smb2_parts(frame):
                response = bool(flags & 1)
                if response != (pkt.src_port == 445):
                    continue
                if self.ntlm is not None and command == 1 and (blob := smb_security_blob(part, response)):
                    self.ntlm.inspect(pkt, blob, response, ("smb", part[40:48]))
                if self.psexec:
                    self.psexec_observe(pkt, command, flags, response, part)

    def psexec_observe(self, pkt, command, flags, response, part):
        stream = pkt.stream_key
        session = part[40:48]
        message = part[24:32]
        if command == 5:
            key = stream, session, message
            if not response:
                name = smb_create_name(part)
                if name in {"psexesvc.exe", "svcctl"}:
                    self.opens.get_or_create(key, lambda: name)
            elif (name := self.opens.pop(key, None)) and part[8:12] == b"\0" * 4 and part[64:66] == b"\x59\0" and len(part) >= 152:
                self.files.get_or_create((stream, session, part[128:144]), lambda: name)
        elif command == 6 and not response and len(part) >= 88 and part[64:66] == b"\x18\0":
            key = stream, session, part[72:88]
            self.files.pop(key, None)
            self.rpc.pop(key, None)
        elif not response and (item := smb_pipe_item(command, flags, part)):
            (_, file_id), payload = item
            key = stream, session, file_id
            name = self.files.get(key)
            if command == 9 and name == "psexesvc.exe" and part[72:80] == b"\0" * 8 and payload.startswith(b"MZ"):
                peers = pkt.src_ip, pkt.dst_ip
                self.uploads.get_or_create(peers, lambda: None)
                self.uploads[peers] = pkt.ts
            elif name == "svcctl":
                self.scm_call(pkt, key, payload)

    def scm_call(self, pkt, pipe, pdu):
        if not (header := rpc_header(pdu)):
            return
        endian, kind, flags, _, limit = header
        if flags & 3 != 3:
            return
        if kind in (11, 14):
            if offered := binding_contexts(pdu, endian, limit, SCMR, (2, 0)):
                contexts = self.rpc.get_or_create(pipe, set)
                if kind == 11:
                    contexts.clear()
                for context, scm in offered.items():
                    contexts.discard(context)
                    if scm and len(contexts) < 64:
                        contexts.add(context)
        elif request := rpc_request(pdu, header):
            context, opnum, stub = request
            upload = self.uploads.get((pkt.src_ip, pkt.dst_ip))
            if (upload is not None and 0 <= pkt.ts - upload <= 300 and
                    opnum == 12 and context in self.rpc.get(pipe, ()) and scm_service_name(stub, endian) == "psexesvc"):
                pkt.protocol_events.add("psexec_service_install")
