"""Track overlapping, slowly progressing HTTP/1 request headers."""
import re
from dataclasses import dataclass

from .analyzer import Recent

REQUEST_LINE = re.compile(rb"[A-Z]{3,16} [!-~]+ HTTP/1\.[01]")
HEADER_FIELD = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:")
IDLE_LIMIT = 60
MIN_AGE = 10
MIN_CONNECTIONS = 101


@dataclass
class IncompleteRequest:
    server: tuple
    first: float
    last: float
    size: int
    updates: int = 0


class SlowHttp:
    def __init__(self):
        self.pending = Recent(4096)
        self.servers = Recent(1024)
        self.reported = Recent(1024)

    def clear(self, stream, server=None):
        state = self.pending.get(stream)
        if state and (server is None or state.server == server):
            self.pending.pop(stream)
        else:
            return
        if state and (concurrent := self.servers.get(state.server)) is not None:
            concurrent.pop(stream, None)

    def partial(self, pkt, data):
        line, end, header = data.partition(b"\r\n")
        if not end or not REQUEST_LINE.fullmatch(line):
            self.clear(pkt.stream_key, pkt.endpoint(False))
            return
        if not HEADER_FIELD.match(header):
            return
        key, server = pkt.stream_key, pkt.endpoint(False)
        if key not in self.pending and len(self.pending) == self.pending.limit:
            self.clear(next(iter(self.pending)))
        state = self.pending.get_or_create(key, lambda: IncompleteRequest(server, pkt.ts, pkt.ts, len(data)))
        if state.server != server:
            return
        if pkt.ts - state.last > IDLE_LIMIT:
            self.clear(key)
            self.pending.get_or_create(key, lambda: IncompleteRequest(server, pkt.ts, pkt.ts, len(data)))
            return
        if state.size >= len(data) or pkt.ts <= state.last:
            return
        if pkt.ts - state.last >= 1:
            state.updates += 1
        state.last, state.size = pkt.ts, len(data)
        if state.updates < 2 or pkt.ts - state.first < MIN_AGE:
            return
        concurrent = self.servers.get_or_create(server, dict)
        concurrent[key] = pkt.ts
        expired = [stream for stream, ts in concurrent.items() if pkt.ts - ts > IDLE_LIMIT]
        for stream in expired:
            concurrent.pop(stream)
        if len(concurrent) >= MIN_CONNECTIONS and pkt.ts - self.reported.get(server, float("-inf")) >= IDLE_LIMIT:
            self.reported.get_or_create(server, lambda: pkt.ts)
            self.reported[server] = pkt.ts
            pkt.protocol_events.add("http_slow_headers")
