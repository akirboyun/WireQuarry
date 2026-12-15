import importlib
import inspect
import pkgutil
from collections import OrderedDict
from dataclasses import dataclass, field

from . import plugins


class BaseAnalyzer:
    def on_packet(self, pkt):
        pass

    def on_flow_end(self, flow):
        pass

    def finalize(self):
        pass


def discover():
    for info in pkgutil.iter_modules(plugins.__path__, plugins.__name__ + "."):
        module = importlib.import_module(info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ == info.name and issubclass(cls, BaseAnalyzer):
                yield cls()


class Recent(OrderedDict):
    """Bounded state for passive analysis of streams and traffic windows."""

    def __init__(self, limit):
        super().__init__()
        self.limit = limit

    def get_or_create(self, key, factory):
        if key not in self:
            self[key] = factory()
            if len(self) > self.limit:
                self.popitem(last=False)
        else:
            self.move_to_end(key)
        return self[key]


@dataclass(slots=True)
class Packet:
    ts: float
    length: int
    linktype: int
    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str = "Ethernet"
    app_protocol: str = "Ethernet"
    flags: str = ""
    seq: int | None = None
    ack: int | None = None
    payload: bytes = b""
    payload_offset: int | None = None
    details: dict = field(default_factory=dict)
    stream_key: str = ""
    protocol_events: set[str] = field(default_factory=set)

    def endpoint(self, source):
        if source:
            return (self.src_ip or self.src_mac or "", self.src_port or 0)
        return (self.dst_ip or self.dst_mac or "", self.dst_port or 0)
