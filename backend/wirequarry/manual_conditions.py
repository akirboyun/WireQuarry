from functools import lru_cache
from ipaddress import ip_address, ip_network
from math import floor
from typing import Annotated, Literal

from pydantic import BaseModel, Field, model_validator
from sqlalchemy import and_, func, or_, true

from .search_text import fold

MAX_CONDITIONS = 12
MAX_LIST_ITEMS = 24
MatchMode = Literal["all", "any"]
RuleKind = Literal["packet", "window", "event"]
ProtocolEvent = Literal[
    "smb_share_enum", "tls_no_sni", "dns_zone_transfer", "dns_long_cname",
    "ssh_nonstandard", "http_basic_auth", "ftp_cleartext_auth",
    "http_proxy_connect",
]
WindowMetric = Literal["packets", "bytes", "unique_src_ips", "unique_dst_ips", "unique_src_ports", "unique_dst_ports", "unique_flows", "interval_cv"]
CatalogMetric = Literal[WindowMetric, "unique_src_macs", "average_length", "length_stddev", "interval_stddev",
                        "silence", "bytes_growth", "tls_failure_ratio", "average_flow_duration", "half_open", "concurrency"]
WindowGroup = Literal["capture", "source_ip", "destination_ip", "flow"]
FieldName = Literal[
    "app_protocol", "protocol", "src_ip", "dst_ip", "src_mac", "dst_mac",
    "src_port", "dst_port", "length", "flags", "src_network", "dst_network", "direction", "utc_hour",
]
Operator = Literal["equals", "not_equals", "contains", "gte", "lte", "between", "one_of", "in_cidr", "not_in_cidr"]
NUMERIC_FIELDS = {"src_port": 65535, "dst_port": 65535, "length": 2**32 - 1, "utc_hour": 23}
IP_FIELDS = {"src_ip", "dst_ip"}
NETWORK_FIELDS = {"src_network", "dst_network"}
NETWORKS = {"local", "public", "special"}
DIRECTIONS = {
    ("local", "public"): "outbound", ("public", "local"): "inbound",
    ("local", "local"): "internal", ("public", "public"): "external",
}
LOCAL_NETWORKS = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
TEXT_OPERATORS = {"equals", "not_equals", "contains", "one_of"}
NUMERIC_OPERATORS = {"equals", "not_equals", "gte", "lte", "between", "one_of"}


@lru_cache(maxsize=32768)
def address(value):
    try:
        return ip_address(value) if value is not None else None
    except ValueError:
        return None


@lru_cache(maxsize=512)
def network(value):
    try:
        return ip_network(value, strict=False) if value and "/" in value else None
    except ValueError:
        return None


@lru_cache(maxsize=32768)
def address_class(value):
    parsed = address(value)
    if parsed is None:
        return None
    parsed = getattr(parsed, "ipv4_mapped", None) or parsed
    if parsed.is_link_local or any(parsed in subnet for subnet in LOCAL_NETWORKS):
        return "local"
    if parsed.is_global and not (parsed.is_multicast or parsed.is_reserved or parsed.is_loopback):
        return "public"
    return "special"


def direction(source, destination):
    return DIRECTIONS.get((address_class(source), address_class(destination)))


@lru_cache(maxsize=512)
def network_list(value):
    return tuple(network(item.strip()) for item in value.split(","))


@lru_cache(maxsize=32768)
def in_network(value, subnets):
    parsed, masks = address(value), network_list(subnets)
    return int(any(parsed in mask for mask in masks)) if parsed is not None and all(masks) else None


def register_network_functions(db):
    db.create_function("wire_address_class", 1, address_class, deterministic=True)
    db.create_function("wire_direction", 2, direction, deterministic=True)
    db.create_function("wire_in_network", 2, in_network, deterministic=True)
    db.create_function("wire_time_bucket", 2, lambda timestamp, seconds: floor(timestamp / seconds), deterministic=True)
    db.create_function("wire_utc_hour", 1, lambda timestamp: floor(timestamp / 3600) % 24, deterministic=True)


def numeric(value, limit):
    if not value.isdecimal() or int(value) > limit:
        raise ValueError("Invalid numeric alert condition")
    return int(value)


def list_values(value):
    items = [item.strip() for item in value.split(",")]
    if not all(items) or len(items) > MAX_LIST_ITEMS:
        raise ValueError("Invalid alert condition list")
    return items


class Condition(BaseModel):
    field: FieldName
    operator: Operator
    value: Annotated[str, Field(min_length=1, max_length=250)]

    @model_validator(mode="after")
    def validate_operand(self):
        field, operator, value = self.field, self.operator, self.value.strip()
        if not value:
            raise ValueError("Empty alert condition")
        if field in NETWORK_FIELDS or field == "direction":
            allowed = DIRECTIONS.values() if field == "direction" else NETWORKS
            if operator not in {"equals", "not_equals"} or value not in allowed:
                raise ValueError("Invalid network or direction")
        elif field in NUMERIC_FIELDS:
            if operator not in NUMERIC_OPERATORS:
                raise ValueError("Invalid numeric operator")
            limit = NUMERIC_FIELDS[field]
            if operator == "between":
                bounds = [part.strip() for part in value.split("-")]
                if len(bounds) != 2:
                    raise ValueError("Expected a numeric range")
                start, end = (numeric(part, limit) for part in bounds)
                if start > end:
                    raise ValueError("Invalid numeric range")
                value = f"{start}-{end}"
            else:
                items = list_values(value) if operator == "one_of" else [value]
                value = ",".join(str(numeric(item, limit)) for item in items)
        elif operator in {"in_cidr", "not_in_cidr"}:
            masks = network_list(value)
            if field not in IP_FIELDS or not all(masks) or len(masks) > MAX_LIST_ITEMS:
                raise ValueError("Invalid IP network")
            value = ",".join(map(str, masks))
        elif operator in TEXT_OPERATORS:
            items = list_values(value) if operator == "one_of" else [value]
            if field in IP_FIELDS and operator != "contains":
                # Retain literal equality for older saved rules, and canonicalize valid IPv6 inputs.
                items = [str(address(item) or item) for item in items]
            value = ",".join(items)
        else:
            raise ValueError("Invalid alert condition operator")
        self.value = value
        return self


class WindowConfig(BaseModel):
    seconds: Annotated[int, Field(ge=1, le=86400)]
    metric: WindowMetric = "packets"
    threshold: Annotated[int, Field(ge=1, le=2**53 - 1)]
    group_by: WindowGroup = "source_ip"

    @model_validator(mode="after")
    def validate_interval_threshold(self):
        if self.metric == "interval_cv" and not 1 <= self.threshold <= 100:
            raise ValueError("Interval CV threshold must be a percentage from 1 to 100")
        return self


class CatalogWindow(WindowConfig):
    metric: CatalogMetric = "packets"
    group_by: Literal["capture", "source_ip", "destination_ip", "source_destination", "flow", "source_mac", "destination_mac"] = "source_ip"
    comparison: Literal["gte", "lt", "gt"] = "gte"
    min_samples: Annotated[int, Field(ge=1)] = 1
    min_mean_interval: Annotated[int, Field(ge=0)] = 0
    single_destination_port: bool = False


class RuleMatch(BaseModel):
    conditions: Annotated[list[Condition], Field(max_length=MAX_CONDITIONS)]
    match_mode: MatchMode = "all"
    rule_kind: RuleKind = "packet"
    window_config: WindowConfig | None = None
    event_key: ProtocolEvent | None = None

    @model_validator(mode="after")
    def validate_kind(self):
        if self.rule_kind == "packet" and not self.conditions:
            raise ValueError("Packet rules require a condition")
        if (self.rule_kind == "window") != (self.window_config is not None):
            raise ValueError("Window configuration is required only for window rules")
        if (self.rule_kind == "event") != (self.event_key is not None):
            raise ValueError("An event key is required only for protocol event rules")
        return self


def criterion(fields, condition):
    field, operator, value = (condition[key] for key in ("field", "operator", "value"))
    if field == "direction":
        column = func.wire_direction(fields.src_ip, fields.dst_ip)
    elif field in NETWORK_FIELDS:
        column = func.wire_address_class(fields.src_ip if field == "src_network" else fields.dst_ip)
    elif field == "utc_hour":
        column = func.wire_utc_hour(fields.ts)
    else:
        column = fields[field]

    if operator in {"in_cidr", "not_in_cidr"}:
        return func.wire_in_network(column, value) == int(operator == "in_cidr")
    if field in NUMERIC_FIELDS:
        if operator == "between":
            lo, hi = map(int, value.split("-"))
            return column.between(lo, hi)
        if operator == "one_of":
            return column.in_([int(item) for item in list_values(value)])
        number = int(value)
        return {"equals": column == number, "not_equals": column != number,
                "gte": column >= number, "lte": column <= number}[operator]
    if operator == "contains":
        return func.wire_fold(column).contains(fold(value), autoescape=True)
    if operator == "one_of":
        return func.lower(column).in_([item.lower() for item in list_values(value)])
    return func.lower(column) != value.lower() if operator == "not_equals" else func.lower(column) == value.lower()


def expression(fields, conditions, match_mode):
    if not conditions:
        return true()
    combine = or_ if match_mode == "any" else and_
    # Let SQLite test ordinary column predicates before calling Python functions per packet.
    ordered = sorted(conditions, key=lambda condition: (
        condition["field"] in NETWORK_FIELDS or condition["field"] == "direction"
        or condition["operator"] in {"contains", "in_cidr", "not_in_cidr"}
    ))
    return combine(*(criterion(fields, condition) for condition in ordered))
