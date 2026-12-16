from sqlalchemy import String, and_, case, cast, false, func, literal, or_, select

from .alert_rules import (
    ALERT_MANUAL_RULE, DEFAULT_RULE_NOTES, MANUAL_NOTE_COLUMNS, RULE_ENGLISH, RULE_TITLES, canonical_rule,
)
from .database import web_domain_value, web_server_value
from .device_types import BUILTIN_LABELS
from .dns_fields import type_token
from .models import (
    alerts, builtin_alert_notes, flows, http_transactions, packets, web_classifications, web_domain_counts, web_domain_scans,
)
from .search_text import bytes_text, fold, time_text


def contains(columns, query, *, unicode=False):
    pattern = query.strip()
    if pattern.isascii() and not unicode:
        return or_(*(cast(column, String).icontains(pattern, autoescape=True) for column in columns))
    return or_(*(func.wire_fold(column).contains(fold(pattern), autoescape=True) for column in columns))


def _clock(column, zone):
    return column, func.wire_time(column, zone)


def _number(column):
    grouped = func.printf("%,d", column)
    return column, grouped, func.replace(grouped, ",", ".")


def _id(column):
    return (literal("#") + cast(column, String),)


def _endpoint(ip, port, mac=None):
    address = func.coalesce(ip, mac) if mac is not None else ip
    return address, port, address + ":" + cast(port, String)


def _severity(column):
    return (column, case({"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük"}, value=column))


ALERT_ENGLISH = {
    "arp_conflict": "was advertised by more than one MAC address",
    "port_scan": "SYN packets reached at least 20 distinct endpoints within 10 seconds",
    "syn_burst": "At least 150 SYN packets reached a small set of targets within 10 seconds",
    "dns_tunnel_signal": "A long DNS label or a high DNS query rate was observed",
    "cleartext_auth": "A sign of plaintext authentication was observed",
    "unusual_outbound_port": "An external destination used unclassified port",
    "upload_volume": "Outbound payload exceeded its threshold within 10 seconds",
    "known_ioc": "An endpoint matched the local IOC list",
}
ALERT_ENGLISH["AUTH-001"] = ALERT_ENGLISH["cleartext_auth"]
CAPTION_TERMS = {
    key: (fold(ALERT_ENGLISH.get(key)), fold(RULE_ENGLISH.get(key, {}).get("description")))
    for key in ALERT_ENGLISH.keys() | RULE_ENGLISH.keys()
}
SUMMARY_TERMS = {
    field: {key: fold(note[field]) for key, note in DEFAULT_RULE_NOTES.items()}
    for field in ("summary_tr", "summary_en")
}
RULE_TITLES_ENGLISH = {key: labels["name"] for key, labels in RULE_ENGLISH.items()} | {
    "arp_conflict": "ARP address conflict", "port_scan": "Port scan", "syn_burst": "SYN burst",
    "dns_tunnel_signal": "DNS tunneling signal", "cleartext_auth": "Plaintext authentication",
    "unusual_outbound_port": "Unclassified outbound port", "upload_volume": "High outbound volume",
    "known_ioc": "Known IOC match",
}


def packet_columns(zone):
    p = packets.c
    return {
        "id": _id(p.id),
        "ts": _clock(p.ts, zone),
        "source": (*_endpoint(p.src_ip, p.src_port, p.src_mac), p.src_mac),
        "destination": (*_endpoint(p.dst_ip, p.dst_port, p.dst_mac), p.dst_mac),
        "src_mac": (p.src_mac,),
        "dst_mac": (p.dst_mac,),
        "app_protocol": (p.app_protocol, p.protocol),
        "length": (p.length, func.wire_bytes(p.length)),
        "info": (func.coalesce(func.json_extract(p.details, "$.message_type"),
                              func.json_extract(p.details, "$.header"), p.flags),),
    }


def flow_columns(zone):
    f = flows.c
    return {
        "id": _id(f.id),
        "source": _endpoint(f.src_ip, f.src_port),
        "destination": _endpoint(f.dst_ip, f.dst_port),
        "app_protocol": (f.app_protocol,),
        "packets": _number(f.packets),
        "bytes": (f.bytes, func.wire_bytes(f.bytes)),
        "risk_level": _severity(f.risk_level),
    }


def web_domain():
    return web_domain_value(http_transactions.c.stored_domain, flows.c.app_protocol, http_transactions.c.host, http_transactions.c.url)


def web_server_ip():
    f = flows.c
    source = case((f.app_protocol == "HTTPS", f.src_port.in_((443, 8443))), else_=f.src_port.in_((80, 8080)))
    target = case((f.app_protocol == "HTTPS", f.dst_port.in_((443, 8443))), else_=f.dst_port.in_((80, 8080)))
    return case((source & ~target, f.src_ip), (target & ~source, f.dst_ip))


def web_server():
    t = http_transactions.c
    return func.coalesce(web_server_value(t.stored_server, t.host, t.url), web_server_ip(), "~")


def web_domain_total():
    c = web_domain_counts.c
    counted = web_domain_scans.c.session_id.is_not(None) & web_domain().is_not(None)
    return case((counted, func.coalesce(c.http_packets + c.https_packets + c.dns_packets, 0)))


def http_columns(zone):
    t = http_transactions.c
    web = web_classifications.c
    return {
        "ts": _clock(t.ts, zone),
        "method": (t.method,),
        "host": (t.host, web_server(), web_server_ip()),
        "url": (t.url,),
        "status_code": (t.status_code,),
        "flags": (t.flags, case((func.json_array_length(t.flags) > 0, "Şüpheli URL Suspicious URL"))),
        "domain_packets": (web_domain_total(),),
        "web_matches": (
            case((func.json_array_length(web.request_matches) > 0, "İstek Eşleşmesi Request Match")),
            case((func.json_array_length(web.domain_matches) > 0, "Alan Adı Eşleşmesi Domain Match")),
            web.domain_matches, web.request_matches, web.category_tags,
        ),
    }


def alert_columns(zone):
    a, f = alerts.c, flows.c
    return {
        "alert_number": _id(a.alert_number),
        "severity": _severity(a.severity),
        "ts": _clock(a.ts, zone),
        "description": (a.description, a.rule),
        "rule": (a.rule, case(RULE_TITLES, value=a.rule, else_=a.description), case(RULE_TITLES_ENGLISH, value=a.rule)),
        "app_protocol": (f.app_protocol,),
        "flow_id": _id(a.flow_id),
    }


def alert_description_matches(query):
    term = fold(query.strip())
    canonical = canonical_rule()
    custom_matches = []
    builtin_matches = []
    for (field, terms), missing in zip(SUMMARY_TERMS.items(), ("Eklenmemiş", "Not added")):
        custom = ALERT_MANUAL_RULE.c[MANUAL_NOTE_COLUMNS[field]]
        custom_matches.append(contains((custom,), query, unicode=True))
        override = builtin_alert_notes.c[field]
        builtin_matches.append(contains((override,), query, unicode=True))
        matching_rules = [key for key, summary in terms.items() if term in summary]
        if matching_rules:
            builtin_matches.append(and_(override.is_(None), canonical.in_(matching_rules)))
        if term in fold(missing):
            custom_matches.append(func.coalesce(custom, "") == "")
            builtin_matches.extend((override == "", and_(override.is_(None), canonical.not_in(terms))))
    caption_keys = [key for key, terms in CAPTION_TERMS.items() if any(term in caption for caption in terms)]
    if caption_keys:
        builtin_matches.append(alerts.c.rule.in_(caption_keys))
    return case((alerts.c.saved_rule_id.is_not(None), or_(*custom_matches)), else_=or_(*builtin_matches))


DEVICE_VENDORS = {"Bilinmiyor": "Unknown", "Yerel MAC": "Local MAC"}


def device_columns(zone):
    return {
        "name": lambda d: (d["custom_name"] or next(
            iter(d["hostnames"] or d["ip_addresses"]), d["mac"]
        ).removesuffix(".local"),),
        "mac": lambda d: (d["mac"],),
        "device_type": lambda d: (d["device_type"], d.get("device_type_name"), d.get("device_type_name_en"),
                                  *BUILTIN_LABELS.get(d["device_type"], ())),
        "ip_addresses": lambda d: d["ip_addresses"],
        "hostnames": lambda d: d["hostnames"],
        "vendor": lambda d: (d["vendor"], DEVICE_VENDORS.get(d["vendor"])),
        "app_protocol": lambda d: d["protocols"],
        "first_seen": lambda d: (d["first_seen"], time_text(d["first_seen"], zone)),
        "last_seen": lambda d: (d["last_seen"], time_text(d["last_seen"], zone)),
        "packet_count": lambda d: (d["packet_count"], f"{d['packet_count']:,}", f"{d['packet_count']:,}".replace(",", ".")),
        "byte_count": lambda d: (bytes_text(d["byte_count"]),),
        "risk_score": lambda d: (d["risk_score"], f"{d['risk_score']}/100"),
    }


TABLE_COLUMNS = {
    "packets": packet_columns, "flows": flow_columns, "http": http_columns, "alerts": alert_columns,
    "devices": device_columns,
}
PACKET_FIELDS = {"tcp_flags", "http_method", "http_status", "dns_question_type"}
TRAFFIC_DEVICE_COLUMNS = {"src_device_name", "dst_device_name"}


def column_keys(table, zone):
    keys = TABLE_COLUMNS[table](zone).keys()
    if table == "packets":
        keys = keys | PACKET_FIELDS
    return keys | TRAFFIC_DEVICE_COLUMNS if table in ("packets", "flows") else keys


def filter_devices(items, search, column_filters, time_zone):
    columns = device_columns(time_zone)
    global_term = fold(search.strip())
    checks = [(columns[key], fold(term.strip())) for key, term in column_filters.items() if term.strip()]
    return [
        item for item in items
        if all(any(term in fold(value) for value in column(item)) for column, term in checks)
        and (not global_term or any(
            global_term in fold(value) for column in columns.values() for value in column(item)
        ))
    ]


def packet_field(key, term):
    p = packets.c
    term = term.strip().upper()
    if key == "tcp_flags":
        aliases = dict(SYN="S", ACK="A", FIN="F", RST="R", PSH="P", URG="U", ECE="E", CWR="C")
        flags = [aliases.get(word, word) for word in term.replace(",", " ").replace("+", " ").split()]
        if not flags or any(flag not in "SAFRPUEC" for word in flags for flag in word):
            return false()
        return and_(p.protocol == "TCP", *(p.flags.contains(flag, autoescape=True) for flag in set("".join(flags))))
    if key == "dns_question_type":
        token = type_token(term)
        return false() if token is None else p.details["dns_types"].as_string().contains(f"|{token}|", autoescape=True)


def http_packet_fields(filters):
    p, h = packets.c, http_transactions.c
    method = filters.get("http_method", "").strip().upper()
    status = filters.get("http_status", "").strip()
    checks = [h.session_id == p.session_id, h.flow_id == p.stream_id, h.method.is_distinct_from("TLS"),
              or_(h.ts == p.ts, h.response_ts == p.ts)]
    if method:
        checks.append(h.method == method)
    if status:
        if len(status) != 3 or not status.isascii() or not status.isdigit():
            return false()
        checks.append(h.status_code == int(status))
    return and_(p.app_protocol == "HTTP", select(h.id).where(*checks).correlate(packets).exists())


def apply(stmt, table, search, filters, zone, device_names=None):
    if not search.strip() and not filters:
        return stmt
    device_names = device_names or {}
    columns = TABLE_COLUMNS[table](zone)
    if search.strip():
        global_columns = tuple(field for expressions in columns.values() for field in expressions)
        if table == "http":
            global_columns += (flows.c.app_protocol,)
        elif table == "alerts":
            global_columns += (flows.c.src_ip, flows.c.dst_ip)
        match = contains(global_columns, search)
        if table == "alerts":
            match = or_(match, alert_description_matches(search))
        if device_names:
            match = or_(match, contains(tuple(device_names.values()), search, unicode=True))
        stmt = stmt.where(match)
    http_keys = {"http_method", "http_status"}
    if table == "packets" and filters and any(filters.get(key, "").strip() for key in http_keys):
        stmt = stmt.where(http_packet_fields(filters))
    for key, term in (filters or {}).items():
        if table == "packets" and key in http_keys:
            continue
        if term.strip():
            if table == "packets" and key in PACKET_FIELDS:
                stmt = stmt.where(packet_field(key, term))
            elif key in device_names:
                stmt = stmt.where(contains((device_names[key],), term, unicode=True))
            else:
                match = contains(columns[key], term)
                if table == "alerts" and key == "description":
                    match = or_(match, alert_description_matches(term))
                stmt = stmt.where(match)
    return stmt
