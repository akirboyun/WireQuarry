from collections import defaultdict
from math import expm1, log1p

from sqlalchemy import Integer, case, cast, func, literal, or_, select, union_all
from .database import greatest, insert, json_items, least

from . import alert_rules, sensitive_reviews, table_search
from .device_identifier import TYPES
from .models import (alerts, device_links, device_observations, device_profiles, device_type_registry, devices, flows, hidden_packets,
                     http_transaction_packets, http_transactions, packets, sensitive_findings, sessions, traffic_summaries, web_classification_scans, web_classifications,
                     web_domain_counts, web_domain_devices, web_domain_packets, web_domain_scans)
from .protocol_tracker import blocked_protocols, visible
from .relationship_graph import graph_payload
from .search_text import fold
from .traffic_risk_engine import SEVERITY

DEVICE_RISK_CAP = 100


def filter_values(value):
    if isinstance(value, str):
        return (value,) if value else ()
    return tuple(item for item in value or () if item)


def rows(conn, stmt):
    return [dict(row) for row in conn.execute(stmt).mappings()]


def count_rows(conn, stmt):
    source = stmt.with_only_columns(literal(1), maintain_column_froms=True).order_by(None)
    return conn.scalar(select(func.count()).select_from(source.subquery()))


def page(conn, stmt, page_number, per_page, *, count=True, total=None, column_filters_applied=False):
    offset = (page_number - 1) * per_page
    items = rows(conn, stmt.limit(per_page + 1).offset(offset))
    if count and total is None:
        # A nonempty last page gives an exact count. An empty page beyond
        # the first may be past the end, so it still needs a count.
        total = offset + len(items) if len(items) <= per_page and (items or not offset) else count_rows(conn, stmt)
    result = {"items": items[:per_page], "total": total, "page": page_number,
              "page_size": per_page, "has_more": len(items) > per_page}
    if column_filters_applied:
        result["column_filters_applied"] = True
    return result


def _device_endpoints(columns, device_ids, all_devices, excluded_device_ids):
    if all_devices:
        if excluded_device_ids:
            return or_(columns.src_device_id.not_in(excluded_device_ids), columns.dst_device_id.not_in(excluded_device_ids))
        return or_(columns.src_device_id.is_not(None), columns.dst_device_id.is_not(None))
    return or_(columns.src_device_id.in_(device_ids), columns.dst_device_id.in_(device_ids))


def device_profile(device, session_id):
    owner = select(sessions.c.owner_id).where(sessions.c.id == session_id).scalar_subquery()
    profile = device_profiles.c
    return tuple(case(
        (owner.is_(None), device.c[key]),
        else_=select(profile[key]).where(profile.device_id == device.c.id, profile.owner_id == owner)
                                  .correlate(device).scalar_subquery(),
    ).label(key) for key in ("custom_name", "custom_type"))


def _with_device_names(stmt, traffic, session_id, hidden, blocked_protocols=None):
    observations = device_observations.c
    hostname = func.json_extract(observations.hostnames, "$[0]")
    short_name = case(
        (func.substr(hostname, func.length(hostname) - 5) == ".local", func.substr(hostname, 1, func.length(hostname) - 6)),
        else_=hostname,
    )
    detected = select(observations.device_id, func.min(func.nullif(short_name, "")).label("hostname")).where(
        observations.session_id == session_id,
    )
    if blocked_protocols is None:
        detected = detected.where(visible(session_id, observations.app_protocol, hidden))
    elif blocked_protocols:
        detected = detected.where(observations.app_protocol.not_in(blocked_protocols))
    hostnames = detected.group_by(observations.device_id).cte(f"{traffic.name}_visible_device_names")
    names = {}
    for side in ("src", "dst"):
        device = devices.alias(f"{side}_device")
        observed = hostnames.alias(f"{traffic.name}_{side}_device_observation")
        stmt = stmt.outerjoin(device, device.c.id == traffic.c[f"{side}_device_id"]).outerjoin(
            observed, observed.c.device_id == device.c.id,
        )
        custom_name, _ = device_profile(device, session_id)
        names[f"{side}_device_name"] = case(
            (device.c.id.is_not(None),
             func.coalesce(custom_name, observed.c.hostname, traffic.c[f"{side}_ip"], device.c.mac))
        )
    return stmt.add_columns(*(name.label(key) for key, name in names.items())), names


def between_devices(session_id, pair, start, end):
    columns = packets.c
    a, b = pair
    scoped = select(columns.id).where(columns.session_id == session_id)
    if start is not None:
        scoped = scoped.where(columns.ts >= start)
    if end is not None:
        scoped = scoped.where(columns.ts <= end)
    both = union_all(scoped.where(columns.src_device_id == a, columns.dst_device_id == b),
                     scoped.where(columns.src_device_id == b, columns.dst_device_id == a))
    return columns.id.in_(both)


def active_sensitive_packet_ids(session_id):
    finding = sensitive_findings.c
    return select(finding.packet_id).where(
        finding.session_id == session_id, sensitive_reviews.status_expression() != "false_positive",
    )


def finding_packets(session_id):
    return active_sensitive_packet_ids(session_id).distinct().cte("active_finding_packets").prefix_with(
        "MATERIALIZED", dialect="postgresql",
    )


def packet_has_findings(session_id):
    return packets.c.id.in_(select(finding_packets(session_id).c.packet_id))


def packet_query(session_id, hidden=False, query="", protocol=None, flow_id=None, device_id=None,
                 start=None, end=None, blocked_protocols=None, column_filters=None, time_zone="UTC", include_device_names=True,
                 device_ids=(), all_devices=False, excluded_device_ids=(), edge=None, has_sensitive_findings=None):
    protocol = filter_values(protocol)
    p = packets.c
    fields = [c for c in p if c.name not in ("raw_ref", "captured_length", "linktype")]
    stmt = select(*fields).where(p.session_id == session_id, ~select(hidden_packets.c.packet_id).where(
        hidden_packets.c.packet_id == p.id,
    ).exists())
    if blocked_protocols is None:
        stmt = stmt.where(visible(session_id, p.app_protocol, hidden))
    elif blocked_protocols:
        stmt = stmt.where(p.app_protocol.not_in(blocked_protocols))
    if protocol:
        stmt = stmt.where(p.app_protocol.in_(protocol))
    if edge:
        stmt = stmt.where(between_devices(session_id, edge, start, end))
    if flow_id is not None:
        stmt = stmt.where(p.stream_id == flow_id)
    if has_sensitive_findings is not None:
        match = packet_has_findings(session_id)
        stmt = stmt.where(match if has_sensitive_findings else ~match)
    if all_devices or device_ids or device_id is not None:
        stmt = stmt.where(_device_endpoints(p, device_ids or (device_id,), all_devices, excluded_device_ids))
    if not edge and start is not None:
        stmt = stmt.where(p.ts >= start)
    if not edge and end is not None:
        stmt = stmt.where(p.ts <= end)
    names = None
    if include_device_names:
        stmt, names = _with_device_names(stmt, packets, session_id, hidden, blocked_protocols)
    return table_search.apply(stmt, "packets", query, column_filters, time_zone, names)


def hidden_packet_count(conn, session_id, protocol, blocked):
    protocol = filter_values(protocol)
    h, p = hidden_packets.c, packets.c
    stmt = select(func.count()).select_from(hidden_packets).join(packets, p.id == h.packet_id).where(h.session_id == session_id)
    if protocol:
        stmt = stmt.where(p.app_protocol.in_(protocol))
    if blocked:
        stmt = stmt.where(p.app_protocol.not_in(blocked))
    return conn.scalar(stmt)


def flow_query(session_id, hidden, query="", protocol=None, column_filters=None, time_zone="UTC", device_ids=(),
               include_device_names=True, all_devices=False, excluded_device_ids=(), edge=None, start=None, end=None):
    protocol = filter_values(protocol)
    f = flows.c
    stmt = select(*(c for c in f if c.name != "stream_key")).where(
        f.session_id == session_id, visible(session_id, f.app_protocol, hidden),
    )
    if protocol:
        stmt = stmt.where(f.app_protocol.in_(protocol))
    if device_ids or all_devices:
        p = packets.c
        device_streams = select(p.stream_id).where(p.session_id == session_id,
                                                  _device_endpoints(p, device_ids, all_devices, excluded_device_ids))
        if protocol:
            device_streams = device_streams.where(p.app_protocol.in_(protocol))
        stmt = stmt.where(f.id.in_(device_streams))
    if edge or start is not None or end is not None:
        matching = packet_query(session_id, hidden, protocol=protocol, start=start, end=end,
                                include_device_names=False, edge=edge)
        matched_flows = matching.with_only_columns(packets.c.stream_id).distinct().subquery()
        stmt = stmt.join(matched_flows, matched_flows.c.stream_id == f.id)
    names = None
    if include_device_names:
        stmt, names = _with_device_names(stmt, flows, session_id, hidden)
    return table_search.apply(stmt, "flows", query, column_filters, time_zone, names)


def with_flow_findings(stmt, session_id, selected=None, include_hidden=False):
    packet, hidden = packets.c, hidden_packets.c
    hidden_packet = select(hidden.packet_id).where(hidden.session_id == session_id, hidden.packet_id == packet.id).exists()
    # Before autoanalyze sees a new capture, PostgreSQL may estimate one packet.
    # Evaluate reviews once per finding, then resolve visible streams once per query.
    hits = finding_packets(session_id)
    matching_flows = select(packet.stream_id).where(
        packet.session_id == session_id, packet.stream_id.is_not(None),
        packet.id.in_(select(hits.c.packet_id)), ~hidden_packet,
        visible(session_id, packet.app_protocol, include_hidden),
    ).distinct().cte("visible_finding_flows").prefix_with("MATERIALIZED", dialect="postgresql")
    has_findings = flows.c.id.in_(select(matching_flows.c.stream_id))
    if selected is None:
        return stmt.add_columns(has_findings.label("has_sensitive_findings"))
    return stmt.where(has_findings if selected else ~has_findings).add_columns(
        literal(selected).label("has_sensitive_findings"),
    )


def apply_web_choices(stmt, value, selected, excluded):
    if selected:
        stmt = stmt.where(value.in_(selected))
    if excluded:
        stmt = stmt.where(value.not_in(excluded))
    return stmt


def web_filter_value(facet, domain_name=None):
    if facet == "method":
        return func.coalesce(http_transactions.c.method, "~")
    if domain_name is not None:
        return func.coalesce(table_search.web_server_ip(), "~")
    return table_search.web_server()


def http_query(session_id, hidden, query="", protocol=None, flagged=False, column_filters=None, time_zone="UTC",
               match=None, category=None, include_context=True, device_ids=(), all_devices=False, excluded_device_ids=(),
               domain_name=None, servers=(), excluded_servers=(), methods=(), excluded_methods=(),
               has_sensitive_findings=None):
    protocol = filter_values(protocol)
    t, f, web, counts = http_transactions.c, flows.c, web_classifications.c, web_domain_counts.c
    domain = table_search.web_domain()
    stmt = select(*t, f.app_protocol) if include_context else select(t.id, t.flow_id)
    stmt = stmt.join(flows, f.id == t.flow_id).where(
        t.session_id == session_id, f.app_protocol.in_(("HTTP", "HTTPS")),
        visible(session_id, f.app_protocol, hidden),
    )
    if device_ids or all_devices:
        stmt = stmt.where(_device_endpoints(f, device_ids, all_devices, excluded_device_ids))
    filters = column_filters or {}
    if include_context or query.strip() or "web_matches" in filters:
        stmt = stmt.outerjoin(web_classifications, web.transaction_id == t.id)
    if include_context or query.strip() or "domain_packets" in filters:
        stmt = stmt.outerjoin(web_domain_scans, web_domain_scans.c.session_id == t.session_id).outerjoin(
            web_domain_counts, (counts.session_id == t.session_id) & (counts.domain == domain),
        )
    if include_context:
        stmt = stmt.add_columns(table_search.web_server().label("server"), table_search.web_server_ip().label("server_ip"),
                               web.domain_matches, web.request_matches,
                               web.category_tags, domain.label("observed_domain"),
                               table_search.web_domain_total().label("domain_packets"), counts.http_packets,
                               counts.https_packets, counts.dns_packets)
    if protocol:
        stmt = stmt.where(f.app_protocol.in_(protocol))
    if has_sensitive_findings is not None:
        link = http_transaction_packets.c
        evidence = packet_query(session_id, hidden, protocol=["HTTP", "HTTPS"], include_device_names=False)
        # Group only visible links. A transaction without evidence belongs
        # to neither filter; one matching packet anywhere in it is enough.
        hits = finding_packets(session_id)
        hit = link.packet_id.in_(select(hits.c.packet_id))
        # A link references one primary key. A plain join can rescan the entire
        # capture per link when a newly indexed session has no planner statistics.
        visible_packet = evidence.with_only_columns(packets.c.id).where(
            packets.c.id == link.packet_id,
        ).correlate(http_transaction_packets).scalar_subquery()
        links = select(link.transaction_id).where(link.session_id == session_id)
        if has_sensitive_findings:
            # Only hits need a packet lookup for the positive filter.
            links = links.where(case((hit, visible_packet.is_not(None)), else_=False)).distinct()
        else:
            links = links.where(visible_packet.is_not(None)).group_by(link.transaction_id).having(
                func.count().filter(hit) == 0
            )
        linked = links.cte("filtered_http_transactions").prefix_with("MATERIALIZED", dialect="postgresql")
        stmt = stmt.where(t.id.in_(select(linked.c.transaction_id)))
    if domain_name:
        stmt = stmt.where(domain == domain_name)
    if servers or excluded_servers:
        stmt = apply_web_choices(stmt, web_filter_value("server", domain_name), servers, excluded_servers)
    if methods or excluded_methods:
        stmt = apply_web_choices(stmt, web_filter_value("method"), methods, excluded_methods)
    if flagged:
        stmt = stmt.where(func.json_array_length(t.flags) > 0)
    category = filter_values(category)
    if match or category:
        classified = select(web.transaction_id).where(web.session_id == session_id)
        if match:
            choices = filter_values(match)
            if "domain" not in choices:
                stmt = stmt.where(f.app_protocol == "HTTP")
            evidence_fields = {"domain": web.domain_matches, "request": web.request_matches}
            classified = classified.where(or_(*(func.json_array_length(evidence_fields[key]) > 0 for key in choices)))
        if category:
            scopes = []
            for evidence in (web.domain_matches, web.request_matches, web.category_tags):
                tags = json_items(evidence).table_valued("value")
                scopes.append(select(1).select_from(tags).where(
                    func.json_extract(tags.c.value, "$.category").in_(category),
                ).exists())
            classified = classified.where(or_(*scopes))
        stmt = stmt.where(t.id.in_(classified.correlate(None)))
    return table_search.apply(stmt, "http", query, column_filters, time_zone)


def http_filter_options(session_id, hidden, protocol, device_ids, all_devices, excluded_device_ids, search, facet, domain_name):
    value = web_filter_value(facet, domain_name)
    scope = http_query(session_id, hidden, protocol=protocol, include_context=False, device_ids=device_ids,
                       all_devices=all_devices, excluded_device_ids=excluded_device_ids, domain_name=domain_name)
    if search:
        scope = scope.where(func.lower(value).contains(search.strip().lower(), autoescape=True))
    return scope.with_only_columns(value.label(facet)).distinct().order_by(value)


def domain_packet_ids(session_id, domain, servers=(), excluded_servers=()):
    match = web_domain_packets.c
    stmt = select(match.packet_id).where(match.session_id == session_id, match.domain == domain)
    if servers or excluded_servers:
        p, f = packets.c, flows.c
        stmt = stmt.join(packets, p.id == match.packet_id).join(flows, f.id == p.stream_id)
        stmt = stmt.where(p.app_protocol.in_(("HTTP", "HTTPS")))
        stmt = apply_web_choices(stmt, web_filter_value("server", domain), servers, excluded_servers)
    return stmt


def domain_devices(session_id, hidden, domain, device_ids=(), all_devices=False, excluded_device_ids=()):
    r, d = web_domain_devices.c, devices.c
    grouped = select(r.device_id, func.min(r.ip).label("ip"), func.sum(r.packets).label("packets"),
                     func.max(r.last_seen).label("last_seen"), *(
                         func.sum(case((r.protocol == protocol, r.packets), else_=0)).label(protocol.lower())
                         for protocol in ("HTTP", "HTTPS", "DNS")
                     )).where(r.session_id == session_id, r.domain == domain, visible(session_id, r.protocol, hidden))
    if all_devices and excluded_device_ids:
        grouped = grouped.where(r.device_id.not_in(excluded_device_ids))
    elif not all_devices and device_ids:
        grouped = grouped.where(r.device_id.in_(device_ids))
    grouped = grouped.group_by(r.device_id).subquery()
    stmt = select(*grouped.c, d.mac).join(devices, d.id == grouped.c.device_id)
    name, _ = device_profile(devices, session_id)
    return stmt.add_columns(func.coalesce(name, grouped.c.ip, d.mac).label("label")).order_by(
        grouped.c.packets.desc(), grouped.c.device_id,
    )


def alert_query(session_id, hidden, query="", severity=None, protocol=None, column_filters=None,
                time_zone="UTC", state="active", device_ids=(), all_devices=False, excluded_device_ids=()):
    protocol = filter_values(protocol)
    a, f = alerts.c, flows.c
    manual = alert_rules.ALERT_MANUAL_RULE
    notes = alert_rules.builtin_alert_notes
    titles = case(alert_rules.RULE_TITLES, value=a.rule, else_=a.description)
    stmt = select(*(field for field in a if field.name not in ("reviewed", "hostlist_evidence")), f.app_protocol,
                  titles.label("rule_name"),
                  *(manual.c[column].label(f"manual_{key}") for key, column in alert_rules.MANUAL_NOTE_COLUMNS.items()),
                  *(notes.c[key].label(f"note_{key}") for key in alert_rules.NOTE_FIELDS)).join(flows, f.id == a.flow_id).outerjoin(
        manual, manual.c.id == a.saved_rule_id,
    ).outerjoin(
        notes, notes.c.rule_key == alert_rules.canonical_rule(),
    ).where(
        a.session_id == session_id, visible(session_id, f.app_protocol, hidden), alert_rules.active_record(),
    )
    if device_ids or all_devices:
        p = packets.c
        stmt = stmt.join(packets, (p.id == a.packet_id) & (p.session_id == a.session_id)).where(
            _device_endpoints(p, device_ids, all_devices, excluded_device_ids),
        )
    views = set(filter_values(state) or ("active",))
    if "all" not in views:
        visibility = [a.hidden.is_(True)] if "hidden" in views else []
        statuses = views - {"active", "open", "hidden"}
        if "open" in views:
            statuses.update(alert_rules.OPEN_STATUSES)
        if "active" in views:
            visibility.append(a.hidden.is_(False))
        elif statuses:
            visibility.append(a.hidden.is_(False) & a.status.in_(sorted(statuses)))
        stmt = stmt.where(or_(*visibility))
    if severity:
        stmt = stmt.where(a.severity.in_(filter_values(severity)))
    if protocol:
        stmt = stmt.where(f.app_protocol.in_(protocol))
    return table_search.apply(stmt, "alerts", query, column_filters, time_zone)


def alert_priority():
    a = alerts.c
    return case(SEVERITY, value=a.severity, else_=0).desc(), a.ts.desc(), a.id.desc()


def device_risk_rows(session_id, hidden, protocol=None, device_ids=None):
    protocol = filter_values(protocol)
    a, f, p = alerts.c, flows.c, packets.c
    stmt = select(p.src_device_id, a.severity, func.count().label("alerts"),
                  func.sum(a.match_count).label("observations"), func.count(a.flow_id.distinct()).label("flows"),
                  func.count(func.coalesce(p.dst_ip, p.dst_mac).distinct()).label("targets")).select_from(alerts).join(
        packets, a.packet_id == p.id,
    ).join(
        flows, a.flow_id == f.id,
    ).where(a.session_id == session_id, visible(session_id, f.app_protocol, hidden),
            p.src_device_id.is_not(None), a.hidden.is_(False), alert_rules.active_record(),
            a.status.in_(alert_rules.OPEN_STATUSES))
    if protocol:
        stmt = stmt.where(f.app_protocol.in_(protocol))
    if device_ids is not None:
        stmt = stmt.where(p.src_device_id.in_(device_ids))
    return stmt.group_by(p.src_device_id, a.severity, a.rule, a.saved_rule_id)


def device_risk(conn, session_id, hidden, protocol, device_ids, traffic):
    signals = defaultdict(list)
    for row in conn.execute(device_risk_rows(session_id, hidden, protocol, device_ids)).mappings():
        signals[row["src_device_id"]].append(row)
    risk = {}
    for device_id, groups in signals.items():
        if device_id not in traffic:
            continue
        observed_packets = max(1, traffic[device_id]["packet_count"])
        counts = defaultdict(int)
        strength = 0.0
        for group in groups:
            severity = group["severity"] if group["severity"] in SEVERITY else "low"
            counts[severity] += group["alerts"]
            repeats = max(group["alerts"], group["observations"] or 0)
            density = log1p(min(observed_packets, repeats)) / log1p(observed_packets)
            recurrence = log1p(repeats - 1)
            reach = log1p(max(0, group["flows"] - 1)) + log1p(max(0, group["targets"] - 1))
            priority = (SEVERITY[severity] / max(SEVERITY.values())) ** 1.6
            strength += priority * (.52 + .39 * density + .26 * recurrence + .16 * reach)
        risk[device_id] = (max(1, round(-DEVICE_RISK_CAP * expm1(-strength))), counts)
    return risk


def device_list(conn, session_id, hidden, protocol=None, query="", device_ids=None, with_risk=True, risk_evidence=False):
    protocol = filter_values(protocol)
    d, o, t = devices.c, device_observations.c, device_type_registry.c
    stmt = select(d.id, d.mac, d.vendor, t.name.label("device_type_name"), t.name_en.label("device_type_name_en"),
                  *(c for c in o if c.name not in ("id", "device_id", "session_id"))).join(
        device_observations, d.id == o.device_id,
    )
    name, kind = device_profile(devices, session_id)
    stmt = stmt.add_columns(name, kind).outerjoin(device_type_registry, kind == t.key).where(
        o.session_id == session_id, visible(session_id, o.app_protocol, hidden),
    )
    if protocol:
        stmt = stmt.where(o.app_protocol.in_(protocol))
    if device_ids is not None:
        stmt = stmt.where(d.id.in_(device_ids))
    aggregate = {}
    for item in rows(conn, stmt):
        entry = aggregate.get(item["id"])
        if entry:
            entry["ip_addresses"].update(item["ip_addresses"])
            entry["hostnames"].update(item["hostnames"])
            entry["protocols"].add(item["app_protocol"])
            entry.update(
                first_seen=min(entry["first_seen"], item["first_seen"]), last_seen=max(entry["last_seen"], item["last_seen"]),
                byte_count=entry["byte_count"] + item["byte_count"], packet_count=entry["packet_count"] + item["packet_count"],
                device_type=max((entry["device_type"], item["device_type"]), key=TYPES.get),
            )
        else:
            item["ip_addresses"] = set(item["ip_addresses"])
            item["hostnames"] = set(item["hostnames"])
            item["protocols"] = {item.pop("app_protocol")}
            aggregate[item["id"]] = item
    risk = device_risk(conn, session_id, hidden, protocol, device_ids, aggregate) if with_risk and aggregate else {}
    result = []
    query = fold(query.strip())
    for item in aggregate.values():
        for name in ("ip_addresses", "hostnames", "protocols"):
            item[name] = sorted(item[name])
        item["detected_type"] = item["device_type"]
        item["device_type"] = item["custom_type"] or item["detected_type"]
        score, counts = risk.get(item["id"], (0, {}))
        item["risk_score"] = score
        if risk_evidence:
            item["risk_evidence"] = [{"severity": level, "count": counts[level]}
                                     for level in sorted(SEVERITY, key=SEVERITY.get, reverse=True) if level in counts]
        haystack = [item["custom_name"], item["mac"], item["vendor"], item["device_type"],
                    item["device_type_name"], item["device_type_name_en"],
                    *item["ip_addresses"], *item["hostnames"], *item["protocols"]]
        if not query or any(query in fold(word) for word in haystack):
            result.append(item)
    return sorted(result, key=lambda item: (-item["byte_count"], item["id"]))


def traffic_metrics(conn, session_id, blocked):
    p, f = packets.c, flows.c
    scope = (p.session_id == session_id, p.app_protocol.not_in(blocked)) if blocked else (p.session_id == session_id,)
    grouped = rows(conn, select(p.app_protocol.label("protocol"), func.count().label("packets"),
                         func.sum(p.length).label("bytes"), func.min(p.ts).label("start"), func.max(p.ts).label("end")).where(*scope)
                     .group_by(p.app_protocol).order_by(func.count().desc(), p.app_protocol))
    start = min((row.pop("start") for row in grouped), default=None)
    end = max((row.pop("end") for row in grouped), default=None)
    traffic = []
    if start is not None:
        step = max((end - start) / 24, 0.001)
        bucket = least(23, cast(func.floor((p.ts - start) / step), Integer))
        counts = {index: (frames, volume) for index, frames, volume in conn.execute(
            select(bucket, func.count(), func.sum(p.length)).where(*scope).group_by(bucket))}
        bin_count = 24 if end != start else 1
        traffic = [dict(time=start + idx * step, packets=counts.get(idx, (0, 0))[0],
                        bytes=counts.get(idx, (0, 0))[1]) for idx in range(bin_count)]
    flow_scope = (f.session_id == session_id, f.app_protocol.not_in(blocked)) if blocked else (f.session_id == session_id,)
    return {
        "total_packets": sum(row["packets"] for row in grouped), "total_bytes": sum(row["bytes"] for row in grouped),
        "start_ts": start, "end_ts": end, "duration_sec": (end - start) if start is not None else 0,
        "protocols": grouped, "timeline": traffic,
        "flow_count": conn.scalar(select(func.count()).select_from(flows).where(*flow_scope)),
    }


def find_cached_traffic(conn, session_id, hidden, blocked):
    cache = traffic_summaries.c
    entry = conn.execute(select(cache.blocked_protocols, cache.metrics).where(
        cache.session_id == session_id, cache.include_hidden == hidden,
    )).one_or_none()
    if entry is not None and entry.blocked_protocols == blocked:
        return entry.metrics


def cached_traffic(conn, session_id, hidden):
    blocked = blocked_protocols(conn, session_id, hidden)
    cached = find_cached_traffic(conn, session_id, hidden, blocked)
    if cached is not None:
        return cached
    metrics = traffic_metrics(conn, session_id, blocked)
    save_traffic(conn, session_id, hidden, blocked, metrics)
    return metrics


def save_traffic(conn, session_id, hidden, blocked, metrics):
    cache = traffic_summaries.c
    values = dict(blocked_protocols=blocked, metrics=metrics)
    conn.execute(insert(traffic_summaries).values(session_id=session_id, include_hidden=hidden, **values)
                 .on_conflict_do_update(index_elements=[cache.session_id, cache.include_hidden], set_=values))


def prepare_traffic(conn, session_id):
    missing = []
    computed = {}
    for hidden in (False, True):
        blocked = blocked_protocols(conn, session_id, hidden)
        metrics = find_cached_traffic(conn, session_id, hidden, blocked)
        if metrics is None:
            key = tuple(blocked)
            if key not in computed:
                computed[key] = traffic_metrics(conn, session_id, blocked)
            missing.append((hidden, blocked, computed[key]))
        else:
            computed[tuple(blocked)] = metrics
    for hidden, blocked, metrics in missing:
        save_traffic(conn, session_id, hidden, blocked, metrics)


def summary(conn, session_id, hidden):
    metrics = cached_traffic(conn, session_id, hidden)
    blocked = set(blocked_protocols(conn, session_id, hidden))
    category_counts = conn.scalar(select(web_classification_scans.c.category_counts).where(
        web_classification_scans.c.session_id == session_id,
    ))
    categories = defaultdict(int)
    if category_counts:
        for protocol, counts in category_counts.items():
            if protocol not in blocked:
                for label, count in counts.items():
                    categories[label] += count
    a, f, o = alerts.c, flows.c, device_observations.c
    alarm_scope = (
        a.session_id == session_id, visible(session_id, f.app_protocol, hidden),
        alert_rules.active_record(),
    )
    alarm_counts = conn.execute(select(a.status, a.hidden, a.severity, func.count()).join(
        flows, a.flow_id == f.id
    ).where(*alarm_scope).group_by(a.status, a.hidden, a.severity))
    levels = dict.fromkeys(SEVERITY, 0)
    states = dict.fromkeys((*alert_rules.OPEN_STATUSES, "false_positive", "closed", "hidden"), 0)
    for status, is_hidden, severity, count in alarm_counts:
        states["hidden" if is_hidden else status] += count
        if not is_hidden and status in alert_rules.OPEN_STATUSES:
            levels[severity] += count
    d = devices.c
    device_types = {score: kind for kind, score in TYPES.items()}
    device_rank = case(TYPES, value=o.device_type, else_=TYPES["unknown"])
    stmt = select(o.device_id.label("id"), d.mac, func.max(device_rank).label("rank"),
                  func.sum(o.byte_count).label("byte_count"), func.sum(o.packet_count).label("packet_count")
                  ).join(devices, d.id == o.device_id)
    labels = device_profile(devices, session_id)
    rollup = rows(conn, stmt.add_columns(*labels).where(
        o.session_id == session_id, visible(session_id, o.app_protocol, hidden),
    ).group_by(o.device_id, d.id).order_by(func.sum(o.byte_count).desc(), o.device_id))
    counts = defaultdict(int)
    for item in rollup:
        item["device_type"] = item.pop("custom_type") or device_types[item["rank"]]
        item.pop("rank")
        counts[item["device_type"]] += 1
    custom_types = counts.keys() - TYPES.keys()
    t = device_type_registry.c
    type_labels = {key: {"name": name, "name_en": name_en} for key, name, name_en in conn.execute(
        select(t.key, t.name, t.name_en).where(t.key.in_(custom_types)),
    )} if custom_types else {}
    top = rollup[:5]
    if top:
        top_ids = [item["id"] for item in top]
        labels = defaultdict(lambda: {"hostnames": set(), "ip_addresses": set()})
        for item in rows(conn, select(o.device_id, o.hostnames, o.ip_addresses).where(
                o.session_id == session_id, o.device_id.in_(top_ids), visible(session_id, o.app_protocol, hidden))):
            for field in ("hostnames", "ip_addresses"):
                labels[item["device_id"]][field].update(item[field])
        for item in top:
            for field in ("hostnames", "ip_addresses"):
                item[field] = sorted(labels[item["id"]][field])
    return {
        **metrics, "visible_packets": metrics["total_packets"] - hidden_packet_count(conn, session_id, None, blocked),
        "device_count": len(rollup), "device_types": dict(counts),
        "device_type_labels": type_labels, "web_categories": dict(categories) if category_counts is not None else None,
        "alerts": levels, "alert_states": states, "top_talkers": top,
    }


def graph(conn, session_id, hidden, protocol, min_packets, start, end, device_id=None, device_ids=(), excluded_device_ids=()):
    protocol = filter_values(protocol)
    hidden_frames = select(hidden_packets.c.packet_id).where(hidden_packets.c.session_id == session_id).limit(1)
    if start is None and end is None and conn.scalar(hidden_frames) is None:
        l = device_links.c
        stmt = select(device_links).where(l.session_id == session_id, visible(session_id, l.app_protocol, hidden))
        if protocol:
            stmt = stmt.where(l.app_protocol.in_(protocol))
        if device_id is not None:
            stmt = stmt.where(or_(l.device_a == device_id, l.device_b == device_id))
        if device_ids:
            stmt = stmt.where(l.device_a.in_(device_ids), l.device_b.in_(device_ids))
        if excluded_device_ids:
            stmt = stmt.where(l.device_a.not_in(excluded_device_ids), l.device_b.not_in(excluded_device_ids))
        relations = rows(conn, stmt)
    else:
        traffic = packet_query(session_id, hidden, protocol=protocol, device_id=device_id,
                               start=start, end=end, include_device_names=False)
        if device_ids:
            traffic = traffic.where(packets.c.src_device_id.in_(device_ids), packets.c.dst_device_id.in_(device_ids))
        if excluded_device_ids:
            traffic = traffic.where(packets.c.src_device_id.not_in(excluded_device_ids), packets.c.dst_device_id.not_in(excluded_device_ids))
        p = traffic.subquery()
        a, b = least(p.c.src_device_id, p.c.dst_device_id), greatest(p.c.src_device_id, p.c.dst_device_id)
        weights = case(SEVERITY, value=alerts.c.severity, else_=1)
        # Multiple alerts on a packet must not multiply traffic totals.
        risks = select(alerts.c.packet_id, func.max(weights).label("risk")).where(
            alerts.c.session_id == session_id,
        ).group_by(alerts.c.packet_id).subquery()
        stmt = select(a.label("device_a"), b.label("device_b"), p.c.app_protocol,
                      func.count().label("packet_count"), func.sum(p.c.length).label("byte_count"),
                      func.max(p.c.ts).label("last_seen"), func.max(risks.c.risk).label("risk")).select_from(
            p.outerjoin(risks, risks.c.packet_id == p.c.id)
        ).where(
            p.c.src_device_id.is_not(None), p.c.dst_device_id.is_not(None), p.c.src_device_id != p.c.dst_device_id,
        ).group_by(a, b, p.c.app_protocol)
        relations = rows(conn, stmt)
        risk_levels = {weight: name for name, weight in SEVERITY.items()}
        for item in relations:
            item.update(protocols=[item["app_protocol"]], risk_level=risk_levels.get(item["risk"], "low"))
    links = [item for item in relations if item["device_a"] != item["device_b"]]
    if device_ids:
        selected = device_list(conn, session_id, hidden, device_ids=device_ids, with_risk=False)
        return graph_payload(selected, links, min_packets, show_isolated=True)
    connected = {item[field] for item in links for field in ("device_a", "device_b")}
    scoped = device_list(conn, session_id, hidden, protocol, device_ids=sorted(connected), with_risk=False) if connected else []
    return graph_payload(scoped, links, min_packets, show_isolated=False, node_limit=200, edge_limit=400)
