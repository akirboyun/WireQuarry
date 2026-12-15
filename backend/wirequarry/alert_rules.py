from collections import Counter
from hashlib import sha256
from typing import Annotated, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy import case, exists, func, literal, or_, select
from .database import insert, inserted_count

from . import alarm_guidance
from .anomaly_catalog import CATALOG, DEFAULT_ENABLED, ENGLISH, HISTORICAL_LABELS, SUPPORTED
from .catalog_limitations import LIMITATIONS
from .hostlists import DNS_RULE
from .manual_conditions import RuleMatch, expression
from .models import (
    alert_rule_scans, alerts, builtin_alert_notes, builtin_alert_settings, flows, packets, protocol_events, saved_alert_rules,
)
from .pcap_rules import CATALOG_MATCHES, RULES

LEGACY_RULES = (
    ("arp_conflict", "ARP adres çakışması", "high", "Aynı IP için birden fazla MAC adresi görüldüğünde."),
    ("port_scan", "Port taraması", "high", "10 saniyede en az 20 farklı uç noktaya SYN gönderildiğinde."),
    ("syn_burst", "SYN yoğunluğu", "high", "10 saniyede az sayıda hedefe en az 150 SYN gönderildiğinde."),
    ("dns_tunnel_signal", "DNS tünelleme işareti", "medium", "Uzun DNS etiketi veya yüksek sorgu oranı görüldüğünde."),
    ("cleartext_auth", "Açık metin kimlik doğrulama", "high", "HTTP Basic, FTP veya Telnet kimlik doğrulama işareti görüldüğünde."),
    ("unusual_outbound_port", "Sınıflandırılmamış dış port", "low", "Dış hedefte sınıflandırılmamış yüksek port kullanıldığında."),
    ("upload_volume", "Yüksek giden veri hacmi", "medium", "10 saniyede giden veri eşiği aşıldığında."),
    ("known_ioc", "Bilinen IOC eşleşmesi", "high", "Uç nokta yerel IOC listesinde bulunduğunda."),
)
RULE_TITLES = {key: title for key, title, *_ in LEGACY_RULES} | {
    key: CATALOG[key]["name"] for key in SUPPORTED
} | {key: labels[0] for key, labels in HISTORICAL_LABELS.items()} | {DNS_RULE: "DNS güvenlik listesi eşleşmesi"}
RULE_ENGLISH = {key: {**ENGLISH[key], **({"description": RULES[key][2]} if key in RULES else {})} for key in SUPPORTED} | {
    key: {"name": labels[1], "description": labels[2]} for key, labels in HISTORICAL_LABELS.items()
} | {DNS_RULE: {"name": "DNS security list match", "description": "A DNS query matched a security list."}}

ALERT_MANUAL_RULE = saved_alert_rules.alias("alert_manual_rule")
MANUAL_NOTE_COLUMNS = {
    "summary_tr": "description", "impact_tr": "impact", "solution_tr": "solution",
    "summary_en": "description_en", "impact_en": "impact_en", "solution_en": "solution_en",
}

LEGACY_SUMMARY_EN = {
    "arp_conflict": "The same IP address was advertised by more than one MAC address.",
    "port_scan": "A source sent SYN packets to at least 20 distinct endpoints in 10 seconds.",
    "syn_burst": "At least 150 SYN packets reached a small set of destinations in 10 seconds.",
    "dns_tunnel_signal": "Long DNS labels or a high DNS query rate were observed.",
    "cleartext_auth": "An authentication marker was observed in plaintext traffic.",
    "unusual_outbound_port": "Outbound traffic used an unclassified destination port.",
    "upload_volume": "Outbound data volume exceeded its threshold in 10 seconds.",
    "known_ioc": "An endpoint matched an entry in the local threat indicator list.",
}


SYSTEM_RULE_TITLES = {
    key: title for key, title in RULE_TITLES.items()
    if key not in CATALOG and key not in alarm_guidance.LEGACY
}


def canonical_rule():
    return case(alarm_guidance.LEGACY, value=alerts.c.rule, else_=alerts.c.rule)


def builtin_catalog(conn):
    overrides = dict(conn.execute(select(builtin_alert_settings)).tuples().all())
    notes = {row["rule_key"]: row for row in conn.execute(select(builtin_alert_notes)).mappings()}
    builtin = [{
        **rule, **english_fields(key), **catalog_evidence(key), "supported": key in SUPPORTED,
        "enabled": key in SUPPORTED and overrides.get(key, key in DEFAULT_ENABLED),
        "explanation": rule_notes(key, notes.get(key, {})),
    } for key, rule in CATALOG.items()]
    system = [{
        "key": key, "name": name, "name_en": RULE_ENGLISH.get(key, {}).get("name", name),
        "explanation": rule_notes(key, notes.get(key, {})),
    } for key, name in SYSTEM_RULE_TITLES.items()]
    return builtin, system


def catalog_evidence(key):
    if key in RULES:
        definition, evidence_tr, evidence_en = RULES[key]
        return {"engine_kind": definition["rule_kind"], "evidence": evidence_tr, "evidence_en": evidence_en}
    if key in LIMITATIONS:
        _, limitation_tr, limitation_en = LIMITATIONS[key]
        return {"limitation": limitation_tr, "limitation_en": limitation_en}
    return {}


def enabled_builtin_keys(conn):
    overrides = dict(conn.execute(select(builtin_alert_settings)).tuples().all())
    return {key for key in SUPPORTED if overrides.get(key, key in DEFAULT_ENABLED)}


def english_fields(rule):
    translation = RULE_ENGLISH.get(rule) or ENGLISH.get(rule)
    return {"name_en": translation["name"], "description_en": translation["description"]} if translation else {}


def default_notes(key):
    if key in alarm_guidance.SHORT_SUMMARIES:
        captions = alarm_guidance.SHORT_SUMMARIES[key]
    elif key in RULES:
        captions = RULES[key][1:]
    elif key in CATALOG:
        captions = (CATALOG[key]["description"], ENGLISH[key]["description"])
    elif key in HISTORICAL_LABELS:
        captions = (HISTORICAL_LABELS[key][0], HISTORICAL_LABELS[key][2])
    elif key == DNS_RULE:
        captions = ("Bir DNS sorgusu güvenlik listesiyle eşleşti.", RULE_ENGLISH[key]["description"])
    else:
        captions = (next(description for code, _, _, description in LEGACY_RULES if key == code), LEGACY_SUMMARY_EN[key])
    guide = alarm_guidance.for_rule(key)
    descriptions = alarm_guidance.RULE_DESCRIPTIONS.get(key, ("", ""))
    result = {}
    for language, caption, description, solution in zip(("tr", "en"), captions, descriptions, alarm_guidance.solution_for(key)):
        caption = caption.strip()
        if caption and caption[-1] not in ".!?":
            caption += "."
        result[f"summary_{language}"] = description or " ".join(filter(None, (caption, guide[f"purpose_{language}"])))
        result[f"impact_{language}"] = guide[f"impact_{language}"]
        result[f"solution_{language}"] = solution
    return result


DEFAULT_RULE_NOTES = {key: default_notes(key) for key in (*CATALOG, *SYSTEM_RULE_TITLES)}
NOTE_FIELDS = tuple(column.name for column in builtin_alert_notes.c if column.name != "rule_key")


def rule_notes(rule, overrides):
    defaults = DEFAULT_RULE_NOTES.get(alarm_guidance.LEGACY.get(rule, rule), {})
    return {
        key: overrides[key] if overrides.get(key) is not None else defaults.get(key, "")
        for key in NOTE_FIELDS
    }


def update_notes(conn, key, changes):
    if changes:
        stmt = insert(builtin_alert_notes).values(rule_key=key, **changes)
        conn.execute(stmt.on_conflict_do_update(index_elements=["rule_key"], set_=changes))
    row = conn.execute(select(builtin_alert_notes).where(builtin_alert_notes.c.rule_key == key)).mappings().one_or_none()
    return rule_notes(key, row or {})


def present_alert(row):
    item = dict(row)
    rule = item["rule"]
    manual = {key: item.pop(f"manual_{key}", None) or "" for key in MANUAL_NOTE_COLUMNS}
    overrides = {key: item.pop(f"note_{key}", None) for key in NOTE_FIELDS}
    explanation = manual if item["saved_rule_id"] is not None else rule_notes(rule, overrides)
    return {**item, **english_fields(rule), "explanation": explanation}

Severity = Literal["critical", "high", "medium", "low"]
AlertView = Literal["active", "open", "new", "viewed", "in_review", "false_positive", "closed", "hidden", "all"]
OPEN_STATUSES = ("new", "viewed", "in_review")
STATUS_ACTIONS = {
    ("new", "review"): "in_review",
    ("viewed", "review"): "in_review",
    ("in_review", "false_positive"): "false_positive",
    ("in_review", "close"): "closed",
}
ManualNoteText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=400)]


class NewAlertRule(RuleMatch):
    name: Annotated[str, Field(min_length=1, max_length=80)]
    severity: Severity
    description: ManualNoteText = ""
    impact: ManualNoteText = ""
    solution: ManualNoteText = ""
    description_en: ManualNoteText = ""
    impact_en: ManualNoteText = ""
    solution_en: ManualNoteText = ""

    @model_validator(mode="after")
    def valid_name(self):
        self.name = self.name.strip()
        if not self.name:
            raise ValueError("Empty alert name")
        return self


NoteText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=800)]


class BuiltinRuleNotes(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary_tr: NoteText | None = None
    impact_tr: NoteText | None = None
    solution_tr: NoteText | None = None
    summary_en: NoteText | None = None
    impact_en: NoteText | None = None
    solution_en: NoteText | None = None


class RuleActivation(BaseModel):
    enabled: bool


AlertAction = Literal["review", "false_positive", "close", "hide", "reveal"]


class AlertState(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: AlertAction


class SingleAlertState(AlertState):
    action: AlertAction | Literal["view"]


class BulkAlertState(AlertState):
    alert_ids: Annotated[list[Annotated[int, Field(ge=1)]], Field(min_length=1, max_length=1000)]


class FilteredAlertState(AlertState):
    token: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    excluded_ids: set[Annotated[int, Field(ge=1, le=2**63-1)]] = Field(default_factory=set, max_length=50000)


def transition(alert, action):
    if action == "view":
        return {"status": "viewed"} if alert["status"] == "new" else {}
    status = STATUS_ACTIONS.get((alert["status"], action))
    if status:
        return {"status": status}
    if alert["status"] == "closed":
        if action == "hide" and not alert["hidden"]:
            return {"hidden": True}
        if action == "reveal" and alert["hidden"]:
            return {"hidden": False}
    return None


def selection_snapshot(conn, scope, excluded_ids=frozenset()):
    a = alerts.c
    rows = scope.with_only_columns(a.id, a.status, a.hidden).order_by(a.id)
    digest = sha256()
    states = Counter()
    skipped = 0
    count = 0
    for alert_id, status, hidden in conn.execute(rows):
        # Viewing preserves the available bulk actions. Filtered membership is still tracked by ID.
        if status == "viewed":
            status = "new"
        digest.update(f"{alert_id}:{status}:{int(hidden)}\n".encode())
        if alert_id in excluded_ids:
            skipped += 1
            continue
        states[status, hidden] += 1
        count += 1
    action_counts = {
        action: sum(n for (status, hidden), n in states.items()
                    if transition({"status": status, "hidden": hidden}, action) is not None)
        for action in get_args(AlertAction)
    }
    actions = [action for action, n in action_counts.items() if n and n == count]
    return {"count": count, "token": digest.hexdigest(), "actions": actions,
            "action_counts": action_counts, "excluded_count": skipped}


def active_record():
    return or_(alerts.c.saved_rule_id.is_(None), exists(
        select(1).select_from(alert_rule_scans.join(saved_alert_rules)).where(
            alert_rule_scans.c.session_id == alerts.c.session_id,
            alert_rule_scans.c.rule_id == alerts.c.saved_rule_id,
            saved_alert_rules.c.enabled.is_(True),
        )
    ))


def update_definition(conn, rule_id, definition):
    rules = saved_alert_rules.c
    fields = ("conditions", "match_mode", "rule_kind", "window_config", "event_key")
    previous = conn.execute(
        select(rules.name, rules.severity, *(rules[key] for key in fields)).where(rules.id == rule_id),
    ).mappings().one_or_none()
    if previous is None:
        return None
    item = conn.execute(
        saved_alert_rules.update().where(rules.id == rule_id).values(**definition).returning(saved_alert_rules)
    ).mappings().one()
    if previous["name"] != item["name"] or previous["severity"] != item["severity"]:
        conn.execute(alerts.update().where(alerts.c.saved_rule_id == rule_id).values(
            severity=item["severity"], description=item["name"],
        ))
    if any(previous[key] != item[key] for key in fields):
        conn.execute(alert_rule_scans.delete().where(alert_rule_scans.c.rule_id == rule_id))
    return dict(item)


def has_event(key):
    p, event = packets.c, protocol_events.alias().c
    return select(1).where(event.session_id == p.session_id, event.packet_id == p.id, event.kind == key).correlate(packets).exists()


def packet_predicate(definition):
    return expression(packets.c, definition["conditions"], definition["match_mode"])


def variance(column):
    return func.avg(column * 1.0 * column) - func.avg(column) * func.avg(column)


def tcp_window_scope(session_id, metric, scope, source, blocked):
    p, f = packets.c, flows.c
    source = source.join(flows, f.id == p.stream_id)
    other_packets, other_flows = packets.alias(), flows.alias()
    x, stream, events = other_packets.c, other_flows.c, protocol_events.alias()
    relevant = (events.c.session_id == session_id, stream.session_id == session_id)
    if blocked:
        relevant = (*relevant, x.app_protocol.not_in(blocked))
    observed = events.join(other_packets, x.id == events.c.packet_id).join(other_flows, stream.id == x.stream_id)
    if metric == "half_open":
        resolved = select(stream.stream_key).select_from(observed).where(*relevant, events.c.kind == "tcp_handshake_end")
        end = select(func.max(x.ts)).where(x.session_id == session_id)
        if blocked:
            end = end.where(x.app_protocol.not_in(blocked))
        return (*scope, p.ts <= end.scalar_subquery() - 3, f.stream_key.not_in(resolved)), source, (p.src_ip,), None

    opened = select(stream.stream_key, x.src_ip, x.dst_ip, func.min(x.ts).label("start")).select_from(observed).where(
        *relevant, events.c.kind == "tcp_open",
    ).group_by(stream.stream_key, x.src_ip, x.dst_ip).subquery()
    source = source.join(opened, opened.c.stream_key == f.stream_key)
    return (*scope, p.ts >= opened.c.start), source, (opened.c.src_ip, opened.c.dst_ip), p.ts - opened.c.start


def concurrency_samples(session_id, scope, config, source, blocked):
    p, f, e = packets.c, flows.c, protocol_events.c
    opened = select(p.id.label("sample"), p.ts, p.dst_ip, f.stream_key).select_from(
        source.join(flows, f.id == p.stream_id),
    ).where(*scope, p.dst_ip.is_not(None)).cte()
    end_scope = (e.session_id == session_id, e.kind == "tcp_closed_observed")
    if blocked:
        end_scope += (p.app_protocol.not_in(blocked),)
    closed = select(f.stream_key, func.min(p.ts).label("ts")).select_from(
        protocol_events.join(packets, p.id == e.packet_id).join(flows, f.id == p.stream_id),
    ).where(*end_scope).group_by(f.stream_key).subquery()
    paired = select(opened.c.sample, opened.c.dst_ip, opened.c.ts.label("start"), closed.c.ts.label("end")).join(
        closed, closed.c.stream_key == opened.c.stream_key,
    ).where(closed.c.ts > opened.c.ts).cte()
    changes = select(paired.c.sample, paired.c.dst_ip, paired.c.start.label("ts"), literal(1).label("delta")).union_all(
        select(paired.c.sample, paired.c.dst_ip, paired.c.end, literal(-1)),
    ).subquery()
    peak = select(changes, func.sum(changes.c.delta).over(
        partition_by=changes.c.dst_ip, order_by=(changes.c.ts, changes.c.delta, changes.c.sample), rows=(None, 0),
    ).label("concurrent")).subquery()
    return select(func.min(peak.c.sample).label("sample"), func.max(peak.c.concurrent).label("matches")).where(
        peak.c.delta == 1, peak.c.concurrent >= config["threshold"],
    ).group_by(peak.c.dst_ip, func.wire_time_bucket(peak.c.ts, config["seconds"]))


def window_samples(session_id, scope, config, source, blocked):
    p = packets.c
    metric = config["metric"]
    if metric == "concurrency":
        return concurrency_samples(session_id, scope, config, source, blocked)
    members = {
        "source_ip": (p.src_ip,), "destination_ip": (p.dst_ip,), "source_destination": (p.src_ip, p.dst_ip),
        "flow": (p.stream_id,), "source_mac": (p.src_mac,), "destination_mac": (p.dst_mac,),
    }.get(config["group_by"], ())
    duration = None
    if metric in {"average_flow_duration", "half_open"}:
        scope, source, members, duration = tcp_window_scope(session_id, metric, scope, source, blocked)
    scope = (*scope, *(column.is_not(None) for column in members))
    bucket = func.wire_time_bucket(p.ts, config["seconds"])
    groups = (bucket, *members)
    threshold = config["threshold"]
    minimum = config.get("min_samples", 1)
    comparison = config.get("comparison", "gte")

    if metric in {"interval_stddev", "interval_cv", "silence"}:
        partitions = groups if metric != "silence" else members
        previous = func.lag(p.ts).over(partition_by=partitions, order_by=(p.ts, p.id))
        deltas = select(
            p.id.label("sample"), bucket.label("bucket"), *members, (p.ts - previous).label("gap"),
        ).select_from(source).where(*scope).subquery()
        if metric == "silence":
            return select(deltas.c.sample, literal(1).label("matches")).where(deltas.c.gap > threshold)
        gap = deltas.c.gap
        mean = func.avg(gap)
        comparison_limit = threshold**2 if metric == "interval_stddev" else mean * mean * (threshold / 100)**2
        count = func.count(gap) if metric == "interval_cv" else func.count()
        grouped = select(func.min(deltas.c.sample).label("sample"), count.label("matches")).group_by(
            deltas.c.bucket, *(deltas.c[column.key] for column in members),
        )
        if metric == "interval_cv":
            grouped = grouped.where(gap > 0)
        return grouped.having(count >= max(minimum, 5 if metric == "interval_cv" else 1),
                              variance(gap) < comparison_limit, mean >= config.get("min_mean_interval", 0))

    sample, count = func.min(p.id).label("sample"), func.count().label("matches")
    grouped = select(sample, count).select_from(source).where(*scope).group_by(*groups)
    if metric == "bytes_growth":
        tally = select(sample, count, *members, bucket.label("bucket"), func.sum(p.length).label("volume")
                       ).select_from(source).where(*scope).group_by(*groups).subquery()
        periods = tuple(tally.c[column.key] for column in members)
        prior = {"partition_by": periods, "order_by": tally.c.bucket, "rows": (-minimum, -1)}
        baseline = select(
            tally, func.avg(tally.c.volume).over(**prior).label("baseline"),
            func.count().over(**prior).label("history"), func.min(tally.c.bucket).over(**prior).label("first"),
        ).subquery()
        return select(baseline.c.sample, baseline.c.matches).where(
            baseline.c.history == minimum, baseline.c.first == baseline.c.bucket - minimum,
            baseline.c.volume > baseline.c.baseline * threshold,
        )

    distinct_fields = {
        "unique_src_ips": p.src_ip, "unique_dst_ips": p.dst_ip, "unique_src_ports": p.src_port,
        "unique_dst_ports": p.dst_port, "unique_flows": p.stream_id, "unique_src_macs": p.src_mac,
    }
    if metric in distinct_fields:
        aggregate = func.count(distinct_fields[metric].distinct())
    elif metric == "average_length":
        aggregate = func.avg(p.length)
    elif metric == "average_flow_duration":
        aggregate = func.avg(duration)
    elif metric == "length_stddev":
        aggregate, threshold = variance(p.length), threshold**2
    elif metric == "tls_failure_ratio":
        aggregate = 100.0 * func.avg(case((has_event("tls_handshake_failure"), 1), else_=0))
    else:
        aggregate = func.sum(p.length) if metric == "bytes" else func.count()
    test = {"gte": aggregate >= threshold, "gt": aggregate > threshold, "lt": aggregate < threshold}[comparison]
    if config.get("single_destination_port"):
        grouped = grouped.having(func.count(p.dst_port.distinct()) == 1)
    return grouped.having(func.count() >= minimum, test) if minimum > 1 else grouped.having(test)


def matching_flows(session_id, definition, predicate, blocked=()):
    p, event = packets.c, protocol_events.c
    event_key = definition.get("event_key")
    if event_key is not None:
        source = protocol_events.join(packets, p.id == event.packet_id)
        scope = (event.session_id == session_id, event.kind == event_key, predicate)
    else:
        source, scope = packets, (p.session_id == session_id, predicate)
    if blocked:
        scope = (*scope, p.app_protocol.not_in(blocked))
    if definition["rule_kind"] == "window":
        qualifying = window_samples(session_id, scope, definition["window_config"], source, blocked).subquery()
        return select(p.stream_id.label("flow"), func.min(qualifying.c.sample).label("sample"),
                      func.sum(qualifying.c.matches).label("matches"), func.count().label("windows")).select_from(
            qualifying.join(packets, p.id == qualifying.c.sample),
        ).group_by(p.stream_id).subquery()
    return select(p.stream_id.label("flow"), func.min(p.id).label("sample"),
                  func.count().label("matches"), literal(0).label("windows")).select_from(
        source,
    ).where(*scope).group_by(p.stream_id).subquery()


def evaluate_catalog(conn, session_id, enabled, blocked=()):
    """Append built-in matches without changing previously reviewed alarm records."""
    a, p = alerts.c, packets.c
    added = 0
    for key in sorted(enabled & CATALOG_MATCHES.keys()):
        rule = CATALOG[key]
        for definition in CATALOG_MATCHES[key]:
            matched = matching_flows(session_id, definition, packet_predicate(definition), blocked)
            recorded = exists(select(1).where(a.session_id == session_id, a.rule == key, a.flow_id == matched.c.flow))
            values = select(
                literal(session_id), matched.c.flow, matched.c.sample, literal(key), literal(rule["severity"]),
                literal(RULES[key][1]), p.ts, matched.c.matches,
            ).join(packets, p.id == matched.c.sample).where(~recorded)
            added += inserted_count(conn, insert(alerts).from_select(
                ["session_id", "flow_id", "packet_id", "rule", "severity", "description", "ts", "match_count"], values,
            ))
    return added


def preview(conn, session_id, definition):
    matches = matching_flows(session_id, definition, packet_predicate(definition))
    flows, count, windows = conn.execute(select(
        func.count(), func.coalesce(func.sum(matches.c.matches), 0), func.coalesce(func.sum(matches.c.windows), 0),
    )).one()
    result = {"matching_flows": flows, "matching_packets": count}
    if definition["rule_kind"] == "window":
        result["matching_windows"] = windows
    return result


def pending_rules(session_id):
    scanned = exists(select(1).where(
        alert_rule_scans.c.session_id == session_id, alert_rule_scans.c.rule_id == saved_alert_rules.c.id
    ))
    return select(saved_alert_rules).where(saved_alert_rules.c.enabled.is_(True), ~scanned)


def evaluate_pending(conn, session_id, rule_kind=None):
    # The caller owns SQLite's writer lock. Matches and their scan markers commit together.
    pending = pending_rules(session_id)
    if rule_kind:
        pending = pending.where(saved_alert_rules.c.rule_kind == rule_kind)
    rules = conn.execute(pending).mappings().all()
    p = packets.c
    a = alerts.c
    for rule in rules:
        predicate = packet_predicate(rule)
        matching = matching_flows(session_id, rule, predicate)
        values = select(literal(session_id), matching.c.flow, matching.c.sample,
                        literal(f"custom:{rule['id']}"), literal(rule["severity"]), literal(rule["name"]),
                        p.ts, literal(rule["id"]), matching.c.matches).join(packets, p.id == matching.c.sample)
        additions = insert(alerts).from_select(
            ["session_id", "flow_id", "packet_id", "rule", "severity", "description", "ts", "saved_rule_id", "match_count"],
            values,
        )
        conn.execute(additions.on_conflict_do_update(
            index_elements=[a.saved_rule_id, a.session_id, a.flow_id],
            set_={key: additions.excluded[key] for key in ("packet_id", "ts", "match_count")},
        ))
        # The representative packet was just updated for every flow that still matches.
        still_matches = (
            a.flow_id.in_(select(matching.c.flow)) if rule["rule_kind"] == "window"
            else exists(select(1).where(
                p.id == a.packet_id, predicate,
                has_event(rule["event_key"]) if rule["rule_kind"] == "event" else literal(True),
            ))
        )
        conn.execute(alerts.delete().where(
            a.saved_rule_id == rule["id"], a.session_id == session_id,
            ~still_matches,
        ))
        conn.execute(insert(alert_rule_scans).values(session_id=session_id, rule_id=rule["id"]))


def refresh_event_rules(conn, session_id):
    rules = saved_alert_rules.c
    event_rules = select(rules.id).where(rules.rule_kind == "event", rules.enabled.is_(True))
    count = select(func.count()).select_from(alerts).where(
        alerts.c.session_id == session_id, alerts.c.saved_rule_id.in_(event_rules),
    )
    before = conn.scalar(count)
    conn.execute(alert_rule_scans.delete().where(
        alert_rule_scans.c.session_id == session_id, alert_rule_scans.c.rule_id.in_(event_rules),
    ))
    evaluate_pending(conn, session_id, "event")
    return conn.scalar(count) - before
