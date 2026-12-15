"""Workspace rules and per-capture snapshots for the masked payload scanner."""

import json
import re
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Literal, get_args

import regex
from pydantic import BaseModel, Field, SecretStr, field_validator
from sqlalchemy import select

from .database import insert
from .models import capture_regex_rules, capture_rule_snapshots, connect, sessions, workspace_location
from .sensitive_data_detector import VALIDATORS, Rule, RuleProfile, regex_value_spans

Category = Literal["financial", "identity", "auth", "apikey", "pii", "system"]
CATEGORIES = get_args(Category)
Severity = Literal["critical", "high", "medium", "low"]
INVALID_PATTERN = "Geçerli bir regex girin."
EMPTY_MATCH = "Regex boş bir değerle eşleşemez."
MATCH_TIMEOUT = "Regex testi süre sınırını aştı. Daha kısa bir örnek veya daha belirgin bir desen deneyin."
SAMPLE_LENGTH = "Örnek metin 1 ile 8192 karakter arasında olmalı."
PATTERN_FIELDS = ("pattern", "ignore_case", "multiline")
SEED_FILE = Path(__file__).with_name("data") / "capture-rule-seed.json"


class CaptureRulePattern(BaseModel):
    pattern: str = Field(min_length=1, max_length=4096)
    ignore_case: bool = False
    multiline: bool = False


class CaptureRulePreview(CaptureRulePattern):
    sample: SecretStr
    key: str | None = None


class CaptureRuleInput(CaptureRulePattern):
    name: str = Field(min_length=1, max_length=64)
    category: Category
    severity: Severity
    enabled: bool = True

    @field_validator("name", mode="before")
    @classmethod
    def strip_name(cls, value):
        return value.strip() if isinstance(value, str) else value


@dataclass(frozen=True)
class StoredRules:
    settings: dict[str, dict]
    builtins: dict[str, dict]


def regex_flags(engine, ignore_case, multiline):
    return (engine.I if ignore_case else 0) | (engine.M if multiline else 0)


@lru_cache(maxsize=256)
def compile_pattern(pattern: str, ignore_case: bool, multiline: bool):
    return regex.compile(pattern.encode("utf-8"), regex_flags(regex, ignore_case, multiline))


def compile_builtin(pattern: str, ignore_case: bool, multiline: bool):
    return re.compile(pattern.encode("ascii"), regex_flags(re, ignore_case, multiline))


def pattern_signature(config):
    return tuple(config[key] for key in PATTERN_FIELDS)


def validated_pattern(config, builtin):
    if builtin is not None and pattern_signature(config) == pattern_signature(builtin):
        return compile_builtin(*pattern_signature(builtin))
    try:
        compiled = compile_pattern(*pattern_signature(config))
        empty = compiled.search(b"", timeout=.005)
    except (ValueError, regex.error, TimeoutError, OverflowError, RecursionError):
        raise ValueError(INVALID_PATTERN) from None
    if empty:
        raise ValueError(EMPTY_MATCH)
    return compiled


def preview(body: CaptureRulePreview, builtin):
    sample = body.sample.get_secret_value()
    if not 1 <= len(sample) <= 8192:
        raise ValueError(SAMPLE_LENGTH)
    pattern = validated_pattern(body.model_dump(include=set(PATTERN_FIELDS)), builtin)
    try:
        data = sample.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Örnek metin geçerli Unicode karakterleri içermeli.") from None
    try:
        matches = sorted(regex_value_spans(pattern, data))
    except TimeoutError:
        raise ValueError(MATCH_TIMEOUT) from None
    if not matches:
        return {"match_count": 0, "segments": []}

    spans = []
    for start, end in matches:
        # A byte regex can match a portion of a UTF-8 character. Mask the whole character.
        while data[start] & 0xC0 == 0x80:
            start -= 1
        while end < len(data) and data[end] & 0xC0 == 0x80:
            end += 1
        if spans and start <= spans[-1][1]:
            spans[-1] = spans[-1][0], max(end, spans[-1][1])
        else:
            spans.append((start, end))

    segments = []
    cursor = 0
    for start, end in spans:
        if start > cursor:
            segments.append({"text": data[cursor:start].decode("utf-8"), "masked": False})
        segments.append({"text": "•" * len(data[start:end].decode("utf-8")), "masked": True})
        cursor = end
    if cursor < len(data):
        segments.append({"text": data[cursor:].decode("utf-8"), "masked": False})
    return {"match_count": len(matches), "segments": segments}


def load(conn):
    table = capture_regex_rules.c
    rows = conn.execute(select(table.key, table.config, table.builtin_definition).order_by(table.key)).tuples().all()
    builtins = [(key, definition) for key, _, definition in rows if definition is not None]
    return StoredRules(
        {key: config for key, config, _ in rows},
        dict(sorted(builtins, key=lambda item: item[1]["position"])),
    )


def seed_builtin_rules(conn):
    seed = json.loads(SEED_FILE.read_text(encoding="utf-8"))
    rows = []
    for position, definition in enumerate(seed):
        settings = {field: definition[field] for field in CaptureRuleInput.model_fields} | {"fixed_severity": False}
        builtin = settings | {field: definition[field] for field in ("validator", "hints", "scopes")} | {"position": position}
        rows.append({"key": definition["key"], "config": settings, "builtin_definition": builtin})
    table = capture_regex_rules.c
    statement = insert(capture_regex_rules).values(rows)
    conn.execute(statement.on_conflict_do_update(
        index_elements=[table.key],
        set_={"builtin_definition": statement.excluded.builtin_definition},
        where=table.builtin_definition.is_(None),
    ))


def entry(key, config, builtin):
    fields = {field: config[field] for field in CaptureRuleInput.model_fields}
    return {"key": key, "type": builtin["name"] if builtin else key.lower(), "builtin": builtin is not None, **fields}


def catalog(stored):
    return {
        "builtin": [entry(key, stored.settings[key], builtin) for key, builtin in stored.builtins.items()],
        "custom": [entry(key, item, None) for key, item in stored.settings.items() if key not in stored.builtins],
    }


def save(conn, key, config, builtin=None):
    statement = insert(capture_regex_rules).values(key=key, config=config)
    conn.execute(statement.on_conflict_do_update(index_elements=["key"], set_={"config": statement.excluded.config}))
    return entry(key, config, builtin)


def builtin_definition(conn, key):
    table = capture_regex_rules.c
    return conn.scalar(select(table.builtin_definition).where(table.key == key)) if key else None


def native_rule(key, item, builtin):
    validator = builtin["validator"]
    if validator and validator not in VALIDATORS:
        raise ValueError(f"Unknown validator for capture rule {key}")
    name = builtin["name"]
    return Rule(key, name, compile_builtin(*pattern_signature(builtin)), item["severity"], validator,
                tuple(builtin["hints"]), tuple(builtin["scopes"]), item["category"],
                label=item["name"] if item["name"] != name else None,
                fixed_severity=item.get("fixed_severity", True))


def profile(stored, *, redact=False, rule_keys=None):
    # Redaction also covers the original built-in patterns, including captures without historical settings.
    native = {
        key: native_rule(key, builtin, builtin)
        for key, builtin in stored.builtins.items() if redact and (rule_keys is None or key in rule_keys)
    }
    configured = []
    for key, item in stored.settings.items():
        if not item["enabled"] or (rule_keys is not None and key not in rule_keys):
            continue
        builtin = stored.builtins.get(key)
        if builtin is not None and pattern_signature(item) == pattern_signature(builtin):
            if not redact:
                native[key] = native_rule(key, item, builtin)
            continue
        name = builtin["name"] if builtin else key.lower()
        compiled = compile_pattern(*pattern_signature(item))
        configured.append(Rule(key, name, compiled, item["severity"], validator="", hints=(),
                               scopes=tuple(builtin["scopes"]) if builtin else (), category=item["category"],
                               label=item["name"] if not builtin or item["name"] != name else None,
                               fixed_severity=item.get("fixed_severity", True)))
    return RuleProfile(tuple(native[key] for key in stored.builtins if key in native), tuple(configured))


def snapshot(conn, sid, stored):
    if stored.settings:
        statement = insert(capture_rule_snapshots).values(session_id=sid, rules=stored.settings)
        conn.execute(statement.on_conflict_do_update(index_elements=["session_id"], set_={"rules": statement.excluded.rules}))
    else:
        conn.execute(capture_rule_snapshots.delete().where(capture_rule_snapshots.c.session_id == sid))


def redaction_profile(conn, sid):
    stored = load(conn)
    version = conn.scalar(select(sessions.c.sensitive_scan_version).where(sessions.c.id == sid))
    if version:
        previous = conn.scalar(select(capture_rule_snapshots.c.rules).where(capture_rule_snapshots.c.session_id == sid))
        stored = replace(stored, settings=previous or {})
    return profile(stored, redact=True)


def workspace_profile(*, redact=False):
    """Load rules for standalone calls without an existing workspace connection."""
    _, database = workspace_location()
    if isinstance(database, Path) and not database.is_file():
        raise RuntimeError("Initialize the WireQuarry workspace before scanning.")
    engine = connect(database)
    try:
        with engine.connect() as conn:
            return profile(load(conn), redact=redact)
    finally:
        engine.dispose()
