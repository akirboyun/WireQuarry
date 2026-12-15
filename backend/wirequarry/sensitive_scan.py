"""Replay stored capture frames and publish only a completed masked scan."""

import logging
import struct
from pathlib import Path
from typing import Literal

import dpkt
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Column, Integer, JSON, MetaData, String, Table, literal, select

from .database import serial_write
from . import capture_rules
from .capture import Frame, decode
from .models import connect, packets, sensitive_finding_reviews, sensitive_findings, sensitive_scan_jobs, sessions
from .reanalysis import ACTIVE_STATUSES, BATCH_SIZE
from .sensitive_data_detector import SCAN_VERSION, RuleMatchingError, SensitiveDataDetector

FAILED = "Hassas veri taraması tamamlanamadı."
MATCH_INCOMPLETE = "Bir kural tamamlanamadığı için yeniden tarama durdu. Önceki bulgular korundu."
INTERRUPTED = "Önceki hassas veri taraması kesildi."
NO_FRAMES = "Tarama için saklanan paket baytları bulunamadı."
CONFIRM_REPLACEMENT = "Önceki tarama bulgularını ve inceleme durumlarını silmek için yeniden taramayı onaylayın."
ALREADY_RUNNING = "Bu yakalama için bir hassas veri taraması zaten çalışıyor."
EMPTY_PLAN = "Seçilen kapsama uyan etkin yakalama kuralı yok."
log = logging.getLogger(__name__)

staged = Table(
    "sensitive_scan_results", MetaData(),
    Column("packet_id", Integer, nullable=False), Column("category", String, nullable=False),
    Column("severity", String, nullable=False), Column("result", JSON, nullable=False),
    prefixes=["TEMPORARY"],
)
FIELDS = ("packet_id", "category", "severity", "result")


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["all", "manual", "single"] = "all"
    categories: list[capture_rules.Category] = Field(default_factory=list, max_length=len(capture_rules.CATEGORIES))
    rule_key: str | None = Field(default=None, min_length=1, max_length=64)
    confirmation_token: str | None = Field(default=None, max_length=80)

    def select_rules(self, config):
        if (self.mode == "single") != (self.rule_key is not None):
            raise ValueError("Tek kural taraması için bir kural seçin.")
        selected = frozenset(rule["key"] for rule in enabled_rules(config) if
                             (not self.categories or rule["category"] in self.categories)
                             and (self.mode != "manual" or not rule["builtin"])
                             and (self.mode != "single" or rule["key"] == self.rule_key))
        if not selected:
            raise ValueError(EMPTY_PLAN)
        return selected


def enabled_rules(config):
    catalog = capture_rules.catalog(config)
    return [{key: rule[key] for key in ("key", "type", "name", "category", "builtin")}
            for group in (catalog["builtin"], catalog["custom"]) for rule in group if rule["enabled"]]


def confirmation_token(capture, job):
    if not capture["sensitive_scan_version"] and not (job and job["status"] == "completed"):
        return None
    return f"{capture['id']}:{job['run_id'] if job else 'import'}"


def update_job(conn, sid, run_id, **values):
    job = sensitive_scan_jobs.c
    return conn.execute(sensitive_scan_jobs.update().where(
        job.session_id == sid, job.run_id == run_id, job.status.in_(ACTIVE_STATUSES),
    ).values(**values)).rowcount


def replay(conn, raw, sid, run_id, detector):
    p = packets.c
    base = select(p.id, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length, p.app_protocol, p.stream_id).where(
        p.session_id == sid,
    ).order_by(p.id).limit(BATCH_SIZE)
    after = processed = skipped = found = 0
    while batch := conn.execute(base.where(p.id > after)).mappings().all():
        pending = []
        for row in batch:
            if row["raw_ref"] is None or row["captured_length"] is None or row["linktype"] is None:
                skipped += 1
                continue
            raw.seek(row["raw_ref"])
            data = raw.read(row["captured_length"])
            if len(data) != row["captured_length"]:
                raise EOFError("Stored capture frame is incomplete")
            try:
                packet = decode(Frame(row["ts"], row["length"], row["linktype"], data))
            except (dpkt.UnpackError, ValueError, IndexError, struct.error):
                skipped += 1
                continue
            packet.app_protocol = row["app_protocol"]
            for result in detector.scan_packet(packet, row["id"]):
                result["stream_id"] = row["stream_id"]
                finding = result["finding"]
                pending.append(dict(packet_id=row["id"], category=finding["category"],
                                    severity=finding["severity"], result=result))
        if pending:
            conn.execute(staged.insert(), pending)
        after = batch[-1]["id"]
        processed += len(batch)
        found += len(pending)
        running = update_job(conn, sid, run_id, processed_packets=processed, skipped_packets=skipped, finding_count=found)
        conn.commit()
        if not running:
            return False
    return True


def scan_capture(database, directory, sid, run_id, config, rule_keys):
    """Build an atomic replacement of this session's masked findings."""
    engine = connect(database)
    try:
        with engine.connect() as conn:
            if not update_job(conn, sid, run_id, status="running"):
                return
            detector = SensitiveDataDetector(profile=capture_rules.profile(config, rule_keys=rule_keys), strict_matching=True)
            staged.create(conn)
            conn.commit()
            with (Path(directory) / f"{sid}.frames").open("rb") as raw:
                if not replay(conn, raw, sid, run_id, detector):
                    return
            if not update_job(conn, sid, run_id, status="merging"):
                return
            conn.commit()
            with conn.begin():
                serial_write(conn)
                if not update_job(conn, sid, run_id, status="completed"):
                    return
                conn.execute(sensitive_finding_reviews.delete().where(select(literal(1)).where(
                    packets.c.id == sensitive_finding_reviews.c.packet_id, packets.c.session_id == sid,
                ).exists()))
                conn.execute(sensitive_findings.delete().where(sensitive_findings.c.session_id == sid))
                values = select(literal(sid), *(staged.c[name] for name in FIELDS))
                conn.execute(sensitive_findings.insert().from_select(("session_id", *FIELDS), values))
                capture_rules.snapshot(conn, sid, config)
                conn.execute(sessions.update().where(sessions.c.id == sid).values(sensitive_scan_version=SCAN_VERSION))
    except Exception as exc:
        log.warning("Sensitive scan failed for session %s (%s)", sid, type(exc).__name__)
        with engine.begin() as conn:
            error = MATCH_INCOMPLETE if isinstance(exc, RuleMatchingError) else FAILED
            update_job(conn, sid, run_id, status="failed", error=error)
    finally:
        engine.dispose()
