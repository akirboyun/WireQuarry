"""Store analyst decisions for the current set of sensitive findings."""

from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, literal, select
from .database import insert, inserted_count

from .models import sensitive_finding_reviews, sensitive_findings

Status = Literal["unreviewed", "viewed", "reviewed", "false_positive"]
ReviewedStatus = Literal["reviewed", "false_positive"]
UNREVIEWED = "unreviewed"


class BulkStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: ReviewedStatus


class SelectedStatus(BulkStatus):
    detection_ids: Annotated[list[UUID], Field(min_length=1, max_length=1000)]


class FilteredStatus(BulkStatus):
    token: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    excluded_detection_ids: list[UUID] = Field(default_factory=list)


def wire_match(columns):
    finding = columns.result["finding"]
    return {
        "packet_id": columns.packet_id,
        "rule_id": finding["rule_id"].as_string(),
        "match_offset": finding["match_offset"].as_integer(),
        "match_length": finding["match_length"].as_integer(),
    }


def review_key():
    """Use immutable packet coordinates and distinguish hits in a shared encoded span."""
    f = sensitive_findings.c
    key = wire_match(f)
    earlier = sensitive_findings.alias("earlier_finding").c
    occurrence = select(func.count()).where(
        earlier.session_id == f.session_id, earlier.id < f.id,
        *(key[name] == column for name, column in wire_match(earlier).items()),
    ).correlate(sensitive_findings).scalar_subquery()
    return {**key, "occurrence": occurrence}


def status_expression():
    reviews = sensitive_finding_reviews
    stored = select(reviews.c.status).where(
        *(reviews.c[name] == field for name, field in review_key().items()),
    ).correlate(sensitive_findings).scalar_subquery()
    return func.coalesce(stored, UNREVIEWED)


def detection_id_expression():
    return sensitive_findings.c.result["detection_id"].as_string()


def selection_snapshot(conn, sid, scope):
    digest = sha256(f"{sid}\n".encode())
    rows = scope.with_only_columns(detection_id_expression(), status_expression()).order_by(sensitive_findings.c.id)
    count = 0
    for detection_id, status in conn.execute(rows):
        digest.update(f"{detection_id}:{status}\n".encode())
        count += 1
    return {"count": count, "token": digest.hexdigest()}


def save_selected(conn, scope, status: ReviewedStatus):
    reviews = sensitive_finding_reviews
    key = review_key()
    rows = scope.with_only_columns(*key.values(), literal(status))
    stmt = insert(reviews).from_select((*key, "status"), rows)
    return inserted_count(conn, stmt.on_conflict_do_update(index_elements=[*key], set_={"status": stmt.excluded.status}))


def mark_packet_viewed(conn, sid, packet_id):
    findings = sensitive_findings.c
    key = review_key()
    rows = select(*key.values(), literal("viewed")).where(
        findings.session_id == sid, findings.packet_id == packet_id, key["match_offset"] >= 0, key["match_length"] > 0,
    )
    stmt = insert(sensitive_finding_reviews).from_select((*key, "status"), rows)
    conn.execute(stmt.on_conflict_do_nothing(index_elements=[*key]))


def key_for_detection(conn, sid, packet_id, detection_id):
    f = sensitive_findings.c
    return conn.execute(select(*(field.label(name) for name, field in review_key().items())).where(
        f.session_id == sid, f.packet_id == packet_id, detection_id_expression() == str(detection_id),
    )).mappings().one_or_none()


def save(conn, key, status: Status):
    reviews = sensitive_finding_reviews
    matches = [reviews.c[name] == value for name, value in key.items()]
    if status == UNREVIEWED:
        conn.execute(reviews.delete().where(*matches))
    else:
        stmt = insert(reviews).values(**key, status=status)
        if status == "viewed":
            if not conn.execute(stmt.on_conflict_do_nothing(index_elements=[*key])).rowcount:
                return conn.scalar(select(reviews.c.status).where(*matches))
        else:
            conn.execute(stmt.on_conflict_do_update(index_elements=[*key], set_={"status": stmt.excluded.status}))
    return status
