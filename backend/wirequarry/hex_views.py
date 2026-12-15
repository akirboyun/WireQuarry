"""Read packet HEX with the same redaction on every display route."""

from fastapi import HTTPException
from sqlalchemy import select

from .capture import Frame, masked_hex_slice, packet_bytes
from .capture_rules import redaction_profile
from .models import sensitive_findings


def render_packet_hex(conn, directory, sid, packet, offset, size, *,
                      focus_payload_offset=None, focus_payload_length=None, reveal_detection_id=None, reveal_all=False,
                      report_finding_count=False):
    length = packet["captured_length"]
    if packet["raw_ref"] is None or length is None:
        raise HTTPException(404, "Paket baytları bulunamadı.")
    if offset is not None and offset > length:
        raise HTTPException(416, "Bayt konumu paket sınırının dışında.")

    findings = sensitive_findings.c
    finding = findings.result["finding"]
    offsets = conn.execute(select(
        finding["match_offset"].as_integer(), finding["match_length"].as_integer(),
        findings.result["detection_id"].as_string(),
    ).where(findings.session_id == sid, findings.packet_id == packet["id"]))
    stored_spans = []
    reveal_span = None
    for start, count, detection_id in offsets:
        if start is None or start < 0 or not count or count < 0:
            continue
        span = (start, start + count)
        stored_spans.append(span)
        if reveal_detection_id is not None and detection_id == str(reveal_detection_id):
            reveal_span = span
    if reveal_detection_id is not None and reveal_span is None:
        raise HTTPException(404, "Bu pakette seçilen bulgu bulunamadı.")
    if reveal_all and len(stored_spans) < 2:
        raise HTTPException(409, "Bu pakette birden fazla kayıtlı bulgu bulunamadı.")

    profile = redaction_profile(conn, sid)
    try:
        # Inspect the complete frame before slicing, including matches crossing the preview boundary.
        raw = packet_bytes(directory, sid, packet["raw_ref"], length)
    except FileNotFoundError:
        raise HTTPException(404, "Paket baytları bulunamadı.") from None
    if len(raw) != length:
        raise HTTPException(404, "Paket baytları bulunamadı.")
    try:
        result = masked_hex_slice(
            Frame(packet["ts"], packet["length"], packet["linktype"], raw), offset, size,
            protocol=packet["app_protocol"], focus_payload_offset=focus_payload_offset,
            focus_payload_length=focus_payload_length, stored_spans=stored_spans, profile=profile,
            reveal_span=reveal_span, reveal_all=reveal_all,
        )
    except ValueError:
        raise HTTPException(422, "Hassas bayt konumu doğrulanamadı.") from None
    if result["focus_offset"] is None:
        del result["focus_offset"]
    if report_finding_count:
        result["finding_count"] = len(stored_spans)
    return {**result, "captured_length": length}
