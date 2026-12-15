"""Populate DNS question metadata for captures imported before protocol-field filters."""
import struct

import dpkt
from sqlalchemy import bindparam, select, update

from .capture import Frame, decode
from .models import packets


def backfill_dns_types(conn, root, sid):
    p = packets.c
    missing = [p.session_id == sid, p.app_protocol.in_(['DNS', 'mDNS']), p.details['dns_types'].as_string().is_(None)]
    fields = (p.id, p.details, p.ts, p.length, p.linktype, p.raw_ref, p.captured_length)
    last = 0
    raw = None
    try:
        while rows := conn.execute(select(*fields).where(*missing, p.id > last).order_by(p.id).limit(1000)).all():
            if raw is None:
                raw = (root / f'{sid}.frames').open('rb')
            updates = []
            for row in rows:
                types = ''
                if row.raw_ref is not None and row.captured_length:
                    raw.seek(row.raw_ref)
                    try:
                        pkt = decode(Frame(row.ts, row.length, row.linktype, raw.read(row.captured_length)))
                        types = pkt.details.get('dns_types', '')
                    except (dpkt.Error, ValueError, IndexError, struct.error):
                        pass
                updates.append({'pid': row.id, 'fields': {**(row.details or {}), 'dns_types': types}})
            conn.execute(update(packets).where(p.session_id == sid, missing[-1], p.id == bindparam('pid')).values(details=bindparam('fields')), updates)
            last = rows[-1].id
    finally:
        if raw is not None:
            raw.close()
