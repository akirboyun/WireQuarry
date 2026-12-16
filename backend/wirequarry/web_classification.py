from collections import Counter, defaultdict

from sqlalchemy import func, JSON, Column, Integer, MetaData, Table, literal, select
from .database import insert, serial_write

from .models import flows, http_transactions, sessions, web_classification_scans, web_classifications
from .web_filters import observed_domain

BATCH_SIZE = 4096
staged = Table(
    "web_matches", MetaData(), Column("transaction_id", Integer, primary_key=True),
    Column("domain_matches", JSON, nullable=False), Column("request_matches", JSON, nullable=False),
    Column("category_tags", JSON, nullable=False),
    prefixes=["TEMPORARY"],
)


def pending_sessions(engine, generation, preferred):
    s, scan = sessions.c, web_classification_scans.c
    with engine.connect() as conn:
        return conn.scalars(select(s.id).outerjoin(web_classification_scans, s.id == scan.session_id).where(
            s.status == "ready", (scan.generation.is_(None) | (scan.generation != generation)),
        ).order_by((s.id == (preferred or 0)).desc(), s.id.desc())).all()


def record_counts(engine, ids):
    t, f = http_transactions.c, flows.c
    counts = {}
    with engine.connect() as conn:
        for offset in range(0, len(ids), 500):
            counts.update(conn.execute(select(t.session_id, func.count()).select_from(http_transactions)
                .join(flows, f.id == t.flow_id).where(t.session_id.in_(ids[offset:offset + 500]),
                    f.app_protocol.in_(("HTTP", "HTTPS"))).group_by(t.session_id)).all())
    return counts


def scan_rows(conn, sid, web, categories, progress=None):
    t, f = http_transactions.c, flows.c
    query = select(t.id, f.app_protocol, t.method, t.host, t.url).join(flows, f.id == t.flow_id).where(
        t.session_id == sid, f.app_protocol.in_(("HTTP", "HTTPS")),
    )
    after = scanned = domain_hits = request_hits = 0
    totals = defaultdict(Counter)
    while batch := conn.execute(query.where(t.id > after).order_by(t.id).limit(BATCH_SIZE)).all():
        matches = []
        for row_id, protocol, method, host, url in batch:
            domain, request = web.classify(protocol, method, host, url) if web else ([], [])
            tags = categories.match(observed_domain(protocol, host, url)) if categories else []
            if domain or request or tags:
                matches.append(dict(transaction_id=row_id, domain_matches=domain, request_matches=request, category_tags=tags))
                domain_hits += bool(domain)
                request_hits += bool(request)
                totals[protocol].update({item["category"] for item in [*domain, *request, *tags]})
        if matches:
            conn.execute(staged.insert(), matches)
        conn.commit()
        scanned += len(batch)
        after = batch[-1].id
        if progress:
            progress(scanned)
    return dict(scanned=scanned, domain_hits=domain_hits, request_hits=request_hits, category_counts=totals)


def scan_session(engine, sid, generation, web, categories, progress=None):
    ready = select(sessions.c.id).where(sessions.c.id == sid, sessions.c.status == "ready")
    with engine.connect() as conn:
        if not conn.scalar(ready):
            return False
        staged.create(conn)
        try:
            counts = scan_rows(conn, sid, web, categories, progress)
            conn.commit()
            with conn.begin():
                serial_write(conn)
                if not conn.scalar(ready):
                    return False
                conn.execute(web_classifications.delete().where(web_classifications.c.session_id == sid))
                changes = select(staged.c.transaction_id, literal(sid), staged.c.domain_matches, staged.c.request_matches,
                                 staged.c.category_tags)
                conn.execute(web_classifications.insert().from_select(
                    ["transaction_id", "session_id", "domain_matches", "request_matches", "category_tags"], changes,
                ))
                state = {"generation": generation, **counts}
                conn.execute(insert(web_classification_scans).values(session_id=sid, **state).on_conflict_do_update(
                    index_elements=[web_classification_scans.c.session_id], set_=state,
                ))
                return True
        finally:
            conn.rollback()
            staged.drop(conn)
            conn.commit()
