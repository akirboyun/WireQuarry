from datetime import datetime, timezone
from hashlib import sha256
from secrets import token_urlsafe
from typing import Annotated, Literal
from urllib.error import URLError

from fastapi import APIRouter, HTTPException, Path, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field, IPvAnyAddress
from sqlalchemy import select

from . import exports, accounts as auth, hex_views, investigation_analysis as analysis, investigation_assistant, investigation_reports
from .models import case_access, case_audit, case_captures, flows, investigation_cases, http_transactions, packets
from .protected_capture import export_rows
from .web_security import MAX_JSON_BODY


class EndpointAlias(BaseModel):
    ip: IPvAnyAddress
    port: Annotated[int, Field(ge=0, le=65535)]
    canonical_ip: IPvAnyAddress
    canonical_port: Annotated[int, Field(ge=0, le=65535)]


class CapturePoint(BaseModel):
    session_id: Annotated[int, Field(ge=1)]
    sensor: Annotated[str, Field(max_length=120)] = ''
    offset_ms: Annotated[int, Field(ge=-86_400_000, le=86_400_000)] = 0
    endpoint_aliases: Annotated[list[EndpointAlias], Field(max_length=40)] = Field(default_factory=list)


class CaseBody(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=120)]
    captures: Annotated[list[CapturePoint], Field(min_length=2, max_length=12)]


class AccessBody(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=120)]
    role: Literal['viewer', 'editor']


def current_time():
    return datetime.now(timezone.utc).isoformat()


def capture(conn, sid, account):
    if not 1 <= sid <= 2**63 - 1:
        raise HTTPException(404, 'Hazır yakalama bulunamadı.')
    auth.require_capture_access(conn, account, sid)
    item = analysis.ready_capture(conn, sid)
    if item is None:
        raise HTTPException(404, 'Hazır yakalama bulunamadı.')
    return item


def actor(conn, request, cid=None, required='viewer'):
    account = request.state.account
    if cid is not None:
        get_case(conn, cid, account)
    header = request.headers.get('authorization')
    if not header:
        return account['username'], 'owner'
    scheme, _, token = header.partition(' ')
    if scheme.lower() != 'bearer' or not token or len(token) > 200 or cid is None:
        raise HTTPException(401, 'Vaka erişim anahtarı geçersiz.')
    k = case_access.c
    entry = conn.execute(select(k.name, k.role).where(k.case_id == cid, k.revoked.is_(False),
                                                     k.digest == sha256(token.encode()).hexdigest())).one_or_none()
    if entry is None:
        raise HTTPException(403, 'Bu vaka için erişim izni yok.')
    if required == 'owner' or (required == 'editor' and entry.role != 'editor'):
        raise HTTPException(403, 'Bu işlem için vaka rolü yetersiz.')
    return entry.name, entry.role


def audit(conn, cid, name, action, detail=''):
    conn.execute(case_audit.insert().values(case_id=cid, actor=name, action=action, at=current_time(), detail=detail))


def get_case(conn, cid, account):
    if not 1 <= cid <= 2**63 - 1:
        raise HTTPException(404, 'Vaka bulunamadı.')
    row = conn.execute(select(investigation_cases).where(
        investigation_cases.c.id == cid, auth.access_scope(account, investigation_cases.c.owner_id),
    )).mappings().one_or_none()
    if row is None:
        raise HTTPException(404, 'Vaka bulunamadı.')
    return dict(row)


def points(conn, cid):
    p = case_captures.c
    return [dict(row) for row in conn.execute(select(p.session_id, p.sensor, p.offset_ms, p.endpoint_aliases).where(p.case_id == cid)
                                             .order_by(p.session_id)).mappings()]


def require_evidence_capture(conn, request, sid, case_id):
    actor(conn, request, case_id)
    if case_id is not None and sid not in {point['session_id'] for point in points(conn, case_id)}:
        raise HTTPException(403, 'Yakalama bu vakaya ait değil.')
    capture(conn, sid, request.state.account)


def write_points(conn, cid, body, account):
    if len({p.session_id for p in body.captures}) != len(body.captures) or not body.name.strip():
        raise HTTPException(422, 'Vaka adı ve farklı yakalamalar gerekli.')
    for point in body.captures:
        capture(conn, point.session_id, account)
        if len({(a.ip, a.port) for a in point.endpoint_aliases}) != len(point.endpoint_aliases):
            raise HTTPException(422, 'Aynı yakalama için bir uç noktaya tek NAT eşlemesi ekleyin.')
    conn.execute(case_captures.delete().where(case_captures.c.case_id == cid))
    conn.execute(case_captures.insert(), [dict(case_id=cid, **point.model_dump(mode='json')) for point in body.captures])


def make_router(engine, directory, account_service):
    router = APIRouter(prefix='/v1', tags=['Investigations'], max_body_size=MAX_JSON_BODY)

    @router.get('/captures/{left}/compare/{right}')
    def compare(left: int, right: int, request: Request, include_hidden: bool = False,
                start: Annotated[float, Query(ge=0, le=1e9)] = 0,
                end: Annotated[float | None, Query(ge=0, le=1e9)] = None,
                format: Literal['json', 'html', 'pdf'] = 'json', language: Literal['tr', 'en'] = 'tr',
                case_id: int | None = None):
        if left == right or (end is not None and end <= start):
            raise HTTPException(422, 'İki farklı yakalama ve geçerli bir zaman aralığı seçin.')
        with engine.connect() as conn:
            conn.exec_driver_sql('BEGIN')
            actor(conn, request, case_id)
            if case_id is not None:
                get_case(conn, case_id, request.state.account)
                if not {left, right} <= {p['session_id'] for p in points(conn, case_id)}:
                    raise HTTPException(403, 'Yakalamalar bu vakaya ait değil.')
            result = analysis.compare(conn, directory, capture(conn, left, request.state.account), capture(conn, right, request.state.account), include_hidden, start, end)
        if format == 'json':
            return result
        media = 'text/html' if format == 'html' else 'application/pdf'
        origin = str(request.base_url).rstrip('/')
        return Response(investigation_reports.report(result, language, format, origin=origin, case_id=case_id), media_type=media,
                        headers={'Content-Disposition': f'attachment; filename="wirequarry-comparison.{format}"',
                                 'Content-Security-Policy': "default-src 'none'; base-uri 'none'; sandbox"})

    @router.get('/assistant')
    def assistant_status(request: Request):
        return {'enabled': request.state.account['role'] == 'admin' and bool(investigation_assistant.configured_model())}

    @router.post('/captures/{left}/compare/{right}/prioritize')
    def prioritize(left: int, right: int, request: Request, start: Annotated[float, Query(ge=0, le=1e9)] = 0,
                   end: Annotated[float | None, Query(ge=0, le=1e9)] = None):
        if left == right or (end is not None and end <= start):
            raise HTTPException(422, 'İki farklı yakalama ve geçerli bir zaman aralığı seçin.')
        auth.require_admin(request)
        model = investigation_assistant.configured_model()
        if not model:
            raise HTTPException(503, 'Yerel model yapılandırılmadı.')
        with engine.connect() as conn:
            conn.exec_driver_sql('BEGIN')
            actor(conn, request)
            result = analysis.compare(conn, directory, capture(conn, left, request.state.account), capture(conn, right, request.state.account), False, start, end)
        try:
            return investigation_assistant.prioritize(result, model)
        except (URLError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            raise HTTPException(502, 'Yerel modelden geçerli bir yanıt alınamadı.') from exc

    @router.get('/captures/{sid}/flows/{fid}/diagnostics')
    def diagnostics(sid: int, fid: int, request: Request, include_hidden: bool = False):
        with engine.connect() as conn:
            actor(conn, request)
            capture(conn, sid, request.state.account)
            result = analysis.flow_diagnostics(conn, directory, sid, fid, include_hidden)
            if result is None:
                raise HTTPException(404, 'Akış bulunamadı.')
            return result

    @router.get('/captures/{sid}/protected-export')
    def protected(sid: int, request: Request):
        with engine.connect() as conn:
            actor(conn, request)
            capture(conn, sid, request.state.account)

        def stream():
            with engine.connect() as conn:
                yield from export_rows(conn, sid)

        return StreamingResponse(account_service.authorized_stream(request, stream()), media_type='application/x-pcapng',
                                 headers={'Content-Disposition': f'attachment; filename="protected-{sid}.pcapng"'})

    @router.get('/evidence/{sid}/{kind}/{rid}')
    def get_evidence(sid: int, kind: Literal['packet', 'flow', 'http'], rid: int, request: Request, case_id: int | None = None,
                     include_hidden: bool = False):
        with engine.connect() as conn:
            require_evidence_capture(conn, request, sid, case_id)
            source = {'packet': packets, 'flow': flows, 'http': http_transactions}[kind]
            if kind == 'packet':
                metadata = [c for c in source.c if c.name not in ('raw_ref', 'details')]
                stmt = select(*metadata).where(*analysis.packet_scope(conn, sid, include_hidden))
            elif kind == 'flow':
                stmt = analysis.queries.flow_query(sid, include_hidden)
            else:
                stmt = analysis.queries.http_query(sid, include_hidden)
            row = conn.execute(stmt.where(source.c.id == rid)).mappings().one_or_none()
            if row is None:
                raise HTTPException(404, 'Kanıt bulunamadı.')
            return dict(row)

    @router.get('/evidence/{sid}/{kind}/{rid}/packets')
    def related_evidence_packets(sid: int, kind: Literal['flow', 'http'], rid: Annotated[int, Path(ge=1, le=2**63 - 1)],
                                 request: Request, case_id: int | None = None, include_hidden: bool = False,
                                 page: Annotated[int, Query(ge=1, le=2**31 - 1)] = 1,
                                 page_size: Annotated[int, Query(ge=1, le=1000)] = 50):
        with engine.connect() as conn:
            conn.exec_driver_sql('BEGIN')
            require_evidence_capture(conn, request, sid, case_id)
            access = analysis.queries
            p = packets.c
            if kind == 'flow':
                source = access.flow_query(sid, include_hidden, include_device_names=False)
                flow_id = conn.scalar(source.with_only_columns(flows.c.id).where(flows.c.id == rid))
                if flow_id is None:
                    raise HTTPException(404, 'Kanıt bulunamadı.')
                where = [*analysis.packet_scope(conn, sid, include_hidden), p.stream_id == flow_id]
                scope = 'flow'
            else:
                source = access.http_query(sid, include_hidden)
                transaction = conn.execute(source.where(http_transactions.c.id == rid)).mappings().one_or_none()
                if transaction is None:
                    raise HTTPException(404, 'Kanıt bulunamadı.')
                where, scope = analysis.http_evidence_scope(conn, directory, sid, transaction, include_hidden)
            columns = (p.id, p.ts, p.src_ip, p.dst_ip, p.src_mac, p.dst_mac, p.app_protocol, p.length)
            statement = select(*columns).where(*where).order_by(p.id)
            return {**access.page(conn, statement, page, page_size, count=scope == 'transaction'), 'scope': scope}

    @router.get('/evidence/{sid}/packet/{rid}/hex')
    def evidence_hex(sid: int, rid: Annotated[int, Path(ge=1, le=2**63 - 1)], request: Request,
                     case_id: int | None = None, include_hidden: bool = False,
                     offset: Annotated[int, Query(ge=0)] = 0, size: Annotated[int, Query(ge=1, le=65536)] = 8192):
        with engine.connect() as conn:
            require_evidence_capture(conn, request, sid, case_id)
            p = packets.c
            row = conn.execute(select(p.id, p.ts, p.length, p.linktype, p.app_protocol, p.raw_ref, p.captured_length).where(
                *analysis.packet_scope(conn, sid, include_hidden), p.id == rid,
            )).mappings().one_or_none()
            if row is None:
                raise HTTPException(404, 'Paket baytları bulunamadı.')
            return hex_views.render_packet_hex(conn, directory, sid, row, offset, size)

    @router.get('/evidence/{sid}/packet/{rid}/pcapng')
    def evidence_clip(sid: int, rid: Annotated[int, Path(ge=1, le=2**63 - 1)], request: Request,
                      case_id: int | None = None, include_hidden: bool = False):
        with engine.connect() as conn:
            require_evidence_capture(conn, request, sid, case_id)
            p = packets.c
            stmt = select(p.ts, p.length).where(*analysis.packet_scope(conn, sid, include_hidden), p.id == rid)
            linktype = conn.scalar(stmt.with_only_columns(p.linktype))
            if linktype is None:
                raise HTTPException(404, 'Kanıt bulunamadı.')

        def stream():
            with engine.connect() as conn:
                yield from exports.raw_rows(conn, stmt, directory / f'{sid}.frames', [linktype], ng=True)

        return StreamingResponse(account_service.authorized_stream(request, stream()), media_type='application/x-pcapng',
                                 headers={'Content-Disposition': f'attachment; filename="evidence-{sid}-{rid}.pcapng"'})

    @router.get('/cases')
    def list_cases(request: Request):
        with engine.connect() as conn:
            actor(conn, request)
            return [dict(row) for row in conn.execute(select(investigation_cases).where(
                auth.access_scope(request.state.account, investigation_cases.c.owner_id),
            ).order_by(investigation_cases.c.id.desc())).mappings()]

    @router.post('/cases', status_code=201)
    def create_case(request: Request, body: CaseBody):
        with engine.begin() as conn:
            name, _ = actor(conn, request)
            cid = conn.execute(investigation_cases.insert().values(name=body.name.strip(), created_at=current_time(), owner_id=request.state.account['id'])).inserted_primary_key[0]
            write_points(conn, cid, body, request.state.account)
            audit(conn, cid, name, 'create', body.name.strip())
            return get_case(conn, cid, request.state.account)

    @router.get('/cases/{cid}')
    def read_case(request: Request, cid: int):
        with engine.connect() as conn:
            _, role = actor(conn, request, cid)
            item = get_case(conn, cid, request.state.account)
            return dict(**item, role=role, captures=[dict(**p, filename=capture(conn, p['session_id'], request.state.account)['filename'])
                                                     for p in points(conn, cid)])

    @router.put('/cases/{cid}')
    def edit_case(request: Request, cid: int, body: CaseBody):
        with engine.begin() as conn:
            name, role = actor(conn, request, cid, 'editor')
            case = get_case(conn, cid, request.state.account)
            if role != 'owner' and {p.session_id for p in body.captures} != {p['session_id'] for p in points(conn, cid)}:
                raise HTTPException(403, 'Vaka yakalamalarını yalnızca çalışma alanı sahibi değiştirebilir.')
            scope = request.state.account
            if case['owner_id'] is not None and case['owner_id'] != scope['id']:
                scope = {'id': case['owner_id'], 'role': 'user'}
            write_points(conn, cid, body, scope)
            conn.execute(investigation_cases.update().where(investigation_cases.c.id == cid).values(name=body.name.strip()))
            audit(conn, cid, name, 'edit', body.name.strip())
            return get_case(conn, cid, request.state.account)

    @router.get('/cases/{cid}/graph')
    def graph_case(request: Request, cid: int):
        with engine.connect() as conn:
            conn.exec_driver_sql('BEGIN')
            actor(conn, request, cid)
            item = get_case(conn, cid, request.state.account)
            captures = [(capture(conn, p['session_id'], request.state.account), p) for p in points(conn, cid)]
            return dict(case=item, captures=[dict(**p, filename=c['filename']) for c, p in captures],
                        **analysis.case_graph(conn, directory, captures))

    @router.get('/cases/{cid}/audit')
    def case_history(request: Request, cid: int):
        with engine.connect() as conn:
            actor(conn, request, cid, 'owner')
            get_case(conn, cid, request.state.account)
            a = case_audit.c
            return [dict(row) for row in conn.execute(select(a.id, a.actor, a.action, a.at, a.detail)
                    .where(a.case_id == cid).order_by(a.id.desc()).limit(250)).mappings()]

    @router.get('/cases/{cid}/access')
    def list_access(request: Request, cid: int):
        with engine.connect() as conn:
            actor(conn, request, cid, 'owner')
            get_case(conn, cid, request.state.account)
            k = case_access.c
            return [dict(row) for row in conn.execute(select(k.id, k.name, k.role, k.revoked).where(k.case_id == cid)
                                                     .order_by(k.id.desc())).mappings()]

    @router.post('/cases/{cid}/access', status_code=201)
    def create_access(request: Request, cid: int, body: AccessBody):
        with engine.begin() as conn:
            name, _ = actor(conn, request, cid, 'owner')
            get_case(conn, cid, request.state.account)
            if not body.name.strip():
                raise HTTPException(422, 'Erişim için ad gerekli.')
            token = token_urlsafe(32)
            key = conn.execute(case_access.insert().values(case_id=cid, name=body.name.strip(), role=body.role,
                               digest=sha256(token.encode()).hexdigest())).inserted_primary_key[0]
            audit(conn, cid, name, 'grant', f'{body.name.strip()} ({body.role})')
            return dict(id=key, token=token)

    @router.delete('/cases/{cid}/access/{key}')
    def revoke_access(request: Request, cid: int, key: int):
        with engine.begin() as conn:
            name, _ = actor(conn, request, cid, 'owner')
            get_case(conn, cid, request.state.account)
            k = case_access.c
            result = conn.execute(case_access.update().where(k.id == key, k.case_id == cid, k.revoked.is_(False))
                                  .values(revoked=True).returning(k.name)).scalar_one_or_none()
            if not result:
                raise HTTPException(404, 'Etkin erişim anahtarı bulunamadı.')
            audit(conn, cid, name, 'revoke', result)
            return {'revoked': True}

    return router
