import asyncio
from anyio import from_thread
import json
import logging
import multiprocessing
import os
import tempfile
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack, asynccontextmanager, suppress
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from threading import BoundedSemaphore
from time import monotonic
from urllib.parse import quote
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import cast, Select, func, literal, or_, select
from .database import insert, json_items, serial_write
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.staticfiles import StaticFiles

from . import account_admin, account_security, accounts as auth, alert_rules, analysis_workbench, capture_rules, device_types, exports, hex_views, investigation_analysis, investigations, network_review, payload_review, queries, reanalysis, sensitive_reviews, sensitive_scan
from .api_reference import render_reference
from . import packet_fields, registration, stream_tools, transport_files
from .capture import Frame, NG_MAGIC, PCAP_MAGIC, decode, packet_bytes
from .demo import DEMO_FILENAME, demo_capture
from .dns_fields import type_token
from .hostlist_service import DOWNLOADS_DISABLED, HostlistService, LibraryName
from .hostlists import DNS_RULE, domain_name
from .web_domains import VERSION as DOMAIN_INDEX_VERSION
from .import_service import MAX_CAPTURE_SIZE, process_import
from .manual_conditions import RuleMatch
from .models import (
    accounts, alert_reanalyses, alerts, builtin_alert_settings, connect, device_links, device_observations, device_profiles, device_type_registry,
    devices, flows, hidden_packets, http_transactions, initialize,
    packets, protocol_rule_presets, protocol_tracking_rules as rules, saved_alert_rules, sensitive_findings, sensitive_scan_jobs, sessions,
    web_domain_scans, workspace_location, workspace_settings,
)
from .protocol_tracker import CANONICAL, DEFAULTS, PROTOCOLS, Mode, blocked_protocols
from .search_text import search_zone
from .sensitive_data_detector import SensitiveDataDetector
from .table_search import column_keys, filter_devices
from .web_security import MAX_JSON_BODY, MUTATING_METHODS, local_peer, protect_response, same_origin
from .workspace_lock import hold_workspace
from . import http_artifacts, mac_registry

RETIRED_MAC_LOOKUP_PATH = "/v1/webhooks/mac-lookup"
HTTP_FILE_SLOTS = BoundedSemaphore(2)
FINISHED = {"ready", "error", "cancelled"}
UPLOAD_HISTORY = "user_capture_uploaded"
MAX_UPLOAD_BODY = MAX_CAPTURE_SIZE + 64 * 1024
UPLOAD_TOO_LARGE = "Yakalama boyutu 5 GiB sınırını aşıyor."
Page = Annotated[int, Query(ge=1)]
PageSize = Annotated[int, Query(ge=1, le=1000)]
Search = Annotated[str, Query(max_length=250)]
ProtocolValue = Annotated[str, Field(max_length=64)]
ProtocolChoices = Annotated[list[ProtocolValue] | None, Query()]
SeverityChoices = Annotated[list[alert_rules.Severity] | None, Query()]
AlertViewChoices = Annotated[list[alert_rules.AlertView] | None, Query()]
DeviceIds = list[Annotated[int, Field(ge=1)]]
DeviceSelection = Annotated[DeviceIds | None, Query(max_length=40)]
ExcludedDevices = Annotated[DeviceIds | None, Query()]
HttpFilterValues = Annotated[list[Annotated[str, Field(min_length=1, max_length=253)]] | None, Query(max_length=40)]


class HttpFileRequest(BaseModel):
    sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class RuleBody(BaseModel):
    protocol: str = Field(max_length=32)
    mode: Mode
    reason: str | None = Field(default=None, max_length=250)


class DeviceProfile(BaseModel):
    custom_name: Annotated[str, Field(max_length=80)] | None = None
    custom_type: device_types.TypeKey | None = None

    @field_validator("custom_name")
    @classmethod
    def clean_name(cls, value):
        return (value or "").strip() or None


class Visibility(BaseModel):
    hidden: bool


class LibrarySettings(BaseModel):
    network_enabled: bool
    library: LibraryName | None = None


class TableFilters(BaseModel):
    column_filters: dict[str, Annotated[str, Field(max_length=250)]] = Field(default_factory=dict, max_length=16)
    time_zone: str = Field(default="UTC", max_length=100)

    def needs_device_names(self, search: str) -> bool:
        return bool(search.strip()) or any(
            self.column_filters.get(key, "").strip() for key in ("src_device_name", "dst_device_name")
        )

    def for_table(self, table):
        if not search_zone(self.time_zone) or self.column_filters.keys() - column_keys(table, self.time_zone):
            raise HTTPException(422, "Sütun filtresi veya saat dilimi geçersiz.")
        return {"column_filters": self.column_filters, "time_zone": self.time_zone}


def read_table_filters(
    column_filters: Annotated[str, Query(max_length=5000)] = "{}",
    time_zone: Annotated[str, Query(max_length=100)] = "UTC",
):
    try:
        return TableFilters(column_filters=json.loads(column_filters), time_zone=time_zone)
    except ValueError as exc:
        raise HTTPException(422, "Sütun filtresi veya saat dilimi geçersiz.") from exc


Filters = Annotated[TableFilters, Depends(read_table_filters)]


def read_alert_scope(sid: int, filters: Filters, include_hidden: bool = False, filter: Search = "",
                     severity: SeverityChoices = None, protocol: ProtocolChoices = None,
                     state: AlertViewChoices = None, device_ids: DeviceSelection = None, all_devices: bool = False,
                     excluded_device_ids: ExcludedDevices = None):
    return queries.alert_query(sid, include_hidden, filter, severity, protocol, state=state,
                               device_ids=device_ids or (), all_devices=all_devices, excluded_device_ids=excluded_device_ids or (),
                               **filters.for_table("alerts"))


AlertScope = Annotated[Select, Depends(read_alert_scope)]


@dataclass(frozen=True)
class DeviceTableScope:
    sid: int
    include_hidden: bool
    protocol: list[str] | None
    search: str
    column_filters: dict[str, str]
    time_zone: str

    def matches(self, conn, *, device_ids=None, with_risk=True):
        with_risk = with_risk or bool(self.search.strip() or self.column_filters.get("risk_score"))
        items = queries.device_list(conn, self.sid, self.include_hidden, self.protocol,
                                    device_ids=device_ids, with_risk=with_risk)
        return filter_devices(items, self.search, self.column_filters, self.time_zone)


def read_device_scope(sid: int, filters: Filters, include_hidden: bool = False, filter: Search = "",
                      protocol: ProtocolChoices = None):
    return DeviceTableScope(sid, include_hidden, protocol, filter, **filters.for_table("devices"))


DeviceScope = Annotated[DeviceTableScope, Depends(read_device_scope)]


@dataclass(frozen=True)
class SensitiveFindingScope:
    sid: int
    packets: Select
    include_hidden: bool
    packet_id: int | None
    category: list[capture_rules.Category] | None
    severity: list[alert_rules.Severity] | None
    data_type: list[str] | None
    review_status: list[sensitive_reviews.Status] | None
    flow_id: int | None = None

    def matches(self, source=packets):
        p, f = packets.c, sensitive_findings.c
        stmt = self.packets.with_only_columns(f.id).select_from(source.join(sensitive_findings, f.packet_id == p.id))
        stmt = stmt.where(f.session_id == self.sid)
        if self.category:
            stmt = stmt.where(f.category.in_(self.category))
        if self.severity:
            stmt = stmt.where(f.severity.in_(self.severity))
        if self.data_type:
            stmt = stmt.where(f.result["finding"]["type"].as_string().in_(self.data_type))
        if self.review_status and (self.packet_id is not None or self.flow_id is not None):
            # A detail view already has an indexed packet or stream restriction.
            stmt = stmt.where(sensitive_reviews.status_expression().in_(self.review_status))
        elif self.review_status:
            # Resolve the review key once per candidate finding, even if the
            # planner starts the visibility join on the packet side.
            reviewed = select(f.id).where(
                f.session_id == self.sid,
                sensitive_reviews.status_expression().in_(self.review_status),
            )
            reviewed_ids = reviewed.cte("filtered_review_ids").prefix_with("MATERIALIZED", dialect="postgresql")
            stmt = stmt.where(f.id.in_(select(reviewed_ids.c.id)))
        return stmt


def read_sensitive_scope(sid: int, include_hidden: bool = False, packet_id: Annotated[int | None, Query(ge=1)] = None,
                         category: Annotated[list[capture_rules.Category] | None, Query()] = None, severity: SeverityChoices = None,
                         packet_type: ProtocolChoices = None, data_type: ProtocolChoices = None,
                         review_status: Annotated[list[sensitive_reviews.Status] | None, Query()] = None, device_ids: DeviceSelection = None,
                         all_devices: bool = False, excluded_device_ids: ExcludedDevices = None):
    p = packets.c
    scope = queries.packet_query(sid, include_hidden, include_device_names=False, device_ids=device_ids or (),
                                 all_devices=all_devices, excluded_device_ids=excluded_device_ids or ())
    packet_types = queries.filter_values(packet_type)
    if packet_types:
        scope = scope.where(or_(p.app_protocol.in_(packet_types), p.protocol.in_(packet_types)))
    if packet_id is not None:
        scope = scope.where(p.id == packet_id)
    return SensitiveFindingScope(sid, scope, include_hidden, packet_id, category, severity,
                                 list(queries.filter_values(data_type)), review_status)


SensitiveScope = Annotated[SensitiveFindingScope, Depends(read_sensitive_scope)]


def edge_scope(edge_a: int | None = None, edge_b: int | None = None,
               start: float | None = None, end: float | None = None):
    if (edge_a is None) != (edge_b is None) or (edge_a is not None and (
        min(edge_a, edge_b) < 1 or max(edge_a, edge_b) > 2**63 - 1 or edge_a == edge_b
    )):
        raise HTTPException(422, "İki farklı cihaz seçin.")
    if any(value is not None and not isfinite(value) for value in (start, end)) or (
        start is not None and end is not None and start > end
    ):
        raise HTTPException(422, "Geçersiz zaman aralığı.")
    return {"edge": (edge_a, edge_b) if edge_a is not None else None, "start": start, "end": end}


EdgeScope = Annotated[dict, Depends(edge_scope)]


class WebExport(TableFilters):
    has_sensitive_findings: bool | None = None
    flagged: bool = False
    match: list[Literal["domain", "request"]] | None = None
    category: list[str] | None = None
    servers: list[str] = Field(default_factory=list, max_length=40)
    excluded_servers: list[str] = Field(default_factory=list, max_length=40)
    methods: list[str] = Field(default_factory=list, max_length=40)
    excluded_methods: list[str] = Field(default_factory=list, max_length=40)


class TrafficExport(TableFilters):
    table: Literal["flows", "alerts", "devices"]
    risk_level: list[alert_rules.Severity] | None = None
    has_sensitive_findings: bool | None = None
    severity: list[alert_rules.Severity] | None = None
    state: list[alert_rules.AlertView] | None = None


class ExportBody(TableFilters):
    traffic: TrafficExport | None = None
    web: WebExport | None = None
    records: bool = False
    preview: bool = False
    format: Literal["json", "csv", "pcap", "pcapng", "masked-pcapng", "pdf"]
    include_hidden: bool = False
    language: Literal["tr", "en"] = "tr"
    filter: str = Field(default="", max_length=250)
    protocol: ProtocolValue | list[ProtocolValue] | None = None
    flow_id: int | None = None
    edge_a: int | None = None
    edge_b: int | None = None
    start: float | None = None
    end: float | None = None
    packet_ids: Annotated[list[Annotated[int, Field(ge=1, le=2**63 - 1)]], Field(max_length=1000)] | None = None
    device_id: int | None = None
    device_ids: DeviceIds | None = Field(default=None, max_length=40)
    all_devices: bool = False
    excluded_device_ids: DeviceIds | None = None
    has_sensitive_findings: bool | None = None


def now():
    return datetime.now(timezone.utc).isoformat()


def has_uploaded(conn):
    return conn.scalar(select(workspace_settings.c.key).where(workspace_settings.c.key == UPLOAD_HISTORY)) is not None


def remember_upload(conn):
    conn.execute(insert(workspace_settings).values(key=UPLOAD_HISTORY).on_conflict_do_nothing())


def migrate_sample_history(conn):
    if has_uploaded(conn):
        return
    # Older releases relabeled failed demo attempts as ordinary sessions before retrying.
    legacy = (sessions.c.is_demo == 0, sessions.c.owner_id.is_(None), sessions.c.filename == DEMO_FILENAME,
              sessions.c.status.in_(("error", "cancelled")))
    if conn.scalar(select(sessions.c.id).where(*legacy).limit(1)) is not None:
        conn.execute(sessions.update().where(*legacy, sessions.c.file_size == len(demo_capture(include_examples=False))).values(is_demo=2))
    if conn.scalar(select(sessions.c.id).where(sessions.c.is_demo == 0, sessions.c.owner_id.is_(None),
                                              sessions.c.status.in_(("ready", "importing"))).limit(1)) is not None:
        remember_upload(conn)


def create_app(directory=None, *, hostlist_auto=False, hostlist_network=True,
               lan_host: str | None = None, container_loopback=False):
    root, database = workspace_location(directory)
    engine = connect(database)
    hostlist_library = HostlistService(engine, root, network_allowed=hostlist_network, automatic=hostlist_auto)
    account_service = auth.AccountService(engine, root)
    tunnel_peer = os.environ.get("WIREQUARRY_TUNNEL_PEER")
    if tunnel_peer:
        tunnel_peer = str(ip_address(tunnel_peer))

    @asynccontextmanager
    async def lifespan(app):
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root.stat().st_mode & 0o077:
            root.chmod(0o700)
        with hold_workspace(root):
            async with run_workspace(app):
                yield

    @asynccontextmanager
    async def run_workspace(app):
        initialize(engine)
        hostlist_library.initialize()
        with engine.begin() as conn:
            capture_rules.seed_builtin_rules(conn)
            migrate_sample_history(conn)
            conn.execute(alert_reanalyses.update().where(alert_reanalyses.c.status.in_(reanalysis.ACTIVE_STATUSES))
                         .values(status="failed", error=reanalysis.INTERRUPTED))
            conn.execute(sensitive_scan_jobs.update().where(sensitive_scan_jobs.c.status.in_(reanalysis.ACTIVE_STATUSES))
                         .values(status="failed", error=sensitive_scan.INTERRUPTED))
            interrupted = conn.execute(select(sessions.c.id).where(sessions.c.status == "importing")).scalars().all()
            for session_id in interrupted:
                for table in (device_links, device_observations, packets, flows):
                    conn.execute(table.delete().where(table.c.session_id == session_id))
                conn.execute(sessions.update().where(sessions.c.id == session_id).values(
                    status="error", error="Önceki içe aktarma kesildi.", total_packets=0, total_bytes=0))
                for extension in ("upload", "frames"):
                    (root / f"{session_id}.{extension}").unlink(missing_ok=True)
        account_service.initialize()
        with engine.begin() as conn:
            ready = conn.execute(select(sessions.c.id).where(sessions.c.status == "ready")).scalars().all()
            for sid in ready:
                queries.prepare_traffic(conn, sid)
        for orphan in root.glob("incoming-*.tmp"):
            orphan.unlink(missing_ok=True)
        app.state.pool = ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"))
        hostlist_loop = asyncio.create_task(hostlist_library.loop())
        try:
            if os.environ.get('WIREQUARRY_PREPARE_SAMPLE') == '1':
                prepare_admin_sample()
            yield
        finally:
            hostlist_loop.cancel()
            with suppress(asyncio.CancelledError):
                await hostlist_loop
            await hostlist_library.shutdown()
            with engine.begin() as conn:
                conn.execute(alert_reanalyses.update().where(alert_reanalyses.c.status.in_(reanalysis.ACTIVE_STATUSES))
                             .values(status="failed", error=reanalysis.INTERRUPTED))
                conn.execute(sensitive_scan_jobs.update().where(sensitive_scan_jobs.c.status.in_(reanalysis.ACTIVE_STATUSES))
                             .values(status="failed", error=sensitive_scan.INTERRUPTED))
                conn.execute(sessions.update().where(sessions.c.status == "importing").values(cancel_requested=1))
            app.state.pool.shutdown(wait=True, cancel_futures=True)
            engine.dispose()

    app = FastAPI(title="WireQuarry", version="1.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, error):
        return JSONResponse({"detail": "İstek alanları geçersiz."}, status_code=422)

    @app.middleware("http")
    async def local_requests(request: Request, call_next):
        if tunnel_peer and request.client and request.client.host == tunnel_peer:
            try:
                headers = request.headers.getlist("cf-connecting-ip")
                if len(headers) != 1 or "%" in headers[0]:
                    raise ValueError
                request.scope["client"] = (str(ip_address(headers[0])), 0)
            except ValueError:
                return protect_response(JSONResponse({"detail": "Geçersiz bağlantı bilgisi."}, status_code=403))
        message = connection_error(request, "https")
        if message:
            return protect_response(JSONResponse({"detail": message}, status_code=403))
        # Keep the retired address a 404 before authentication or CSRF checks.
        if request.url.path.rstrip("/") == RETIRED_MAC_LOOKUP_PATH:
            return protect_response(JSONResponse({"detail": "Not Found"}, status_code=404))
        authorization = request.headers.getlist("authorization")
        if authorization and all(value.partition(" ")[0].lower() == "basic" for value in authorization):
            # Browsers can continue sending Basic credentials cached by the previous LAN login.
            # Account authentication still requires the server-issued session cookie.
            request.scope["headers"] = [(name, value) for name, value in request.scope["headers"] if name != b"authorization"]
            authorization = []
        if any(authorization) and not request.url.path.startswith("/v1/"):
            return protect_response(JSONResponse({"detail": "Vaka erişim anahtarları yalnızca sürümlü API’de geçerlidir."}, status_code=403))
        if request.method in MUTATING_METHODS and (
            not same_origin(request, request.url.scheme) or request.headers.get(auth.REQUEST_HEADER) != "1"
        ):
            return protect_response(JSONResponse({"detail": "Kaynak yerel uygulama ile eşleşmiyor."}, status_code=403))
        if request.url.path not in auth.PUBLIC_PATHS and not request.url.path.startswith("/assets/"):
            try:
                request.state.account = await asyncio.to_thread(
                    account_service.current, request, temporary=request.url.path in auth.AUTH_PATHS,
                    allow_mfa_setup=request.url.path in {'/auth/security', '/auth/security/enroll', '/auth/security/confirm'},
                )
            except HTTPException as exc:
                return protect_response(JSONResponse({"detail": exc.detail}, status_code=exc.status_code))
        return protect_response(await call_next(request))

    def connection_error(connection, secure_scheme):
        if lan_host is None and not container_loopback and not local_peer(connection):
            return "Yerel bağlantı gerekli."
        if lan_host is not None and connection.url.scheme != secure_scheme:
            return "HTTPS gerekli."
        return None

    allowed_hosts = ["localhost", "127.0.0.1", "[::1]", "testserver"] if lan_host is None else ["localhost", "127.0.0.1", lan_host]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.include_router(account_service.router())
    app.include_router(registration.router(account_service))
    app.include_router(account_admin.router(account_service))
    app.include_router(account_security.router(account_service))

    def capture_access(request: Request, sid: int):
        if not 1 <= sid <= 2**63 - 1:
            raise HTTPException(404, "Oturum bulunamadı.")
        with engine.connect() as conn:
            auth.require_capture_access(conn, request.state.account, sid)

    scoped_router = APIRouter(dependencies=[Depends(capture_access)])
    admin_only = [Depends(auth.require_admin)]

    def session(conn, session_id, ready=False):
        item = conn.execute(select(sessions).where(sessions.c.id == session_id)).mappings().one_or_none()
        if item is None:
            raise HTTPException(404, "Oturum bulunamadı.")
        if ready and item["status"] != "ready":
            raise HTTPException(409, "Oturum analize hazır değil.")
        return dict(item)

    def require_scan(capture):
        if not capture["sensitive_scan_version"]:
            raise HTTPException(409, "Yakalama henüz taranmadı")

    def sync_alerts(sid):
        with engine.connect() as conn:
            session(conn, sid, True)
            if not conn.scalar(select(alert_rules.pending_rules(sid).exists())):
                return
        with engine.begin() as conn:
            serial_write(conn)
            alert_rules.evaluate_pending(conn, sid)

    def public_session(item):
        return {key: item[key] for key in ("id", "filename", "imported_at", "status", "is_demo")}

    def progress_data(item):
        return dict(session_id=item["id"], status=item["status"], progress=item["progress"],
                    processed_packets=item["total_packets"], skipped=item["skipped"], error=item["error"])

    def start(conn, name, size, owner_id, demo=False, uploader_ip=None):
        result = conn.execute(sessions.insert().values(
            filename=name, file_size=size, status="importing", imported_at=now(), is_demo=int(demo), uploader_ip=uploader_ip, owner_id=owner_id))
        sid = result.inserted_primary_key[0]
        conn.execute(rules.insert(), [
            dict(session_id=sid, protocol=name, mode=mode, reason=reason) for name, (mode, reason) in DEFAULTS.items()
        ])
        return sid

    def launch(sid):
        def fail():
            (root / f"{sid}.upload").unlink(missing_ok=True)
            with engine.begin() as conn:
                conn.execute(sessions.update().where(sessions.c.id == sid, sessions.c.status == "importing")
                             .values(status="error", error="İçe aktarma işlemi kesildi."))

        def complete(future):
            if future.cancelled():
                return
            try:
                future.result()
            except Exception:
                logging.getLogger(__name__).exception("Worker failed for session %s", sid)
                fail()
        try:
            app.state.pool.submit(process_import, str(database), str(root), sid).add_done_callback(complete)
        except RuntimeError:
            fail()
            raise HTTPException(503, "İçe aktarma çalışanı hazır değil.") from None

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/api-reference", response_class=HTMLResponse, include_in_schema=False)
    def api_reference(lang: Literal["tr", "en"] = "tr", q: Annotated[str, Query(max_length=120)] = ""):
        return render_reference(app.openapi(), lang, q)

    def capture_catalog_scope(account):
        s = sessions.c
        owned = auth.access_scope(account, s.owner_id)
        visible = or_(s.is_demo == 0, (s.is_demo == 1) & (s.owner_id == account["id"]))
        return owned, visible

    def has_real_capture(conn, account_id):
        s = sessions.c
        return conn.scalar(select(s.id).where(s.owner_id == account_id, s.is_demo == 0,
                           s.status.in_(("ready", "importing"))).limit(1)) is not None

    @app.get("/sessions")
    def list_sessions(request: Request):
        return workspace(request)["sessions"]

    tour_version = 3

    @app.get("/workspace")
    def workspace(request: Request):
        account = request.state.account
        with engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            hidden_sample = conn.scalar(select(sessions.c.id).where(
                sessions.c.owner_id == account["id"], sessions.c.is_demo == 1, sessions.c.hidden_at.is_not(None),
            ))
            has_own_capture = has_real_capture(conn, account["id"])
            owned, visible = capture_catalog_scope(account)
            listed = queries.rows(conn, select(sessions).where(
                owned, visible, sessions.c.hidden_at.is_(None),
            ).order_by(sessions.c.id.desc()))
            seen_version = conn.scalar(select(accounts.c.tour_version).where(accounts.c.id == account['id']))
            tour_seen = seen_version >= tour_version
            return {"sample_available": hidden_sample is None, "has_own_capture": has_own_capture, "tour_seen": tour_seen,
                    "sessions": [public_session(row) for row in listed]}

    @app.post('/workspace/tour', status_code=204)
    def finish_tour(request: Request):
        with engine.begin() as conn:
            serial_write(conn)
            account = account_service.current(request, conn=conn)
            conn.execute(accounts.update().where(accounts.c.id == account['id']).values(tour_seen=True, tour_version=tour_version))

    @app.get("/captures")
    def capture_list(request: Request):
        s, h = sessions.c, hidden_packets.c
        hidden = select(func.count()).where(h.session_id == s.id).scalar_subquery()
        with engine.connect() as conn:
            owned, visible = capture_catalog_scope(request.state.account)
            statement = select(s.id, s.filename, s.imported_at, s.uploader_ip, s.hidden_at, s.status, s.total_packets,
                               s.file_size, s.is_demo, hidden.label("hidden_packets"))
            if request.state.account["role"] == "admin":
                statement = statement.add_columns(accounts.c.username.label("owner")).outerjoin(
                    accounts, accounts.c.id == s.owner_id,
                )
            return queries.rows(conn, statement.where(owned, visible).order_by(s.id.desc()))

    @scoped_router.patch("/captures/{sid}/visibility", max_body_size=MAX_JSON_BODY)
    def capture_visibility(sid: int, body: Visibility):
        with engine.begin() as conn:
            serial_write(conn)
            item = session(conn, sid)
            if item["status"] == "importing":
                raise HTTPException(409, "İçe aktarılan yakalamanın görünürlüğü değiştirilemez.")
            hidden_at = (item["hidden_at"] or now()) if body.hidden else None
            conn.execute(sessions.update().where(sessions.c.id == sid).values(hidden_at=hidden_at))
            return {"hidden_at": hidden_at}

    @scoped_router.get("/captures/{sid}/hidden-packets")
    def capture_hidden_packets(sid: int, page: Page = 1, page_size: PageSize = 50):
        h, p = hidden_packets.c, packets.c
        with engine.connect() as conn:
            session(conn, sid)
            stmt = select(p.id, p.ts, p.src_ip, p.dst_ip, p.app_protocol, h.hidden_at).join(
                hidden_packets, h.packet_id == p.id,
            ).where(h.session_id == sid).order_by(h.packet_id.desc())
            return queries.page(conn, stmt, page, page_size)

    @app.get("/protocol-rule-presets", dependencies=admin_only)
    def list_protocol_presets():
        presets = protocol_rule_presets.c
        with engine.connect() as conn:
            return queries.rows(conn, select(presets.preset_id, func.count().label("rules")).group_by(presets.preset_id).order_by(presets.preset_id))

    @app.post("/sessions/import", status_code=202, max_body_size=MAX_UPLOAD_BODY,
              form_limits={"max_files": 1, "max_fields": 2, "max_part_size": 4096})
    def import_file(request: Request, file: Annotated[UploadFile, File()], rules_session_id: Annotated[int | None, Form()] = None,
                    rules_preset_id: Annotated[int | None, Form(ge=1, le=2**63 - 1)] = None):
        name = Path((file.filename or "").replace("\\", "/")).name
        if not name.lower().endswith((".pcap", ".pcapng")):
            raise HTTPException(415, "Bir .pcap veya .pcapng dosyası seçin.")
        if rules_session_id is not None:
            capture_access(request, rules_session_id)
        if rules_preset_id is not None and rules_session_id is not None:
            raise HTTPException(422, "Tek bir protokol kuralı kaynağı seçin.")
        size = 0
        magic = b""
        try:
            uploader = str(ip_address(request.client.host)) if request.client else None
        except ValueError:
            uploader = None
        with tempfile.NamedTemporaryFile(dir=root, prefix="incoming-", suffix=".tmp", delete=False) as output:
            temp = Path(output.name)
            uploaded = None
            committed = False
            try:
                for data in iter(lambda: file.file.read(1024**2), b""):
                    if not size:
                        magic = data[:4]
                    size += len(data)
                    if size > MAX_CAPTURE_SIZE:
                        raise HTTPException(413, UPLOAD_TOO_LARGE)
                    output.write(data)
                if size < 4:
                    raise HTTPException(400, "Yakalama dosyası boş veya eksik.")
                if (magic == NG_MAGIC and size < 28) or (magic in PCAP_MAGIC and size < 24):
                    raise HTTPException(400, "Yakalama dosyasının başlığı eksik.")
                if magic != NG_MAGIC and magic not in PCAP_MAGIC:
                    raise HTTPException(415, "Geçersiz PCAP veya PCAPNG başlığı.")
                output.close()
                with engine.begin() as conn:
                    serial_write(conn)
                    account = account_service.current(request, conn=conn)
                    if rules_preset_id is not None and account["role"] != "admin":
                        raise HTTPException(403, "Bu işlem yönetici yetkisi gerektirir.")
                    sid = start(conn, name[:220], size, account["id"], uploader_ip=uploader)
                    prior = []
                    if rules_session_id is not None:
                        session(conn, rules_session_id, ready=True)
                        prior = queries.rows(conn, select(rules).where(rules.c.session_id == rules_session_id))
                    elif rules_preset_id is not None:
                        prior = queries.rows(conn, select(protocol_rule_presets).where(protocol_rule_presets.c.preset_id == rules_preset_id))
                        if not prior:
                            raise HTTPException(404, "Protokol kural seti bulunamadı.")
                    if prior:
                        conn.execute(rules.delete().where(rules.c.session_id == sid))
                        conn.execute(rules.insert(), [
                            dict(session_id=sid, protocol=row["protocol"], mode=row["mode"], reason=row.get("reason")) for row in prior
                        ])
                    uploaded = root / f"{sid}.upload"
                    temp.replace(uploaded)
                    conn.execute(accounts.update().where(accounts.c.id == account["id"]).values(has_uploaded=True))
                    if account["role"] == "admin":
                        remember_upload(conn)
                committed = True
                launch(sid)
            finally:
                temp.unlink(missing_ok=True)
                if uploaded is not None and not committed:
                    uploaded.unlink(missing_ok=True)
        return {"session_id": sid, "status": "importing", "import_metadata": {"filename": name[:220], "file_size": size}}

    def sample(conn, owner_id):
        s = sessions.c
        item = conn.execute(select(s.id, s.status, s.hidden_at).where(s.is_demo == 1, s.owner_id == owner_id)).one_or_none()
        if item and item.hidden_at:
            raise HTTPException(409, "Örnek yakalamayı Yakalamalar sayfasından görünür yapın.")
        if item and item.status in ("ready", "importing"):
            return {"session_id": item.id, "status": item.status}, None
        if item:
            conn.execute(sessions.update().where(s.id == item.id).values(is_demo=2))
        content = demo_capture()
        sid = start(conn, DEMO_FILENAME, len(content), owner_id, demo=True)
        (root / f"{sid}.upload").write_bytes(content)
        return {"session_id": sid, "status": "importing"}, sid

    def prepare_admin_sample():
        with engine.begin() as conn:
            serial_write(conn)
            owner = conn.scalar(select(accounts.c.id).where(accounts.c.role == 'admin'))
            if owner is None or has_real_capture(conn, owner):
                return
            if conn.scalar(select(sessions.c.id).where(sessions.c.owner_id == owner, sessions.c.is_demo == 1)) is not None:
                return
            _, sid = sample(conn, owner)
        if sid is not None:
            launch(sid)

    @app.post("/sessions/demo", status_code=202, max_body_size=MAX_JSON_BODY)
    def demo(request: Request):
        with engine.begin() as conn:
            serial_write(conn)
            account = account_service.current(request, conn=conn)
            result, sid = sample(conn, account["id"])
        if sid is not None:
            launch(sid)
        return result

    @scoped_router.post("/sessions/{sid}/cancel", status_code=202, max_body_size=MAX_JSON_BODY)
    def cancel(sid: int):
        with engine.begin() as conn:
            serial_write(conn)
            item = session(conn, sid)
            if item["status"] == "importing":
                conn.execute(sessions.update().where(sessions.c.id == sid).values(cancel_requested=1))
            return {"session_id": sid, "status": item["status"], "cancel_requested": item["status"] == "importing"}

    def authorized_progress(connection, sid):
        with engine.connect() as conn:
            account = account_service.current(connection, conn=conn)
            auth.require_capture_access(conn, account, sid)
            return progress_data(session(conn, sid))

    @scoped_router.get("/sessions/{sid}/status")
    def status(request: Request, sid: int):
        return authorized_progress(request, sid)

    @scoped_router.get("/sessions/{sid}/progress")
    def progress(request: Request, sid: int):
        authorized_progress(request, sid)

        async def events():
            prior = None
            while True:
                try:
                    data = await asyncio.to_thread(authorized_progress, request, sid)
                except HTTPException:
                    return
                if data != prior:
                    yield "data: " + json.dumps(data, ensure_ascii=False) + "\n\n"
                    prior = data
                if data["status"] in FINISHED:
                    return
                await asyncio.sleep(.35)

        return StreamingResponse(events(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    @app.websocket("/sessions/{sid}/progress/ws")
    async def progress_socket(socket: WebSocket, sid: int):
        scheme = "https" if socket.url.scheme == "wss" else "http"
        if connection_error(socket, "wss") or not same_origin(socket, scheme) or not 1 <= sid <= 2**63 - 1:
            await socket.close(code=1008)
            return
        try:
            data = await asyncio.to_thread(authorized_progress, socket, sid)
            await socket.accept()
            while True:
                await socket.send_json(data)
                if data["status"] in FINISHED:
                    break
                prior = data
                while data == prior:
                    await asyncio.sleep(.35)
                    data = await asyncio.to_thread(authorized_progress, socket, sid)
            await socket.close()
        except HTTPException:
            await socket.close(code=1008)
        except WebSocketDisconnect:
            pass

    @scoped_router.get("/sessions/{sid}/web-classification")
    def web_classification_status(sid: int):
        from hashlib import sha256
        from .models import web_classification_scans
        scan = web_classification_scans.c
        with engine.connect() as conn:
            session(conn, sid, True)
            stored = conn.scalar(select(scan.generation).where(scan.session_id == sid))
        active = hostlist_library.current_capture
        progress = None
        if active and active[0] == sid:
            progress = dict(total_captures=1, completed_captures=0, total_records=active[2],
                            processed_records=active[1], failed_captures=0)
        return {"revision": sha256((stored or "").encode()).hexdigest(), "classification": progress}

    @scoped_router.get("/sessions/{sid}/summary")
    def summary(sid: int, include_hidden: bool = False):
        sync_alerts(sid)
        with engine.begin() as conn:
            item = session(conn, sid, True)
            return {**public_session(item), **queries.summary(conn, sid, include_hidden)}

    @scoped_router.get("/sessions/{sid}/iot")
    def iot(sid: int, view: Literal["devices", "packets", "flows", "timeline", "findings"] = "devices",
            delivery: Literal["unicast", "multicast", "broadcast", "unknown"] | None = None,
            mac: Annotated[str | None, Query(pattern=r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")] = None,
            include_hidden: bool = False, page: Page = 1, page_size: PageSize = 50):
        from .iot_review import review
        with engine.connect() as conn:
            session(conn, sid, True)
            return review(conn, root, sid, include_hidden, view, delivery, mac.lower() if mac else None,
                          page, page_size)

    @scoped_router.get("/sessions/{sid}/devices")
    def device_list(sid: int, include_hidden: bool = False, filter: Search = "", protocol: ProtocolChoices = None):
        with engine.connect() as conn:
            session(conn, sid, True)
            return queries.device_list(conn, sid, include_hidden, protocol, filter)

    @app.get("/device-types")
    def device_type_catalog():
        with engine.connect() as conn:
            return device_types.catalog(conn)

    def type_labels(body):
        if body.language == "tr" and not body.name:
            raise HTTPException(422, "Türkçe ad zorunludur.")
        if body.language == "en" and not body.name_en:
            raise HTTPException(422, "İngilizce ad zorunludur.")
        return {"name": body.name or "", "name_en": body.name_en or None}

    @app.post("/device-types", dependencies=admin_only, status_code=201, max_body_size=MAX_JSON_BODY)
    def create_device_type(body: device_types.DeviceTypeDefinition):
        labels = type_labels(body)
        with engine.begin() as conn:
            serial_write(conn)
            if device_types.name_conflicts(conn, body):
                raise HTTPException(409, "Bu cihaz türü adı zaten kullanılıyor.")
            created = conn.execute(device_type_registry.insert().values(
                key=f"custom-{uuid4().hex}", **labels,
            ).returning(device_type_registry)).mappings().one()
            return {**created, "builtin": False}

    @app.put("/device-types/{key}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def update_device_type(key: str, body: device_types.DeviceTypeDefinition):
        labels = type_labels(body)
        t = device_type_registry
        with engine.begin() as conn:
            serial_write(conn)
            if not conn.scalar(select(t.c.key).where(t.c.key == key)):
                raise HTTPException(404, "Özel cihaz türü bulunamadı.")
            if device_types.name_conflicts(conn, body, key):
                raise HTTPException(409, "Bu cihaz türü adı zaten kullanılıyor.")
            updated = conn.execute(t.update().where(t.c.key == key).values(**labels).returning(t)).mappings().one()
            return {**updated, "builtin": False}

    @app.patch("/device-types/{key}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def archive_device_type(key: str, body: device_types.DeviceTypeVisibility):
        t = device_type_registry
        with engine.begin() as conn:
            item = conn.execute(t.update().where(t.c.key == key).values(archived=body.archived).returning(t)).mappings().one_or_none()
            if item is None:
                raise HTTPException(404, "Özel cihaz türü bulunamadı.")
            return {**item, "builtin": False}

    @scoped_router.get("/sessions/{sid}/devices/table")
    def device_table(sid: int, scope: DeviceScope, page: Page = 1, page_size: PageSize = 200):
        sync_alerts(sid)
        with engine.connect() as conn:
            rows = scope.matches(conn)
        start = (page - 1) * page_size
        return {"items": rows[start:start + page_size], "total": len(rows), "page": page,
                "page_size": page_size, "has_more": start + page_size < len(rows),
                "column_filters_applied": bool(scope.column_filters)}

    def require_assignable_type(conn, chosen):
        if chosen is None or chosen in device_types.BUILTIN_LABELS:
            return
        t = device_type_registry.c
        archived = conn.scalar(select(t.archived).where(t.key == chosen))
        if archived is None:
            raise HTTPException(422, "Geçersiz cihaz türü.")
        if archived:
            raise HTTPException(409, "Arşivlenen cihaz türü yeni bir cihaza atanamaz.")

    def save_device_profiles(conn, owner_id, ids, fields):
        # A capture without a recorded owner is only available to the administrator.
        selected = json_items(json.dumps(ids)).table_valued("value")
        if owner_id is None:
            conn.execute(devices.update().where(devices.c.id.in_(select(cast(selected.c.value, devices.c.id.type)))).values(**fields))
        else:
            stmt = insert(device_profiles).from_select(
                ("owner_id", "device_id", *fields),
                select(literal(owner_id), cast(selected.c.value, devices.c.id.type), *(literal(value) for value in fields.values())).where(True),
            )
            conn.execute(stmt.on_conflict_do_update(
                index_elements=["owner_id", "device_id"], set_={key: stmt.excluded[key] for key in fields},
            ))

    def assign_device_types(conn, sid, ids, chosen):
        require_assignable_type(conn, chosen)
        owner_id = session(conn, sid)["owner_id"]
        save_device_profiles(conn, owner_id, ids, {"custom_type": chosen})
        return {"updated_count": len(ids)}

    @scoped_router.patch("/sessions/{sid}/devices/bulk", max_body_size=MAX_JSON_BODY)
    def update_selected_device_types(sid: int, scope: DeviceScope, body: device_types.SelectedDeviceTypes):
        ids = sorted(set(body.device_ids))
        sync_alerts(sid)
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            selected = scope.matches(conn, device_ids=ids, with_risk=False)
            if len(selected) != len(ids):
                raise HTTPException(409, "Seçilen cihazlardan bazıları artık filtreye uymuyor. Seçimi yeniden yapın.")
            return assign_device_types(conn, sid, ids, body.custom_type)

    @scoped_router.get("/sessions/{sid}/devices/bulk-selection")
    def preview_filtered_devices(sid: int, scope: DeviceScope):
        sync_alerts(sid)
        with engine.connect() as conn:
            return device_types.selection_snapshot(sid, scope.matches(conn, with_risk=False))

    @scoped_router.patch("/sessions/{sid}/devices/bulk-selection", max_body_size=MAX_JSON_BODY)
    def update_filtered_device_types(sid: int, scope: DeviceScope, body: device_types.FilteredDeviceTypes):
        sync_alerts(sid)
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            selected = scope.matches(conn, with_risk=False)
            if not selected or device_types.selection_snapshot(sid, selected)["token"] != body.token:
                raise HTTPException(409, "Filtreye uyan cihazlar değişti. Seçimi yeniden yapın.")
            remaining = [row["id"] for row in selected if row["id"] not in body.excluded_ids]
            if not remaining or len(remaining) + len(body.excluded_ids) != len(selected):
                raise HTTPException(409, "Filtreye uyan cihazlar değişti. Seçimi yeniden yapın.")
            return assign_device_types(conn, sid, remaining, body.custom_type)

    @scoped_router.post("/sessions/{sid}/devices/resolve", max_body_size=MAX_JSON_BODY)
    def resolve_devices(sid: int, ids: list[int], include_hidden: bool = False):
        if not ids or len(ids) > 50000 or any(not 0 < key < 2**63 for key in ids):
            raise HTTPException(422, "Geçersiz cihaz seçimi.")
        with engine.connect() as conn:
            session(conn, sid, True)
            matches = queries.device_list(conn, sid, include_hidden, device_ids=ids, with_risk=False)
            return [item["id"] for item in matches]

    @scoped_router.get("/sessions/{sid}/devices/options")
    def device_options(sid: int, include_hidden: bool = False, filter: Search = "", page: Page = 1,
                       page_size: Annotated[int, Query(ge=1, le=100)] = 40, device_id: int | None = None,
                       include_risk: bool = True):
        with engine.connect() as conn:
            session(conn, sid, True)
            matches = queries.device_list(conn, sid, include_hidden, query=filter,
                                          device_ids=[device_id] if device_id is not None else None, with_risk=include_risk)
        start = (page - 1) * page_size
        items = [{
            "id": item["id"], "label": item["custom_name"] or (
                item["hostnames"][0].removesuffix(".local") if item["hostnames"]
                else next(iter(item["ip_addresses"]), item["mac"])
            ),
            "address": next(iter(item["ip_addresses"]), item["mac"]), "device_type": item["device_type"],
            "risk_score": item["risk_score"],
        } for item in matches[start:start + page_size]]
        return {"items": items, "total": len(matches), "page": page, "page_size": page_size,
                "has_more": start + page_size < len(matches)}

    @scoped_router.get("/sessions/{sid}/devices/{device_id}")
    def device_detail(sid: int, device_id: int, include_hidden: bool = False):
        sync_alerts(sid)
        with engine.connect() as conn:
            session(conn, sid, True)
            items = queries.device_list(conn, sid, include_hidden, device_ids=[device_id], risk_evidence=True)
            if not items:
                raise HTTPException(404, "Cihaz bulunamadı.")
            return items[0]

    @scoped_router.patch("/sessions/{sid}/devices/{device_id}", max_body_size=MAX_JSON_BODY)
    def update_device(sid: int, device_id: int, body: DeviceProfile):
        fields = body.model_dump(exclude_unset=True)
        if not fields:
            raise HTTPException(422, "Cihaz değişikliği belirtilmedi.")
        d, o = devices.c, device_observations.c
        observed = select(o.id).where(o.session_id == sid, o.device_id == d.id).exists()
        with engine.begin() as conn:
            serial_write(conn)
            owner_id = session(conn, sid, True)["owner_id"]
            name, kind = queries.device_profile(devices, sid)
            stmt = select(d.id, d.mac, name, kind).where(d.id == device_id, observed)
            current = conn.execute(stmt).mappings().one_or_none()
            if current is None:
                raise HTTPException(404, "Cihaz bulunamadı.")
            if "custom_type" in fields and fields["custom_type"] != current["custom_type"]:
                require_assignable_type(conn, fields["custom_type"])
            save_device_profiles(conn, owner_id, [device_id], fields)
            owner_is_admin = bool(owner_id is None or conn.scalar(select(accounts.c.id).where(
                accounts.c.id == owner_id, accounts.c.role == "admin")))
        if "custom_name" in fields and engine.dialect.name == "postgresql":
            mac_registry.remember_manual_name(root, current["mac"], fields["custom_name"], owner_is_admin)
        return {key: fields.get(key, current[key]) for key in ("custom_name", "custom_type")}

    def prepare_packet_fields(sid, filters):
        if type_token(filters.get("dns_question_type", "")) is None:
            return
        try:
            with engine.begin() as conn:
                session(conn, sid, True)
                packet_fields.backfill_dns_types(conn, root, sid)
        except FileNotFoundError as exc:
            raise HTTPException(409, "Yakalamanın ham verisi bulunamadı.") from exc

    @scoped_router.get("/sessions/{sid}/packets")
    def packet_list(sid: int, filters: Filters, edge: EdgeScope, include_hidden: bool = False, filter: Search = "", page: Page = 1,
                    page_size: PageSize = 200, protocol: ProtocolChoices = None, flow_id: int | None = None,
                    device_id: int | None = None, device_ids: DeviceSelection = None,
                    count: bool = True, count_only: bool = False, after_id: int | None = None, all_devices: bool = False,
                    excluded_device_ids: ExcludedDevices = None, endpoint_direction: Literal["source", "destination"] | None = None,
                    has_sensitive_findings: bool | None = None, include_sensitive_findings: bool = False):
        if endpoint_direction and device_id is None:
            raise HTTPException(422, "Bir cihaz seçin.")
        direction = getattr(packets.c, "src_device_id" if endpoint_direction == "source" else "dst_device_id") == device_id if endpoint_direction else None
        protocol = queries.filter_values(protocol)
        validated = filters.for_table("packets")
        prepare_packet_fields(sid, filters.column_filters)
        with engine.connect() as conn:
            capture = session(conn, sid, True)
            if has_sensitive_findings is not None:
                require_scan(capture)
            scope = {**validated, **edge, "device_ids": device_ids or (), "all_devices": all_devices,
                     "excluded_device_ids": excluded_device_ids or (), "has_sensitive_findings": has_sensitive_findings}
            needs_names = filters.needs_device_names(filter)
            blocked = blocked_protocols(conn, sid, include_hidden)
            stmt = queries.packet_query(sid, include_hidden, filter, protocol, flow_id, device_id,
                                        blocked_protocols=blocked, include_device_names=not count_only or needs_names, **scope)
            if direction is not None:
                stmt = stmt.where(direction)
            if after_id is not None:
                stmt = stmt.where(packets.c.id > after_id)
                page = 1
            total = None
            if count or count_only:
                if not any((filter, filters.column_filters, flow_id is not None, device_id is not None, device_ids, all_devices,
                            any(value is not None for value in edge.values()), after_id is not None, has_sensitive_findings is not None)):
                    cache = queries.find_cached_traffic(conn, sid, include_hidden, blocked)
                    if cache is not None:
                        total = sum(row["packets"] for row in cache["protocols"] if row["protocol"] in protocol) \
                            if protocol else cache["total_packets"]
                        total -= queries.hidden_packet_count(conn, sid, protocol, blocked)
                if total is None:
                    count_stmt = stmt if count_only or needs_names else queries.packet_query(
                        sid, include_hidden, filter, protocol, flow_id, device_id,
                        blocked_protocols=blocked, include_device_names=False, **scope,
                    )
                    if direction is not None and count_stmt is not stmt:
                        count_stmt = count_stmt.where(direction)
                    if after_id is not None and count_stmt is not stmt:
                        count_stmt = count_stmt.where(packets.c.id > after_id)
                    total = queries.count_rows(conn, count_stmt)
            if count_only:
                return {"total": total}
            if include_sensitive_findings or has_sensitive_findings is not None:
                marker = (queries.packet_has_findings(sid) if has_sensitive_findings is None
                          else literal(has_sensitive_findings))
                stmt = stmt.add_columns(marker.label("has_sensitive_findings"))
            return queries.page(conn, stmt.order_by(packets.c.id), page, page_size, count=count, total=total,
                                column_filters_applied=bool(filters.column_filters))

    def packet_with_raw(conn, sid, packet_id, include_hidden):
        session(conn, sid, True)
        stmt = queries.packet_query(sid, include_hidden, include_device_names=False).add_columns(
            packets.c.raw_ref, packets.c.captured_length, packets.c.linktype).where(packets.c.id == packet_id)
        result = conn.execute(stmt).mappings().one_or_none()
        if result is None:
            raise HTTPException(404, "Paket bulunamadı.")
        return dict(result)

    @scoped_router.get("/sessions/{sid}/capture-rules", dependencies=admin_only)
    def list_capture_rules(sid: int):
        with engine.connect() as conn:
            session(conn, sid, True)
            return capture_rules.catalog(capture_rules.load(conn))

    @scoped_router.post("/sessions/{sid}/capture-rules/preview", max_body_size=MAX_JSON_BODY)
    def preview_capture_rule(sid: int, body: capture_rules.CaptureRulePreview):
        with engine.connect() as conn:
            session(conn, sid, True)
            builtin = capture_rules.builtin_definition(conn, body.key)
        try:
            return capture_rules.preview(body, builtin)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    def write_capture_rule(sid, key, body, *, editing):
        config = body.model_dump()
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            builtin = None
            if editing:
                stored = capture_rules.load(conn)
                if key not in stored.settings:
                    raise HTTPException(404, "Yakalama kuralı bulunamadı.")
                builtin = stored.builtins.get(key)
            try:
                capture_rules.validated_pattern(config, builtin)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from None
            return capture_rules.save(conn, key, config, builtin)

    @scoped_router.post("/sessions/{sid}/capture-rules", dependencies=admin_only, status_code=201, max_body_size=MAX_JSON_BODY)
    def create_capture_rule(sid: int, body: capture_rules.CaptureRuleInput):
        return write_capture_rule(sid, f"CAP-{uuid4().hex.upper()}", body, editing=False)

    @scoped_router.patch("/sessions/{sid}/capture-rules/{key}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def edit_capture_rule(sid: int, key: str, body: capture_rules.CaptureRuleInput):
        return write_capture_rule(sid, key, body, editing=True)

    class CaptureRuleStatus(BaseModel):
        enabled: bool = Field(strict=True)

    @scoped_router.put("/sessions/{sid}/capture-rules/{key}/enabled", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def set_capture_rule_status(sid: int, key: str, body: CaptureRuleStatus):
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            stored = capture_rules.load(conn)
            if key not in stored.settings:
                raise HTTPException(404, "Yakalama kuralı bulunamadı.")
            config = {**stored.settings[key], "enabled": body.enabled}
            return capture_rules.save(conn, key, config, stored.builtins.get(key))

    class SensitiveReview(BaseModel):
        packet_id: int = Field(ge=1)
        status: sensitive_reviews.Status

    @scoped_router.patch("/sessions/{sid}/sensitive-data/{detection_id}/status", max_body_size=MAX_JSON_BODY)
    def set_sensitive_review(sid: int, detection_id: UUID, body: SensitiveReview, include_hidden: bool = False):
        with engine.begin() as conn:
            serial_write(conn)
            packet_with_raw(conn, sid, body.packet_id, include_hidden)
            key = sensitive_reviews.key_for_detection(conn, sid, body.packet_id, detection_id)
            if key is None:
                raise HTTPException(404, "Bu pakette seçilen bulgu bulunamadı.")
            status = sensitive_reviews.save(conn, key, body.status)
        return {"review_status": status}

    @scoped_router.patch("/sessions/{sid}/sensitive-data/bulk", max_body_size=MAX_JSON_BODY)
    def update_selected_sensitive_findings(sid: int, scope: SensitiveScope, body: sensitive_reviews.SelectedStatus):
        ids = {str(detection_id) for detection_id in body.detection_ids}
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            matched = scope.matches().where(sensitive_reviews.detection_id_expression().in_(sorted(ids)))
            if queries.count_rows(conn, matched) != len(ids):
                raise HTTPException(409, "Seçilen bulgulardan bazıları değişti. Seçimi yeniden yapın.")
            return {"updated_count": sensitive_reviews.save_selected(conn, matched, body.status)}

    @scoped_router.get("/sessions/{sid}/sensitive-data/bulk-selection")
    def preview_filtered_sensitive_findings(sid: int, scope: SensitiveScope):
        with engine.connect() as conn:
            session(conn, sid, True)
            return sensitive_reviews.selection_snapshot(conn, sid, scope.matches())

    @scoped_router.patch("/sessions/{sid}/sensitive-data/bulk-selection", max_body_size=MAX_JSON_BODY)
    def update_filtered_sensitive_findings(sid: int, scope: SensitiveScope, body: sensitive_reviews.FilteredStatus):
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            matched = scope.matches()
            snapshot = sensitive_reviews.selection_snapshot(conn, sid, matched)
            if not snapshot["count"] or snapshot["token"] != body.token:
                raise HTTPException(409, "Filtreye uyan bulgular değişti. Seçimi yeniden yapın.")
            if body.excluded_detection_ids:
                ids = {str(detection_id) for detection_id in body.excluded_detection_ids}
                exclusions = json_items(json.dumps(sorted(ids))).table_valued("value")
                excluded = sensitive_reviews.detection_id_expression().in_(select(exclusions.c.value))
                if queries.count_rows(conn, matched.where(excluded)) != len(ids):
                    raise HTTPException(409, "Seçilen bulgulardan bazıları değişti. Seçimi yeniden yapın.")
                matched = matched.where(~excluded)
            return {"updated_count": sensitive_reviews.save_selected(conn, matched, body.status)}

    @scoped_router.get("/sessions/{sid}/sensitive-groups")
    def sensitive_groups(sid: int, scope: SensitiveScope):
        f, p = sensitive_findings.c, packets.c
        with engine.connect() as conn:
            session(conn, sid, True)
            stmt = scope.matches().with_only_columns(p.id, p.ts, p.length, p.stream_id, p.raw_ref,
                                                    p.captured_length, p.linktype, p.app_protocol, f.result)
            rows = conn.execute(stmt.order_by(p.id, f.id).limit(4001)).mappings().all()
        if not rows:
            return {"items": [], "limited": False}
        with (root / f"{sid}.frames").open("rb") as raw:
            grouped = payload_review.group_findings(rows[:4000], raw)
        return {"items": grouped[:200], "limited": len(rows) > 4000 or len(grouped) > 200}

    @scoped_router.get("/sessions/{sid}/sensitive-data")
    def sensitive_data(sid: int, scope: SensitiveScope, page: Page = 1, page_size: PageSize = 50,
                       include_statistics: bool = False, statistics_only: bool = False,
                       include_overview: bool = False,
                       flow_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None):
        f, p = sensitive_findings.c, packets.c
        if flow_id is not None:
            # Flow badges count active findings. Keep explicit review-history requests available.
            scope = replace(scope, packets=scope.packets.where(p.stream_id == flow_id), flow_id=flow_id,
                            review_status=scope.review_status or ["unreviewed", "viewed", "reviewed"])
        finding_type = f.result["finding"]["type"].as_string()
        src, dst = devices.alias("sensitive_src"), devices.alias("sensitive_dst")
        packet_devices = packets.outerjoin(src, p.src_device_id == src.c.id).outerjoin(dst, p.dst_device_id == dst.c.id)
        src_name, _ = queries.device_profile(src, sid)
        dst_name, _ = queries.device_profile(dst, sid)
        columns = (
            p.app_protocol.label("packet_type"), p.protocol.label("transport"),
            p.src_device_id, p.dst_device_id,
            func.coalesce(src_name, p.src_ip, p.src_mac).label("src_device_name"),
            func.coalesce(dst_name, p.dst_ip, p.dst_mac).label("dst_device_name"),
        )
        with engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            scanned = session(conn, sid, True)["sensitive_scan_version"] > 0
            item = packet_with_raw(conn, sid, scope.packet_id, scope.include_hidden) if scope.packet_id is not None else None
            if scanned:
                summary = {}
                total = None
                if include_statistics or statistics_only:
                    matches = scope.matches()
                    count = func.count()
                    counts = queries.rows(conn, matches.with_only_columns(
                        finding_type.label("type"), f.category, count.label("count"),
                        func.max(f.result["finding"]["type_label"].as_string()).label("type_label"),
                    ).group_by(f.category, finding_type).order_by(count.desc(), finding_type))
                    for row in counts:
                        if row["type_label"] is None:
                            del row["type_label"]
                    total = sum(row["count"] for row in counts)
                    summary["counts_by_type"] = counts
                    if include_overview:
                        levels = ("critical", "high", "medium", "low")
                        overview = conn.execute(matches.with_only_columns(
                            func.count(f.packet_id.distinct()).label("packet_count"),
                            *(count.filter(f.severity == level).label(level) for level in levels),
                        )).mappings().one()
                        summary["overview"] = {"packet_count": overview["packet_count"],
                                               "counts_by_severity": {level: overview[level] for level in levels}}
                if statistics_only:
                    return {**summary, "total": total, "scan_status": "stored"}
                matched = scope.matches(packet_devices).with_only_columns(
                    f.result, *columns, sensitive_reviews.status_expression().label("review_status"),
                )
                result = queries.page(conn, matched.order_by(f.packet_id, f.id), page, page_size, total=total)
                for row in result["items"]:
                    row.update(row.pop("result"))
                return {**result, **summary, "scan_status": "stored"}
            source_query = scope.packets.with_only_columns(*columns).select_from(packet_devices)
            source = conn.execute(source_query).mappings().one_or_none() if item else None
            config = capture_rules.load(conn) if source is not None and not statistics_only else None

        if statistics_only:
            return {"counts_by_type": [], "total": 0, "scan_status": "not_scanned"}
        findings = []
        if item is not None and source is not None:
            try:
                raw = packet_bytes(root, sid, item["raw_ref"], item["captured_length"])
                packet = decode(Frame(item["ts"], item["length"], item["linktype"], raw))
            except Exception:
                raise HTTPException(422, "Paket içerik taraması yapılamadı.") from None
            packet.app_protocol = item["app_protocol"]
            findings = SensitiveDataDetector(profile=capture_rules.profile(config)).scan_packet(packet, item["id"])
            for finding in findings:
                finding.update(source, stream_id=item["stream_id"], review_status=sensitive_reviews.UNREVIEWED)
            findings = [finding for finding in findings if
                        (not scope.category or finding["finding"]["category"] in scope.category)
                        and (not scope.severity or finding["finding"]["severity"] in scope.severity)
                        and (not scope.data_type or finding["finding"]["type"] in scope.data_type)
                        and (not scope.review_status or finding["review_status"] in scope.review_status)]
        start = (page - 1) * page_size
        return {"items": findings[start:start + page_size], "total": len(findings), "page": page,
                "page_size": page_size, "has_more": start + page_size < len(findings),
                "scan_status": "packet" if item is not None else "not_scanned"}

    @scoped_router.get("/sessions/{sid}/sensitive-data/scan")
    def sensitive_scan_status(sid: int):
        with engine.connect() as conn:
            session(conn, sid, True)
            row = conn.execute(select(sensitive_scan_jobs).where(sensitive_scan_jobs.c.session_id == sid)).mappings().one_or_none()
            return dict(row) if row is not None else None

    @scoped_router.get("/sessions/{sid}/sensitive-data/scan/plan")
    def sensitive_scan_plan(sid: int):
        with engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            capture = session(conn, sid, True)
            job = conn.execute(select(sensitive_scan_jobs).where(sensitive_scan_jobs.c.session_id == sid)).mappings().one_or_none()
            return {"confirmation_token": sensitive_scan.confirmation_token(capture, job),
                    "rules": sensitive_scan.enabled_rules(capture_rules.load(conn))}

    @scoped_router.post("/sessions/{sid}/sensitive-data/scan", status_code=202, max_body_size=MAX_JSON_BODY)
    def start_sensitive_scan(sid: int, request: sensitive_scan.ScanRequest | None = None):
        request = request or sensitive_scan.ScanRequest()
        job = sensitive_scan_jobs.c
        with engine.begin() as conn:
            serial_write(conn)
            capture = session(conn, sid, True)
            current = conn.execute(select(sensitive_scan_jobs).where(job.session_id == sid)).mappings().one_or_none()
            if current is not None and current["status"] in reanalysis.ACTIVE_STATUSES:
                raise HTTPException(409, sensitive_scan.ALREADY_RUNNING)
            token = sensitive_scan.confirmation_token(capture, current)
            if token != request.confirmation_token:
                raise HTTPException(409, sensitive_scan.CONFIRM_REPLACEMENT)
            if not (root / f"{sid}.frames").is_file():
                raise HTTPException(409, sensitive_scan.NO_FRAMES)
            config = capture_rules.load(conn)
            try:
                rule_keys = request.select_rules(config)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from None
            run_id = uuid4().hex
            plan = request.model_dump(exclude={"confirmation_token"}) | {"rule_count": len(rule_keys)}
            values = dict(run_id=run_id, status="queued", total_packets=capture["total_packets"],
                          processed_packets=0, skipped_packets=0, finding_count=0, error=None, plan=plan)
            conn.execute(insert(sensitive_scan_jobs).values(session_id=sid, **values).on_conflict_do_update(
                index_elements=[job.session_id], set_=values,
            ))

        def fail():
            with engine.begin() as conn:
                sensitive_scan.update_job(conn, sid, run_id, status="failed", error=sensitive_scan.FAILED)

        def complete(future):
            if not future.cancelled() and future.exception() is not None:
                fail()

        try:
            app.state.pool.submit(sensitive_scan.scan_capture, str(database), str(root), sid, run_id, config, rule_keys).add_done_callback(complete)
        except RuntimeError:
            fail()
            raise HTTPException(503, sensitive_scan.FAILED)
        return dict(session_id=sid, **values)

    @scoped_router.get("/sessions/{sid}/packets/{packet_id}")
    def packet_detail(sid: int, packet_id: int, include_hidden: bool = False, include_hex: bool = True):
        with engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            item = packet_with_raw(conn, sid, packet_id, include_hidden)
            endpoints = {item["src_device_id"], item["dst_device_id"]} - {None}
            profiles = {device["id"]: {field: device[field] for field in (
                "id", "custom_name", "hostnames", "ip_addresses", "mac", "device_type", "device_type_name", "device_type_name_en",
            )} for device in queries.device_list(conn, sid, include_hidden, device_ids=endpoints, with_risk=False)} if endpoints else {}
            for side in ("src", "dst"):
                item[f"{side}_device"] = profiles.get(item[f"{side}_device_id"])
            if include_hex:
                try:
                    item["hex"] = hex_views.render_packet_hex(conn, root, sid, item, 0, 1024)["hex"]
                except HTTPException as exc:
                    if exc.status_code not in (404, 422):
                        raise
                    # Keep metadata available when bytes are missing or cannot safely be displayed.
        item.pop("raw_ref")
        return item

    @scoped_router.patch("/sessions/{sid}/packets/{packet_id}/visibility", max_body_size=MAX_JSON_BODY)
    def packet_visibility(sid: int, packet_id: int, body: Visibility):
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            if not conn.scalar(select(packets.c.id).where(packets.c.id == packet_id, packets.c.session_id == sid)):
                raise HTTPException(404, "Paket bulunamadı.")
            if body.hidden:
                conn.execute(insert(hidden_packets).values(packet_id=packet_id, session_id=sid, hidden_at=now())
                             .on_conflict_do_nothing())
            else:
                conn.execute(hidden_packets.delete().where(hidden_packets.c.packet_id == packet_id))
            return {"hidden": body.hidden}

    @scoped_router.get("/sessions/{sid}/packets/{packet_id}/hex")
    def packet_hex(sid: int, packet_id: int, offset: Annotated[int | None, Query(ge=0)] = None,
                   size: Annotated[int, Query(ge=1, le=65536)] = 8192, include_hidden: bool = False,
                   focus_payload_offset: Annotated[int | None, Query(ge=0)] = None,
                   focus_payload_length: Annotated[int | None, Query(ge=1)] = None, reveal_detection_id: UUID | None = None):
        with engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            item = packet_with_raw(conn, sid, packet_id, include_hidden)
            return hex_views.render_packet_hex(
                conn, root, sid, item, offset, size, focus_payload_offset=focus_payload_offset,
                focus_payload_length=focus_payload_length, reveal_detection_id=reveal_detection_id,
                report_finding_count=focus_payload_offset is not None,
            )

    @scoped_router.post("/sessions/{sid}/packets/{packet_id}/hex/reveal-all", max_body_size=MAX_JSON_BODY)
    def reveal_packet_findings(sid: int, packet_id: int, offset: Annotated[int | None, Query(ge=0)] = None,
                               size: Annotated[int, Query(ge=1, le=65536)] = 8192, include_hidden: bool = False,
                               focus_payload_offset: Annotated[int | None, Query(ge=0)] = None,
                               focus_payload_length: Annotated[int | None, Query(ge=1)] = None):
        with engine.begin() as conn:
            serial_write(conn)
            packet = packet_with_raw(conn, sid, packet_id, include_hidden)
            result = hex_views.render_packet_hex(
                conn, root, sid, packet, offset, size, focus_payload_offset=focus_payload_offset,
                focus_payload_length=focus_payload_length, reveal_all=True, report_finding_count=True,
            )
            sensitive_reviews.mark_packet_viewed(conn, sid, packet_id)
        return result

    @scoped_router.get("/sessions/{sid}/flows")
    def flow_list(sid: int, filters: Filters, edge: EdgeScope, include_hidden: bool = False, filter: Search = "", page: Page = 1,
                  page_size: PageSize = 200, protocol: ProtocolChoices = None, device_id: int | None = None,
                  device_ids: DeviceSelection = None, all_devices: bool = False, excluded_device_ids: ExcludedDevices = None,
                  risk_level: SeverityChoices = None, has_sensitive_findings: bool | None = None):
        selected = sorted(set(device_ids or ()))
        if device_id is not None and not selected:
            selected.append(device_id)
        with engine.connect() as conn:
            capture = session(conn, sid, True)
            if has_sensitive_findings is not None:
                require_scan(capture)
            total = None
            if not (filter or protocol or filters.column_filters or selected or all_devices or risk_level
                    or has_sensitive_findings is not None or any(value is not None for value in edge.values())):
                cache = queries.find_cached_traffic(conn, sid, include_hidden, blocked_protocols(conn, sid, include_hidden))
                if cache is not None:
                    total = cache["flow_count"]
            # Sort only matched flows. The session-wide packet-count index otherwise drives this join.
            packet_order = flows.c.packets + 0 if any(value is not None for value in edge.values()) else flows.c.packets
            stmt = queries.flow_query(sid, include_hidden, filter, protocol, device_ids=selected,
                                      all_devices=all_devices, excluded_device_ids=excluded_device_ids or (),
                                      **filters.for_table("flows"), **edge)
            if risk_level:
                stmt = stmt.where(flows.c.risk_level.in_(risk_level))
            stmt = queries.with_flow_findings(stmt, sid, has_sensitive_findings, include_hidden)
            return queries.page(conn, stmt.order_by(packet_order.desc(), flows.c.id), page, page_size, total=total,
                                column_filters_applied=bool(filters.column_filters))

    @scoped_router.get("/sessions/{sid}/flows/{flow_id}")
    def flow_detail(sid: int, flow_id: int, include_hidden: bool = False):
        with engine.connect() as conn:
            session(conn, sid, True)
            stmt = queries.flow_query(sid, include_hidden).where(flows.c.id == flow_id)
            item = conn.execute(stmt).mappings().one_or_none()
            if item is None:
                raise HTTPException(404, "Akış bulunamadı.")
            return dict(item)

    def selected_flow(conn, sid, flow_id, hidden):
        session(conn, sid, True)
        item = stream_tools.flow_row(conn, sid, flow_id, hidden)
        if item is None:
            raise HTTPException(404, "Akış bulunamadı.")
        return item

    def tcp_evidence(sid, flow_id, view, include_hidden):
        with ExitStack() as stack:
            reserve_http_file(stack)
            conn = stack.enter_context(engine.connect())
            item = selected_flow(conn, sid, flow_id, include_hidden)
            if item["protocol"] != "TCP":
                raise HTTPException(422, "TCP akışı seçin.")
            rows, limited = stream_tools.flow_sample(conn, root, sid, item, include_hidden)
            if view == "stream":
                return stream_tools.follow(conn, sid, item, rows, limited)
            return stream_tools.graph(item, rows, limited)

    @scoped_router.get("/sessions/{sid}/flows/{flow_id}/tcp/stream")
    def tcp_stream(sid: int, flow_id: int, include_hidden: bool = False):
        return tcp_evidence(sid, flow_id, "stream", include_hidden)

    @scoped_router.get("/sessions/{sid}/flows/{flow_id}/tcp/graphs")
    def tcp_graphs(sid: int, flow_id: int, include_hidden: bool = False):
        return tcp_evidence(sid, flow_id, "graphs", include_hidden)

    @scoped_router.get("/sessions/{sid}/flows/{flow_id}/decode")
    def protocol_decode(sid: int, flow_id: int, protocol: Literal["HTTP", "DNS", "TLS"], include_hidden: bool = False,
                        port: Annotated[int | None, Query(ge=1, le=65535)] = None):
        with ExitStack() as stack:
            reserve_http_file(stack)
            conn = stack.enter_context(engine.connect())
            item = selected_flow(conn, sid, flow_id, include_hidden)
            transport = item["protocol"]
            if transport not in ("UDP", "TCP") or protocol != "DNS" and transport != "TCP":
                raise HTTPException(422, "Seçilen protokol bu taşıma katmanını desteklemiyor.")
            candidates = [item]
            if port is not None:
                f = flows.c
                stmt = queries.flow_query(sid, include_hidden, include_device_names=False).add_columns(f.stream_key)
                candidates = conn.execute(stmt.where(f.protocol == transport,
                    or_(f.src_port == port, f.dst_port == port)).order_by(f.id).limit(21)).mappings().all()
            result = []
            partial = len(candidates) > 20
            seen = set()
            for flow in candidates[:20]:
                if flow["stream_key"] in seen:
                    continue
                seen.add(flow["stream_key"])
                rows, limited = stream_tools.flow_sample(conn, root, sid, flow, include_hidden,
                                                        budget=stream_tools.REPLAY_LIMIT // max(1, min(20, len(candidates))))
                records = stream_tools.decode_as(flow, rows, protocol)
                result.append({"flow_id": flow["id"], "original_protocol": flow["app_protocol"], "records": records,
                               "limited": limited or len(records) == 100})
            return {"protocol": protocol, "flows": result, "limited": partial}

    @scoped_router.get("/sessions/{sid}/flows/{flow_id}/files")
    def inspect_transfer_files(sid: int, flow_id: int, include_hidden: bool = False):
        with ExitStack() as stack:
            reserve_http_file(stack)
            conn = stack.enter_context(engine.connect())
            item = selected_flow(conn, sid, flow_id, include_hidden)
            return transport_files.recover(conn, root, sid, item, include_hidden)

    @scoped_router.post("/sessions/{sid}/flows/{flow_id}/files/{file_id}", max_body_size=MAX_JSON_BODY,
                        response_class=StreamingResponse)
    def download_transfer_file(sid: int, flow_id: int,
                               file_id: Annotated[int, PathParam(ge=1, le=transport_files.MAX_FILES)],
                               body: HttpFileRequest, include_hidden: bool = False):
        with ExitStack() as stack:
            reserve_http_file(stack)
            artifact = stack.enter_context(tempfile.TemporaryFile())
            with engine.connect() as conn:
                item = selected_flow(conn, sid, flow_id, include_hidden)
                result = transport_files.recover(conn, root, sid, item, include_hidden, file_id, artifact)
            info = next((f for f in result["files"] if f["id"] == file_id), None)
            if not info or info["status"] != "complete" or body.sha256 != info["sha256"]:
                raise HTTPException(409, "Aktarım dosyası indirilemiyor. Dosya bilgilerini yeniden yükleyin.")
            artifact.seek(0)
            return http_artifacts.FileDownload(artifact, stack.pop_all(), media_type="application/octet-stream",
                headers={"Content-Disposition": f"attachment; filename=transfer-{file_id}.bin; "
                         f"filename*=UTF-8''{quote(info['filename'], safe='')}", "Content-Length": str(info["size"])})

    @scoped_router.get("/sessions/{sid}/graph/transport")
    def graph_transport(sid: int, edge: EdgeScope, include_hidden: bool = False, protocol: ProtocolChoices = None):
        if edge["edge"] is None:
            raise HTTPException(422, "İki farklı cihaz seçin.")
        with engine.connect() as conn:
            session(conn, sid, True)
            scope = queries.packet_query(sid, include_hidden, protocol=protocol, include_device_names=False, **edge)
            p, h = packets.c, http_transactions.c
            clear = select(h.id).where(h.session_id == sid, h.flow_id == p.stream_id, h.method.is_distinct_from("TLS"),
                                       or_(h.ts == p.ts, h.response_ts == p.ts)).exists()
            checks = scope.where(p.app_protocol == "HTTP", clear).with_only_columns(p.id).limit(1)
            tls = scope.where(p.app_protocol == "HTTPS", p.details["tls_client_hello"].as_boolean().is_(True))
            return {"clear": conn.scalar(checks) is not None,
                    "tls": conn.scalar(tls.with_only_columns(p.id).limit(1)) is not None}

    @scoped_router.get("/sessions/{sid}/graph")
    def graph(sid: int, include_hidden: bool = False, protocol: ProtocolChoices = None,
              min_packets: Annotated[int, Query(ge=1)] = 1, start: float | None = None, end: float | None = None,
              device_id: Annotated[int | None, Query(ge=1)] = None,
              device_ids: DeviceSelection = None, excluded_device_ids: ExcludedDevices = None):
        if any(value is not None and not isfinite(value) for value in (start, end)):
            raise HTTPException(422, "Geçersiz zaman aralığı.")
        if start is not None and end is not None and start > end:
            raise HTTPException(422, "Geçersiz zaman aralığı.")
        if device_id is not None and device_ids:
            raise HTTPException(422, "Bir cihaz odağı veya cihaz filtresi seçin.")
        selected = sorted(set(device_ids or ()))
        with engine.connect() as conn:
            session(conn, sid, True)
            requested = selected or ([device_id] if device_id is not None else [])
            if requested:
                o = device_observations.c
                found = conn.scalar(select(func.count(o.device_id.distinct())).where(
                    o.session_id == sid, o.device_id.in_(requested),
                ))
                if found != len(requested):
                    raise HTTPException(404, "Cihaz bulunamadı.")
            return queries.graph(conn, sid, include_hidden, protocol, min_packets, start, end, device_id, selected,
                                 excluded_device_ids or ())

    def web_findings_ready(conn, sid, capture):
        require_scan(capture)
        return conn.scalar(select(web_domain_scans.c.version).where(
            web_domain_scans.c.session_id == sid)) == DOMAIN_INDEX_VERSION

    @scoped_router.get("/sessions/{sid}/http")
    def http_list(sid: int, filters: Filters, include_hidden: bool = False, filter: Search = "", page: Page = 1,
                  page_size: PageSize = 200, protocol: ProtocolChoices = None, flagged: bool = False,
                  match: Annotated[list[Literal["request", "domain"]] | None, Query()] = None,
                  category: Annotated[list[Annotated[str, Field(max_length=32)]] | None, Query()] = None,
                  domain: Annotated[str | None, Query(max_length=253)] = None,
                  device_ids: DeviceSelection = None, all_devices: bool = False, excluded_device_ids: ExcludedDevices = None,
                  servers: HttpFilterValues = None, excluded_servers: HttpFilterValues = None,
                  methods: HttpFilterValues = None, excluded_methods: HttpFilterValues = None,
                  has_sensitive_findings: bool | None = None, retry_index: bool = False):
        name = domain_name(domain) if domain is not None else None
        if domain is not None and not name:
            raise HTTPException(422, "Geçersiz alan adı.")
        with engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            capture = session(conn, sid, True)
            if has_sensitive_findings is not None and not web_findings_ready(conn, sid, capture):
                return from_thread.run_sync(pending_domain_page, sid, page, page_size, retry_index)
            t = http_transactions.c
            scope = queries.http_query(sid, include_hidden, filter, protocol, flagged, match=match, category=category,
                                       include_context=False, domain_name=name, device_ids=device_ids or (), all_devices=all_devices,
                                       excluded_device_ids=excluded_device_ids or (), servers=servers or (),
                                       excluded_servers=excluded_servers or (), methods=methods or (),
                                       excluded_methods=excluded_methods or (), has_sensitive_findings=has_sensitive_findings,
                                       **filters.for_table("http"))
            result = queries.page(conn, scope.order_by(t.ts.desc(), t.id), page, page_size,
                                  column_filters_applied=bool(filters.column_filters))
            ids = [item["id"] for item in result["items"]]
            if ids:
                flow_ids = sorted({item["flow_id"] for item in result["items"]})
                records = {item["id"]: item for item in queries.rows(
                    conn, queries.http_query(sid, include_hidden).where(t.id.in_(ids), flows.c.id.in_(flow_ids)),
                )}
                result["items"] = [records[item] for item in ids]
            return result

    @scoped_router.get("/sessions/{sid}/http/{facet}-options")
    def http_filter_options(sid: int, facet: Literal["server", "method"], include_hidden: bool = False,
                            protocol: ProtocolChoices = None, filter: Search = "", page: Page = 1,
                            device_ids: DeviceSelection = None, all_devices: bool = False,
                            excluded_device_ids: ExcludedDevices = None,
                            domain: Annotated[str | None, Query(max_length=253)] = None):
        name = domain_name(domain) if domain is not None else None
        if domain is not None and not name:
            raise HTTPException(422, "Geçersiz alan adı.")
        with engine.connect() as conn:
            session(conn, sid, True)
            options = queries.http_filter_options(sid, include_hidden, protocol, device_ids or (), all_devices,
                                                  excluded_device_ids or (), filter, facet, name)
            return queries.page(conn, options, page, 40, count=False)

    def pending_domain_page(sid, page, page_size, retry_index):
        failed = monotonic() < hostlist_library.domain_scan_retry.get(sid, 0)
        if retry_index or not failed or sid in hostlist_library.domain_jobs:
            hostlist_library.start_domain_index(sid)
            index_status = "indexing"
        else:
            index_status = "failed"
        return {"items": [], "total": None, "page": page, "page_size": page_size, "has_more": False,
                "index_status": index_status}

    @scoped_router.get("/sessions/{sid}/domain-packets")
    async def domain_packets(sid: int, domain: Annotated[str, Query(max_length=253)], filters: Filters,
                             include_hidden: bool = False, filter: Search = "", protocol: ProtocolChoices = None,
                             page: Page = 1, page_size: PageSize = 50, retry_index: bool = False,
                             device_ids: DeviceSelection = None, all_devices: bool = False,
                             excluded_device_ids: ExcludedDevices = None,
                             servers: HttpFilterValues = None, excluded_servers: HttpFilterValues = None,
                             include_sensitive_findings: bool = False):
        name = domain_name(domain)
        if not name:
            raise HTTPException(422, "Geçersiz alan adı.")
        column_scope = filters.for_table("packets")

        def read_page():
            prepare_packet_fields(sid, filters.column_filters)
            with engine.connect() as conn:
                conn.exec_driver_sql("BEGIN")
                session(conn, sid, True)
                version = conn.scalar(select(web_domain_scans.c.version).where(web_domain_scans.c.session_id == sid))
                if version != DOMAIN_INDEX_VERSION:
                    return None
                scope = queries.packet_query(sid, include_hidden, filter, protocol, device_ids=device_ids or (),
                                             all_devices=all_devices, excluded_device_ids=excluded_device_ids or (), **column_scope)
                packet_ids = queries.domain_packet_ids(sid, name, servers or (), excluded_servers or ())
                scoped = scope.where(packets.c.id.in_(packet_ids))
                if include_sensitive_findings:
                    scoped = scoped.add_columns(queries.packet_has_findings(sid).label("has_sensitive_findings"))
                return queries.page(conn, scoped.order_by(packets.c.id), page, page_size,
                                    column_filters_applied=bool(filters.column_filters))

        result = await asyncio.to_thread(read_page)
        if result is not None:
            return {**result, "index_status": "ready"}
        return pending_domain_page(sid, page, page_size, retry_index)

    @scoped_router.get("/sessions/{sid}/domain-devices")
    async def domain_devices(sid: int, domain: Annotated[str, Query(max_length=253)], include_hidden: bool = False,
                             page: Page = 1, page_size: PageSize = 50, retry_index: bool = False,
                             device_ids: DeviceSelection = None, all_devices: bool = False,
                             excluded_device_ids: ExcludedDevices = None):
        name = domain_name(domain)
        if not name:
            raise HTTPException(422, "Geçersiz alan adı.")

        def read_page():
            with engine.connect() as conn:
                conn.exec_driver_sql("BEGIN")
                session(conn, sid, True)
                version = conn.scalar(select(web_domain_scans.c.version).where(web_domain_scans.c.session_id == sid))
                if version != DOMAIN_INDEX_VERSION:
                    return None
                scope = queries.domain_devices(sid, include_hidden, name, device_ids or (), all_devices, excluded_device_ids or ())
                return queries.page(conn, scope, page, page_size)

        result = await asyncio.to_thread(read_page)
        if result is not None:
            return {**result, "domain": name, "indexed": True, "index_status": "ready"}
        return {**pending_domain_page(sid, page, page_size, retry_index), "domain": name, "indexed": False}

    @scoped_router.get("/sessions/{sid}/alerts")
    def alert_list(sid: int, filters: Filters, scope: AlertScope, page: Page = 1, page_size: PageSize = 200):
        sync_alerts(sid)
        with engine.connect() as conn:
            result = queries.page(conn, scope.order_by(*queries.alert_priority()), page, page_size,
                                  column_filters_applied=bool(filters.column_filters))
            result["items"] = [alert_rules.present_alert(item) for item in result["items"]]
            return result

    @scoped_router.get("/sessions/{sid}/http/{transaction_id}")
    def http_detail(sid: int, transaction_id: int, include_hidden: bool = False):
        with engine.connect() as conn:
            session(conn, sid, True)
            item = conn.execute(queries.http_query(sid, include_hidden).where(
                http_transactions.c.id == transaction_id,
            )).mappings().one_or_none()
            if item is None:
                raise HTTPException(404, "HTTP kaydı bulunamadı.")
            return dict(item)

    def recover_http_file(sid, transaction_id, include_hidden, sink=None, *, uploads=False, part=None):
        with engine.connect() as conn:
            session(conn, sid, True)
            transaction = conn.execute(queries.http_query(sid, include_hidden).where(
                http_transactions.c.id == transaction_id,
            )).mappings().one_or_none()
            if transaction is None:
                raise HTTPException(404, "HTTP kaydı bulunamadı.")
            return http_artifacts.extract(conn, root, sid, transaction, sink, uploads=uploads, part=part)

    def reserve_http_file(stack):
        if not HTTP_FILE_SLOTS.acquire(blocking=False):
            raise HTTPException(429, "Dosya çıkarma meşgul. Tekrar deneyin.")
        stack.callback(HTTP_FILE_SLOTS.release)

    @scoped_router.get("/sessions/{sid}/http/{transaction_id}/file")
    def inspect_http_file(sid: int, transaction_id: Annotated[int, PathParam(ge=1, le=2**63 - 1)],
                          include_hidden: bool = False):
        with ExitStack() as stack:
            reserve_http_file(stack)
            return recover_http_file(sid, transaction_id, include_hidden)

    @scoped_router.get("/sessions/{sid}/http/{transaction_id}/uploads")
    def inspect_http_uploads(sid: int, transaction_id: Annotated[int, PathParam(ge=1, le=2**63 - 1)],
                             include_hidden: bool = False):
        with ExitStack() as stack:
            reserve_http_file(stack)
            result = recover_http_file(sid, transaction_id, include_hidden, uploads=True)
            return {"files": [], **result}

    @scoped_router.post("/sessions/{sid}/http/{transaction_id}/uploads/{part}", max_body_size=MAX_JSON_BODY,
                        response_class=StreamingResponse)
    def download_http_upload(sid: int, transaction_id: Annotated[int, PathParam(ge=1, le=2**63 - 1)],
                             part: Annotated[int, PathParam(ge=1, le=http_artifacts.MAX_UPLOAD_PARTS)],
                             include_hidden: bool = False, body: HttpFileRequest | None = None):
        return download_recovered_file(sid, transaction_id, include_hidden, body, part)

    @scoped_router.post("/sessions/{sid}/http/{transaction_id}/file", max_body_size=MAX_JSON_BODY,
                        response_class=StreamingResponse)
    def download_http_file(sid: int, transaction_id: Annotated[int, PathParam(ge=1, le=2**63 - 1)],
                           include_hidden: bool = False, body: HttpFileRequest | None = None):
        return download_recovered_file(sid, transaction_id, include_hidden, body)

    def download_recovered_file(sid, transaction_id, include_hidden, body, part=None):
        with ExitStack() as stack:
            reserve_http_file(stack)
            artifact = stack.enter_context(tempfile.TemporaryFile())
            result = recover_http_file(sid, transaction_id, include_hidden, artifact, uploads=part is not None, part=part)
            info = result if part is None else next((item for item in result.get("files", []) if item["part"] == part), None)
            if info is None or info["status"] != "complete":
                raise HTTPException(409, "HTTP dosyası indirilemiyor.")
            if body and body.sha256 and body.sha256 != info["sha256"]:
                raise HTTPException(409, "HTTP dosyası değişti. Dosya bilgilerini yeniden yükleyin.")
            artifact.seek(0)
            return http_artifacts.FileDownload(
                artifact, stack.pop_all(), media_type="application/octet-stream",
                headers={"Content-Disposition": f"attachment; filename=\"http-{transaction_id}.bin\"; "
                         f"filename*=UTF-8''{quote(info['filename'], safe='')}",
                         "Content-Length": str(info["size"])},
            )

    @scoped_router.get("/sessions/{sid}/http/{transaction_id}/sensitive-data")
    def http_sensitive_findings(sid: int, transaction_id: Annotated[int, PathParam(ge=1, le=2**63 - 1)],
                                include_hidden: bool = False, page: Page = 1, page_size: PageSize = 50):
        f, p = sensitive_findings.c, packets.c
        with engine.connect() as conn:
            capture = session(conn, sid, True)
            transaction = conn.execute(queries.http_query(sid, include_hidden).where(
                http_transactions.c.id == transaction_id,
            )).mappings().one_or_none()
            if transaction is None:
                raise HTTPException(404, "HTTP kaydı bulunamadı.")
            if not capture["sensitive_scan_version"]:
                return {"items": [], "total": 0, "page": page, "page_size": page_size,
                        "has_more": False, "scope": None, "scan_status": "not_scanned"}
            where, scope = investigation_analysis.http_evidence_scope(conn, root, sid, transaction, include_hidden)
            if scope != "transaction":
                return {"items": [], "total": 0, "page": page, "page_size": page_size,
                        "has_more": False, "scope": "unresolved", "scan_status": "stored"}
            stmt = select(
                f.result, p.app_protocol.label("packet_type"), p.protocol.label("transport"),
                sensitive_reviews.status_expression().label("review_status"),
            ).select_from(packets.join(sensitive_findings, f.packet_id == p.id)).where(
                *where, f.session_id == sid, sensitive_reviews.status_expression() != "false_positive",
            ).order_by(p.id, f.id)
            result = queries.page(conn, stmt, page, page_size)
            for row in result["items"]:
                row.update(row.pop("result"))
            return {**result, "scope": scope, "scan_status": "stored"}

    @app.get("/libraries/hostlists", dependencies=admin_only)
    async def hostlist_status():
        return hostlist_library.status()

    @app.put("/libraries/hostlists/settings", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    async def update_hostlist_settings(request: Request, body: LibrarySettings):
        if body.network_enabled and not hostlist_library.network_allowed:
            raise HTTPException(409, "Kütüphane indirmeleri dağıtım ayarından kapatılmış.")
        await hostlist_library.change_network(body.network_enabled, request.state.account["id"], body.library)
        return hostlist_library.status()

    @app.post("/libraries/hostlists/update", dependencies=admin_only, status_code=202, max_body_size=MAX_JSON_BODY)
    async def refresh_hostlists(session_id: Annotated[int, Query(ge=1)] | None = None, library: LibraryName | None = None):
        requested = {library} if library is not None else hostlist_library.enabled_downloads.copy()
        if not requested or not requested <= hostlist_library.enabled_downloads:
            raise HTTPException(409, DOWNLOADS_DISABLED)
        hostlist_library.start(requested=requested, preferred=session_id)
        return hostlist_library.status()

    @scoped_router.get("/sessions/{sid}/alerts/{alert_id}/dns-evidence")
    def dns_alert_evidence(sid: int, alert_id: int, include_hidden: bool = False):
        a = alerts.c
        with engine.connect() as conn:
            session(conn, sid, True)
            scoped = queries.alert_query(sid, include_hidden, state="all").where(a.id == alert_id, a.rule == DNS_RULE)
            item = conn.execute(scoped.with_only_columns(
                a.packet_id, a.description, a.match_count, a.hostlist_evidence, maintain_column_froms=True,
            )).mappings().one_or_none()
            if item is None or not item["hostlist_evidence"]:
                raise HTTPException(404, "DNS alarm kanıtı bulunamadı.")
            source = queries.packet_query(sid, include_hidden).where(packets.c.id == item["packet_id"])
            columns = source.selected_columns
            device = conn.execute(source.with_only_columns(
                columns.src_device_id, columns.src_device_name, columns.src_ip, columns.src_mac,
                maintain_column_froms=True,
            )).mappings().one()
            return {"packet_id": item["packet_id"], "domain": item["description"], "match_count": item["match_count"],
                    "sources": item["hostlist_evidence"]["sources"], "device": dict(device)}

    @scoped_router.get("/sessions/{sid}/alerts/reanalysis")
    def reanalysis_status(sid: int):
        with engine.connect() as conn:
            session(conn, sid, True)
            row = conn.execute(select(alert_reanalyses).where(
                alert_reanalyses.c.session_id == sid
            )).mappings().one_or_none()
            return dict(row) if row is not None else None

    @scoped_router.post("/sessions/{sid}/alerts/reanalysis", status_code=202, max_body_size=MAX_JSON_BODY)
    def start_reanalysis(sid: int):
        job = alert_reanalyses.c
        with engine.begin() as conn:
            serial_write(conn)
            capture = session(conn, sid, True)
            current = conn.execute(select(alert_reanalyses).where(
                job.session_id == sid, job.status.in_(reanalysis.ACTIVE_STATUSES)
            )).mappings().one_or_none()
            if current is not None:
                return dict(current)
            if not (root / f"{sid}.frames").is_file():
                raise HTTPException(409, "Yeniden analiz için saklanan paket baytları bulunamadı.")
            run_id = uuid4().hex
            values = dict(run_id=run_id, status="queued", total_packets=capture["total_packets"],
                          processed_packets=0, added_alerts=0, skipped_packets=0, error=None)
            conn.execute(insert(alert_reanalyses).values(session_id=sid, **values).on_conflict_do_update(
                index_elements=[job.session_id], set_=values,
            ))

        def fail():
            with engine.begin() as conn:
                reanalysis.update_progress(conn, sid, run_id, status="failed", error=reanalysis.FAILED)

        def complete(future):
            try:
                future.result()
            except Exception:
                logging.getLogger(__name__).exception("Reanalysis worker stopped for session %s", sid)
                fail()

        try:
            app.state.pool.submit(reanalysis.reanalyse, str(database), str(root), sid, run_id).add_done_callback(complete)
        except RuntimeError:
            fail()
            raise HTTPException(503, reanalysis.FAILED)
        return dict(session_id=sid, **values)

    @scoped_router.patch("/sessions/{sid}/alerts/bulk", max_body_size=MAX_JSON_BODY)
    def update_alert_states(sid: int, body: alert_rules.BulkAlertState, include_hidden: bool = False):
        ids = sorted(set(body.alert_ids))
        a = alerts.c
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            stmt = queries.alert_query(sid, include_hidden, state="all").with_only_columns(a.id, a.status, a.hidden)
            selected = conn.execute(stmt.where(a.id.in_(ids))).mappings().all()
            if len(selected) != len(ids):
                raise HTTPException(404, "Seçilen alarmlardan bazıları artık görünmüyor.")
            changes = [alert_rules.transition(item, body.action) for item in selected]
            if any(change is None for change in changes):
                raise HTTPException(409, "Bu işlem seçilen alarmların tümüne uygulanamaz.")
            conn.execute(alerts.update().where(a.session_id == sid, a.id.in_(ids)).values(**changes[0]))
            return {"updated_count": len(ids)}

    @scoped_router.get("/sessions/{sid}/alerts/bulk-selection")
    def preview_filtered_alerts(sid: int, scope: AlertScope):
        sync_alerts(sid)
        with engine.connect() as conn:
            return alert_rules.selection_snapshot(conn, scope)

    @scoped_router.patch("/sessions/{sid}/alerts/bulk-selection", max_body_size=MAX_JSON_BODY)
    def update_filtered_alerts(sid: int, scope: AlertScope, body: alert_rules.FilteredAlertState):
        a = alerts.c
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            snapshot = alert_rules.selection_snapshot(conn, scope, body.excluded_ids)
            if snapshot["token"] != body.token or snapshot["excluded_count"] != len(body.excluded_ids):
                raise HTTPException(409, "Filtreye uyan alarmlar değişti. Seçimi yeniden yapın.")
            if body.action not in snapshot["actions"]:
                raise HTTPException(409, "Bu işlem seçilen alarmların tümüne uygulanamaz.")
            if body.excluded_ids:
                scope = scope.where(a.id.not_in(body.excluded_ids))
            representative = conn.execute(scope.with_only_columns(a.status, a.hidden).limit(1)).mappings().one()
            changes = alert_rules.transition(representative, body.action)
            matched_ids = scope.with_only_columns(a.id)
            result = conn.execute(alerts.update().where(a.session_id == sid, a.id.in_(matched_ids)).values(**changes))
            return {"updated_count": result.rowcount}

    @scoped_router.patch("/sessions/{sid}/alerts/{alert_id}", max_body_size=MAX_JSON_BODY)
    def update_alert_state(sid: int, alert_id: int, body: alert_rules.SingleAlertState, include_hidden: bool = False):
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            stmt = queries.alert_query(sid, include_hidden, state="all").where(alerts.c.id == alert_id)
            item = conn.execute(stmt).mappings().one_or_none()
            if item is None:
                raise HTTPException(404, "Alarm bulunamadı.")
            changes = alert_rules.transition(item, body.action)
            if changes is None:
                raise HTTPException(409, "Bu alarm durumunda işlem yapılamaz.")
            if changes:
                conn.execute(alerts.update().where(alerts.c.id == alert_id).values(**changes))
            return alert_rules.present_alert({**item, **changes})

    @scoped_router.get("/sessions/{sid}/alert-rules", dependencies=admin_only)
    def alert_catalog(sid: int):
        with engine.connect() as conn:
            session(conn, sid, True)
            custom = queries.rows(conn, select(saved_alert_rules).order_by(saved_alert_rules.c.id.desc()))
            builtin, system = alert_rules.builtin_catalog(conn)
        return {"builtin": builtin, "system": system, "custom": custom}

    @scoped_router.patch("/sessions/{sid}/alert-rules/builtin/{rule_key}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def edit_builtin_alert_notes(sid: int, rule_key: str, body: alert_rules.BuiltinRuleNotes):
        if rule_key not in alert_rules.DEFAULT_RULE_NOTES:
            raise HTTPException(404, "Alarm kuralı bulunamadı.")
        with engine.begin() as conn:
            session(conn, sid, True)
            return alert_rules.update_notes(conn, rule_key, body.model_dump(exclude_unset=True))

    @scoped_router.put("/sessions/{sid}/alert-rules/builtin/{rule_key}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def activate_builtin_alert_rule(sid: int, rule_key: str, body: alert_rules.RuleActivation):
        if rule_key not in alert_rules.CATALOG:
            raise HTTPException(404, "Alarm kuralı bulunamadı.")
        if rule_key not in alert_rules.SUPPORTED:
            raise HTTPException(409, "Bu kural için algılayıcı mevcut değil.")
        with engine.begin() as conn:
            session(conn, sid, True)
            stmt = insert(builtin_alert_settings).values(rule_key=rule_key, enabled=body.enabled)
            conn.execute(stmt.on_conflict_do_update(index_elements=["rule_key"], set_={"enabled": body.enabled}))
        return {"key": rule_key, "enabled": body.enabled}

    @scoped_router.post("/sessions/{sid}/alert-rules", dependencies=admin_only, status_code=201, max_body_size=MAX_JSON_BODY)
    def create_alert_rule(sid: int, body: alert_rules.NewAlertRule):
        with engine.begin() as conn:
            session(conn, sid, True)
            result = conn.execute(insert(saved_alert_rules).values(**body.model_dump()).returning(saved_alert_rules))
            item = dict(result.mappings().one())
            alert_rules.evaluate_pending(conn, sid)
            return item

    @scoped_router.post("/sessions/{sid}/alert-rules/preview", max_body_size=MAX_JSON_BODY)
    def preview_alert_rule(sid: int, body: RuleMatch):
        with engine.connect() as conn:
            session(conn, sid, True)
            return alert_rules.preview(conn, sid, body.model_dump())

    @scoped_router.put("/sessions/{sid}/alert-rules/{rule_id}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def activate_alert_rule(sid: int, rule_id: int, body: alert_rules.RuleActivation):
        with engine.begin() as conn:
            session(conn, sid, True)
            result = conn.execute(saved_alert_rules.update().where(saved_alert_rules.c.id == rule_id)
                                  .values(enabled=body.enabled).returning(saved_alert_rules))
            item = result.mappings().one_or_none()
            if item is None:
                raise HTTPException(404, "Alarm kuralı bulunamadı.")
            if body.enabled:
                alert_rules.evaluate_pending(conn, sid)
            return dict(item)

    @scoped_router.patch("/sessions/{sid}/alert-rules/{rule_id}", dependencies=admin_only, max_body_size=MAX_JSON_BODY)
    def edit_alert_rule(sid: int, rule_id: int, body: alert_rules.NewAlertRule):
        with engine.begin() as conn:
            serial_write(conn)
            session(conn, sid, True)
            item = alert_rules.update_definition(conn, rule_id, body.model_dump(exclude_unset=True))
            if item is None:
                raise HTTPException(404, "Alarm kuralı bulunamadı.")
            if item["enabled"]:
                alert_rules.evaluate_pending(conn, sid)
            return item

    @scoped_router.get("/sessions/{sid}/protocol-rules")
    def protocol_rules(sid: int):
        with engine.connect() as conn:
            session(conn, sid)
            saved = {row["protocol"]: row for row in queries.rows(conn, select(rules).where(rules.c.session_id == sid))}
            return [saved.get(name, {"protocol": name, "mode": Mode.FULL, "reason": None}) for name in sorted(PROTOCOLS)]

    @scoped_router.put("/sessions/{sid}/protocol-rules", max_body_size=MAX_JSON_BODY)
    def update_rule(sid: int, body: RuleBody):
        protocol = CANONICAL.get(body.protocol.strip().casefold())
        if protocol is None:
            raise HTTPException(422, "Bilinmeyen protokol.")
        with engine.begin() as conn:
            session(conn, sid, True)
            stmt = insert(rules).values(session_id=sid, protocol=protocol, mode=body.mode, reason=body.reason)
            conn.execute(stmt.on_conflict_do_update(index_elements=["session_id", "protocol"], set_={
                "mode": stmt.excluded.mode, "reason": stmt.excluded.reason,
            }))
        return {"protocol": protocol, "mode": body.mode, "reason": body.reason}

    @scoped_router.post("/sessions/{sid}/export", max_body_size=MAX_JSON_BODY)
    def export(request: Request, sid: int, body: ExportBody):
        suffix = "masked.pcapng" if body.format == "masked-pcapng" else body.format
        headers = {"Content-Disposition": f'attachment; filename="wirequarry-{sid}.{suffix}"'}
        blocked_modes = [Mode.IGNORE] if body.include_hidden else [Mode.IGNORE, Mode.RECORD_ONLY]
        if (body.traffic and body.web) or (body.records and body.packet_ids is not None):
            raise HTTPException(422, "Geçersiz dışa aktarma kapsamı.")
        if body.records and (not body.web or body.format not in ("json", "csv")):
            raise HTTPException(422, "HTTP kayıtları için CSV veya JSON seçin.")
        validated = body.for_table("packets")
        prepare_packet_fields(sid, body.column_filters)
        with engine.connect() as conn:
            metadata = session(conn, sid, True)
            if body.has_sensitive_findings is not None or (
                body.traffic and body.traffic.table == "flows" and body.traffic.has_sensitive_findings is not None
            ):
                require_scan(metadata)
            blocked = conn.execute(select(rules.c.protocol).where(
                rules.c.session_id == sid, rules.c.mode.in_(blocked_modes)
            )).scalars().all()
            packet_search = "" if body.traffic else body.filter
            stmt = queries.packet_query(sid, body.include_hidden, packet_search, body.protocol,
                                        body.flow_id, body.device_id, blocked_protocols=blocked, device_ids=body.device_ids or (),
                                        include_device_names=not body.preview or body.needs_device_names(packet_search),
                                        all_devices=body.all_devices, excluded_device_ids=body.excluded_device_ids or (),
                                        has_sensitive_findings=body.has_sensitive_findings,
                                        **validated,
                                        **edge_scope(body.edge_a, body.edge_b, body.start, body.end)).order_by(packets.c.id)
            missing = 0
            if body.traffic:
                # Apply text and columns to the originating table, not individual packet headers.
                source = body.traffic
                filters = source.for_table(source.table)
                devices_scope = dict(device_ids=body.device_ids or (), all_devices=body.all_devices,
                                     excluded_device_ids=body.excluded_device_ids or ())
                if source.table == "flows":
                    matched = queries.flow_query(sid, body.include_hidden, body.filter, body.protocol,
                                                 include_device_names=source.needs_device_names(body.filter),
                                                 **devices_scope, **filters,
                                                 **edge_scope(body.edge_a, body.edge_b, body.start, body.end))
                    if source.risk_level:
                        matched = matched.where(flows.c.risk_level.in_(source.risk_level))
                    if source.has_sensitive_findings is not None:
                        matched = queries.with_flow_findings(matched, sid, source.has_sensitive_findings, body.include_hidden)
                    # Right after import, PostgreSQL may estimate one packet and repeat
                    # the entire flow filter for each packet. Evaluate it once per export.
                    matched_ids = matched.with_only_columns(flows.c.id).correlate(None).cte(
                        "export_flow_ids"
                    ).prefix_with("MATERIALIZED", dialect="postgresql")
                    stmt = stmt.where(packets.c.stream_id.in_(select(matched_ids.c.id)))
                elif source.table == "alerts":
                    matched = queries.alert_query(sid, body.include_hidden, body.filter, source.severity,
                                                  body.protocol, state=source.state, **devices_scope, **filters)
                    alert_packets = matched.with_only_columns(alerts.c.packet_id).distinct().correlate(None).cte(
                        "export_alert_packets"
                    ).prefix_with("MATERIALIZED", dialect="postgresql")
                    stmt = stmt.where(packets.c.id.in_(select(alert_packets.c.packet_id)))
                else:
                    scope = DeviceTableScope(sid, body.include_hidden, body.protocol, body.filter, **filters)
                    ids = [row["id"] for row in scope.matches(conn, with_risk=False)]
                    matched = select(json_items(json.dumps(ids)).table_valued("value").c.value.cast(devices.c.id.type))
                    stmt = stmt.where(packets.c.src_device_id.in_(matched) | packets.c.dst_device_id.in_(matched))
            if body.web:
                web = body.web
                if web.has_sensitive_findings is not None and not web_findings_ready(conn, sid, metadata):
                    raise HTTPException(409, "Alan adı paketleri hazırlanıyor")
                web_scope = queries.http_query(
                    sid, body.include_hidden, body.filter, body.protocol, web.flagged, match=web.match,
                    category=web.category, include_context=False, device_ids=body.device_ids or (), all_devices=body.all_devices,
                    excluded_device_ids=body.excluded_device_ids or (), servers=web.servers,
                    excluded_servers=web.excluded_servers, methods=web.methods,
                    excluded_methods=web.excluded_methods, has_sensitive_findings=web.has_sensitive_findings,
                    **web.for_table("http"))
                t = http_transactions.c
                if body.records:
                    stmt = web_scope.with_only_columns(
                        t.id, t.flow_id, t.ts, flows.c.app_protocol, t.method, t.host, t.url, t.status_code,
                        t.response_ts, t.req_size, t.res_size).order_by(t.ts.desc(), t.id)
                else:
                    related, missing = investigation_analysis.web_export_packets(conn, root, sid, web_scope)
                    # Web filters apply to transactions, not the text of each response frame.
                    stmt = queries.packet_query(sid, body.include_hidden, blocked_protocols=blocked,
                                                include_device_names=not body.preview).where(
                        packets.c.id.in_(select(json_items(json.dumps(sorted(related))).table_valued("value").c.value.cast(packets.c.id.type)))
                    ).order_by(packets.c.id)
            if body.packet_ids is not None:
                stmt = stmt.where(packets.c.id.in_(body.packet_ids))
            if body.preview:
                if body.records:
                    count = conn.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
                    estimate = count * (320 if body.format == "json" else 140)
                else:
                    count, volume = conn.execute(stmt.order_by(None).with_only_columns(
                        func.count(packets.c.id), func.sum(packets.c.captured_length))).one()
                    estimate = {"csv": count * 125, "json": count * 850, "pdf": 45000}.get(
                        body.format, (volume or 0) + count * (16 if body.format == "pcap" else 36) + 48)
                return {"count": count, "estimated_bytes": estimate, "missing": missing}
            if body.format == "pdf":
                return Response(exports.pdf_report(conn, stmt, metadata["filename"], body.language), media_type="application/pdf", headers=headers)
            linktypes = []
            if body.format in ("pcap", "pcapng", "masked-pcapng"):
                linktypes = conn.execute(stmt.with_only_columns(packets.c.linktype).order_by(None).distinct()).scalars().all()
                if body.format == "pcap" and len(linktypes) > 1:
                    raise HTTPException(422, "Yakalama birden fazla bağlantı türü içeriyor. PCAPNG seçin.")
                if body.format == "pcap":
                    span = conn.execute(stmt.with_only_columns(func.min(packets.c.ts), func.max(packets.c.ts))
                                        .order_by(None)).one()
                    if span[0] is not None and (span[0] < 0 or span[1] >= 2**32 - 1e-9):
                        raise HTTPException(422, "Zaman damgası PCAP aralığının dışında.")

        def generate():
            with engine.connect() as conn:
                if body.format == "json":
                    yield from exports.json_rows(conn, stmt)
                elif body.format == "csv":
                    yield from exports.csv_rows(conn, stmt, list(stmt.selected_columns.keys()) if body.records else exports.HEADERS)
                else:
                    transform = None
                    if body.format == "masked-pcapng":
                        profile = capture_rules.redaction_profile(conn, sid)
                        transform = lambda row, data: payload_review.mask_packet(row, data, profile)
                    yield from exports.raw_rows(conn, stmt, root / f"{sid}.frames", linktypes,
                                                body.format != "pcap", transform=transform)

        types = {"json": "application/json", "csv": "text/csv", "pcap": "application/vnd.tcpdump.pcap",
                 "pcapng": "application/x-pcapng", "masked-pcapng": "application/x-pcapng"}
        return StreamingResponse(account_service.authorized_stream(request, generate()), media_type=types[body.format], headers=headers)

    app.include_router(scoped_router)
    app.include_router(network_review.make_router(engine, root, capture_access, session))
    app.include_router(analysis_workbench.make_router(engine, root, capture_access, session))
    app.include_router(investigations.make_router(engine, root, account_service))
    dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if dist.is_dir():
        app.mount("/", StaticFiles(directory=dist, html=True), name="frontend")
    return app


app = create_app(hostlist_auto=os.environ.get("WIREQUARRY_HOSTLIST_AUTO", os.environ.get("PACKETLENS_HOSTLIST_AUTO", "1")) != "0",
                 hostlist_network=os.environ.get("WIREQUARRY_HOSTLIST_NETWORK", "1") != "0",
                 lan_host=os.environ.get("WIREQUARRY_TLS_HOST"),
                 container_loopback=os.environ.get("WIREQUARRY_CONTAINER_LOOPBACK") == "1")
