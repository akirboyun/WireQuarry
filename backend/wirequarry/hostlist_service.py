import asyncio
import logging
from datetime import datetime, timedelta, timezone
from time import monotonic
from typing import Literal

from sqlalchemy import select

from . import curlie, dns_reputation, domain_categories, hostlists, ut1, v2fly, web_classification, web_domains, web_filters
from .accounts import audit
from .database import serial_write
from .models import workspace_settings

CHECK_INTERVAL = timedelta(hours=24)
POLL_SECONDS = 30
RETRY_SECONDS = 15 * 60
DOWNLOADS_DISABLED = "Kütüphane indirmeleri kapalı."
DISABLED_SETTING = "library_downloads_disabled"
LibraryName = Literal["dns", "web", "categories", "ut1", "v2fly", "curlie"]
DOWNLOAD_SETTINGS = {name: f"{DISABLED_SETTING}:{name}" for name in ("dns", "web", "categories", "ut1", "v2fly", "curlie")}
OPT_IN = {name: "library_enabled:"+name for name in ("ut1","v2fly", "curlie")}
DOWNLOAD_SOURCES = {
    "dns": [{"name": "AdGuard HostlistsRegistry", "url": hostlists.CATALOG_URL}],
    "web": [{"name": name, "url": url} for _, name, url in web_filters.LISTS],
    "categories": [
        {"name": "AdGuard Services", "url": domain_categories.ADGUARD}],
    "curlie": [{"name":"Curlie · CC BY 3.0","url":curlie.URL}],
    "v2fly": [{"name":"V2Fly · MIT","url":v2fly.URL},{"name":"SHA-256","url":v2fly.CHECKSUM}],
    "ut1": [
        *({"name": f"UT1 · {key}", "url": f"{domain_categories.UT1}{key}.tar.gz"}
          for key in domain_categories.UT1_GROUPS),
    ],
}
UPDATE_FAILED = "Güvenlik listeleri güncellenemedi."
SCAN_FAILED = "Bazı yakalamaların DNS paketleri taranamadı."
WEB_UPDATE_FAILED = "Reklam ve takip listeleri güncellenemedi."
WEB_SCAN_FAILED = "Bazı yakalamaların HTTP/HTTPS kayıtları eşleştirilemedi."
DOMAIN_SCAN_FAILED = "Bazı yakalamalarda alan adı sayımı tamamlanamadı."
CATEGORY_UPDATE_FAILED = "Alan adı kategori katalogları güncellenemedi."
log = logging.getLogger(__name__)


def due(snapshot, retry):
    return monotonic() >= retry and (
        snapshot is None or datetime.now(timezone.utc) - datetime.fromisoformat(snapshot.checked_at) >= CHECK_INTERVAL
    )


def load_cache(source, directory):
    try:
        return source.read_cache(directory)
    except (OSError, ValueError, KeyError, TypeError, EOFError):
        log.exception("Library cache could not be read: %s", source.CACHE_NAME)
        return None


class HostlistService:
    def __init__(self, engine, directory, *, network_allowed=True, automatic=False):
        self.engine = engine
        self.directory = directory
        self.network_allowed = network_allowed
        self.automatic = automatic
        self.enabled_downloads = set()
        self.network_lock = asyncio.Lock()
        self.downloads = {}
        self.library_updates = {name: {"state": "idle"} for name in DOWNLOAD_SETTINGS}
        self.snapshot = None
        self.web = None
        self.categories = None
        self.ut1 = self.v2fly = self.curlie = self.reviewed = None
        self.curlie_retry_at = 0
        self.ut1_retry_at = self.v2fly_retry_at = 0
        self.phase = "idle"
        self.checked_cache = False
        self.retry_at = 0
        self.web_retry_at = 0
        self.category_retry_at = 0
        self.scan_retry = {}
        self.web_scan_retry = {}
        self.domain_scan_retry = {}
        self.domain_jobs = {}
        self.preferred = None
        self.queued_downloads = set()
        self.requested_downloads = set()
        self.finished = 0
        self.web_revision = 0
        self.classification = None
        self.current_capture = None
        self.added = 0
        self.errors = []
        self.task = None
        self.stopping = False

    def initialize(self):
        with self.engine.connect() as conn:
            settings = set(conn.scalars(select(workspace_settings.c.key).where(
                workspace_settings.c.key.in_((DISABLED_SETTING, *DOWNLOAD_SETTINGS.values(), *OPT_IN.values()))
            )))
        if self.network_allowed and DISABLED_SETTING not in settings:
            self.enabled_downloads = {name for name, key in DOWNLOAD_SETTINGS.items() if key not in settings and (name not in OPT_IN or OPT_IN[name] in settings)}

    @property
    def network_enabled(self):
        return bool(self.enabled_downloads)

    def save_network_setting(self, enabled, downloads, actor):
        keys = [key for name, key in DOWNLOAD_SETTINGS.items() if name not in downloads] if downloads else [DISABLED_SETTING]
        keys.extend(OPT_IN[name] for name in downloads if name in OPT_IN)
        with self.engine.begin() as conn:
            serial_write(conn)
            conn.execute(workspace_settings.delete().where(
                workspace_settings.c.key.in_((DISABLED_SETTING, *DOWNLOAD_SETTINGS.values(), *OPT_IN.values()))
            ))
            if keys:
                conn.execute(workspace_settings.insert(), [{"key": key} for key in keys])
            audit(conn, actor, actor, "library_downloads_enabled" if enabled else "library_downloads_disabled")

    async def change_network(self, enabled, actor, library=None):
        async with self.network_lock:
            selected = {library} if library is not None else set(DOWNLOAD_SETTINGS)
            downloads = self.enabled_downloads | selected if enabled else self.enabled_downloads - selected
            if downloads != self.enabled_downloads:
                self.save_network_setting(enabled, downloads, actor)
                self.enabled_downloads = downloads
            if not enabled:
                self.queued_downloads.difference_update(selected)
                self.requested_downloads.difference_update(selected)
                for name in selected:
                    if self.library_updates[name]["state"] == "queued":
                        self.library_updates[name] = {"state": "idle"}
                active = [job for name, job in self.downloads.items() if name in selected]
                if active:
                    await asyncio.shield(asyncio.gather(*active, return_exceptions=True))
                self.start()
            elif self.automatic:
                self.start()

    def category_catalog(self):
        return domain_categories.Combined(self.categories,self.ut1,self.v2fly,self.curlie,domain_categories.TRABIS,self.reviewed)

    def status(self):
        return {"phase": self.phase, "queued": bool(self.queued_downloads), "finished": self.finished, "added_alerts": self.added,
                "errors": self.errors, "checked_at": self.snapshot.checked_at if self.snapshot else None,
                "sources": [feed.public() for feed in self.snapshot.feeds] if self.snapshot else [],
                "web_checked_at": self.web.checked_at if self.web else None, "web_revision": self.web_revision,
                "web_sources": [feed.public() for feed in self.web.feeds] if self.web else [],
                "network_enabled": self.network_enabled, "network_locked": not self.network_allowed,
                "downloads_enabled": {name: name in self.enabled_downloads for name in DOWNLOAD_SETTINGS},
                "classification": self.classification, "library_updates": self.library_updates.copy(), "download_sources": DOWNLOAD_SOURCES,
                "automatic_enabled": self.network_enabled and self.automatic,
                "categories_checked_at": self.categories.checked_at if self.categories else None,
                "ut1_checked_at": self.ut1.checked_at if self.ut1 else None,
                "curlie_checked_at": self.curlie.checked_at if self.curlie else None,
                "v2fly_checked_at": self.v2fly.checked_at if self.v2fly else None,
                "category_sources": [url for catalog in self.category_catalog().catalogs for url in catalog.public()]}

    def start(self, requested=None, preferred=None):
        if self.stopping:
            return
        if requested is not None:
            requested = requested & self.enabled_downloads
            requested = {name for name in requested if self.library_updates[name]["state"] not in ("queued", "updating", "processing")}
            for name in requested:
                self.library_updates[name] = {"state": "queued"}
        if self.task and not self.task.done():
            if requested:
                self.queued_downloads.update(requested)
                self.preferred = preferred
            return
        self.requested_downloads = requested if requested is not None else set()
        if requested:
            self.phase = "updating"
        self.task = asyncio.create_task(self.run(requested, preferred))

    async def run(self, requested, preferred):
        while True:
            try:
                await self.run_once(requested, preferred)
            except Exception:
                log.exception("Hostlist job failed")
                errors = []
                for name, status in self.library_updates.items():
                    if status["state"] in ("updating", "processing") or (
                            status["state"] == "queued" and name in self.requested_downloads):
                        error = SCAN_FAILED if name == "dns" else WEB_SCAN_FAILED
                        self.library_updates[name] = {"state": "error", "error": error}
                        if error not in errors:
                            errors.append(error)
                self.errors = errors or [{"counting": DOMAIN_SCAN_FAILED, "scanning": SCAN_FAILED}.get(self.phase, WEB_SCAN_FAILED)]
                self.finished += 1
            finally:
                self.current_capture = None
                self.phase = "idle"
                self.requested_downloads = set()
            if not self.queued_downloads or self.stopping:
                return
            requested, preferred = self.queued_downloads, self.preferred
            self.queued_downloads = set()
            self.requested_downloads = requested
            self.phase = "updating"

    async def run_once(self, requested, preferred):
        if not self.checked_cache:
            self.snapshot = await asyncio.to_thread(load_cache, hostlists, self.directory)
            self.web = await asyncio.to_thread(load_cache, web_filters, self.directory)
            self.categories = await asyncio.to_thread(load_cache, domain_categories, self.directory)
            self.ut1 = await asyncio.to_thread(load_cache, ut1, self.directory)
            self.v2fly = await asyncio.to_thread(load_cache, v2fly, self.directory)
            self.curlie = await asyncio.to_thread(load_cache, curlie, self.directory)
            self.reviewed = domain_categories.reviewed(self.directory)
            self.checked_cache = True
        force = requested is not None
        sources = (
            ("dns", hostlists.refresh, "snapshot", "retry_at", self.scan_retry, UPDATE_FAILED, (self.snapshot,)),
            ("web", web_filters.refresh, "web", "web_retry_at", self.web_scan_retry, WEB_UPDATE_FAILED, ()),
            ("ut1", ut1.refresh, "ut1", "ut1_retry_at", self.web_scan_retry, CATEGORY_UPDATE_FAILED, ()),
            ("curlie", curlie.refresh, "curlie", "curlie_retry_at", self.web_scan_retry, CATEGORY_UPDATE_FAILED, ()),
            ("v2fly", v2fly.refresh, "v2fly", "v2fly_retry_at", self.web_scan_retry, CATEGORY_UPDATE_FAILED, ()),
            ("categories", domain_categories.refresh, "categories", "category_retry_at",
             self.web_scan_retry, CATEGORY_UPDATE_FAILED, ()),
        )
        for name, refresh, cache, retry, scan_retry, error, args in sources:
            if name not in self.enabled_downloads or name in self.queued_downloads:
                continue
            should_refresh = name in requested if force else self.automatic and due(getattr(self, cache), getattr(self, retry))
            if should_refresh:
                self.library_updates[name] = {"state": "updating"}
                self.downloads[name] = asyncio.create_task(
                    self.refresh_library(name, refresh, cache, retry, scan_retry, error, args)
                )
        had_downloads = bool(self.downloads)
        if had_downloads:
            self.classification = None
            self.phase = "updating"
        errors = [error for error in await asyncio.gather(*self.downloads.values()) if error]
        self.downloads.clear()
        added = 0
        scanned = False
        if self.snapshot:
            pending = await asyncio.to_thread(dns_reputation.pending_sessions, self.engine, self.snapshot.generation, preferred)
            for sid in pending:
                if self.stopping or (not force and monotonic() < self.scan_retry.get(sid, 0)):
                    continue
                self.phase = "scanning"
                scanned = True
                try:
                    result = await asyncio.to_thread(dns_reputation.scan_session, self.engine, self.directory, sid, self.snapshot)
                    added += result["added_alerts"] if result else 0
                    self.scan_retry.pop(sid, None)
                except Exception:
                    log.exception("Hostlist DNS scan failed for session %s", sid)
                    self.scan_retry[sid] = monotonic() + RETRY_SECONDS
                    if SCAN_FAILED not in errors:
                        errors.append(SCAN_FAILED)
        self.finish_processing(True, SCAN_FAILED if SCAN_FAILED in errors else None)
        combined = self.category_catalog()
        if self.web or combined.catalogs:
            generation = "v3:" + ":".join(snapshot.generation if snapshot else "-" for snapshot in (self.web, combined))
            pending = await asyncio.to_thread(web_classification.pending_sessions, self.engine, generation, preferred)
            eligible = [sid for sid in pending if force or monotonic() >= self.web_scan_retry.get(sid, 0)]
            if eligible:
                self.phase = "classifying"
                self.classification = None
                scanned = True
                if not await self.classify(eligible, generation, combined):
                    errors.append(WEB_SCAN_FAILED)
            if len(eligible) < len(pending) and WEB_SCAN_FAILED not in errors:
                errors.append(WEB_SCAN_FAILED)
        self.finish_processing(False, WEB_SCAN_FAILED if WEB_SCAN_FAILED in errors else None)
        pending_counts = await asyncio.to_thread(web_domains.pending_sessions, self.engine, preferred)
        for sid in pending_counts:
            if self.stopping or (not force and monotonic() < self.domain_scan_retry.get(sid, 0)):
                continue
            self.phase = "counting"
            scanned = True
            if not await self.start_domain_index(sid) and DOMAIN_SCAN_FAILED not in errors:
                errors.append(DOMAIN_SCAN_FAILED)
        if had_downloads or scanned:
            self.errors = errors
            self.added = added
            self.finished += 1

    def finish_processing(self, dns, error):
        for name, status in self.library_updates.items():
            if (name == "dns") == dns and status["state"] == "processing":
                self.library_updates[name] = ({"state": "error", "error": error}
                                              if error else {"state": "success"})

    async def classify(self, pending, generation, combined):
        counts = await asyncio.to_thread(web_classification.record_counts, self.engine, pending)
        total = sum(counts.values())
        completed = records = failures = 0

        def report(processed):
            # Publish snapshots, not mutable counters shared with the API threads.
            self.current_capture = (sid, processed, counts.get(sid, 0))
            self.classification = dict(total_captures=len(pending), completed_captures=completed,
                                       total_records=total, processed_records=records + processed,
                                       failed_captures=failures)

        for sid in pending:
            if self.stopping:
                return False
            report(0)
            try:
                saved = await asyncio.to_thread(web_classification.scan_session, self.engine, sid,
                                                generation, self.web, combined, report)
                if saved:
                    self.web_revision += 1
                    completed += 1
                    records += counts.get(sid, 0)
                else:
                    failures += 1
                self.web_scan_retry.pop(sid, None)
            except Exception:
                log.exception("Web filter scan failed for session %s", sid)
                self.web_scan_retry[sid] = monotonic() + RETRY_SECONDS
                failures += 1
            finally:
                self.current_capture = None
                self.classification = dict(total_captures=len(pending), completed_captures=completed,
                                           total_records=total, processed_records=records,
                                           failed_captures=failures)
        return not failures

    async def refresh_library(self, name, refresh, cache, retry, scan_retry, error, args):
        previous = getattr(self, cache)
        try:
            snapshot = await asyncio.to_thread(refresh, self.directory, *args)
            if previous is None or snapshot.generation != previous.generation:
                scan_retry.clear()
            setattr(self, cache, snapshot)
        except Exception:
            log.exception("Library refresh failed: %s", name)
            setattr(self, retry, monotonic() + RETRY_SECONDS)
            self.library_updates[name] = {"state": "error", "error": error}
            return error
        setattr(self, retry, 0)
        self.library_updates[name] = {"state": "processing"}
        return None

    def start_domain_index(self, sid):
        if sid not in self.domain_jobs:
            self.domain_jobs[sid] = asyncio.create_task(self.index_domains(sid))
        return self.domain_jobs[sid]

    async def index_domains(self, sid):
        try:
            indexed = await asyncio.to_thread(web_domains.scan_session, self.engine, self.directory, sid)
            if indexed:
                self.web_revision += 1
            self.domain_scan_retry.pop(sid, None)
            return indexed
        except Exception:
            log.exception("Web domain scan failed for session %s", sid)
            self.domain_scan_retry[sid] = monotonic() + RETRY_SECONDS
            return False
        finally:
            self.domain_jobs.pop(sid, None)

    async def loop(self):
        while True:
            if not self.checked_cache or self.automatic or len(self.enabled_downloads) < len(DOWNLOAD_SETTINGS):
                self.start()
            await asyncio.sleep(POLL_SECONDS)

    async def shutdown(self):
        self.stopping = True
        if self.task:
            await self.task
        await asyncio.gather(*self.domain_jobs.values())
