import io
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Event
from types import SimpleNamespace

import dpkt
from conftest import LocalTestClient as TestClient

from wirequarry import hostlists, web_filters
from wirequarry.demo import DEVICES, packet
from wirequarry.main import create_app
from test_import_service import upload, wait

FEED = dict(filterId=11, filterKey="urlhaus_filter_online", name="Test Security List", version="1",
            downloadUrl=hostlists.BASE_URL + "filter_11.txt")
WEB_URLS = [url for _, _, url in web_filters.LISTS]
WEB_TEXT = "! Version: 1.0\n||ads.example.test^\n||ads.example.test/banner.js"


def test_hostlist_update_uses_version_and_preserves_local_cache_on_failure(monkeypatch, tmp_path):
    source = {**FEED}
    calls = []

    def download(url, limit):
        calls.append(url)
        if url == hostlists.CATALOG_URL:
            return json.dumps({"filters": [source, {"filterKey": "adguard_dns_filter"}]})
        return "||Threat.Example.Test^\n@@||safe.threat.example.test^\nexact.example.test\n0.0.0.0 hosts.example.test\n/unused.*/"

    monkeypatch.setattr(hostlists, "download", download)
    first = hostlists.refresh(tmp_path, None)
    second = hostlists.refresh(tmp_path, hostlists.read_cache(tmp_path))
    assert calls.count(FEED["downloadUrl"]) == 1 and first.generation == second.generation
    assert second.match("sub.threat.example.test")[0]["matched_domain"] == "threat.example.test"
    assert not second.match("safe.threat.example.test") and not second.match("nothreat.example.test")
    assert second.match("hosts.example.test") and not second.match("sub.exact.example.test")
    assert second.feeds[0].unsupported == 1
    source["downloadUrl"] = "https://outside.test/list.txt"
    try:
        hostlists.refresh(tmp_path, second)
    except ValueError as exc:
        assert str(exc) == "Unexpected hostlist URL in the catalog"
    else:
        raise AssertionError("unexpected download URL was accepted")
    assert hostlists.read_cache(tmp_path).generation == first.generation


def dns_capture():
    handle = io.BytesIO()
    writer = dpkt.pcap.Writer(handle)
    for index, (domain, response) in enumerate([
        ("Sub.Threat.Example.Test", False), ("sub.threat.example.test", False),
        ("safe.threat.example.test", False), ("response.threat.example.test", True),
    ]):
        message = dpkt.dns.DNS(id=index + 1, qd=[dpkt.dns.DNS.Q(name=domain)])
        message.qr = int(response)
        request = dpkt.udp.UDP(sport=53 if response else 52001, dport=52001 if response else 53, data=bytes(message))
        request.ulen = len(request)
        device, resolver = DEVICES[1:3]
        writer.writepkt(packet(resolver if response else device, device if response else resolver, request), ts=1796362200 + index)
    return "dns-registry.pcap", handle.getvalue()


def wait_library(client, result_number):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        result = client.get("/libraries/hostlists").json()
        if result["phase"] == "idle" and result["finished"] >= result_number:
            return result
        time.sleep(.02)
    raise AssertionError(result)


def test_library_network_off_persists_and_uses_cached_lists(monkeypatch, tmp_path):
    from wirequarry import domain_categories, hostlist_service

    calls = []

    def unexpected_refresh(*args):
        calls.append(args)
        raise AssertionError("outbound library refresh is disabled")

    snapshot = hostlists.Snapshot("2020-01-01T00:00:00+00:00", "fixture", [
        hostlists.compile_feed({"key": FEED["filterKey"], "name": FEED["name"],
                                "version": FEED["version"], "url": FEED["downloadUrl"]},
                               "||threat.example.test^"),
    ])
    hostlists.save_cache(tmp_path, snapshot)
    for source in (hostlists, web_filters, domain_categories):
        monkeypatch.setattr(source, "refresh", unexpected_refresh)
    monkeypatch.setattr(hostlist_service, "POLL_SECONDS", .05)
    library = "/libraries/hostlists"
    with TestClient(create_app(tmp_path)) as client:
        assert client.get(library).json()["network_enabled"] is True
        assert client.put(library + "/settings", json={"network_enabled": False}).json()["network_enabled"] is False
        assert client.post(library + "/update").status_code == 409
    with TestClient(create_app(tmp_path, hostlist_auto=True)) as client:
        status = client.get(library).json()
        assert status["network_enabled"] is False and status["network_locked"] is False
        sid = upload(client, dns_capture())
        assert wait(client, sid)["status"] == "ready"
        updated = wait_library(client, 1)
        assert updated["checked_at"] == snapshot.checked_at
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            alarms = client.get(f"/sessions/{sid}/alerts").json()["items"]
            if sum(alarm["rule"] == hostlists.DNS_RULE for alarm in alarms) == 2:
                break
            time.sleep(.05)
        else:
            raise AssertionError("cached DNS lists did not produce the expected alarms")
        assert client.post(library + "/update").status_code == 409
    with TestClient(create_app(tmp_path)) as client:
        assert client.put(library + "/settings", json={"network_enabled": True}).json()["network_enabled"] is True
    with TestClient(create_app(tmp_path, hostlist_auto=True, hostlist_network=False)) as client:
        assert client.get(library).json()["network_locked"] is True
        assert client.put(library + "/settings", json={"network_enabled": True}).status_code == 409
        assert client.post(library + "/update").status_code == 409
    assert not calls


def test_disabling_library_network_waits_for_existing_download(monkeypatch, tmp_path, local_domain_categories):
    started = Event()
    release = Event()
    calls = []
    timestamp = "2020-01-01T00:00:00+00:00"

    def refresh_registry(*args):
        calls.append(args)
        started.set()
        assert release.wait(8)
        return hostlists.Snapshot(timestamp, "fixture", [])

    monkeypatch.setattr(hostlists, "refresh", refresh_registry)
    monkeypatch.setattr(web_filters, "refresh", lambda directory: SimpleNamespace(
        checked_at=timestamp, generation="fixture", feeds=[],
    ))
    library = "/libraries/hostlists"
    with TestClient(create_app(tmp_path)) as client, ThreadPoolExecutor() as workers:
        assert client.post(library + "/update").status_code == 202
        assert started.wait(3)
        disabled = workers.submit(client.put, library + "/settings", json={"network_enabled": False})
        try:
            deadline = time.monotonic() + 5
            while client.get(library).json()["network_enabled"] and time.monotonic() < deadline:
                time.sleep(.02)
            assert not disabled.done()
            assert client.post(library + "/update").status_code == 409
        finally:
            release.set()
        assert disabled.result(timeout=5).json()["network_enabled"] is False
        assert len(calls) == 1


def test_library_selection_controls_manual_and_automatic_downloads(monkeypatch, tmp_path):
    from wirequarry import domain_categories, hostlist_service

    calls = []
    timestamp = datetime.now(timezone.utc).isoformat()

    def refresh(name):
        def downloaded(*args):
            calls.append(name)
            return SimpleNamespace(checked_at=timestamp, generation=name, feeds=[], public=lambda: [])
        return downloaded

    for name, source in (("dns", hostlists), ("web", web_filters), ("categories", domain_categories)):
        monkeypatch.setattr(source, "refresh", refresh(name))
    monkeypatch.setattr(hostlist_service, "POLL_SECONDS", .05)
    library = "/libraries/hostlists"
    with TestClient(create_app(tmp_path)) as client:
        assert client.put(library + "/settings", json={"network_enabled": False}).status_code == 200
    with TestClient(create_app(tmp_path)) as client:
        response = client.put(library + "/settings", json={"library": "web", "network_enabled": True})
        assert response.json()["downloads_enabled"] == {"dns": False, "web": True, "categories": False, "ut1":False, "v2fly":False, "curlie":False}
        assert client.post(library + "/update").status_code == 202
        wait_library(client, 1)
        assert calls == ["web"]
    with TestClient(create_app(tmp_path, hostlist_auto=True)) as client:
        assert wait_library(client, 1)["downloads_enabled"] == {"dns": False, "web": True, "categories": False, "ut1":False, "v2fly":False, "curlie":False}
        assert calls == ["web", "web"]
    calls.clear()
    with TestClient(create_app(tmp_path)) as client:
        for name, enabled in (("web", False), ("dns", True), ("categories", True)):
            assert client.put(library + "/settings", json={"library": name, "network_enabled": enabled}).status_code == 200
        assert client.post(library + "/update").status_code == 202
        assert wait_library(client, 1)["downloads_enabled"] == {"dns": True, "web": False, "categories": True, "ut1":False, "v2fly":False, "curlie":False}
        assert sorted(calls) == ["categories", "dns"]


def test_manual_refresh_downloads_only_the_requested_library(monkeypatch, tmp_path):
    from wirequarry import domain_categories

    started = Event()
    release = Event()
    calls = []
    timestamp = datetime.now(timezone.utc).isoformat()

    def refresh(name):
        def downloaded(*args):
            calls.append(name)
            if name == "web":
                started.set()
                assert release.wait(8)
            return SimpleNamespace(checked_at=timestamp, generation=name, feeds=[], public=lambda: [])
        return downloaded

    for name, source in (("dns", hostlists), ("web", web_filters), ("categories", domain_categories)):
        monkeypatch.setattr(source, "refresh", refresh(name))
    library = "/libraries/hostlists"
    with TestClient(create_app(tmp_path)) as client:
        assert client.post(library + "/update", params={"library": "web"}).status_code == 202
        try:
            assert started.wait(3)
            assert client.get(library).json()["library_updates"] == {
                "dns": {"state": "idle"}, "web": {"state": "updating"}, "categories": {"state": "idle"}, "ut1":{"state":"idle"}, "v2fly":{"state":"idle"}, "curlie":{"state":"idle"},
            }
            assert not client.post(library + "/update", params={"library": "web"}).json()["queued"]
            assert client.post(library + "/update", params={"library": "dns"}).json()["queued"]
            assert client.post(library + "/update", params={"library": "categories"}).json()["queued"]
            assert client.get(library).json()["library_updates"]["dns"] == {"state": "queued"}
            disabled = client.put(library + "/settings", json={"library": "categories", "network_enabled": False})
            assert disabled.json()["library_updates"]["categories"] == {"state": "idle"}
            assert client.post(library + "/update", params={"library": "categories"}).status_code == 409
        finally:
            release.set()
        status = wait_library(client, 2)
        assert calls == ["web", "dns"]
        assert status["web_checked_at"] == status["checked_at"] == timestamp
        assert status["categories_checked_at"] is None
        assert status["library_updates"] == {
            "dns": {"state": "success"}, "web": {"state": "success"}, "categories": {"state": "idle"}, "ut1":{"state":"idle"}, "v2fly":{"state":"idle"}, "curlie":{"state":"idle"},
        }
        client.put(library + "/settings", json={"library": "categories", "network_enabled": True})
        assert client.post(library + "/update", params={"library": "categories"}).status_code == 202
        status = wait_library(client, 3)
        assert calls == ["web", "dns", "categories"]
        assert status["categories_checked_at"] == timestamp


def test_bulk_refresh_publishes_each_library_result_before_other_downloads_finish(monkeypatch, tmp_path):
    from wirequarry import domain_categories, hostlist_service

    release = Event()
    timestamp = datetime.now(timezone.utc).isoformat()

    def slow_dns(*args):
        assert release.wait(8)
        return SimpleNamespace(checked_at=timestamp, generation="dns", feeds=[])

    def unavailable_web(*args):
        raise OSError("simulated outage")

    monkeypatch.setattr(hostlists, "refresh", slow_dns)
    monkeypatch.setattr(web_filters, "refresh", unavailable_web)
    monkeypatch.setattr(domain_categories, "refresh", lambda *_: SimpleNamespace(
        checked_at=timestamp, generation="categories", public=lambda: [],
    ))
    library = "/libraries/hostlists"
    with TestClient(create_app(tmp_path)) as client:
        assert client.post(library + "/update").status_code == 202
        try:
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                status = client.get(library).json()
                updates = status["library_updates"]
                if updates["web"]["state"] == "error" and updates["categories"]["state"] == "processing":
                    break
                time.sleep(.02)
            assert updates == {
                "dns": {"state": "updating"},
                "web": {"state": "error", "error": hostlist_service.WEB_UPDATE_FAILED},
                "categories": {"state": "processing"},
                "ut1": {"state":"idle"}, "v2fly":{"state":"idle"}, "curlie":{"state":"idle"},
            }
            assert status["categories_checked_at"] == timestamp
            assert status["web_checked_at"] is None
        finally:
            release.set()
        status = wait_library(client, 1)
        assert status["library_updates"]["dns"] == {"state": "success"}
        assert status["library_updates"]["categories"]["state"] == "success"
        assert status["errors"] == [hostlist_service.WEB_UPDATE_FAILED]


def test_registry_scans_existing_dns_frames_without_resetting_alerts(monkeypatch, tmp_path, local_domain_categories):
    source = {**FEED}
    fail_download = False

    def download(url, limit):
        if fail_download:
            raise OSError("simulated outage")
        if url in WEB_URLS:
            return WEB_TEXT
        return json.dumps({"filters": [source]}) if url == hostlists.CATALOG_URL else (
            "||threat.example.test^\n@@||safe.threat.example.test^"
        )

    monkeypatch.setattr(hostlists, "download", download)
    with TestClient(create_app(tmp_path)) as client:
        sid = upload(client, dns_capture())
        assert wait(client, sid)["status"] == "ready"
        route = f"/sessions/{sid}"
        alerts = route + "/alerts"
        params = {"filter": "sub.threat.example.test"}
        assert client.get(alerts, params=params).json()["total"] == 0
        assert client.post("/libraries/hostlists/update", params={"session_id": sid}).status_code == 202
        updated = wait_library(client, 1)
        assert updated["added_alerts"] == 1 and len(updated["sources"]) == 1 and not updated["errors"]
        alarm, = client.get(alerts, params=params).json()["items"]
        assert alarm["rule"] == hostlists.DNS_RULE and alarm["name_en"] == "DNS security list match"
        location = f"{alerts}/{alarm['id']}"
        detail = client.get(location + "/dns-evidence")
        assert detail.status_code == 200, detail.text
        evidence = detail.json()
        assert evidence["packet_id"] == alarm["packet_id"] and evidence["match_count"] == 2
        assert evidence["domain"] == "sub.threat.example.test" and evidence["device"]["src_device_id"] is not None
        assert evidence["sources"] == [{"name": source["name"], "version": "1", "url": source["downloadUrl"],
                                        "matched_domain": "threat.example.test"}]
        assert client.get(f'{route}/packets/{evidence["packet_id"]}').status_code == 200
        assert client.patch(location, json={"action": "review"}).json()["status"] == "in_review"

        source["version"] = "2"
        client.post("/libraries/hostlists/update")
        result = wait_library(client, 2)
        assert result["added_alerts"] == 0 and result["sources"][0]["version"] == "2"
        same, = client.get(alerts, params=params).json()["items"]
        assert same["id"] == alarm["id"] and same["status"] == "in_review"
        assert client.get(location + "/dns-evidence").json() == evidence
        assert client.get(route + "/summary").json()["total_packets"] == 4

        fail_download = True
        client.post("/libraries/hostlists/update")
        result = wait_library(client, 3)
        assert result["library_updates"]["dns"]["state"] == "error"
        assert result["errors"] and result["sources"][0]["version"] == "2"
        assert hostlists.read_cache(tmp_path).feeds[0].version == "2"


def test_automatic_check_rescans_new_captures_with_cached_lists(monkeypatch, tmp_path, local_domain_categories):
    from wirequarry import hostlist_service

    calls = []

    def download(url, limit):
        calls.append(url)
        if url in WEB_URLS:
            return WEB_TEXT
        return json.dumps({"filters": [FEED]}) if url == hostlists.CATALOG_URL else "||threat.example.test^"

    monkeypatch.setattr(hostlists, "download", download)
    monkeypatch.setattr(hostlist_service, "POLL_SECONDS", .1)
    with TestClient(create_app(tmp_path, hostlist_auto=True)) as client:
        assert not wait_library(client, 1)["errors"]
        sid = upload(client, dns_capture())
        assert wait(client, sid)["status"] == "ready"
        assert wait_library(client, 2)["added_alerts"] == 2
        assert calls == [hostlists.CATALOG_URL, FEED["downloadUrl"], *WEB_URLS]
    with TestClient(create_app(tmp_path, hostlist_auto=True)) as client:
        assert client.get(f"/sessions/{sid}/alerts", params={"filter": "sub.threat.example.test"}).json()["total"] == 1
        assert calls == [hostlists.CATALOG_URL, FEED["downloadUrl"], *WEB_URLS]


def test_category_cache_migration_and_offline_v2fly(tmp_path):
    import hashlib
    import pytest
    from wirequarry import domain_categories as dc, ut1, v2fly
    rows = [["shop.test",True,"shopping","UT1",dc.UT1+"shopping.tar.gz"],
            ["other.test",True,"news","AdGuard",dc.ADGUARD]]
    dc.save(tmp_path,dc.LEGACY_NAME,rows)
    assert dc.read_cache(tmp_path).entries==rows[1:]
    assert ut1.read_cache(tmp_path).entries==rows[:1]
    release=b'''lists:
  - name: "category-dev"
    length: 3
    rules:
      - "domain:shop.test"
      - "full:only.test:@telemetry"
      - "regexp:.*"
'''
    checksum=hashlib.sha256(release).hexdigest().encode()+b"  dlc.dat_plain.yml"
    verified=v2fly.parse(release,checksum)
    dc.save(tmp_path,v2fly.CACHE_NAME,verified)
    with pytest.raises(ValueError,match="checksum"):
        v2fly.parse(release+b"!",checksum)
    sources=dc.Combined(dc.read_cache(tmp_path),ut1.read_cache(tmp_path),v2fly.read_cache(tmp_path))
    assert {x["category"] for x in sources.match("www.shop.test")}=={"software","shopping"}
    assert {x["category"] for x in sources.match("only.test")}=={"tracking","software"}
    assert not sources.match("cdn.only.test")
    assert not sources.match("notshop.test")
    assert len(dc.UT1_GROUPS)==10


def test_new_libraries_are_independent_and_opt_in(tmp_path):
    path="/libraries/hostlists"
    with TestClient(create_app(tmp_path)) as client:
        before=client.get(path).json()["downloads_enabled"]
        assert not before["ut1"] and not before["v2fly"] and not before["curlie"]
        response=client.put(path+"/settings",json={"library":"v2fly","network_enabled":True})
        assert response.json()["downloads_enabled"]==dict(before,v2fly=True)
        assert client.post(path+"/update",params={"library":"ut1"}).status_code==409
    with TestClient(create_app(tmp_path)) as client:
        assert client.get(path).json()["downloads_enabled"]==dict(before,v2fly=True)


def test_local_government_and_reviewed_hosts(tmp_path):
    from wirequarry import domain_categories as dc
    assert dc.TRABIS.match("www.example.gov.tr")[0]["category"] == "government"
    for host in ("gov.tr", "notgov.tr", "example.gov.tr.test", "bad..gov.tr"):
        assert not dc.TRABIS.match(host)
    file = tmp_path / "reviewed-domains.json"
    file.write_text(json.dumps([["example.test", "news", "Directory", "https://example.test/"]]))
    assert dc.reviewed(tmp_path).match("example.test")
    assert not dc.reviewed(tmp_path).match("cdn.example.test")
    file.write_text(json.dumps([["example.test", "news", "Directory", "javascript:void(0)"]]))
    assert dc.reviewed(tmp_path) is None


def test_curlie_homepages_conflicts_and_order():
    import tarfile
    from wirequarry import curlie
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, content in [
            ("rdf-demo-c.tsv", "https://www.example.test/\t1\nhttps://x.test/news\t1\n"
             "https://y.test/\t1\nhttps://y.test/\t2\nhttps://test@z.test/\t2\n"),
            ("rdf-demo-s.tsv", "1\tWorld/Türkçe/Basın_ve_Yayın/Gazeteler\n2\tShopping/Local\n"),
        ]:
            member = tarfile.TarInfo(name)
            data = content.encode()
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    assert curlie.parse(archive) == [("example.test", False, "news", "Curlie", curlie.SOURCE)]
