import io
from types import SimpleNamespace
from urllib.request import HTTPCookieProcessor, ProxyHandler

import pytest
from fastapi.testclient import TestClient

from conftest import LocalTestClient

from wirequarry import investigation_mcp, investigations, main


def test_second_workspace_owner_cannot_run_recovery(tmp_path):
    with TestClient(main.create_app(tmp_path), client=("127.0.0.1", 50000)) as first:
        active_upload = tmp_path / "incoming-active.tmp"
        active_upload.write_bytes(b"fixture")
        with pytest.raises(RuntimeError, match="başka bir WireQuarry süreci"):
            with TestClient(main.create_app(tmp_path), client=("127.0.0.1", 50000)):
                pytest.fail("A second application opened the workspace")
        assert active_upload.read_bytes() == b"fixture"
        assert first.get("/health").status_code == 200
    with TestClient(main.create_app(tmp_path), client=("127.0.0.1", 50000)) as reopened:
        assert reopened.get("/health").status_code == 200
        assert not active_upload.exists()


def test_json_limits_apply_to_chunked_app_and_case_requests(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MAX_JSON_BODY", 128)
    monkeypatch.setattr(investigations, "MAX_JSON_BODY", 128)
    headers = {"Content-Type": "application/json"}
    with LocalTestClient(main.create_app(tmp_path)) as client:
        for endpoint in ("/device-types", "/v1/cases"):
            data = iter((b'{"name":"', b"x" * 128, b'"}'))
            assert client.post(endpoint, content=data, headers=headers).status_code == 413
        assert client.get("/v1/cases").json() == []


def test_mcp_opener_ignores_environment_proxy(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://fixture.invalid:8040")
    monkeypatch.setenv("no_proxy", "fixture.invalid")

    def assert_handlers(proxy, redirect, cookies):
        assert isinstance(proxy, ProxyHandler)
        assert proxy.proxies == {}
        assert isinstance(redirect, investigation_mcp.NoRedirect)
        assert isinstance(cookies, HTTPCookieProcessor)

        def open_loopback(request, timeout):
            assert request.host == "127.0.0.1:8765"
            if request.selector == "/auth/login":
                assert request.get_header("X-wirequarry-request") == "1"
                assert request.get_header("Authorization") is None
                return io.BytesIO(b'{"account":{"id":1,"must_change_password":false}}')
            assert request.get_header("Authorization") == "Bearer test-only"
            return io.BytesIO(b'{"id":1}')

        return SimpleNamespace(open=open_loopback)

    monkeypatch.setattr(investigation_mcp, "build_opener", assert_handlers)
    config = SimpleNamespace(port=8765, token="test-only", username="admin", password="fixture", opener=None)
    assert investigation_mcp.client(config, "/v1/cases/1") == {"id": 1}
