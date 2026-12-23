from __future__ import annotations

import asyncio
import socket
from typing import Any

import pytest
from browser import policy as browser_policy
from browser import server as browser_server
from fastapi.testclient import TestClient

client = TestClient(browser_server.app)


def _fake_addrinfo(addresses: list[str]) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses]


def test_browser_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "browser"}


def test_render_endpoint_returns_final_url_html_and_screenshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    async def fake_render(url: str, *, timeout_ms: int = 8000, screenshot: bool = True):
        seen.update(url=url, timeout_ms=timeout_ms, screenshot=screenshot)
        return browser_server.RenderResponse(
            final_url="https://example.org/final",
            status_code=200,
            title="Example",
            html="<html><body>ok</body></html>",
            screenshot_base64="iVBORw0KGgo=",
        )

    monkeypatch.setattr(browser_server, "_render_page", fake_render)
    response = client.post(
        "/render",
        json={"url": "https://example.org/start", "timeout_ms": 3000, "screenshot": True},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["final_url"] == "https://example.org/final"
    assert body["status_code"] == 200
    assert body["title"] == "Example"
    assert body["screenshot_base64"] == "iVBORw0KGgo="
    assert seen == {"url": "https://example.org/start", "timeout_ms": 3000, "screenshot": True}


def test_render_endpoint_maps_policy_timeout_and_failure_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def blocked(url: str, **kwargs: Any):
        raise browser_policy.BlockedURL("blocked_ip")

    monkeypatch.setattr(browser_server, "_render_page", blocked)
    response = client.post("/render", json={"url": "http://127.0.0.1/"})
    assert response.status_code == 400
    assert response.json()["detail"] == {"error": "blocked_url", "reason": "blocked_ip"}

    async def timed_out(url: str, **kwargs: Any):
        raise browser_server.RenderTimeout("slow")

    monkeypatch.setattr(browser_server, "_render_page", timed_out)
    response = client.post("/render", json={"url": "https://example.org/"})
    assert response.status_code == 504
    assert response.json()["detail"] == {"error": "timeout"}

    async def failed(url: str, **kwargs: Any):
        raise browser_server.RenderFailed("boom")

    monkeypatch.setattr(browser_server, "_render_page", failed)
    response = client.post("/render", json={"url": "https://example.org/"})
    assert response.status_code == 502
    assert response.json()["detail"] == {"error": "render_failed"}


@pytest.mark.parametrize(
    "payload",
    [
        {"url": ""},
        {"url": "https://example.org/", "timeout_ms": 10},
        {"url": "https://example.org/", "timeout_ms": 999999},
        {"url": "https://" + "a" * 5000 + ".org/"},
    ],
)
def test_render_request_validation(payload: dict[str, Any]) -> None:
    response = client.post("/render", json=payload)
    assert response.status_code == 422


def test_browser_policy_blocks_private_metadata_and_legacy_forms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for url in (
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "file:///etc/passwd",
        "data:text/html,hi",
        "gopher://example.org/",
        "http://user:pass@example.org/",
    ):
        with pytest.raises(browser_policy.BlockedURL):
            browser_policy.validate_public_url(url)
        assert browser_policy.is_allowed_request_url(url) is False

    monkeypatch.setattr(
        browser_policy.socket,
        "getaddrinfo",
        lambda host, port, type=0: _fake_addrinfo(["93.184.216.34"]),
    )
    scheme, host, port, ip = browser_policy.validate_public_url("https://example.org/path")
    assert (scheme, host, port, ip) == ("https", "example.org", 443, "93.184.216.34")
    assert browser_policy.is_allowed_request_url("https://example.org/path") is True

    monkeypatch.setattr(
        browser_policy.socket,
        "getaddrinfo",
        lambda host, port, type=0: _fake_addrinfo(["93.184.216.34", "10.0.0.5"]),
    )
    with pytest.raises(browser_policy.BlockedURL) as excinfo:
        browser_policy.validate_public_url("https://mixed.example/")
    assert excinfo.value.reason == "blocked_ip"


def test_browser_policy_test_mode_allowlist_requires_explicit_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        browser_policy.socket,
        "getaddrinfo",
        lambda host, port, type=0: _fake_addrinfo(["127.0.0.1"]),
    )
    with pytest.raises(browser_policy.BlockedURL):
        browser_policy.validate_public_url("http://localhost:8123/page")

    monkeypatch.setenv("BROWSER_TEST_MODE", "1")
    monkeypatch.setenv("BROWSER_TEST_ALLOWED_HOSTS", "localhost:8123")
    scheme, host, port, ip = browser_policy.validate_public_url("http://localhost:8123/page")
    assert (scheme, host, port, ip) == ("http", "localhost", 8123, "127.0.0.1")


def test_browser_policy_dns_and_scheme_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any):
        raise socket.gaierror("nxdomain")

    monkeypatch.setattr(browser_policy.socket, "getaddrinfo", fail)
    with pytest.raises(browser_policy.BlockedURL) as excinfo:
        browser_policy.validate_public_url("https://missing.example/")
    assert excinfo.value.reason == "dns_failed"


def test_render_page_blocks_initial_private_url_without_playwright() -> None:
    with pytest.raises(browser_policy.BlockedURL) as excinfo:
        asyncio.run(browser_server._render_page("http://127.0.0.1/"))
    assert excinfo.value.reason == "blocked_ip"
