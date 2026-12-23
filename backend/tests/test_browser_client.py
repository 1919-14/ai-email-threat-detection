from __future__ import annotations

import base64
import json

import httpx
import pytest
from app.analyzers.browser_client import (
    BrowserRenderError,
    HttpBrowserRenderClient,
    LinkRenderService,
    RenderedPage,
    get_browser_renderer,
)


def _transport(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def test_browser_client_posts_to_render_and_decodes_response() -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "final_url": "https://example.org/final",
                "status_code": 200,
                "title": "Example",
                "html": "<html>ok</html>",
                "truncated": True,
                "screenshot_base64": base64.b64encode(b"\x89PNG\r\n\x1a\nbody").decode("ascii"),
            },
        )

    client = HttpBrowserRenderClient(
        "http://browser:8100/", timeout=3.0, transport=_transport(handler)
    )
    page = client.render("https://example.org/")
    assert isinstance(page, RenderedPage)
    assert page.final_url == "https://example.org/final"
    assert page.status_code == 200
    assert page.title == "Example"
    assert page.html == "<html>ok</html>"
    assert page.truncated is True
    assert page.screenshot == b"\x89PNG\r\n\x1a\nbody"
    assert seen == {
        "method": "POST",
        "url": "http://browser:8100/render",
        "body": {"url": "https://example.org/"},
    }


def test_browser_client_handles_errors() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(BrowserRenderError) as excinfo:
        HttpBrowserRenderClient("http://browser:8100", transport=_transport(timeout)).render(
            "https://example.org/"
        )
    assert excinfo.value.reason == "timeout"

    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(BrowserRenderError) as excinfo:
        HttpBrowserRenderClient("http://browser:8100", transport=_transport(refused)).render(
            "https://example.org/"
        )
    assert excinfo.value.reason == "connection_failed"

    cases = [
        (400, {"detail": {"error": "blocked_url", "reason": "blocked_ip"}}, "blocked_ip"),
        (504, {"detail": {"error": "timeout"}}, "timeout"),
        (502, {"detail": {"error": "render_failed"}}, "render_failed"),
        (503, {"detail": "service down"}, "service down"),
        (500, None, "http_500"),
    ]
    for status, payload, expected in cases:

        def handler(request: httpx.Request, status: int = status, payload: object = payload):
            if payload is None:
                return httpx.Response(status, text="not json")
            return httpx.Response(status, json=payload)

        with pytest.raises(BrowserRenderError) as excinfo:
            HttpBrowserRenderClient("http://browser:8100", transport=_transport(handler)).render(
                "https://example.org/"
            )
        assert excinfo.value.reason == expected

    invalid_responses = [
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"final_url": "x"}),
        httpx.Response(
            200,
            json={
                "final_url": "https://example.org/",
                "status_code": 200,
                "screenshot_base64": "!!!not-base64!!!",
            },
        ),
        httpx.Response(
            200,
            json={"final_url": "https://example.org/", "status_code": 200, "screenshot_base64": 5},
        ),
    ]
    for response in invalid_responses:
        with pytest.raises(BrowserRenderError) as excinfo:
            HttpBrowserRenderClient(
                "http://browser:8100",
                transport=_transport(lambda request, response=response: response),
            ).render("https://example.org/")
        assert excinfo.value.reason == "invalid_response"


def test_get_browser_renderer_returns_client() -> None:
    assert isinstance(get_browser_renderer(), HttpBrowserRenderClient)


def test_link_render_service_is_disabled_by_default_and_gated() -> None:
    class FakeRenderer:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def render(self, url: str) -> RenderedPage:
            self.calls.append(url)
            return RenderedPage(final_url=url, status_code=200)

    fake = FakeRenderer()
    disabled = LinkRenderService(fake, enabled=False)
    assert disabled.enabled is False
    with pytest.raises(BrowserRenderError) as excinfo:
        disabled.render("https://example.org/")
    assert excinfo.value.reason == "live_rendering_disabled"
    assert fake.calls == []

    enabled = LinkRenderService(fake, enabled=True)
    page = enabled.render("https://example.org/")
    assert page.final_url == "https://example.org/"
    assert fake.calls == ["https://example.org/"]
