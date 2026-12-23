"""Narrow HTTP client between the worker and the isolated browser service."""

from __future__ import annotations

import base64
import binascii
import logging
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class BrowserRenderError(RuntimeError):
    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


@dataclass(frozen=True)
class RenderedPage:
    final_url: str
    status_code: int
    title: str = ""
    html: str = ""
    screenshot: bytes | None = None
    truncated: bool = False


class BrowserRenderer(Protocol):
    def render(self, url: str) -> RenderedPage: ...


class HttpBrowserRenderClient:
    """Call ``POST /render`` on the browser service; never log page content."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout: float | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        settings = get_settings()
        self._base_url = (base_url or settings.browser_service_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.browser_render_timeout_seconds
        self._transport = transport

    def render(self, url: str) -> RenderedPage:
        payload: dict[str, Any] = {"url": url}
        try:
            with httpx.Client(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = client.post(f"{self._base_url}/render", json=payload)
        except httpx.TimeoutException as exc:
            raise BrowserRenderError("timeout") from exc
        except httpx.HTTPError as exc:
            logger.info("browser_client_error", extra={"error_type": type(exc).__name__})
            raise BrowserRenderError("connection_failed") from exc

        if response.status_code != 200:
            reason = _error_reason(response)
            raise BrowserRenderError(
                reason, f"browser service returned HTTP {response.status_code}"
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise BrowserRenderError("invalid_response") from exc
        if not isinstance(data, dict):
            raise BrowserRenderError("invalid_response")
        final_url = data.get("final_url")
        status_code = data.get("status_code")
        if not isinstance(final_url, str) or not isinstance(status_code, int):
            raise BrowserRenderError("invalid_response")
        screenshot: bytes | None = None
        encoded = data.get("screenshot_base64")
        if encoded is not None:
            if not isinstance(encoded, str):
                raise BrowserRenderError("invalid_response")
            try:
                screenshot = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise BrowserRenderError("invalid_response") from exc
        title = data.get("title")
        html = data.get("html")
        return RenderedPage(
            final_url=final_url,
            status_code=status_code,
            title=title if isinstance(title, str) else "",
            html=html if isinstance(html, str) else "",
            screenshot=screenshot,
            truncated=bool(data.get("truncated", False)),
        )


def _error_reason(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, dict):
            reason = detail.get("reason") or detail.get("error")
            if isinstance(reason, str) and reason:
                return reason
        if isinstance(detail, str) and detail:
            return detail
    if response.status_code == 504:
        return "timeout"
    return f"http_{response.status_code}"


def get_browser_renderer() -> BrowserRenderer:
    """FastAPI dependency; tests override this with a fake renderer."""
    return HttpBrowserRenderClient()


class LinkRenderService:
    """Gate live rendering behind ``LIVE_LINK_RENDERING`` (default false)."""

    def __init__(
        self,
        renderer: BrowserRenderer | None = None,
        *,
        enabled: bool | None = None,
    ) -> None:
        settings = get_settings()
        self._renderer: BrowserRenderer = renderer or HttpBrowserRenderClient()
        self._enabled = bool(settings.live_link_rendering) if enabled is None else bool(enabled)

    @property
    def enabled(self) -> bool:
        return self._enabled

    def render(self, url: str) -> RenderedPage:
        if not self._enabled:
            raise BrowserRenderError("live_rendering_disabled")
        return self._renderer.render(url)
