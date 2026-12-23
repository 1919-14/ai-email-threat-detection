"""Isolated Playwright renderer service.

POST /render loads one untrusted URL in a fresh Chromium context with downloads
disabled, bounded timeouts and request interception applying the SSRF policy to
every navigation and subrequest. Returns final URL, status, title, bounded HTML
and an optional base64 PNG screenshot. The service is attached only to the
internal ``render`` network and ``external`` egress; it cannot reach mysql,
redis or api directly.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

try:  # running as ``uvicorn server:app`` inside the browser image
    from policy import BlockedURL, validate_public_url
except ImportError:  # tests importing ``browser.server`` as a package
    from browser.policy import BlockedURL, validate_public_url

logger = logging.getLogger(__name__)

MAX_HTML_CHARS = 2_000_000
MAX_SCREENSHOT_BYTES = 5_000_000

app = FastAPI(title="Email Threat Browser Renderer", docs_url=None, openapi_url=None)


class RenderRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    timeout_ms: int = Field(default=8000, ge=1000, le=15000)
    screenshot: bool = True


class RenderResponse(BaseModel):
    final_url: str
    status_code: int
    title: str = ""
    html: str = ""
    truncated: bool = False
    screenshot_base64: str | None = None


class RenderTimeout(RuntimeError):
    pass


class RenderFailed(RuntimeError):
    pass


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "browser"}


async def _render_page(
    url: str,
    *,
    timeout_ms: int = 8000,
    screenshot: bool = True,
) -> RenderResponse:
    """Render one URL with Playwright; isolated here so tests can stub it."""
    await asyncio.to_thread(validate_public_url, url)
    try:
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError
        from playwright.async_api import async_playwright
    except ImportError as exc:  # pragma: no cover - browser image installs Playwright
        raise RenderFailed("playwright unavailable") from exc

    blocked: list[str] = []

    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                ],
            )
            context = None
            try:
                context = await browser.new_context(
                    service_workers="block",
                    accept_downloads=False,
                    ignore_https_errors=True,
                    viewport={"width": 1280, "height": 800},
                    user_agent="AETD-Renderer/1.0",
                )

                async def _intercept(route: Any) -> None:
                    request_url = route.request.url
                    try:
                        await asyncio.to_thread(validate_public_url, request_url)
                    except BlockedURL as exc:
                        blocked.append(f"{exc.reason}:{request_url[:200]}")
                        await route.abort("blockedbyclient")
                        return
                    await route.continue_()

                await context.route("**/*", _intercept)
                page = await context.new_page()
                page.set_default_timeout(timeout_ms)
                page.set_default_navigation_timeout(timeout_ms)
                try:
                    response = await page.goto(
                        url, wait_until="domcontentloaded", timeout=timeout_ms
                    )
                except PlaywrightTimeoutError as exc:
                    raise RenderTimeout("navigation timed out") from exc
                with contextlib.suppress(Exception):
                    await page.wait_for_load_state("networkidle", timeout=min(1500, timeout_ms))
                final_url = page.url
                status_code = int(response.status) if response is not None else 0
                try:
                    title = (await page.title())[:500]
                except Exception:
                    title = ""
                html = await page.content()
                truncated = len(html) > MAX_HTML_CHARS
                if truncated:
                    html = html[:MAX_HTML_CHARS]
                screenshot_bytes: bytes | None = None
                if screenshot:
                    screenshot_bytes = await page.screenshot(
                        type="png", full_page=False, timeout=timeout_ms
                    )
                    if len(screenshot_bytes) > MAX_SCREENSHOT_BYTES:
                        raise RenderFailed("screenshot too large")
                encoded = (
                    base64.b64encode(screenshot_bytes).decode("ascii")
                    if screenshot_bytes is not None
                    else None
                )
                return RenderResponse(
                    final_url=final_url,
                    status_code=status_code,
                    title=title,
                    html=html,
                    truncated=truncated,
                    screenshot_base64=encoded,
                )
            finally:
                if context is not None:
                    await context.close()
                await browser.close()
    except (BlockedURL, RenderTimeout, RenderFailed):
        raise
    except PlaywrightTimeoutError as exc:
        raise RenderTimeout("render timed out") from exc
    except Exception as exc:
        logger.warning(
            "browser_render_failed",
            extra={"error_type": type(exc).__name__, "blocked_requests": len(blocked)},
        )
        raise RenderFailed("render failed") from exc


@app.post("/render", response_model=RenderResponse)
async def render(payload: RenderRequest) -> RenderResponse:
    try:
        return await _render_page(
            payload.url,
            timeout_ms=payload.timeout_ms,
            screenshot=payload.screenshot,
        )
    except BlockedURL as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "blocked_url", "reason": exc.reason},
        ) from exc
    except RenderTimeout as exc:
        raise HTTPException(status_code=504, detail={"error": "timeout"}) from exc
    except RenderFailed as exc:
        logger.info("browser_render_failed_response", extra={"reason": str(exc)})
        raise HTTPException(status_code=502, detail={"error": "render_failed"}) from exc
