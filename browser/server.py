"""Isolated Playwright renderer service.

Phase 0 only exposes a health endpoint. Rendering (fresh context per URL,
downloads disabled, SSRF-safe request interception, timeouts) is added in
Phase 5. This service is the only one attached to the `external` network and it
cannot reach mysql, redis or api.
"""

from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(title="Email Threat Browser Renderer", docs_url=None, openapi_url=None)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "browser"}
