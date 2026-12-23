from __future__ import annotations

import io
import uuid
from pathlib import Path
from typing import Any

import pytest
from app.analyzers.browser_client import BrowserRenderError, RenderedPage
from app.api.reference_pages import get_browser_renderer
from app.core.security import create_access_token
from app.db.models import Analyst, ReferencePage
from app.main import app
from app.reference.store import (
    ReferenceImageStore,
    ReferenceStoreError,
    get_reference_store,
)
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select
from sqlalchemy.orm import Session


def _png_bytes() -> bytes:
    image = Image.new("RGB", (40, 30), "white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


PNG_BYTES = _png_bytes()


class FakeRenderer:
    def __init__(
        self,
        *,
        screenshot: bytes | None = PNG_BYTES,
        error: BrowserRenderError | None = None,
    ) -> None:
        self.screenshot = screenshot
        self.error = error
        self.urls: list[str] = []

    def render(self, url: str) -> RenderedPage:
        self.urls.append(url)
        if self.error is not None:
            raise self.error
        return RenderedPage(
            final_url=url,
            status_code=200,
            title="Reference",
            html="<html></html>",
            screenshot=self.screenshot,
        )


def _make_user(session: Session, email: str, role: str) -> Analyst:
    user = Analyst(name=role.title(), email=email, role=role, password_hash="not-used-in-api-tests")
    session.add(user)
    session.flush()
    return user


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _override_renderer_and_store(renderer: FakeRenderer, tmp_path: Path) -> ReferenceImageStore:
    store = ReferenceImageStore(tmp_path / "references")
    app.dependency_overrides[get_browser_renderer] = lambda: renderer
    app.dependency_overrides[get_reference_store] = lambda: store
    return store


def test_admin_can_create_and_list_reference_pages_with_screenshot(
    api_client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    admin = _make_user(db_session, "admin-ref@example.com", "admin")
    renderer = FakeRenderer()
    store = _override_renderer_and_store(renderer, tmp_path)
    headers = _headers(admin)

    created = api_client.post(
        "/api/v1/reference-pages",
        headers=headers,
        json={
            "brand": "  PayPal  ",
            "login_url": "https://www.paypal.com/signin",
            "allowed_domains": ["PayPal.com", " www.paypal.com ", "paypal.com"],
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert body == {
        "page_id": body["page_id"],
        "brand": "PayPal",
        "login_url": "https://www.paypal.com/signin",
        "allowed_domains": ["paypal.com", "www.paypal.com"],
        "has_screenshot": True,
    }
    assert renderer.urls == ["https://www.paypal.com/signin"]

    row = db_session.get(ReferencePage, body["page_id"])
    assert row is not None
    assert row.brand == "PayPal"
    assert row.allowed_domains == ["paypal.com", "www.paypal.com"]
    assert row.screenshot_path is not None
    stored_path = Path(row.screenshot_path)
    assert stored_path.is_file()
    assert stored_path.read_bytes() == PNG_BYTES
    assert stored_path.parent == (tmp_path / "references").resolve()
    # Response never leaks the internal filesystem path.
    assert str(stored_path) not in created.text

    listed = api_client.get("/api/v1/reference-pages", headers=headers)
    assert listed.status_code == 200
    assert listed.json() == [body]
    assert store.read(row.screenshot_path) == PNG_BYTES


def test_reference_pages_endpoints_are_admin_only(
    api_client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    analyst = _make_user(db_session, "analyst-ref@example.com", "analyst")
    admin = _make_user(db_session, "admin-ref2@example.com", "admin")
    renderer = FakeRenderer()
    _override_renderer_and_store(renderer, tmp_path)
    payload = {
        "brand": "PayPal",
        "login_url": "https://www.paypal.com/signin",
        "allowed_domains": ["paypal.com"],
    }
    assert api_client.get("/api/v1/reference-pages").status_code == 401
    assert api_client.post("/api/v1/reference-pages", json=payload).status_code == 401
    assert api_client.get("/api/v1/reference-pages", headers=_headers(analyst)).status_code == 403
    assert (
        api_client.post(
            "/api/v1/reference-pages", json=payload, headers=_headers(analyst)
        ).status_code
        == 403
    )
    assert renderer.urls == []
    assert db_session.scalar(select(ReferencePage)) is None
    created = api_client.post("/api/v1/reference-pages", json=payload, headers=_headers(admin))
    assert created.status_code == 201


@pytest.mark.parametrize(
    "payload",
    [
        {"brand": " ", "login_url": "https://www.paypal.com/", "allowed_domains": ["paypal.com"]},
        {"brand": "PayPal", "login_url": "ftp://paypal.com/", "allowed_domains": ["paypal.com"]},
        {
            "brand": "PayPal",
            "login_url": "https://user:pass@paypal.com/",
            "allowed_domains": ["paypal.com"],
        },
        {"brand": "PayPal", "login_url": "https://www.paypal.com/", "allowed_domains": []},
        {
            "brand": "PayPal",
            "login_url": "https://www.paypal.com/",
            "allowed_domains": ["https://paypal.com/path"],
        },
        {
            "brand": "PayPal",
            "login_url": "https://www.paypal.com/",
            "allowed_domains": ["*.paypal.com"],
        },
    ],
)
def test_reference_page_payload_validation(
    api_client: TestClient,
    db_session: Session,
    tmp_path: Path,
    payload: dict[str, Any],
) -> None:
    admin = _make_user(db_session, f"admin-val-{uuid.uuid4().hex}@example.com", "admin")
    _override_renderer_and_store(FakeRenderer(), tmp_path)
    response = api_client.post("/api/v1/reference-pages", json=payload, headers=_headers(admin))
    assert response.status_code == 422


def test_reference_page_render_or_store_failure_returns_502_without_row(
    api_client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    admin = _make_user(db_session, "admin-fail@example.com", "admin")
    headers = _headers(admin)
    payload = {
        "brand": "PayPal",
        "login_url": "https://www.paypal.com/signin",
        "allowed_domains": ["paypal.com"],
    }

    _override_renderer_and_store(FakeRenderer(error=BrowserRenderError("blocked_ip")), tmp_path)
    failed = api_client.post("/api/v1/reference-pages", json=payload, headers=headers)
    assert failed.status_code == 502
    assert failed.json()["detail"] == "Reference screenshot capture failed"

    _override_renderer_and_store(FakeRenderer(screenshot=None), tmp_path)
    missing = api_client.post("/api/v1/reference-pages", json=payload, headers=headers)
    assert missing.status_code == 502
    assert "did not return a screenshot" in missing.json()["detail"]

    _override_renderer_and_store(FakeRenderer(screenshot=b"not-png"), tmp_path)
    rejected = api_client.post("/api/v1/reference-pages", json=payload, headers=headers)
    assert rejected.status_code == 502
    assert rejected.json()["detail"] == "Reference screenshot could not be stored"

    assert db_session.scalar(select(ReferencePage)) is None
    assert not (tmp_path / "references" / "missing.png").exists()


def test_reference_image_store_is_content_addressed_and_safe(tmp_path: Path) -> None:
    store = ReferenceImageStore(tmp_path / "refs")
    first = store.save(PNG_BYTES)
    second = store.save(PNG_BYTES)
    assert first == second
    assert Path(first).name == f"{__import__('hashlib').sha256(PNG_BYTES).hexdigest()}.png"
    assert store.read(first) == PNG_BYTES
    assert store.read(None) is None
    assert store.read(str(tmp_path / "outside.png")) is None
    with pytest.raises(ReferenceStoreError):
        store.save(b"")
    with pytest.raises(ReferenceStoreError):
        store.save(b"not a png")
    with pytest.raises(ReferenceStoreError):
        store.save(b"\x89PNG\r\n\x1a\n" + b"x" * 5_000_001)


def test_reference_store_dependency_uses_setting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from app.core.config import get_settings

    monkeypatch.setenv("REFERENCE_STORE_DIR", str(tmp_path / "from-env"))
    get_settings.cache_clear()
    try:
        store = get_reference_store()
        assert store.root == tmp_path / "from-env"
    finally:
        get_settings.cache_clear()
