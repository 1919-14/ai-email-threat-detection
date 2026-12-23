from __future__ import annotations

import logging
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.core.security import create_access_token
from app.db.models import Analyst, Email
from app.extraction.attachments import AttachmentStore
from app.ingest.storage import RawMailStore
from app.main import SECURITY_HEADERS, create_app
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parents[2]
XSS_SAMPLE = REPO_ROOT / "samples" / "xss.eml"


def _make_user(session: Session, email: str, role: str) -> Analyst:
    user = Analyst(name=role.title(), email=email, role=role, password_hash="not-used")
    session.add(user)
    session.flush()
    return user


def _headers_for(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def test_api_security_headers_present_on_success_and_error(client: TestClient) -> None:
    for path in ("/", "/health", "/api/v1/health"):
        response = client.get(path)
        assert response.status_code == 200, path
        for name, expected in SECURITY_HEADERS.items():
            assert response.headers.get(name) == expected, (path, name)
        assert response.headers.get("cache-control") == "no-store", path

    unauthorized = client.get("/api/v1/reports")
    assert unauthorized.status_code == 401
    for name, expected in SECURITY_HEADERS.items():
        assert unauthorized.headers.get(name) == expected, name
    assert unauthorized.headers.get("cache-control") == "no-store"


def test_frontend_nginx_sets_security_headers_for_app_and_assets() -> None:
    text = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    for header in (
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
    ):
        assert header in text
    assert "tile.openstreetmap.org" in text
    # /assets/ has its own add_header directive, so it must repeat the security headers.
    assets_block = text.split("location /assets/", 1)[1].split("}", 1)[0]
    for header in (
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
    ):
        assert header in assets_block, header


def test_unhandled_exception_returns_generic_500_without_leaking_details() -> None:
    root = logging.getLogger()
    previous_handlers = root.handlers[:]
    previous_level = root.level
    application = create_app()

    @application.get("/_boom-test")
    def _boom() -> None:
        raise RuntimeError("SECRET internal path /data/mail and gsk_supersecret123456")

    records: list[logging.LogRecord] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    capture = Capture()
    logging.getLogger("app.main").addHandler(capture)
    try:
        with TestClient(application, raise_server_exceptions=False) as test_client:
            response = test_client.get("/_boom-test")
    finally:
        logging.getLogger("app.main").removeHandler(capture)
        root.handlers = previous_handlers
        root.setLevel(previous_level)

    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "SECRET" not in response.text
    assert "gsk_supersecret" not in response.text
    assert any(record.getMessage() == "unhandled_exception" for record in records)
    for record in records:
        assert "SECRET" not in record.getMessage()
        assert "gsk_supersecret" not in str(record.__dict__)


def test_configured_secret_values_never_appear_in_responses(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    sentinel = "gsk_sentinelSupersecretValue1234567890"
    vt_sentinel = "vt-sentinel-secret-value-123456"
    imap_sentinel = "imap-sentinel-password-123456"
    monkeypatch.setenv("GROQ_API_KEY", sentinel)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", vt_sentinel)
    monkeypatch.setenv("IMAP_PASSWORD", imap_sentinel)
    get_settings.cache_clear()
    try:
        for path in ("/", "/health", "/api/v1/health", "/api/openapi.json"):
            response = client.get(path)
            assert sentinel not in response.text, path
            assert vt_sentinel not in response.text, path
            assert imap_sentinel not in response.text, path
    finally:
        monkeypatch.delenv("GROQ_API_KEY", raising=False)
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        monkeypatch.delenv("IMAP_PASSWORD", raising=False)
        get_settings.cache_clear()


def test_storage_rejects_path_traversal_inputs(tmp_path: Path) -> None:
    raw_store = RawMailStore(tmp_path / "mail")
    with pytest.raises(ValueError):
        raw_store.path_for(-1, "a" * 64)
    with pytest.raises(ValueError):
        raw_store.path_for(1, "../../etc/passwd")
    with pytest.raises(ValueError):
        raw_store.path_for(1, "A" * 64)
    good_raw = raw_store.path_for(2, "b" * 64)
    assert good_raw.is_relative_to(tmp_path / "mail")

    attachments = AttachmentStore(tmp_path / "mail")
    with pytest.raises(ValueError):
        attachments.path_for("../../escape", ".png")
    with pytest.raises(ValueError):
        attachments.path_for("c" * 64, "../.png")
    with pytest.raises(ValueError):
        attachments.path_for("c" * 64, ".exe/../../bad")
    good_attachment = attachments.path_for("c" * 64, ".pdf")
    assert good_attachment.is_relative_to(tmp_path / "mail")


def test_upload_traversal_filename_and_xss_sample_stay_sanitised(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(store))
    get_settings.cache_clear()
    from app.api import emails as emails_api

    queued: list[int] = []
    monkeypatch.setattr(emails_api, "enqueue_email_analysis", queued.append)
    analyst = _make_user(db_session, "sec-analyst@example.com", "analyst")
    headers = _headers_for(analyst)
    try:
        uploaded = api_client.post(
            "/api/v1/emails/upload",
            headers=headers,
            files={"file": ("../../escape/xss.eml", XSS_SAMPLE.read_bytes(), "message/rfc822")},
        )
        assert uploaded.status_code == 201, uploaded.text
        email_id = uploaded.json()["email_id"]
        assert queued == [email_id]
        row = db_session.get(Email, email_id)
        assert row is not None and row.raw_path is not None
        raw_file = Path(row.raw_path)
        assert raw_file.is_relative_to(store.resolve())
        assert not (tmp_path / "escape").exists()
        assert not (tmp_path / "xss.eml").exists()

        detail = api_client.get(f"/api/v1/emails/{email_id}", headers=headers)
        assert detail.status_code == 200
        assert detail.headers["content-type"].startswith("application/json")
        payload = detail.json()
        body = payload.get("body") or ""
        assert "Hello analyst" in body
        assert "<script" not in body.lower()
        assert "<iframe" not in body.lower()
        assert "onerror" not in body.lower()
        assert "raw_path" not in payload
        # Link extraction only keeps http(s) targets; javascript: links are dropped.
        assert all(
            link["url"].lower().startswith(("http://", "https://"))
            for link in payload.get("links", [])
        )
        assert not any("javascript:" in link["url"].lower() for link in payload.get("links", []))
    finally:
        get_settings.cache_clear()
