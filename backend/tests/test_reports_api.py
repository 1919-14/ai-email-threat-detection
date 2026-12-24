from __future__ import annotations

import base64
import io
import logging
import zipfile
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest
from app.api import emails as emails_api
from app.core.config import get_settings
from app.core.sanitize import MAX_BODY_CHARS, html_to_plain_text, plain_text_body
from app.core.security import create_access_token
from app.db.models import AnalysisResult, Analyst, Email, MailAccount, ThreatReport
from app.reports.pipeline import run_analysis_pipeline
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
SAMPLE_NAMES = ("clean.eml", "spam.eml", "phishing-text.eml", "forged-headers.eml")


def _make_user(session: Session, email: str, role: str) -> Analyst:
    user = Analyst(name=role.title(), email=email, role=role, password_hash="not-used-in-api-tests")
    session.add(user)
    session.flush()
    return user


def _headers_for(user: Analyst) -> dict[str, str]:
    token = create_access_token(user.analyst_id, user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def mail_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


def _upload(
    client: TestClient,
    headers: dict[str, str],
    raw: bytes,
    name: str = "sample.eml",
):
    return client.post(
        "/api/v1/emails/upload",
        headers=headers,
        files={"file": (name, raw, "message/rfc822")},
    )


def _inline_analysis(monkeypatch: pytest.MonkeyPatch, db_session: Session) -> list[int]:
    """Fake queue that runs the real pipeline in the same test session."""
    queued: list[int] = []

    def _enqueue(email_id: int) -> None:
        queued.append(email_id)
        run_analysis_pipeline(db_session, email_id)
        db_session.flush()

    monkeypatch.setattr(emails_api, "enqueue_email_analysis", _enqueue)
    return queued


def _html_bomb_email() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.txt", b"0" * (5 * 1024 * 1024))
    encoded = base64.encodebytes(buffer.getvalue()).decode("ascii").replace("\n", "\r\n")
    return (
        "From: attacker@example.com\r\n"
        "Subject: Bomb\r\n"
        "Message-ID: <zip-bomb-api@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix-bound"\r\n'
        "\r\n"
        "--mix-bound\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "See attached.\r\n"
        "--mix-bound\r\n"
        'Content-Type: application/zip; name="bomb.zip"\r\n'
        'Content-Disposition: attachment; filename="bomb.zip"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded}\r\n"
        "--mix-bound--\r\n"
    ).encode()


def _xss_html_email() -> bytes:
    return (
        b"From: Mallory <mallory@evil.example>\r\n"
        b"To: analyst@example.org\r\n"
        b"Subject: HTML-only message\r\n"
        b"Message-ID: <xss-html-1@evil.example>\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: text/html; charset="utf-8"\r\n'
        b"\r\n"
        b"<html><head><title>Hidden</title><style>body{color:red}</style>"
        b"<script>alert('xss')</script></head>"
        b"<body><p>Hello <b>analyst</b>,</p>"
        b'<p><img src="x" onerror="alert(1)">Please review '
        b'<a href="https://evil.example/login">the portal</a>.</p>'
        b"<p>Regards &amp; thanks</p></body></html>\r\n"
    )


def test_reports_and_emails_require_authentication(api_client: TestClient) -> None:
    for path in (
        "/api/v1/emails",
        "/api/v1/emails/1",
        "/api/v1/reports",
        "/api/v1/reports/1",
    ):
        response = api_client.get(path)
        assert response.status_code == 401, path
        assert response.headers["www-authenticate"] == "Bearer"


def test_upload_samples_produce_reports_visible_via_api(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queued = _inline_analysis(monkeypatch, db_session)
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)

    email_ids: list[int] = []
    for name in SAMPLE_NAMES:
        raw = (SAMPLES_DIR / name).read_bytes()
        response = _upload(api_client, headers, raw, name=name)
        assert response.status_code == 201, (name, response.text)
        payload = response.json()
        assert payload["status"] == "parsed", name
        assert payload["parse_error"] is None
        email_ids.append(payload["email_id"])
    assert queued == email_ids

    # Inbox list: newest first, each row carries its report summary.
    listing = api_client.get("/api/v1/emails", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 4
    assert body["limit"] == 20 and body["offset"] == 0
    assert [item["email_id"] for item in body["items"]] == list(reversed(email_ids))
    by_email_id = {item["email_id"]: item for item in body["items"]}
    assert all(item["report"] is not None for item in body["items"])
    assert by_email_id[email_ids[0]]["subject"] == "Project sync notes - Friday"
    assert "body" not in by_email_id[email_ids[0]]

    # Reports list shows the same four reports.
    reports_response = api_client.get("/api/v1/reports", headers=headers)
    assert reports_response.status_code == 200
    reports_body = reports_response.json()
    assert reports_body["total"] == 4
    assert len(reports_body["items"]) == 4
    assert {item["email_id"] for item in reports_body["items"]} == set(email_ids)
    report_by_email = {item["email_id"]: item for item in reports_body["items"]}

    # Sample semantics: clean is low and complete; phishing/forged are high or critical.
    clean_report = report_by_email[email_ids[0]]
    assert clean_report["risk_level"] == "low"
    assert clean_report["risk_score"] < 30
    assert clean_report["is_incomplete"] is False
    for idx in (2, 3):
        sample_report = report_by_email[email_ids[idx]]
        assert sample_report["risk_level"] in {"high", "critical"}
        assert sample_report["risk_score"] >= 60
        assert sample_report["is_incomplete"] is False
    assert report_by_email[email_ids[1]]["risk_level"] != "low"

    # Report detail: score, summary, four canonical module results and plain email.
    phishing_report_id = report_by_email[email_ids[2]]["report_id"]
    detail_response = api_client.get(f"/api/v1/reports/{phishing_report_id}", headers=headers)
    assert detail_response.status_code == 200
    detail = detail_response.json()
    assert detail["report_id"] == phishing_report_id
    assert detail["email_id"] == email_ids[2]
    assert detail["subject"] == "URGENT: Your account will be suspended within 24 hours"
    assert detail["summary"] is not None
    assert "INCOMPLETE" not in detail["summary"]
    assert [module["module"] for module in detail["modules"]] == [
        "text",
        "link",
        "image",
        "document",
    ]
    modules = {module["module"]: module for module in detail["modules"]}
    assert modules["text"]["status"] == "ok"
    assert modules["text"]["label"] in {"suspicious", "malicious"}
    assert modules["text"]["model_version"] == "tfidf-logreg-v1"
    assert any(item["code"] == "text_model_score" for item in modules["text"]["evidence"])
    assert any(item["code"] == "text_credential_request" for item in modules["text"]["evidence"])
    link_codes = {item["code"] for item in modules["link"]["evidence"]}
    assert "link_domain_mismatch" in link_codes
    assert "link_brand_lookalike" in link_codes
    assert modules["image"]["status"] == "skipped"
    assert modules["document"]["status"] == "skipped"
    assert detail["email"]["body"].startswith("URGENT:")
    assert "<a href" not in detail["email"]["body"]
    links = detail["email"]["links"]
    assert len(links) >= 1
    assert any(link["is_domain_mismatch"] for link in links)
    assert all("url" in link and "domain" in link for link in links)
    assert detail["email"]["attachments"] == []
    assert detail["email"]["report"]["report_id"] == phishing_report_id

    # Email detail and raw HTML sanitisation for the HTML-only forged sample.
    forged_email_id = email_ids[3]
    email_detail_response = api_client.get(f"/api/v1/emails/{forged_email_id}", headers=headers)
    assert email_detail_response.status_code == 200
    email_detail = email_detail_response.json()
    assert "Your mailbox password expires today." in email_detail["body"]
    assert "<html" not in email_detail["body"]
    assert "<a href" not in email_detail["body"]
    assert "<p>" not in email_detail["body"]
    assert email_detail["report"]["report_id"] == report_by_email[forged_email_id]["report_id"]

    # Admin shares the analyst read access.
    admin = _make_user(db_session, "admin@example.com", "admin")
    admin_headers = _headers_for(admin)
    for path in (
        "/api/v1/emails",
        f"/api/v1/emails/{forged_email_id}",
        "/api/v1/reports",
        f"/api/v1/reports/{phishing_report_id}",
    ):
        assert api_client.get(path, headers=admin_headers).status_code == 200, path


def test_report_list_filters_levels_dates_and_pagination(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _inline_analysis(monkeypatch, db_session)
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)
    email_ids: list[int] = []
    for name in SAMPLE_NAMES:
        response = _upload(api_client, headers, (SAMPLES_DIR / name).read_bytes(), name=name)
        assert response.status_code == 201
        email_ids.append(response.json()["email_id"])

    all_reports = api_client.get("/api/v1/reports", headers=headers).json()
    levels = {item["email_id"]: item["risk_level"] for item in all_reports["items"]}

    for level in ("low", "medium", "high", "critical"):
        filtered = api_client.get(f"/api/v1/reports?level={level}", headers=headers)
        assert filtered.status_code == 200
        payload = filtered.json()
        expected = [item for item in all_reports["items"] if item["risk_level"] == level]
        assert payload["total"] == len(expected)
        assert {item["risk_level"] for item in payload["items"]} <= {level}
        assert {item["email_id"] for item in payload["items"]} == {
            item["email_id"] for item in expected
        }

    low = api_client.get("/api/v1/reports?level=low", headers=headers).json()
    assert [item["email_id"] for item in low["items"]] == [email_ids[0]]
    # Phishing and forged samples trip the brand look-alike override (>= 85 -> critical).
    assert list(levels.values()).count("critical") == 2
    assert [
        item["email_id"]
        for item in api_client.get("/api/v1/reports?level=critical", headers=headers).json()[
            "items"
        ]
    ] == [email_ids[3], email_ids[2]]

    # Date filters use received_at (falling back to report created_at) and are inclusive.
    window = api_client.get(
        "/api/v1/reports?date_from=2026-12-20&date_to=2026-12-21", headers=headers
    )
    assert window.status_code == 200
    assert window.json()["total"] == 2
    assert {item["email_id"] for item in window.json()["items"]} == {
        email_ids[2],
        email_ids[3],
    }
    only_from = api_client.get("/api/v1/reports?date_from=2026-12-21", headers=headers)
    assert only_from.json()["total"] == 1
    assert only_from.json()["items"][0]["email_id"] == email_ids[3]
    only_to = api_client.get("/api/v1/reports?date_to=2026-12-19", headers=headers)
    assert only_to.json()["total"] == 2
    empty = api_client.get("/api/v1/reports?date_from=2026-12-25", headers=headers)
    assert empty.json()["total"] == 0
    assert empty.json()["items"] == []

    combined = api_client.get(
        "/api/v1/reports?level=critical&date_from=2026-12-20&date_to=2026-12-21",
        headers=headers,
    )
    assert combined.status_code == 200
    assert combined.json()["total"] == 2
    narrowed = api_client.get(
        "/api/v1/reports?level=critical&date_from=2026-12-21", headers=headers
    )
    assert narrowed.json()["total"] == 1
    assert narrowed.json()["items"][0]["email_id"] == email_ids[3]
    mismatch = api_client.get("/api/v1/reports?level=low&date_from=2026-12-21", headers=headers)
    assert mismatch.json()["total"] == 0

    # Pagination keeps total while slicing items.
    page1 = api_client.get("/api/v1/reports?limit=2&offset=0", headers=headers).json()
    page2 = api_client.get("/api/v1/reports?limit=2&offset=2", headers=headers).json()
    assert page1["total"] == 4 and page2["total"] == 4
    assert len(page1["items"]) == 2 and len(page2["items"]) == 2
    assert page1["limit"] == 2 and page2["offset"] == 2
    combined_ids = [item["report_id"] for item in page1["items"] + page2["items"]]
    assert combined_ids == [item["report_id"] for item in all_reports["items"]]
    beyond = api_client.get("/api/v1/reports?limit=10&offset=50", headers=headers).json()
    assert beyond["items"] == [] and beyond["total"] == 4

    emails_page = api_client.get("/api/v1/emails?limit=1&offset=1", headers=headers).json()
    assert emails_page["total"] == 4
    assert [item["email_id"] for item in emails_page["items"]] == [email_ids[2]]

    # Validation errors.
    assert api_client.get("/api/v1/reports?level=extreme", headers=headers).status_code == 422
    bad_range = api_client.get(
        "/api/v1/reports?date_from=2026-12-21&date_to=2026-12-20", headers=headers
    )
    assert bad_range.status_code == 422
    assert bad_range.json()["detail"] == "date_to must not be before date_from"
    assert api_client.get("/api/v1/reports?limit=0", headers=headers).status_code == 422
    assert api_client.get("/api/v1/reports?limit=101", headers=headers).status_code == 422
    assert api_client.get("/api/v1/reports?offset=-1", headers=headers).status_code == 422
    assert api_client.get("/api/v1/emails?limit=0", headers=headers).status_code == 422
    assert (
        api_client.get("/api/v1/reports?date_from=not-a-date", headers=headers).status_code == 422
    )


def test_email_list_folder_search_and_snippet_for_consumer_inbox(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _inline_analysis(monkeypatch, db_session)
    analyst = _make_user(db_session, "inbox-search@example.com", "user")
    headers = _headers_for(analyst)
    clean = _upload(api_client, headers, (SAMPLES_DIR / "clean.eml").read_bytes(), name="clean.eml")
    phish = _upload(
        api_client,
        headers,
        (SAMPLES_DIR / "phishing-text.eml").read_bytes(),
        name="phishing.eml",
    )
    assert clean.status_code == 201 and phish.status_code == 201

    by_subject = api_client.get("/api/v1/emails?search=Project%20sync", headers=headers)
    assert by_subject.status_code == 200
    payload = by_subject.json()
    assert payload["total"] == 1
    assert payload["items"][0]["email_id"] == clean.json()["email_id"]
    assert payload["items"][0]["snippet"]
    assert "Here are the notes" in payload["items"][0]["snippet"]

    by_sender = api_client.get("/api/v1/emails?search=paypa1", headers=headers).json()
    assert by_sender["total"] == 1
    assert by_sender["items"][0]["email_id"] == phish.json()["email_id"]

    by_body = api_client.get("/api/v1/emails?search=Friday%27s%20project", headers=headers).json()
    assert by_body["total"] == 1
    assert by_body["items"][0]["email_id"] == clean.json()["email_id"]

    # Special characters in the search box are matched literally, not as SQL wildcards.
    wildcard = api_client.get("/api/v1/emails?search=%25", headers=headers).json()
    assert wildcard["total"] == 0

    # Folder filter is exposed on both emails and reports lists.
    moved = api_client.post(
        f"/api/v1/emails/{phish.json()['email_id']}/quarantine", headers=headers
    )
    assert moved.status_code == 200, moved.text
    quarantined = api_client.get("/api/v1/emails?folder=quarantine", headers=headers).json()
    assert quarantined["total"] == 1
    assert quarantined["items"][0]["email_id"] == phish.json()["email_id"]
    assert quarantined["items"][0]["folder"] == "quarantine"
    assert api_client.get("/api/v1/emails?folder=inbox", headers=headers).json()["total"] == 0
    reports_q = api_client.get("/api/v1/reports?folder=quarantine", headers=headers).json()
    assert reports_q["total"] == 1
    assert reports_q["items"][0]["email_id"] == phish.json()["email_id"]
    searched_reports = api_client.get(
        "/api/v1/reports?search=Project%20sync", headers=headers
    ).json()
    assert searched_reports["total"] == 1
    assert searched_reports["items"][0]["email_id"] == clean.json()["email_id"]


def test_unknown_email_and_report_return_404(api_client: TestClient, db_session: Session) -> None:
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)

    email_response = api_client.get("/api/v1/emails/999999", headers=headers)
    assert email_response.status_code == 404
    assert email_response.json()["detail"] == "Email not found"

    report_response = api_client.get("/api/v1/reports/999999", headers=headers)
    assert report_response.status_code == 404
    assert report_response.json()["detail"] == "Report not found"

    assert api_client.get("/api/v1/reports", headers=headers).json() == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
    }
    assert api_client.get("/api/v1/emails", headers=headers).json() == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
    }


def test_html_email_is_sanitized_to_plain_text_and_strips_active_content(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _inline_analysis(monkeypatch, db_session)
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)

    upload_response = _upload(api_client, headers, _xss_html_email(), name="xss.eml")
    assert upload_response.status_code == 201
    email_id = upload_response.json()["email_id"]

    detail = api_client.get(f"/api/v1/emails/{email_id}", headers=headers)
    assert detail.status_code == 200
    raw_json = detail.text
    body = detail.json()["body"]
    assert "Hello analyst," in body
    assert "Please review the portal." in body
    assert "Regards & thanks" in body
    assert "alert(" not in body
    assert "xss" not in body
    assert "color:red" not in body
    assert "<script" not in raw_json.lower()
    assert "<style" not in raw_json.lower()
    assert "<a href" not in raw_json.lower()
    assert "onerror" not in raw_json.lower()
    # Links are extracted separately as data; clients render them as plain text.
    links = detail.json()["links"]
    assert [link["url"] for link in links] == ["https://evil.example/login"]
    assert links[0]["anchor_text"] == "the portal"
    assert detail.json()["report"] is not None


def test_sanitizer_helpers() -> None:
    html = (
        "<html><head><style>.x{}</style><script>steal()</script></head>"
        "<body><p>Hello&nbsp;<b>there</b></p><p>Line two<br>Line three</p>"
        "<noscript>no js</noscript></body></html>"
    )
    text = html_to_plain_text(html)
    assert "Hello there" in text
    assert "Line two" in text and "Line three" in text
    assert "steal" not in text and "no js" not in text and "<p>" not in text

    assert plain_text_body(None) is None
    assert plain_text_body("a < b and c > d") == "a < b and c > d"
    assert plain_text_body("plain body") == "plain body"

    long_body = "x" * (MAX_BODY_CHARS + 50)
    truncated = plain_text_body(long_body)
    assert truncated is not None
    assert truncated.endswith("\n[truncated]")
    assert len(truncated) == MAX_BODY_CHARS + len("\n[truncated]")


def test_upload_queues_analysis_once_per_email_and_skips_duplicates_after_report(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queued: list[int] = []
    monkeypatch.setattr(emails_api, "enqueue_email_analysis", queued.append)
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)
    raw = (SAMPLES_DIR / "clean.eml").read_bytes()

    first = _upload(api_client, headers, raw, name="clean.eml")
    assert first.status_code == 201
    email_id = first.json()["email_id"]
    assert queued == [email_id]

    # No report yet: a duplicate upload queues analysis again (idempotent pipeline).
    second = _upload(api_client, headers, raw, name="clean.eml")
    assert second.status_code == 200
    assert second.json()["duplicate"] is True
    assert second.json()["email_id"] == email_id
    assert queued == [email_id, email_id]

    # Once a report exists, duplicate uploads neither re-parse nor re-enqueue.
    result = run_analysis_pipeline(db_session, email_id)
    assert result["status"] == "done"
    db_session.flush()
    third = _upload(api_client, headers, raw, name="clean.eml")
    assert third.status_code == 200
    third_body = third.json()
    assert third_body["duplicate"] is True
    assert third_body["status"] == "done"
    assert queued == [email_id, email_id]
    db_session.refresh(db_session.get(Email, email_id))
    assert db_session.get(Email, email_id).status == "done"
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 1
    assert db_session.scalar(select(func.count()).select_from(AnalysisResult)) == 4

    detail = api_client.get(f"/api/v1/emails/{email_id}", headers=headers).json()
    assert detail["status"] == "done"
    assert detail["report"]["is_incomplete"] is False


def test_parse_failed_upload_gets_incomplete_report_with_four_failed_modules(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queued: list[int] = []
    monkeypatch.setattr(emails_api, "enqueue_email_analysis", queued.append)
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)

    response = _upload(api_client, headers, _html_bomb_email(), name="bomb.eml")
    assert response.status_code == 201
    payload = response.json()
    assert payload["status"] == "failed"
    assert payload["parse_error"].startswith("zip_bomb:")
    email_id = payload["email_id"]
    assert queued == [email_id]

    run_analysis_pipeline(db_session, email_id)
    db_session.flush()
    listing = api_client.get("/api/v1/reports", headers=headers).json()
    assert listing["total"] == 1
    report_item = listing["items"][0]
    assert report_item["email_id"] == email_id
    assert report_item["is_incomplete"] is True

    detail = api_client.get(f"/api/v1/reports/{report_item['report_id']}", headers=headers)
    assert detail.status_code == 200
    detail_body = detail.json()
    assert detail_body["is_incomplete"] is True
    assert "INCOMPLETE" in detail_body["summary"]
    assert [module["module"] for module in detail_body["modules"]] == [
        "text",
        "link",
        "image",
        "document",
    ]
    for module in detail_body["modules"]:
        assert module["status"] == "failed"
        assert module["label"] == "incomplete"
        assert module["evidence"][0]["code"] == "email_parse_failed"
    assert detail_body["email"]["status"] == "failed"
    assert detail_body["email"]["parse_error"].startswith("zip_bomb:")
    assert detail_body["email"]["body"] is None


def test_upload_survives_analysis_queue_failure(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def _broken_queue(email_id: int) -> None:
        raise ConnectionError("broker unreachable")

    monkeypatch.setattr(emails_api, "enqueue_email_analysis", _broken_queue)
    analyst = _make_user(db_session, "analyst@example.com", "user")
    headers = _headers_for(analyst)

    with caplog.at_level(logging.ERROR, logger="app.api.emails"):
        response = _upload(
            api_client,
            headers,
            (SAMPLES_DIR / "clean.eml").read_bytes(),
            name="clean.eml",
        )

    assert response.status_code == 201
    assert response.json()["status"] == "parsed"
    assert any(record.getMessage() == "analysis_enqueue_failed" for record in caplog.records)
    assert "Project sync notes" not in caplog.text
    # The email is still stored and visible in the inbox list without a report yet.
    listing = api_client.get("/api/v1/emails", headers=headers).json()
    assert listing["total"] == 1
    assert listing["items"][0]["status"] == "parsed"
    assert listing["items"][0]["report"] is None


def test_email_detail_returns_thread_in_chronological_order(
    api_client: TestClient, db_session: Session
) -> None:
    owner = _make_user(db_session, "thread-owner@example.com", "user")
    account = MailAccount(
        provider="gmail",
        address="thread-owner@example.com",
        auth_type="oauth",
        owner_user_id=owner.analyst_id,
    )
    db_session.add(account)
    db_session.flush()
    sent = Email(
        account_id=account.account_id,
        message_id="<sent-thread@example.test>",
        sender="thread-owner@example.com",
        recipients="friend@example.test",
        subject="testing",
        body="Original sent message.",
        message_hash="1" * 64,
        status="done",
        folder="sent",
        is_read=True,
        gmail_message_id="gm-sent-thread",
        gmail_thread_id="gm-thread-1",
        received_at=datetime(2026, 12, 24, 18, 4, 22),
    )
    reply = Email(
        account_id=account.account_id,
        message_id="<reply-thread@example.test>",
        sender="Friend <friend@example.test>",
        subject="Re: testing",
        body="Reply below the previous mail.",
        message_hash="2" * 64,
        status="done",
        folder="inbox",
        is_read=False,
        gmail_message_id="gm-reply-thread",
        gmail_thread_id="gm-thread-1",
        received_at=datetime(2026, 12, 24, 18, 9, 41),
    )
    db_session.add_all([sent, reply])
    db_session.flush()
    report = ThreatReport(
        email_id=reply.email_id,
        risk_score=12.0,
        risk_level="low",
        is_incomplete=False,
        summary="Low risk.",
    )
    db_session.add(report)
    db_session.flush()

    response = api_client.get(f"/api/v1/emails/{reply.email_id}", headers=_headers_for(owner))
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["email_id"] == reply.email_id
    thread = payload["thread"]
    assert [item["email_id"] for item in thread] == [sent.email_id, reply.email_id]
    assert thread[0]["folder"] == "sent"
    assert "Original sent message." in thread[0]["body"]
    assert thread[1]["report"]["report_id"] == report.report_id
    assert "Reply below the previous mail." in thread[1]["body"]

    # Reply by subject fallback for non-Gmail uploads.
    sent.gmail_thread_id = None
    reply.gmail_thread_id = None
    db_session.flush()
    fallback = api_client.get(f"/api/v1/emails/{reply.email_id}", headers=_headers_for(owner))
    assert fallback.status_code == 200
    assert [item["email_id"] for item in fallback.json()["thread"]] == [
        sent.email_id,
        reply.email_id,
    ]


def _png_bytes() -> bytes:
    return (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR"
        b"\x00\x00\x00\x64\x00\x00\x00\x64"
        b"\x08\x06\x00\x00\x00"
        b"\x00\x00\x00\x00"
        b"IEND\x00\x00\x00\x00"
    )


def _eml_with_attachment(name: str, content_type: str, data: bytes) -> bytes:
    encoded = base64.encodebytes(data).decode("ascii").replace("\n", "\r\n")
    return (
        "From: Sender <sender@example.test>\r\n"
        "To: owner@example.test\r\n"
        "Subject: Image attachment test\r\n"
        "Message-ID: <image-test@example.test>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="img-bound"\r\n'
        "\r\n"
        "--img-bound\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "Please see the attached image.\r\n"
        "--img-bound\r\n"
        f'Content-Type: {content_type}; name="{name}"\r\n'
        f'Content-Disposition: inline; filename="{name}"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded}\r\n"
        "--img-bound--\r\n"
    ).encode()


def test_verified_safe_image_attachment_endpoint(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _inline_analysis(monkeypatch, db_session)
    owner = _make_user(db_session, "image-owner@example.com", "user")
    other = _make_user(db_session, "image-other@example.com", "user")
    headers = _headers_for(owner)

    uploaded = _upload(
        api_client,
        headers,
        _eml_with_attachment("logo.png", "image/png", _png_bytes()),
        name="logo.eml",
    )
    assert uploaded.status_code == 201, uploaded.text
    email_id = uploaded.json()["email_id"]
    detail = api_client.get(f"/api/v1/emails/{email_id}", headers=headers).json()
    assert len(detail["attachments"]) == 1
    attachment = detail["attachments"][0]
    assert attachment["file_type"] == "image/png"
    assert attachment["safe_image"] is True

    content = api_client.get(
        f"/api/v1/attachments/{attachment['attachment_id']}/content", headers=headers
    )
    assert content.status_code == 200
    assert content.headers["content-type"].startswith("image/png")
    assert content.headers["x-content-type-options"] == "nosniff"
    assert content.content.startswith(b"\x89PNG")
    assert content.headers["content-disposition"].startswith("inline;")
    assert (
        api_client.get(f"/api/v1/attachments/{attachment['attachment_id']}/content").status_code
        == 401
    )
    assert (
        api_client.get(
            f"/api/v1/attachments/{attachment['attachment_id']}/content",
            headers=_headers_for(other),
        ).status_code
        == 404
    )

    # Appended hidden archive makes the image suspicious -> metadata only, never rendered.
    bad_png = _png_bytes() + b"PK\x03\x04hidden-zip"
    bad_upload = _upload(
        api_client,
        headers,
        _eml_with_attachment("photo.png", "image/png", bad_png),
        name="bad-image.eml",
    )
    assert bad_upload.status_code == 201, bad_upload.text
    bad_detail = api_client.get(
        f"/api/v1/emails/{bad_upload.json()['email_id']}", headers=headers
    ).json()
    bad_attachment = bad_detail["attachments"][0]
    assert bad_attachment["safe_image"] is False
    blocked = api_client.get(
        f"/api/v1/attachments/{bad_attachment['attachment_id']}/content", headers=headers
    )
    assert blocked.status_code == 403

    # SVG is never a renderable image type even if clean.
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>'
    svg_upload = _upload(
        api_client,
        headers,
        _eml_with_attachment("logo.svg", "image/svg+xml", svg),
        name="logo-svg.eml",
    )
    assert svg_upload.status_code == 201
    svg_detail = api_client.get(
        f"/api/v1/emails/{svg_upload.json()['email_id']}", headers=headers
    ).json()
    svg_attachment = svg_detail["attachments"][0]
    assert svg_attachment["safe_image"] is False
    assert (
        api_client.get(
            f"/api/v1/attachments/{svg_attachment['attachment_id']}/content", headers=headers
        ).status_code
        == 403
    )


def _eml_with_html_image(html: str) -> bytes:
    return (
        "From: Brand <brand@example.test>\r\n"
        "To: owner@example.test\r\n"
        "Subject: Remote image mail\r\n"
        "Message-ID: <remote-image-test@example.test>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/html; charset=\"utf-8\"\r\n"
        "\r\n"
        f"{html}\r\n"
    ).encode()


def test_remote_html_images_are_extracted_analyzed_and_proxied_safely(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.analyzers.ssrf import FetchResult
    from app.api import remote_images as remote_images_api

    _inline_analysis(monkeypatch, db_session)
    owner = _make_user(db_session, "remote-image-owner@example.com", "user")
    other = _make_user(db_session, "remote-image-other@example.com", "user")
    headers = _headers_for(owner)
    html = (
        '<html><body><p>Hello</p>'
        '<img src="https://images.example.test/assets/logo.png" alt="Brand logo" '
        'width="120" height="40">'
        '<img src="https://track.example.test/open.gif" width="1" height="1"></body></html>'
    )
    uploaded = _upload(api_client, headers, _eml_with_html_image(html), name="remote-img.eml")
    assert uploaded.status_code == 201, uploaded.text
    email_id = uploaded.json()["email_id"]
    detail = api_client.get(f"/api/v1/emails/{email_id}", headers=headers)
    assert detail.status_code == 200, detail.text
    payload = detail.json()
    remote = payload["remote_images"]
    assert [item["url"] for item in remote] == [
        "https://images.example.test/assets/logo.png",
        "https://track.example.test/open.gif",
    ]
    assert remote[0]["domain"] == "images.example.test"
    assert remote[0]["alt"] == "Brand logo"
    assert remote[0]["is_tracking"] is False
    assert remote[1]["is_tracking"] is True
    assert payload["images_restricted"] is False

    report_detail = api_client.get(
        f"/api/v1/reports/{payload['report']['report_id']}", headers=headers
    ).json()
    image_module = next(m for m in report_detail["modules"] if m["module"] == "image")
    assert image_module["status"] == "ok"
    assert image_module["label"] == "clean"
    assert "image_remote_reference" in {item["code"] for item in image_module["evidence"]}

    class FakeFetcher:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def fetch(self, url: str) -> FetchResult:
            return FetchResult(
                url=url,
                status_code=200,
                headers={"content-type": "image/png"},
                body=_png_bytes(),
            )

    monkeypatch.setattr(remote_images_api, "SafeFetcher", FakeFetcher)
    proxied = api_client.get(
        f"/api/v1/emails/{email_id}/remote-image",
        params={"src": "https://images.example.test/assets/logo.png"},
        headers=headers,
    )
    assert proxied.status_code == 200, proxied.text
    assert proxied.headers["content-type"].startswith("image/png")
    assert proxied.content.startswith(b"\x89PNG")
    assert proxied.headers["x-content-type-options"] == "nosniff"
    assert (
        api_client.get(
            f"/api/v1/emails/{email_id}/remote-image",
            params={"src": "https://images.example.test/assets/logo.png"},
        ).status_code
        == 401
    )
    assert (
        api_client.get(
            f"/api/v1/emails/{email_id}/remote-image",
            params={"src": "https://images.example.test/assets/logo.png"},
            headers=_headers_for(other),
        ).status_code
        == 404
    )
    assert (
        api_client.get(
            f"/api/v1/emails/{email_id}/remote-image",
            params={"src": "https://evil.example/other.png"},
            headers=headers,
        ).status_code
        == 403
    )

    # Mark the email report malicious/quarantined -> images hidden and proxy blocked.
    report = db_session.scalar(select(ThreatReport).where(ThreatReport.email_id == email_id))
    assert report is not None
    report.risk_level = "critical"
    report.risk_score = 95
    email_row = db_session.scalar(select(Email).where(Email.email_id == email_id))
    assert email_row is not None
    email_row.folder = "quarantine"
    db_session.flush()
    restricted_detail = api_client.get(f"/api/v1/emails/{email_id}", headers=headers).json()
    assert restricted_detail["images_restricted"] is True
    blocked = api_client.get(
        f"/api/v1/emails/{email_id}/remote-image",
        params={"src": "https://images.example.test/assets/logo.png"},
        headers=headers,
    )
    assert blocked.status_code == 403
