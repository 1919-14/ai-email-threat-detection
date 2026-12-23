from __future__ import annotations

from pathlib import Path

import pytest
from app.core.security import create_access_token
from app.db.models import (
    AllowedSender,
    Analyst,
    Email,
    MailAccount,
    MailboxActionAudit,
    ThreatReport,
)
from app.ingest.service import upload_account_address
from app.reports.pipeline import run_analysis_pipeline
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

SAMPLE = (
    b"From: Sender <sender@example.test>\r\n"
    b"To: owner@example.test\r\n"
    b"Subject: Tenant isolation check\r\n"
    b"Message-ID: <tenant-isolation@example.test>\r\n"
    b"\r\n"
    b"Please verify your account password immediately."
)


def _make_user(session: Session, email: str, role: str) -> Analyst:
    user = Analyst(name=role.title(), email=email, role=role, password_hash="not-used")
    session.add(user)
    session.flush()
    return user


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


@pytest.fixture
def mail_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    from app.core.config import get_settings

    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


def test_user_cannot_read_or_act_on_another_users_email_report(
    api_client: TestClient,
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.api import emails as emails_api

    monkeypatch.setattr(emails_api, "enqueue_email_analysis", lambda _id: None)
    owner = _make_user(db_session, "owner-a@example.com", "user")
    stranger = _make_user(db_session, "stranger-b@example.com", "user")
    admin = _make_user(db_session, "soc-admin@example.com", "admin")

    uploaded = api_client.post(
        "/api/v1/emails/upload",
        headers=_headers(owner),
        files={"file": ("owner.eml", SAMPLE, "message/rfc822")},
    )
    assert uploaded.status_code == 201, uploaded.text
    email_id = uploaded.json()["email_id"]
    email_row = db_session.get(Email, email_id)
    assert email_row is not None
    account = db_session.get(MailAccount, email_row.account_id)
    assert account is not None
    assert account.owner_user_id == owner.analyst_id
    assert account.address == upload_account_address(owner.analyst_id)

    run_analysis_pipeline(db_session, email_id)
    report = db_session.scalar(select(ThreatReport).where(ThreatReport.email_id == email_id))
    assert report is not None
    report_id = report.report_id

    # Owner sees own rows.
    owner_emails = api_client.get("/api/v1/emails", headers=_headers(owner))
    assert [item["email_id"] for item in owner_emails.json()["items"]] == [email_id]
    assert api_client.get(f"/api/v1/emails/{email_id}", headers=_headers(owner)).status_code == 200
    assert (
        api_client.get(f"/api/v1/reports/{report_id}", headers=_headers(owner)).status_code == 200
    )
    assert (
        api_client.post(
            f"/api/v1/reports/{report_id}/feedback",
            headers=_headers(owner),
            json={"label": "correct"},
        ).status_code
        == 201
    )

    # Stranger sees nothing and gets 404 on direct ids/actions.
    assert api_client.get("/api/v1/emails", headers=_headers(stranger)).json()["items"] == []
    assert api_client.get("/api/v1/reports", headers=_headers(stranger)).json()["items"] == []
    assert (
        api_client.get(f"/api/v1/emails/{email_id}", headers=_headers(stranger)).status_code == 404
    )
    assert (
        api_client.get(f"/api/v1/reports/{report_id}", headers=_headers(stranger)).status_code
        == 404
    )
    assert (
        api_client.post(
            f"/api/v1/reports/{report_id}/explain", headers=_headers(stranger)
        ).status_code
        == 404
    )
    assert (
        api_client.post(
            f"/api/v1/reports/{report_id}/feedback",
            headers=_headers(stranger),
            json={"label": "false_positive"},
        ).status_code
        == 404
    )
    # Stranger cannot export global feedback either.
    assert api_client.get("/api/v1/feedback/export", headers=_headers(stranger)).status_code == 403

    # Admin/SOC role sees all data for oversight.
    assert api_client.get(f"/api/v1/emails/{email_id}", headers=_headers(admin)).status_code == 200
    assert (
        api_client.get(f"/api/v1/reports/{report_id}", headers=_headers(admin)).status_code == 200
    )
    assert (
        api_client.get("/api/v1/feedback/export?format=json", headers=_headers(admin)).status_code
        == 200
    )


def test_allowlist_unique_per_user_and_audit_cascade(db_session: Session) -> None:
    first = _make_user(db_session, "allow-a@example.com", "user")
    second = _make_user(db_session, "allow-b@example.com", "user")

    db_session.add(
        AllowedSender(user_id=first.analyst_id, kind="domain", value="bank.example", note="trusted")
    )
    db_session.add(
        AllowedSender(user_id=second.analyst_id, kind="domain", value="bank.example", note="other")
    )
    db_session.flush()
    with pytest.raises(IntegrityError), db_session.begin_nested():
        db_session.add(AllowedSender(user_id=first.analyst_id, kind="domain", value="bank.example"))
        db_session.flush()

    account = MailAccount(
        provider="eml",
        address="audit-account@example.test",
        auth_type="none",
        owner_user_id=first.analyst_id,
    )
    db_session.add(account)
    db_session.flush()
    db_session.add(
        MailboxActionAudit(
            user_id=first.analyst_id,
            account_id=account.account_id,
            action="quarantine",
            message_id="gmail-msg-1",
            labels_before=["INBOX"],
            labels_after=["AI-Quarantine"],
            result="ok",
        )
    )
    db_session.flush()
    assert db_session.scalar(select(func.count()).select_from(AllowedSender)) == 2
    assert db_session.scalar(select(func.count()).select_from(MailboxActionAudit)) == 1
