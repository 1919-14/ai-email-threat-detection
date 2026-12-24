from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal

from app.core.crypto import encrypt_secret
from app.core.security import create_access_token
from app.db.models import (
    AllowedSender,
    AnalysisResult,
    Analyst,
    Email,
    MailAccount,
    MailboxActionAudit,
    ThreatReport,
)
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


def _user(session: Session, email: str, role: str = "user") -> Analyst:
    user = Analyst(name="SOC User", email=email, role=role, password_hash="x")
    session.add(user)
    session.flush()
    return user


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _account(
    session: Session,
    user: Analyst,
    *,
    provider: str,
    address: str,
    sync_status: str = "idle",
    last_error: str | None = None,
    watch_expires_at: datetime | None = None,
) -> MailAccount:
    account = MailAccount(
        provider=provider,
        address=address,
        auth_type="oauth" if provider == "gmail" else "none",
        owner_user_id=user.analyst_id,
        gmail_account_id=f"sub-{address}" if provider == "gmail" else None,
        refresh_token_encrypted=encrypt_secret("refresh-SECRET-token")
        if provider == "gmail"
        else None,
        access_token_encrypted=encrypt_secret("access-SECRET-token")
        if provider == "gmail"
        else None,
        granted_scopes="https://www.googleapis.com/auth/gmail.modify"
        if provider == "gmail"
        else None,
        status="active",
        sync_status=sync_status,
        last_error=last_error,
        watch_expires_at=watch_expires_at,
        last_sync=datetime(2026, 12, 20, 9, 0, 0),
    )
    session.add(account)
    session.flush()
    return account


def _email(
    session: Session,
    account: MailAccount,
    *,
    hash_char: str,
    subject: str,
    folder: str,
    status: str = "done",
    received_at: datetime | None = None,
) -> Email:
    row = Email(
        account_id=account.account_id,
        message_id=f"<{hash_char}@soc.test>",
        sender=f"sender-{hash_char}@example.test",
        subject=subject,
        body=f"Body for {subject}",
        message_hash=hash_char * 64,
        status=status,
        folder=folder,
        received_at=received_at or datetime(2026, 12, 20, 10, 0, 0),
    )
    session.add(row)
    session.flush()
    return row


def _report(
    session: Session,
    email_row: Email,
    *,
    score: float,
    level: str,
    incomplete: bool = False,
) -> ThreatReport:
    report = ThreatReport(
        email_id=email_row.email_id,
        risk_score=Decimal(str(score)),
        risk_level=level,
        is_incomplete=incomplete,
        summary=f"Risk {score} ({level}).",
    )
    session.add(report)
    session.flush()
    return report


def _seed(session: Session):
    admin = _user(session, "soc-admin@example.com", "admin")
    first = _user(session, "soc-first@example.com")
    second = _user(session, "soc-second@example.com")
    gmail = _account(
        session,
        first,
        provider="gmail",
        address="soc-first@gmail.example",
        sync_status="error",
        last_error="gmail_error:http_503",
        watch_expires_at=datetime.now(UTC).replace(tzinfo=None) + timedelta(days=2),
    )
    eml = _account(session, second, provider="eml", address="/data/mail/second")

    critical_email = _email(
        session,
        gmail,
        hash_char="a",
        subject="Urgent account suspension",
        folder="quarantine",
        received_at=datetime(2026, 12, 21, 10, 0, 0),
    )
    critical_report = _report(
        session, critical_email, score=91.5, level="critical", incomplete=True
    )
    low_email = _email(
        session,
        eml,
        hash_char="b",
        subject="Project newsletter",
        folder="verified",
        received_at=datetime(2026, 12, 19, 10, 0, 0),
    )
    _report(session, low_email, score=4.0, level="low", incomplete=False)
    high_email = _email(
        session,
        gmail,
        hash_char="c",
        subject="Invoice from lookalike",
        folder="spam",
        status="failed",
        received_at=datetime(2026, 12, 20, 12, 0, 0),
    )
    _report(session, high_email, score=74.0, level="high", incomplete=False)
    pending_email = _email(
        session,
        gmail,
        hash_char="d",
        subject="Pending message",
        folder="inbox",
        status="parsed",
        received_at=datetime(2026, 12, 22, 9, 0, 0),
    )

    session.add(
        AnalysisResult(
            report_id=critical_report.report_id,
            module="link",
            status="failed",
            verdict="error",
            score=None,
            evidence=[],
            model_version="rules-v0",
        )
    )
    session.add(
        AnalysisResult(
            report_id=critical_report.report_id,
            module="text",
            status="ok",
            verdict="malicious",
            score=Decimal("0.9000"),
            evidence=[],
            model_version="rules-v0",
        )
    )
    session.add(AllowedSender(user_id=first.analyst_id, kind="email", value="boss@example.test"))
    session.add(
        AllowedSender(user_id=second.analyst_id, kind="domain", value="bank.example", note="bank")
    )
    session.add(
        MailboxActionAudit(
            user_id=first.analyst_id,
            account_id=gmail.account_id,
            action="quarantine",
            message_id="gm-1",
            labels_before=["INBOX"],
            labels_after=["AI-Quarantine"],
            result="ok",
            detail="changed",
        )
    )
    session.add(
        MailboxActionAudit(
            user_id=second.analyst_id,
            account_id=eml.account_id,
            action="send",
            result="error",
            detail="rate_limited",
        )
    )
    session.flush()
    return {
        "admin": admin,
        "first": first,
        "second": second,
        "gmail": gmail,
        "eml": eml,
        "critical_report": critical_report,
        "critical_email": critical_email,
        "pending_email": pending_email,
    }


def test_soc_endpoints_require_admin_role_and_authentication(
    api_client: TestClient, db_session: Session
) -> None:
    seed = _seed(db_session)
    user_headers = _headers(seed["first"])
    admin_headers = _headers(seed["admin"])
    paths = [
        "/api/v1/soc/overview",
        "/api/v1/soc/threats",
        "/api/v1/soc/allowlist",
        "/api/v1/soc/accounts-health",
        "/api/v1/soc/audit",
    ]
    for path in paths:
        assert api_client.get(path).status_code == 401, path
        forbidden = api_client.get(path, headers=user_headers)
        assert forbidden.status_code == 403, (path, forbidden.text)
        assert api_client.get(path, headers=admin_headers).status_code == 200, path


def test_soc_overview_aggregate_metrics_and_account_health(
    api_client: TestClient, db_session: Session
) -> None:
    seed = _seed(db_session)
    admin_headers = _headers(seed["admin"])

    overview = api_client.get("/api/v1/soc/overview", headers=admin_headers)
    assert overview.status_code == 200, overview.text
    assert overview.json() == {
        "emails_total": 4,
        "emails_processed": 3,
        "reports_total": 3,
        "incomplete_reports": 1,
        "high_critical": 2,
        "inbox": 1,
        "special_queue": 0,
        "verified": 1,
        "quarantined": 1,
        "spam": 1,
        "custom_folders": 0,
        "allowlisted": 2,
        "failed_modules": 1,
        "accounts_total": 2,
        "gmail_connected": 1,
        "sync_errors": 1,
        "watch_active": 1,
        "audit_events": 2,
        "last_sync": "2026-12-20T09:00:00",
    }

    health = api_client.get("/api/v1/soc/accounts-health", headers=admin_headers)
    assert health.status_code == 200, health.text
    accounts = {item["address"]: item for item in health.json()}
    gmail = accounts["soc-first@gmail.example"]
    assert gmail["owner_email"] == "soc-first@example.com"
    assert gmail["sync_status"] == "error"
    assert gmail["last_error"] == "gmail_error:http_503"
    assert gmail["watch_active"] is True
    assert gmail["has_gmail_tokens"] is True
    eml = accounts["/data/mail/second"]
    assert eml["owner_email"] == "soc-second@example.com"
    assert eml["watch_active"] is False
    assert eml["has_gmail_tokens"] is False
    assert "SECRET" not in health.text
    assert "refresh_token_encrypted" not in health.text
    assert "access_token_encrypted" not in health.text


def test_soc_threat_queue_filters_pagination_and_drilldown(
    api_client: TestClient, db_session: Session
) -> None:
    seed = _seed(db_session)
    admin_headers = _headers(seed["admin"])
    user_headers = _headers(seed["first"])

    all_threats = api_client.get("/api/v1/soc/threats", headers=admin_headers)
    assert all_threats.status_code == 200, all_threats.text
    payload = all_threats.json()
    assert payload["total"] == 3
    assert [item["subject"] for item in payload["items"]] == [
        "Invoice from lookalike",
        "Project newsletter",
        "Urgent account suspension",
    ]
    assert payload["items"][2]["owner_email"] == "soc-first@example.com"
    assert payload["items"][2]["is_incomplete"] is True
    assert payload["items"][2]["folder"] == "quarantine"

    by_level = api_client.get("/api/v1/soc/threats?level=critical", headers=admin_headers).json()
    assert by_level["total"] == 1
    assert by_level["items"][0]["risk_level"] == "critical"

    by_incomplete = api_client.get(
        "/api/v1/soc/threats?incomplete=true", headers=admin_headers
    ).json()
    assert by_incomplete["total"] == 1
    assert by_incomplete["items"][0]["email_id"] == seed["critical_email"].email_id
    complete = api_client.get("/api/v1/soc/threats?incomplete=false", headers=admin_headers).json()
    assert complete["total"] == 2

    by_folder = api_client.get(
        "/api/v1/soc/threats?folder=quarantine", headers=admin_headers
    ).json()
    assert by_folder["total"] == 1
    by_label = api_client.get("/api/v1/soc/threats?label=AI-Verified", headers=admin_headers).json()
    assert by_label["total"] == 1
    assert by_label["items"][0]["subject"] == "Project newsletter"
    by_owner = api_client.get(
        "/api/v1/soc/threats?owner_email=soc-second@example.com", headers=admin_headers
    ).json()
    assert by_owner["total"] == 1
    assert by_owner["items"][0]["owner_email"] == "soc-second@example.com"
    by_search = api_client.get("/api/v1/soc/threats?search=lookalike", headers=admin_headers).json()
    assert by_search["total"] == 1
    by_date = api_client.get(
        "/api/v1/soc/threats?date_from=2026-12-21&date_to=2026-12-21", headers=admin_headers
    ).json()
    assert by_date["total"] == 1
    assert by_date["items"][0]["subject"] == "Urgent account suspension"

    paged = api_client.get("/api/v1/soc/threats?limit=1&offset=1", headers=admin_headers).json()
    assert paged["total"] == 3
    assert len(paged["items"]) == 1
    assert paged["items"][0]["subject"] == "Project newsletter"

    assert (
        api_client.get("/api/v1/soc/threats?level=extreme", headers=admin_headers).status_code
        == 422
    )
    bad_range = api_client.get(
        "/api/v1/soc/threats?date_from=2026-12-22&date_to=2026-12-20", headers=admin_headers
    )
    assert bad_range.status_code == 422
    assert "date_to" in bad_range.json()["detail"]

    # Admin drill-down can see global email/report; a regular user still gets 404 cross-tenant.
    email_id = seed["critical_email"].email_id
    assert api_client.get(f"/api/v1/emails/{email_id}", headers=admin_headers).status_code == 200
    assert api_client.get(f"/api/v1/emails/{email_id}", headers=user_headers).status_code == 200
    second_headers = _headers(seed["second"])
    assert api_client.get(f"/api/v1/emails/{email_id}", headers=second_headers).status_code == 404


def test_soc_allowlist_oversight_and_audit_log(api_client: TestClient, db_session: Session) -> None:
    seed = _seed(db_session)
    admin_headers = _headers(seed["admin"])

    allowlist = api_client.get("/api/v1/soc/allowlist", headers=admin_headers)
    assert allowlist.status_code == 200, allowlist.text
    entries = {item["value"]: item for item in allowlist.json()}
    assert set(entries) == {"boss@example.test", "bank.example"}
    assert entries["boss@example.test"]["owner_email"] == "soc-first@example.com"
    assert entries["bank.example"]["owner_email"] == "soc-second@example.com"

    audit = api_client.get("/api/v1/soc/audit", headers=admin_headers)
    assert audit.status_code == 200, audit.text
    audit_payload = audit.json()
    assert audit_payload["total"] == 2
    assert audit_payload["items"][0]["action"] == "send"
    assert audit_payload["items"][0]["result"] == "error"
    assert audit_payload["items"][0]["user_email"] == "soc-second@example.com"
    assert audit_payload["items"][1]["action"] == "quarantine"
    assert audit_payload["items"][1]["labels_before"] == ["INBOX"]
    assert audit_payload["items"][1]["labels_after"] == ["AI-Quarantine"]

    filtered = api_client.get("/api/v1/soc/audit?action=quarantine", headers=admin_headers).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["action"] == "quarantine"
    errors = api_client.get("/api/v1/soc/audit?result=error", headers=admin_headers).json()
    assert errors["total"] == 1
    paged = api_client.get("/api/v1/soc/audit?limit=1&offset=1", headers=admin_headers).json()
    assert paged["total"] == 2 and len(paged["items"]) == 1
    assert paged["items"][0]["action"] == "quarantine"
