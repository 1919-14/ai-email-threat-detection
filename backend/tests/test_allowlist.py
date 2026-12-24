from __future__ import annotations

from typing import Any

import pytest
from app.allowlist.service import (
    AllowlistError,
    find_matching_allowlist,
    normalize_allowlist_entry,
    sender_address,
    trusted_verdicts,
)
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
from app.gmail.client import GmailApiError
from app.reports.pipeline import run_analysis_pipeline
from app.scoring.risk import RiskScorer
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session


def _user(session: Session, email: str, role: str = "user") -> Analyst:
    user = Analyst(name="User", email=email, role=role, password_hash="x")
    session.add(user)
    session.flush()
    return user


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _account(
    session: Session,
    user: Analyst,
    *,
    provider: str = "eml",
    address: str | None = None,
) -> MailAccount:
    account = MailAccount(
        provider=provider,
        address=address or f"{provider}-{user.analyst_id}@example.test",
        auth_type="none" if provider == "eml" else "oauth",
        owner_user_id=user.analyst_id,
        gmail_account_id=f"sub-{provider}-{user.analyst_id}" if provider == "gmail" else None,
        refresh_token_encrypted=encrypt_secret("refresh-token") if provider == "gmail" else None,
        access_token_encrypted=encrypt_secret("access-token") if provider == "gmail" else None,
        granted_scopes="https://www.googleapis.com/auth/gmail.modify"
        if provider == "gmail"
        else None,
    )
    session.add(account)
    session.flush()
    return account


def _email_row(
    session: Session,
    account: MailAccount,
    *,
    sender: str,
    hash_char: str,
    subject: str = "Please verify your account",
    body: str = "URGENT: verify your account password immediately or it will be suspended.",
    gmail_id: str | None = None,
    labels: list[str] | None = None,
) -> Email:
    row = Email(
        account_id=account.account_id,
        message_id=f"<{hash_char}@example.test>",
        sender=sender,
        subject=subject,
        body=body,
        message_hash=hash_char * 64,
        status="parsed",
        folder="inbox",
        gmail_message_id=gmail_id,
        gmail_thread_id="th1" if gmail_id else None,
        gmail_label_ids=labels if labels is not None else (["INBOX", "UNREAD"] if gmail_id else []),
    )
    session.add(row)
    session.flush()
    return row


def test_allowlist_normalization_and_sender_parsing() -> None:
    assert normalize_allowlist_entry("email", "  Alice@Example.COM ").value == "alice@example.com"
    assert normalize_allowlist_entry("domain", "Sub.Example.COM").value == "sub.example.com"
    assert normalize_allowlist_entry("domain", "münchen.example").value == "xn--mnchen-3ya.example"
    assert sender_address('"Alice" <ALICE@Example.com>') == "alice@example.com"
    assert sender_address("alice@example.com") == "alice@example.com"
    assert sender_address("not-an-email") is None

    invalid_pairs = [
        ("email", "https://example.com/user"),
        ("email", "*@example.com"),
        ("email", "a@b"),
        ("email", "a b@example.com"),
        ("email", "a@@example.com"),
        ("domain", "https://example.com"),
        ("domain", "*.example.com"),
        ("domain", "example.com/path"),
        ("domain", "localhost"),
        ("domain", "1.2.3.4"),
        ("domain", "bad domain.com"),
        ("domain", ""),
        ("other", "example.com"),
    ]
    for kind, value in invalid_pairs:
        with pytest.raises(AllowlistError):
            normalize_allowlist_entry(kind, value)


def test_allowlist_api_crud_validation_audit_and_tenant_isolation(
    api_client: TestClient, db_session: Session
) -> None:
    first = _user(db_session, "allow-first@example.com")
    second = _user(db_session, "allow-second@example.com")
    admin = _user(db_session, "allow-admin@example.com", "admin")
    h1 = _headers(first)
    h2 = _headers(second)

    assert api_client.get("/api/v1/allowlist").status_code == 401
    assert api_client.post(
        "/api/v1/allowlist", headers=h1, json={"kind": "email", "value": ""}
    ).status_code in {401, 422}

    created_email = api_client.post(
        "/api/v1/allowlist",
        headers=h1,
        json={"kind": "email", "value": "  Alice@Example.COM ", "note": "  My bank  "},
    )
    assert created_email.status_code == 201, created_email.text
    email_body = created_email.json()
    assert email_body["kind"] == "email"
    assert email_body["value"] == "alice@example.com"
    assert email_body["note"] == "My bank"
    assert email_body["user_id"] == first.analyst_id
    assert email_body["created_at"] is not None

    created_domain = api_client.post(
        "/api/v1/allowlist",
        headers=h1,
        json={"value": "Sub.Example.COM"},
    )
    assert created_domain.status_code == 201, created_domain.text
    assert created_domain.json()["kind"] == "domain"
    assert created_domain.json()["value"] == "sub.example.com"

    duplicate = api_client.post(
        "/api/v1/allowlist",
        headers=h1,
        json={"kind": "domain", "value": "sub.example.com"},
    )
    assert duplicate.status_code == 409

    # Invalid values / extra fields rejected.
    for bad in (
        {"kind": "domain", "value": "https://example.com"},
        {"kind": "domain", "value": "*.example.com"},
        {"kind": "email", "value": "a@b"},
        {"kind": "domain", "value": "1.2.3.4"},
        {"kind": "other", "value": "example.com"},
        {"kind": "domain", "value": "example.com", "note": "x" * 501},
        {"kind": "domain", "value": "example.com", "user_id": 999},
    ):
        response = api_client.post("/api/v1/allowlist", headers=h1, json=bad)
        assert response.status_code == 422, bad

    own = api_client.get("/api/v1/allowlist", headers=h1)
    assert own.status_code == 200
    assert [(item["kind"], item["value"]) for item in own.json()] == [
        ("email", "alice@example.com"),
        ("domain", "sub.example.com"),
    ]
    assert api_client.get("/api/v1/allowlist", headers=h2).json() == []
    admin_list = api_client.get("/api/v1/allowlist", headers=_headers(admin))
    assert admin_list.status_code == 200
    assert len(admin_list.json()) == 2
    assert {item["owner_email"] for item in admin_list.json()} == {"allow-first@example.com"}

    # Second user can add the same value independently; cannot delete first user's entry.
    assert (
        api_client.post(
            "/api/v1/allowlist",
            headers=h2,
            json={"kind": "domain", "value": "sub.example.com"},
        ).status_code
        == 201
    )
    assert (
        api_client.delete(f"/api/v1/allowlist/{email_body['allowed_id']}", headers=h2).status_code
        == 404
    )
    deleted = api_client.delete(f"/api/v1/allowlist/{email_body['allowed_id']}", headers=h1)
    assert deleted.status_code == 200
    assert deleted.json() == {"allowed_id": email_body["allowed_id"], "deleted": True}
    assert api_client.get("/api/v1/allowlist", headers=h1).json()[0]["value"] == "sub.example.com"
    assert (
        api_client.delete(f"/api/v1/allowlist/{email_body['allowed_id']}", headers=h1).status_code
        == 404
    )

    actions = [
        (row.action, row.result)
        for row in db_session.scalars(
            select(MailboxActionAudit).where(MailboxActionAudit.user_id == first.analyst_id)
        ).all()
    ]
    assert ("allowlist_add", "ok") in actions
    assert ("allowlist_remove", "ok") in actions


def test_allowlist_matching_email_domain_subdomains_and_isolation(db_session: Session) -> None:
    first = _user(db_session, "match-a@example.com")
    second = _user(db_session, "match-b@example.com")
    first_entries = [
        AllowedSender(user_id=first.analyst_id, kind="email", value="boss@corp.example"),
        AllowedSender(user_id=first.analyst_id, kind="domain", value="bank.example"),
    ]
    db_session.add_all(first_entries)
    db_session.flush()

    assert (
        find_matching_allowlist(
            db_session, user_id=first.analyst_id, sender='"Boss" <BOSS@Corp.Example>'
        ).value
        == "boss@corp.example"
    )  # type: ignore[union-attr]
    assert (
        find_matching_allowlist(
            db_session, user_id=first.analyst_id, sender="alerts@bank.example"
        ).value
        == "bank.example"
    )
    assert (
        find_matching_allowlist(
            db_session, user_id=first.analyst_id, sender="Alerts <alerts@mail.bank.example>"
        ).value
        == "bank.example"
    )
    assert (
        find_matching_allowlist(db_session, user_id=first.analyst_id, sender="evil@notbank.example")
        is None
    )
    assert (
        find_matching_allowlist(
            db_session, user_id=first.analyst_id, sender="evil@bank.example.evil.com"
        )
        is None
    )
    assert (
        find_matching_allowlist(db_session, user_id=first.analyst_id, sender="someone@corp.example")
        is None
    )  # email entry is exact, not a domain wildcard
    assert (
        find_matching_allowlist(db_session, user_id=second.analyst_id, sender="boss@corp.example")
        is None
    )


def test_trusted_sender_bypass_skips_inference_and_sets_special_queue(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = _user(db_session, "trusted@example.com")
    account = _account(db_session, user)
    db_session.add(AllowedSender(user_id=user.analyst_id, kind="domain", value="bank.example"))
    db_session.flush()
    email_row = _email_row(
        db_session, account, sender="Alerts <alerts@mail.bank.example>", hash_char="a"
    )

    def fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("heavy analyzer must not run for allowlisted sender")

    monkeypatch.setattr("app.reports.pipeline.analyze_module_with_session", fail_if_called)
    summary = run_analysis_pipeline(db_session, email_row.email_id)
    assert summary["status"] == "done"
    assert summary["risk_score"] == 0.0
    assert summary["risk_level"] == "low"
    assert summary["is_incomplete"] is False

    report = db_session.scalar(
        select(ThreatReport).where(ThreatReport.email_id == email_row.email_id)
    )
    assert report is not None
    results = db_session.scalars(
        select(AnalysisResult).where(AnalysisResult.report_id == report.report_id)
    ).all()
    assert len(results) == 4
    assert all(row.status == "skipped" for row in results)
    assert all(
        any(item.get("code") == "trusted_sender_bypass" for item in (row.evidence or []))
        for row in results
    )
    assert email_row.folder == "special_queue"
    route_audit = db_session.scalar(
        select(MailboxActionAudit).where(
            MailboxActionAudit.action == "route_special_queue",
            MailboxActionAudit.message_id == email_row.message_id,
        )
    )
    assert route_audit is not None and route_audit.result == "ok"
    # Sanity: trusted verdicts score as low/0 through the normal risk formula.
    entry = db_session.scalar(select(AllowedSender))
    assert entry is not None
    score = RiskScorer().score(trusted_verdicts(entry))
    assert float(score.risk_score) == 0.0


class FakeLabelApi:
    def __init__(self) -> None:
        self.labels = {
            "AI-Quarantine": "Label_q",
            "AI-Verified": "Label_v",
            "Special-Queue": "Label_s",
        }
        self.modify_calls: list[tuple[str, list[str], list[str]]] = []

    def list_labels(self) -> list[dict[str, str]]:
        return [{"id": label_id, "name": name} for name, label_id in self.labels.items()]

    def create_label(self, name: str) -> dict[str, str]:
        self.labels.setdefault(name, f"Label_{len(self.labels)}")
        return {"id": self.labels[name], "name": name}

    def modify_message(
        self,
        message_id: str,
        *,
        add_label_ids: list[str] | tuple[str, ...] = (),
        remove_label_ids: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        self.modify_calls.append((message_id, sorted(add_label_ids), sorted(remove_label_ids)))
        return {"id": message_id}


def test_gmail_trusted_sender_syncs_special_queue_label_and_removal_restores_analysis(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.gmail import routing as routing_module

    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("LINK_FAST_CHECKS_LIVE", "false")
    monkeypatch.setenv("LIVE_LINK_RENDERING", "false")
    monkeypatch.setenv("SANDBOX_ENABLED", "false")
    from app.core.config import get_settings

    get_settings.cache_clear()
    user = _user(db_session, "trusted-gmail@example.com")
    account = _account(db_session, user, provider="gmail", address="trusted-gmail@example.com")
    entry = AllowedSender(user_id=user.analyst_id, kind="email", value="vip@supplier.example")
    db_session.add(entry)
    db_session.flush()
    fake = FakeLabelApi()
    monkeypatch.setattr(routing_module, "build_gmail_api_client", lambda *_a, **_k: fake)

    gmail_email = _email_row(
        db_session,
        account,
        sender="VIP <vip@supplier.example>",
        hash_char="b",
        gmail_id="gm-trusted-1",
    )
    summary = run_analysis_pipeline(db_session, gmail_email.email_id)
    assert summary["status"] == "done"
    assert summary["risk_score"] == 0.0
    assert gmail_email.folder == "special_queue"
    assert len(fake.modify_calls) == 1
    _, add_ids, _ = fake.modify_calls[0]
    assert "Label_s" in add_ids
    assert "Label_s" in (gmail_email.gmail_label_ids or [])
    assert gmail_email.folder == "special_queue"

    # Removing the allowlist restores normal analysis for future messages.
    db_session.delete(entry)
    db_session.flush()
    untrusted = _email_row(
        db_session,
        account,
        sender="VIP <vip@supplier.example>",
        hash_char="c",
        gmail_id="gm-trusted-2",
    )
    second = run_analysis_pipeline(db_session, untrusted.email_id)
    assert second["status"] == "done"
    assert float(second["risk_score"] or 0) > 0
    report = db_session.scalar(
        select(ThreatReport).where(ThreatReport.email_id == untrusted.email_id)
    )
    assert report is not None
    results = db_session.scalars(
        select(AnalysisResult).where(AnalysisResult.report_id == report.report_id)
    ).all()
    assert any(row.status != "skipped" for row in results)
    assert untrusted.folder != "special_queue"


def test_trusted_sender_gmail_label_failure_still_keeps_priority_report(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.gmail import routing as routing_module

    user = _user(db_session, "trusted-fail@example.com")
    account = _account(db_session, user, provider="gmail", address="trusted-fail@example.com")
    db_session.add(AllowedSender(user_id=user.analyst_id, kind="domain", value="trusted.example"))
    db_session.flush()

    class FailingApi(FakeLabelApi):
        def modify_message(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            raise GmailApiError("http_503", 503)

    monkeypatch.setattr(routing_module, "build_gmail_api_client", lambda *_a, **_k: FailingApi())
    email_row = _email_row(
        db_session,
        account,
        sender="news@trusted.example",
        hash_char="d",
        gmail_id="gm-trusted-fail",
    )
    summary = run_analysis_pipeline(db_session, email_row.email_id)
    assert summary["status"] == "done"
    assert summary["risk_score"] == 0.0
    assert email_row.folder == "special_queue"
    error_audit = db_session.scalar(
        select(MailboxActionAudit).where(
            MailboxActionAudit.action == "route_special_queue",
            MailboxActionAudit.result == "error",
        )
    )
    assert error_audit is not None
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 1
