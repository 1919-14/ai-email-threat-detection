from __future__ import annotations

from typing import Any

import pytest
from app.core.config import Settings
from app.core.crypto import encrypt_secret
from app.core.security import create_access_token
from app.db.models import (
    Analyst,
    Email,
    GmailLabel,
    MailAccount,
    MailboxActionAudit,
    ThreatReport,
)
from app.gmail.client import GmailApiError
from app.gmail.labels import (
    AI_QUARANTINE,
    AI_VERIFIED,
    SPECIAL_QUEUE,
    LabelError,
    LabelService,
    sanitize_custom_label_name,
)
from app.gmail.routing import route_after_report
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session


def _make_user(session: Session, email: str, role: str = "user") -> Analyst:
    user = Analyst(name="User", email=email, role=role, password_hash="x")
    session.add(user)
    session.flush()
    return user


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _gmail_account(session: Session, user: Analyst, address: str | None = None) -> MailAccount:
    account = MailAccount(
        provider="gmail",
        address=address or user.email,
        auth_type="oauth",
        owner_user_id=user.analyst_id,
        gmail_account_id=f"sub-{user.analyst_id}-{address or user.email}",
        status="active",
        refresh_token_encrypted=encrypt_secret("refresh-secret"),
        access_token_encrypted=encrypt_secret("access-secret"),
        granted_scopes="https://www.googleapis.com/auth/gmail.modify",
    )
    session.add(account)
    session.flush()
    return account


def _email(
    session: Session,
    account: MailAccount,
    *,
    hash_char: str,
    folder: str = "inbox",
    gmail_id: str | None = "gm1",
    labels: list[str] | None = None,
) -> Email:
    email_row = Email(
        account_id=account.account_id,
        message_id=f"<{hash_char}@example.test>",
        sender="sender@example.test",
        subject="Routing test",
        body="hello",
        message_hash=hash_char * 64,
        status="done",
        folder=folder,
        gmail_message_id=gmail_id,
        gmail_thread_id="th1" if gmail_id else None,
        gmail_label_ids=labels if labels is not None else ["INBOX", "UNREAD"],
    )
    session.add(email_row)
    session.flush()
    return email_row


class FakeLabelApi:
    def __init__(self, labels: dict[str, str] | None = None) -> None:
        self.labels: dict[str, str] = labels or {}
        self.list_calls = 0
        self.create_calls: list[str] = []
        self.modify_calls: list[tuple[str, list[str], list[str]]] = []
        self.modify_error: Exception | None = None
        self._next = 1

    def list_labels(self) -> list[dict[str, Any]]:
        self.list_calls += 1
        return [{"id": label_id, "name": name} for name, label_id in self.labels.items()]

    def create_label(self, name: str) -> dict[str, Any]:
        self.create_calls.append(name)
        label_id = self.labels.get(name) or f"Label_{self._next}"
        self._next += 1
        self.labels[name] = label_id
        return {"id": label_id, "name": name}

    def modify_message(
        self,
        message_id: str,
        *,
        add_label_ids: list[str] | tuple[str, ...] = (),
        remove_label_ids: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        self.modify_calls.append((message_id, sorted(add_label_ids), sorted(remove_label_ids)))
        if self.modify_error is not None:
            raise self.modify_error
        return {"id": message_id}


def test_system_and_custom_label_provisioning_is_idempotent(db_session: Session) -> None:
    user = _make_user(db_session, "labels@example.com")
    account = _gmail_account(db_session, user)
    fake = FakeLabelApi({"INBOX": "INBOX", AI_VERIFIED: "Label_verified"})
    service = LabelService(db_session)

    mapping = service.ensure_system_labels(account, fake)  # type: ignore[arg-type]
    assert mapping[AI_VERIFIED] == "Label_verified"
    assert mapping[AI_QUARANTINE] and mapping[SPECIAL_QUEUE]
    assert fake.list_calls == 1
    assert sorted(fake.create_calls) == sorted([AI_QUARANTINE, SPECIAL_QUEUE])
    assert db_session.scalar(select(func.count()).select_from(GmailLabel)) == 3

    # Cached labels are returned without any Gmail API calls.
    second = service.ensure_system_labels(account, fake)  # type: ignore[arg-type]
    assert second == mapping
    assert fake.list_calls == 1
    assert len(fake.create_calls) == 2

    custom = service.ensure_custom_label(account, "Travel", fake)  # type: ignore[arg-type]
    assert custom.name == "AI-Folder-Travel"
    assert custom.kind == "custom"
    create_count = len(fake.create_calls)
    again = service.ensure_custom_label(account, "Travel", fake)  # type: ignore[arg-type]
    assert again.gmail_label_id == custom.gmail_label_id
    assert len(fake.create_calls) == create_count

    assert sanitize_custom_label_name("  My  Folder ") == "AI-Folder-My Folder"
    assert sanitize_custom_label_name("AI-Custom") == "AI-Custom"
    for bad in ("", "AI-Quarantine", "bad/name", "x" * 200, "bad\nname"):
        with pytest.raises(LabelError):
            sanitize_custom_label_name(bad)


def test_gmail_actions_modify_labels_audit_idempotent_and_tenant_scoped(
    api_client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.gmail import routing as routing_module

    user = _make_user(db_session, "actions@example.com")
    other = _make_user(db_session, "other-actions@example.com")
    account = _gmail_account(db_session, user)
    email_row = _email(db_session, account, hash_char="a")
    fake = FakeLabelApi(
        {AI_QUARANTINE: "Label_q", AI_VERIFIED: "Label_v", SPECIAL_QUEUE: "Label_s"}
    )
    monkeypatch.setattr(
        routing_module,
        "build_gmail_api_client",
        lambda *_args, **_kwargs: fake,
    )
    headers = _headers(user)

    assert api_client.post(f"/api/v1/emails/{email_row.email_id}/quarantine").status_code == 401
    assert (
        api_client.post(
            f"/api/v1/emails/{email_row.email_id}/quarantine", headers=_headers(other)
        ).status_code
        == 404
    )

    quarantined = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/quarantine", headers=headers
    )
    assert quarantined.status_code == 200, quarantined.text
    body = quarantined.json()
    assert body["folder"] == "quarantine"
    assert body["changed"] is True
    assert "AI-Quarantine" in body["labels_after"]
    assert "INBOX" not in body["labels_after"]
    assert len(fake.modify_calls) == 1
    _, add_ids, remove_ids = fake.modify_calls[0]
    assert "Label_q" in add_ids
    assert "INBOX" in remove_ids
    assert "Label_v" not in add_ids
    assert email_row.folder == "quarantine"
    assert "Label_q" in (email_row.gmail_label_ids or [])

    audit = db_session.scalar(
        select(MailboxActionAudit).where(MailboxActionAudit.action == "quarantine")
    )
    assert audit is not None
    assert audit.result == "ok"
    assert audit.action == "quarantine"
    assert "INBOX" in (audit.labels_before or [])
    assert "AI-Quarantine" in (audit.labels_after or [])
    assert audit.message_id == "gm1"

    # Idempotent: repeating the same action makes no new Gmail modify call.
    repeated = api_client.post(f"/api/v1/emails/{email_row.email_id}/quarantine", headers=headers)
    assert repeated.status_code == 200
    assert repeated.json()["changed"] is False
    assert len(fake.modify_calls) == 1

    verified = api_client.post(f"/api/v1/emails/{email_row.email_id}/verify", headers=headers)
    assert verified.status_code == 200
    assert verified.json()["folder"] == "verified"
    assert "AI-Verified" in verified.json()["labels_after"]
    assert "INBOX" in verified.json()["labels_after"]
    assert len(fake.modify_calls) == 2
    assert "Label_v" in fake.modify_calls[1][1]
    assert "INBOX" in fake.modify_calls[1][1]

    spam = api_client.post(f"/api/v1/emails/{email_row.email_id}/mark-spam", headers=headers)
    assert spam.status_code == 200
    assert spam.json()["folder"] == "spam"
    assert {"SPAM", "AI-Quarantine"} <= set(spam.json()["labels_after"])
    assert "INBOX" not in spam.json()["labels_after"]

    unquarantined = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/unquarantine", headers=headers
    )
    assert unquarantined.status_code == 200
    assert unquarantined.json()["folder"] == "inbox"
    assert "INBOX" in unquarantined.json()["labels_after"]
    assert "AI-Quarantine" not in unquarantined.json()["labels_after"]

    custom = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/move",
        headers=headers,
        json={"folder": "custom:Travel"},
    )
    assert custom.status_code == 200, custom.text
    assert custom.json()["folder"] == "custom:AI-Folder-Travel"
    assert "AI-Folder-Travel" in custom.json()["labels_after"]
    assert "AI-Folder-Travel" in fake.create_calls

    invalid = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/move",
        headers=headers,
        json={"folder": "not/a/folder"},
    )
    assert invalid.status_code == 400


def test_gmail_action_failure_is_retryable_and_never_pretends_success(
    api_client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.gmail import routing as routing_module

    user = _make_user(db_session, "action-fail@example.com")
    account = _gmail_account(db_session, user)
    email_row = _email(db_session, account, hash_char="b")
    fake = FakeLabelApi(
        {AI_QUARANTINE: "Label_q", AI_VERIFIED: "Label_v", SPECIAL_QUEUE: "Label_s"}
    )
    fake.modify_error = GmailApiError("http_503", 503)
    monkeypatch.setattr(routing_module, "build_gmail_api_client", lambda *_a, **_k: fake)
    headers = _headers(user)

    failed = api_client.post(f"/api/v1/emails/{email_row.email_id}/quarantine", headers=headers)
    assert failed.status_code == 503
    assert "retry" in failed.json()["detail"].lower()
    assert email_row.folder == "inbox"
    assert email_row.gmail_label_ids == ["INBOX", "UNREAD"]
    audit = db_session.scalar(
        select(MailboxActionAudit)
        .where(MailboxActionAudit.action == "quarantine")
        .order_by(MailboxActionAudit.audit_id.desc())
    )
    assert audit is not None and audit.result == "error"
    assert audit.detail == "gmail_error:http_503"

    fake.modify_error = None
    retried = api_client.post(f"/api/v1/emails/{email_row.email_id}/quarantine", headers=headers)
    assert retried.status_code == 200
    assert retried.json()["folder"] == "quarantine"
    assert email_row.folder == "quarantine"


def test_route_after_report_routes_spam_style_to_spam_but_phishing_to_quarantine(
    db_session: Session,
) -> None:
    from decimal import Decimal

    from app.db.models import AnalysisResult

    first = _make_user(db_session, "routing-spam@example.com")
    account = _gmail_account(db_session, first, address="routing-spam@gmail.example")
    settings = Settings(_env_file=None)

    spam_email = _email(db_session, account, hash_char="s", gmail_id=None, labels=[])
    spam_email.folder = "inbox"
    spam_report = ThreatReport(
        email_id=spam_email.email_id,
        risk_score=Decimal("82.00"),
        risk_level="critical",
        is_incomplete=False,
    )
    db_session.add(spam_report)
    db_session.flush()
    db_session.add(
        AnalysisResult(
            report_id=spam_report.report_id,
            module="text",
            status="ok",
            verdict="malicious",
            score=Decimal("0.9000"),
            evidence=[
                {"code": "text_financial_lure", "severity": "medium", "detail": "claim your prize"},
                {"code": "text_urgency_language", "severity": "medium", "detail": "act now"},
                {"code": "text_threat_language", "severity": "high", "detail": "account closed"},
            ],
            model_version="rules-v0",
        )
    )
    db_session.flush()
    spam_result = route_after_report(db_session, spam_email, spam_report, settings=settings)
    assert spam_result is not None
    assert spam_result.folder == "spam"
    assert spam_result.action == "route_spam"
    assert spam_email.folder == "spam"
    assert "SPAM" in spam_result.labels_after

    phish_email = _email(db_session, account, hash_char="p", gmail_id=None, labels=[])
    phish_email.folder = "inbox"
    phish_report = ThreatReport(
        email_id=phish_email.email_id,
        risk_score=Decimal("91.00"),
        risk_level="critical",
        is_incomplete=False,
    )
    db_session.add(phish_report)
    db_session.flush()
    db_session.add(
        AnalysisResult(
            report_id=phish_report.report_id,
            module="text",
            status="ok",
            verdict="malicious",
            score=Decimal("0.9500"),
            evidence=[
                {
                    "code": "text_credential_request",
                    "severity": "high",
                    "detail": "verify password",
                },
                {"code": "text_financial_lure", "severity": "medium", "detail": "bank transfer"},
            ],
            model_version="rules-v0",
        )
    )
    db_session.add(
        AnalysisResult(
            report_id=phish_report.report_id,
            module="link",
            status="ok",
            verdict="malicious",
            score=Decimal("0.9000"),
            evidence=[
                {"code": "link_brand_lookalike", "severity": "high", "detail": "paypa1.example"}
            ],
            model_version="rules-v0",
        )
    )
    db_session.flush()
    phish_result = route_after_report(db_session, phish_email, phish_report, settings=settings)
    assert phish_result is not None
    assert phish_result.folder == "quarantine"
    assert phish_result.action == "route_quarantine"
    assert phish_email.folder == "quarantine"


def test_route_after_report_by_risk_and_folders_listing_scoped(
    api_client: TestClient, db_session: Session
) -> None:
    first = _make_user(db_session, "route-a@example.com")
    second = _make_user(db_session, "route-b@example.com")
    account_a = _gmail_account(db_session, first)
    account_a.provider = "eml"
    account_a.refresh_token_encrypted = None
    account_b = MailAccount(
        provider="eml",
        address="route-b-local@example.test",
        auth_type="none",
        owner_user_id=second.analyst_id,
    )
    db_session.add(account_b)
    db_session.flush()

    high_email = _email(db_session, account_a, hash_char="c", gmail_id=None, labels=[])
    high_report = ThreatReport(
        email_id=high_email.email_id,
        risk_score=82,
        risk_level="high",
        is_incomplete=False,
        summary="high",
    )
    medium_email = _email(db_session, account_a, hash_char="d", gmail_id=None, labels=[])
    medium_report = ThreatReport(
        email_id=medium_email.email_id,
        risk_score=45,
        risk_level="medium",
        is_incomplete=False,
        summary="medium",
    )
    low_email = _email(db_session, account_a, hash_char="e", gmail_id=None, labels=[])
    low_report = ThreatReport(
        email_id=low_email.email_id,
        risk_score=2,
        risk_level="low",
        is_incomplete=False,
        summary="low",
    )
    db_session.add_all([high_report, medium_report, low_report])
    db_session.flush()
    settings = Settings(_env_file=None)
    high_result = route_after_report(db_session, high_email, high_report, settings=settings)
    assert high_result is not None
    assert high_result.folder == "quarantine"
    assert high_result.action == "route_quarantine"
    assert high_email.folder == "quarantine"
    assert route_after_report(db_session, medium_email, medium_report, settings=settings) is None
    assert medium_email.folder == "inbox"
    low_result = route_after_report(db_session, low_email, low_report, settings=settings)
    assert low_result is not None
    assert low_result.folder == "verified"
    assert low_email.folder == "verified"
    assert (
        db_session.scalar(
            select(func.count())
            .select_from(MailboxActionAudit)
            .where(MailboxActionAudit.action == "route_quarantine")
        )
        == 1
    )

    other_email = _email(db_session, account_b, hash_char="f", gmail_id=None, labels=[])
    other_email.folder = "inbox"
    db_session.flush()

    folders = api_client.get("/api/v1/folders", headers=_headers(first))
    assert folders.status_code == 200
    by_key = {item["key"]: item for item in folders.json()}
    assert by_key["quarantine"]["count"] == 1
    assert by_key["verified"]["count"] == 1
    assert by_key["inbox"]["count"] == 1
    other_folders = api_client.get("/api/v1/folders", headers=_headers(second))
    other_by_key = {item["key"]: item for item in other_folders.json()}
    assert other_by_key["inbox"]["count"] == 1
    assert other_by_key["quarantine"]["count"] == 0
    assert api_client.get("/api/v1/folders").status_code == 401

    filtered = api_client.get("/api/v1/emails?folder=quarantine", headers=_headers(first))
    assert [item["email_id"] for item in filtered.json()["items"]] == [high_email.email_id]
    assert filtered.json()["items"][0]["folder"] == "quarantine"
