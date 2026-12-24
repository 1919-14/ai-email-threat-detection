from __future__ import annotations

from datetime import datetime
from decimal import Decimal

from app.core.security import create_access_token
from app.db.models import AllowedSender, Analyst, Email, MailAccount, ThreatReport
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session


def _user(session: Session, email: str, role: str = "user") -> Analyst:
    user = Analyst(name="Mail State", email=email, role=role, password_hash="x")
    session.add(user)
    session.flush()
    return user


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _account(session: Session, user: Analyst, address: str) -> MailAccount:
    account = MailAccount(
        provider="eml",
        address=address,
        auth_type="none",
        owner_user_id=user.analyst_id,
        status="active",
    )
    session.add(account)
    session.flush()
    return account


def _email(
    session: Session,
    account: MailAccount,
    *,
    hash_char: str,
    folder: str,
    is_read: bool,
    subject: str,
) -> Email:
    row = Email(
        account_id=account.account_id,
        message_id=f"<{hash_char}@state.test>",
        sender=f"sender-{hash_char}@example.test",
        subject=subject,
        body=f"Body {subject}",
        message_hash=hash_char * 64,
        status="done",
        folder=folder,
        is_read=is_read,
        read_at=datetime(2026, 12, 20, 10, 0, 0) if is_read else None,
    )
    session.add(row)
    session.flush()
    return row


def _report(
    session: Session,
    email_row: Email,
    *,
    level: str,
    incomplete: bool,
) -> ThreatReport:
    report = ThreatReport(
        email_id=email_row.email_id,
        risk_score=Decimal("75.00" if level == "high" else "5.00"),
        risk_level=level,
        is_incomplete=incomplete,
    )
    session.add(report)
    session.flush()
    return report


def test_recipient_suggestions_are_owner_scoped_and_include_allowlisted_emails(
    api_client: TestClient, db_session: Session
) -> None:
    owner = _user(db_session, "suggest-owner@example.com")
    other = _user(db_session, "suggest-other@example.com")
    owner_account = _account(db_session, owner, "suggest-owner@eml.test")
    other_account = _account(db_session, other, "suggest-other@eml.test")
    first = _email(
        db_session,
        owner_account,
        hash_char="e",
        folder="inbox",
        is_read=False,
        subject="From Alice",
    )
    first.sender = "Alice Example <Alice@Example.org>"
    second = _email(
        db_session,
        owner_account,
        hash_char="f",
        folder="inbox",
        is_read=True,
        subject="From Bob",
    )
    second.sender = "bob@example.org"
    foreign = _email(
        db_session,
        other_account,
        hash_char="g",
        folder="inbox",
        is_read=False,
        subject="From Secret",
    )
    foreign.sender = "secret@other.test"
    db_session.add(AllowedSender(user_id=owner.analyst_id, kind="email", value="carol@example.org"))
    db_session.flush()

    headers = _headers(owner)
    assert api_client.get("/api/v1/emails/recipient-suggestions?q=ali").status_code == 401
    suggestions = api_client.get("/api/v1/emails/recipient-suggestions?q=ali", headers=headers)
    assert suggestions.status_code == 200, suggestions.text
    assert suggestions.json() == [{"email": "alice@example.org", "name": "Alice Example"}]

    all_known = api_client.get("/api/v1/emails/recipient-suggestions", headers=headers).json()
    emails = [item["email"] for item in all_known]
    assert set(emails) == {"alice@example.org", "bob@example.org", "carol@example.org"}
    assert "secret@other.test" not in emails

    other_headers = _headers(other)
    other_list = api_client.get(
        "/api/v1/emails/recipient-suggestions", headers=other_headers
    ).json()
    assert [item["email"] for item in other_list] == ["secret@other.test"]
    assert (
        api_client.get("/api/v1/emails/recipient-suggestions?q=secret", headers=headers).json()
        == []
    )


def test_read_unread_endpoints_counts_and_tenant_isolation(
    api_client: TestClient, db_session: Session
) -> None:
    owner = _user(db_session, "state-owner@example.com")
    other = _user(db_session, "state-other@example.com")
    admin = _user(db_session, "state-admin@example.com", "admin")
    account = _account(db_session, owner, "state-owner@eml.test")
    other_account = _account(db_session, other, "state-other@eml.test")

    unread_inbox = _email(
        db_session, account, hash_char="a", folder="inbox", is_read=False, subject="Unread inbox"
    )
    read_inbox = _email(
        db_session, account, hash_char="b", folder="inbox", is_read=True, subject="Read inbox"
    )
    unread_quarantine = _email(
        db_session,
        account,
        hash_char="c",
        folder="quarantine",
        is_read=False,
        subject="Unread quarantine",
    )
    foreign = _email(
        db_session, other_account, hash_char="d", folder="inbox", is_read=False, subject="Foreign"
    )
    _report(db_session, unread_inbox, level="critical", incomplete=True)
    _report(db_session, read_inbox, level="low", incomplete=False)
    _report(db_session, unread_quarantine, level="high", incomplete=False)
    _report(db_session, foreign, level="critical", incomplete=True)

    headers = _headers(owner)
    other_headers = _headers(other)
    admin_headers = _headers(admin)

    folders = api_client.get("/api/v1/folders", headers=headers)
    assert folders.status_code == 200
    by_key = {item["key"]: item for item in folders.json()}
    assert by_key["inbox"]["count"] == 2
    assert by_key["inbox"]["unread_count"] == 1
    assert by_key["quarantine"]["count"] == 1
    assert by_key["quarantine"]["unread_count"] == 1
    assert by_key["verified"]["unread_count"] == 0
    other_by_key = {
        item["key"]: item
        for item in api_client.get("/api/v1/folders", headers=other_headers).json()
    }
    assert other_by_key["inbox"]["unread_count"] == 1
    assert other_by_key["quarantine"]["count"] == 0

    unread_only = api_client.get("/api/v1/emails?folder=inbox&unread=true", headers=headers).json()
    assert [item["email_id"] for item in unread_only["items"]] == [unread_inbox.email_id]
    assert unread_only["items"][0]["is_read"] is False
    read_only = api_client.get("/api/v1/emails?folder=inbox&unread=false", headers=headers).json()
    assert [item["email_id"] for item in read_only["items"]] == [read_inbox.email_id]
    assert read_only["items"][0]["is_read"] is True
    assert read_only["items"][0]["read_at"] is not None

    critical = api_client.get("/api/v1/emails?level=critical", headers=headers).json()
    assert [item["email_id"] for item in critical["items"]] == [unread_inbox.email_id]
    incomplete = api_client.get("/api/v1/emails?incomplete=true", headers=headers).json()
    assert [item["email_id"] for item in incomplete["items"]] == [unread_inbox.email_id]
    complete = api_client.get("/api/v1/emails?incomplete=false", headers=headers).json()
    assert {item["email_id"] for item in complete["items"]} == {
        read_inbox.email_id,
        unread_quarantine.email_id,
    }
    combined = api_client.get(
        "/api/v1/emails?folder=inbox&unread=true&level=critical&incomplete=true", headers=headers
    ).json()
    assert [item["email_id"] for item in combined["items"]] == [unread_inbox.email_id]
    assert api_client.get("/api/v1/emails?level=extreme", headers=headers).status_code == 422

    detail = api_client.get(f"/api/v1/emails/{unread_inbox.email_id}", headers=headers).json()
    assert detail["is_read"] is False and detail["read_at"] is None

    assert api_client.post(f"/api/v1/emails/{unread_inbox.email_id}/read").status_code == 401
    assert (
        api_client.post(
            f"/api/v1/emails/{unread_inbox.email_id}/read", headers=other_headers
        ).status_code
        == 404
    )
    marked = api_client.post(f"/api/v1/emails/{unread_inbox.email_id}/read", headers=headers)
    assert marked.status_code == 200, marked.text
    payload = marked.json()
    assert payload["email_id"] == unread_inbox.email_id
    assert payload["is_read"] is True
    assert payload["read_at"] is not None
    db_session.refresh(unread_inbox)
    assert unread_inbox.is_read is True and unread_inbox.read_at is not None
    first_read_at = unread_inbox.read_at

    by_key_after = {
        item["key"]: item for item in api_client.get("/api/v1/folders", headers=headers).json()
    }
    assert by_key_after["inbox"]["count"] == 2
    assert by_key_after["inbox"]["unread_count"] == 0
    assert [
        item["email_id"]
        for item in api_client.get(
            "/api/v1/emails?folder=inbox&unread=true", headers=headers
        ).json()["items"]
    ] == []

    # Marking already-read again is idempotent and keeps read_at.
    again = api_client.post(f"/api/v1/emails/{unread_inbox.email_id}/read", headers=headers)
    assert again.status_code == 200
    db_session.refresh(unread_inbox)
    assert unread_inbox.read_at == first_read_at

    unread = api_client.post(f"/api/v1/emails/{unread_inbox.email_id}/unread", headers=headers)
    assert unread.status_code == 200
    assert unread.json()["is_read"] is False
    db_session.refresh(unread_inbox)
    assert unread_inbox.is_read is False and unread_inbox.read_at is None
    by_key_unread = {
        item["key"]: item for item in api_client.get("/api/v1/folders", headers=headers).json()
    }
    assert by_key_unread["inbox"]["unread_count"] == 1

    # Admin/SOC can mark any mailbox's message read; tenant checks stay on regular users.
    assert (
        api_client.post(
            f"/api/v1/emails/{foreign.email_id}/read", headers=other_headers
        ).status_code
        == 200
    )
    assert (
        api_client.post(
            f"/api/v1/emails/{read_inbox.email_id}/read", headers=admin_headers
        ).status_code
        == 200
    )
    assert (
        db_session.scalar(select(Email).where(Email.email_id == read_inbox.email_id)).is_read
        is True
    )
