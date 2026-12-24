from __future__ import annotations

import base64
from datetime import UTC, datetime
from email import message_from_bytes, policy
from pathlib import Path
from typing import Any

import pytest
from app.core.crypto import encrypt_secret
from app.core.security import create_access_token
from app.db.models import Analyst, Email, MailAccount, MailboxActionAudit
from app.gmail import send as send_module
from app.gmail.client import GmailApiError
from app.gmail.send import (
    ComposeInput,
    GmailSendError,
    GmailSendService,
    ReplyInput,
    SendRateLimiter,
    build_compose_mime,
    build_reply_mime,
    decode_attachment_input,
)
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

ALL_SCOPES = (
    "openid email profile "
    "https://www.googleapis.com/auth/gmail.modify "
    "https://www.googleapis.com/auth/gmail.labels "
    "https://www.googleapis.com/auth/gmail.send"
)


def _headers(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _user(session: Session, email: str, role: str = "user") -> Analyst:
    user = Analyst(name="Mail User", email=email, role=role, password_hash="x")
    session.add(user)
    session.flush()
    return user


def _account(
    session: Session,
    user: Analyst,
    *,
    scopes: str = ALL_SCOPES,
    provider: str = "gmail",
    gmail_sub: str | None = None,
) -> MailAccount:
    account = MailAccount(
        provider=provider,
        address=user.email,
        auth_type="oauth" if provider == "gmail" else "none",
        owner_user_id=user.analyst_id,
        gmail_account_id=(gmail_sub or f"sub-{user.analyst_id}") if provider == "gmail" else None,
        status="active",
        refresh_token_encrypted=encrypt_secret("refresh-secret") if provider == "gmail" else None,
        access_token_encrypted=encrypt_secret("access-secret") if provider == "gmail" else None,
        granted_scopes=scopes if provider == "gmail" else None,
        token_expires_at=datetime.now(UTC).replace(tzinfo=None),
    )
    session.add(account)
    session.flush()
    return account


def _email_row(
    session: Session,
    account: MailAccount,
    *,
    hash_char: str = "a",
    sender: str = "Sender Name <sender@example.test>",
    subject: str = "Invoice question",
    gmail_id: str = "gm-1",
    thread_id: str = "thread-1",
) -> Email:
    row = Email(
        account_id=account.account_id,
        message_id=f"<{hash_char}@example.test>",
        sender=sender,
        subject=subject,
        body="hello",
        message_hash=hash_char * 64,
        status="done",
        folder="inbox",
        gmail_message_id=gmail_id if account.provider == "gmail" else None,
        gmail_thread_id=thread_id if account.provider == "gmail" else None,
    )
    session.add(row)
    session.flush()
    return row


def _decode_raw(encoded: str) -> Any:
    raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    return message_from_bytes(raw, policy=policy.default)


class FakeSendApi:
    def __init__(self) -> None:
        self.send_calls: list[tuple[str, str | None]] = []
        self.error: Exception | None = None
        self.response: dict[str, Any] | None = {"id": "sent-1", "threadId": "thread-9"}

    def send_message(self, raw_base64: str, *, thread_id: str | None = None) -> dict[str, Any]:
        self.send_calls.append((raw_base64, thread_id))
        if self.error is not None:
            raise self.error
        if self.response is None:
            return {}
        if thread_id and self.response.get("id") == "sent-1":
            return {**self.response, "threadId": thread_id}
        return self.response


def test_build_compose_and_reply_mime_sanitises_and_threads() -> None:
    attachment = decode_attachment_input(
        filename="../../report.txt",
        content_type="text/plain",
        data_base64=base64.b64encode(b"hello attachment").decode(),
    )
    compose = ComposeInput(
        to=("Bob <bob@example.com>",),
        cc=("carol@example.com",),
        bcc=("dave@example.com",),
        subject="  Hello   team ",
        body="<p>Hi <b>there</b> &amp; welcome</p>",
        attachments=(attachment,),
    )
    raw, subject = build_compose_mime(from_address="me@example.com", compose=compose)
    assert subject == "Hello team"
    message = message_from_bytes(raw, policy=policy.default)
    assert message["From"] == "me@example.com"
    assert message["To"] == "bob@example.com"
    assert message["Cc"] == "carol@example.com"
    assert message["Bcc"] == "dave@example.com"
    assert message["Subject"] == "Hello team"
    body_part = message.get_body(preferencelist=("plain",))
    assert body_part is not None
    body_text = body_part.get_content()
    assert "Hi there & welcome" in body_text
    assert "<p>" not in body_text
    attachments = list(message.iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_filename() == "report.txt"

    reply_raw, reply_subject = build_reply_mime(
        from_address="me@example.com",
        to_address="sender@example.test",
        original_subject="Invoice question",
        original_message_id="<orig@example.test>",
        body="Thanks, looking into it.",
    )
    reply = message_from_bytes(reply_raw, policy=policy.default)
    assert reply["In-Reply-To"] == "<orig@example.test>"
    assert reply["References"] == "<orig@example.test>"
    assert reply_subject == "Re: Invoice question"
    assert reply["To"] == "sender@example.test"
    _, again_subject = build_reply_mime(
        from_address="me@example.com",
        to_address="sender@example.test",
        original_subject="RE: Invoice question",
        original_message_id="<orig@example.test>",
        body="ok",
    )
    assert again_subject == "RE: Invoice question"

    with pytest.raises(GmailSendError):
        build_compose_mime(
            from_address="me@example.com",
            compose=ComposeInput(to=("not-an-email",), body="hi"),
        )
    with pytest.raises(GmailSendError):
        build_compose_mime(
            from_address="me@example.com",
            compose=ComposeInput(
                to=("a@example.com",), subject="bad\r\nBcc: x@evil.test", body="hi"
            ),
        )
    with pytest.raises(GmailSendError):
        build_compose_mime(
            from_address="me@example.com",
            compose=ComposeInput(to=("a@example.com",), body="x" * 50_001),
        )
    with pytest.raises(GmailSendError):
        decode_attachment_input(
            filename="evil.exe",
            content_type="application/x-msdownload",
            data_base64=base64.b64encode(b"MZ").decode(),
        )
    with pytest.raises(GmailSendError):
        decode_attachment_input(
            filename="big.txt",
            content_type="text/plain",
            data_base64=base64.b64encode(b"x" * (2 * 1024 * 1024 + 1)).decode(),
        )


def test_send_rate_limiter_minute_and_hour_windows() -> None:
    now = [0.0]
    limiter = SendRateLimiter(per_minute=1, per_hour=2, clock=lambda: now[0])
    assert limiter.acquire(1) == (True, None)
    assert limiter.acquire(1) == (False, "minute_limit")
    now[0] = 61.0
    assert limiter.acquire(1) == (True, None)
    now[0] = 122.0
    assert limiter.acquire(1) == (False, "hour_limit")
    assert limiter.acquire(2) == (True, None)


def test_compose_and_reply_endpoints_explicit_confirmation_audit_and_errors(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = _user(db_session, "compose-owner@example.com")
    other = _user(db_session, "compose-other@example.com")
    no_scope = _user(db_session, "compose-noscope@example.com")
    no_gmail = _user(db_session, "compose-nogmail@example.com")
    account = _account(db_session, owner)
    _account(
        db_session,
        no_scope,
        scopes="https://www.googleapis.com/auth/gmail.modify",
    )
    email_row = _email_row(db_session, account)
    fake = FakeSendApi()
    monkeypatch.setattr(send_module, "build_gmail_api_client", lambda *_a, **_k: fake)
    headers = _headers(owner)
    other_headers = _headers(other)
    no_scope_headers = _headers(no_scope)
    no_gmail_headers = _headers(no_gmail)

    assert (
        api_client.post(
            "/api/v1/emails/compose",
            json={"to": ["bob@example.com"], "body": "hi", "confirmed": True},
        ).status_code
        == 401
    )
    unconfirmed = api_client.post(
        "/api/v1/emails/compose",
        headers=headers,
        json={"to": ["bob@example.com"], "body": "hi", "confirmed": False},
    )
    assert unconfirmed.status_code == 400
    assert "confirmation" in unconfirmed.json()["detail"].lower()
    assert fake.send_calls == []

    composed = api_client.post(
        "/api/v1/emails/compose",
        headers=headers,
        json={
            "to": ["Bob <bob@example.com>"],
            "cc": ["carol@example.com"],
            "subject": "Hello from sketchbook",
            "body": "Plain body",
            "attachments": [
                {
                    "filename": "note.txt",
                    "content_type": "text/plain",
                    "data_base64": base64.b64encode(b"attached").decode(),
                }
            ],
            "confirmed": True,
        },
    )
    assert composed.status_code == 200, composed.text
    payload = composed.json()
    assert payload["message_id"] == "sent-1"
    assert payload["thread_id"] == "thread-9"
    assert payload["status"] == "sent"
    assert len(fake.send_calls) == 1
    raw_b64, thread_id = fake.send_calls[0]
    assert thread_id is None
    sent = _decode_raw(raw_b64)
    assert sent["From"] == "compose-owner@example.com"
    assert sent["To"] == "bob@example.com"
    assert sent["Subject"] == "Hello from sketchbook"
    assert next(iter(sent.iter_attachments())).get_filename() == "note.txt"
    for secret in ("refresh-secret", "access-secret"):
        assert secret not in composed.text
    sent_copy = db_session.scalar(
        select(Email)
        .where(Email.account_id == account.account_id, Email.folder == "sent")
        .order_by(Email.email_id.desc())
    )
    assert sent_copy is not None
    assert sent_copy.gmail_message_id == "sent-1"
    assert sent_copy.recipients == "bob@example.com, carol@example.com"
    assert sent_copy.is_read is True
    assert "Plain body" in (sent_copy.body or "")

    audit = db_session.scalar(
        select(MailboxActionAudit)
        .where(MailboxActionAudit.action == "send", MailboxActionAudit.result == "ok")
        .order_by(MailboxActionAudit.audit_id.desc())
    )
    assert audit is not None
    assert audit.message_id == "sent-1"
    assert audit.user_id == owner.analyst_id

    # Missing Gmail connection / missing send scope / invalid content.
    no_conn = api_client.post(
        "/api/v1/emails/compose",
        headers=no_gmail_headers,
        json={"to": ["bob@example.com"], "body": "hi", "confirmed": True},
    )
    assert no_conn.status_code == 409
    assert "connect gmail" in no_conn.json()["detail"].lower()
    missing_scope = api_client.post(
        "/api/v1/emails/compose",
        headers=no_scope_headers,
        json={"to": ["bob@example.com"], "body": "hi", "confirmed": True},
    )
    assert missing_scope.status_code == 409
    assert "permission" in missing_scope.json()["detail"].lower()
    bad_to = api_client.post(
        "/api/v1/emails/compose",
        headers=headers,
        json={"to": ["bad-recipient"], "body": "hi", "confirmed": True},
    )
    assert bad_to.status_code == 422
    bad_att = api_client.post(
        "/api/v1/emails/compose",
        headers=headers,
        json={
            "to": ["bob@example.com"],
            "body": "hi",
            "attachments": [
                {
                    "filename": "evil.exe",
                    "content_type": "application/x-msdownload",
                    "data_base64": base64.b64encode(b"MZ").decode(),
                }
            ],
            "confirmed": True,
        },
    )
    assert bad_att.status_code == 422
    assert len(fake.send_calls) == 1

    # Reply threads correctly and is owner-scoped.
    assert (
        api_client.post(
            f"/api/v1/emails/{email_row.email_id}/reply",
            headers=other_headers,
            json={"body": "not mine", "confirmed": True},
        ).status_code
        == 404
    )
    replied = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/reply",
        headers=headers,
        json={"body": "Thanks, looking into it.", "confirmed": True},
    )
    assert replied.status_code == 200, replied.text
    assert replied.json()["thread_id"] == "thread-1"
    assert len(fake.send_calls) == 2
    raw_b64, thread_id = fake.send_calls[1]
    assert thread_id == "thread-1"
    reply_msg = _decode_raw(raw_b64)
    assert reply_msg["In-Reply-To"] == "<a@example.test>"
    assert reply_msg["References"] == "<a@example.test>"
    assert reply_msg["To"] == "sender@example.test"
    assert reply_msg["Subject"] == "Re: Invoice question"

    # Failed send returns 502, audits error, never fakes success.
    fake.error = GmailApiError("http_503", 503)
    failed = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/reply",
        headers=headers,
        json={"body": "Please retry", "confirmed": True},
    )
    assert failed.status_code == 502
    assert "nothing was sent" in failed.json()["detail"].lower()
    error_audit = db_session.scalar(
        select(MailboxActionAudit)
        .where(MailboxActionAudit.action == "send", MailboxActionAudit.result == "error")
        .order_by(MailboxActionAudit.audit_id.desc())
    )
    assert error_audit is not None
    assert error_audit.detail == "gmail_error:http_503"

    # Empty send response is also a failure.
    fake.error = None
    fake.response = {}
    invalid = api_client.post(
        "/api/v1/emails/compose",
        headers=headers,
        json={"to": ["bob@example.com"], "body": "hi", "confirmed": True},
    )
    assert invalid.status_code == 502
    assert (
        db_session.scalar(
            select(func.count())
            .select_from(MailboxActionAudit)
            .where(MailboxActionAudit.action == "send", MailboxActionAudit.result == "ok")
        )
        == 2
    )


def test_reply_subject_and_recipient_are_editable_and_saved_in_sent(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = _user(db_session, "editable-reply@example.com")
    account = _account(db_session, owner)
    email_row = _email_row(
        db_session,
        account,
        hash_char="e",
        sender="Sender <sender@example.test>",
        subject="Original invoice thread",
    )
    fake = FakeSendApi()
    monkeypatch.setattr(send_module, "build_gmail_api_client", lambda *_a, **_k: fake)
    response = api_client.post(
        f"/api/v1/emails/{email_row.email_id}/reply",
        headers=_headers(owner),
        json={
            "body": "Updated answer.",
            "to": "billing@example.com",
            "subject": "Re: Invoice 42 updated",
            "confirmed": True,
        },
    )
    assert response.status_code == 200, response.text
    raw_b64, thread_id = fake.send_calls[0]
    assert thread_id == "thread-1"
    sent = _decode_raw(raw_b64)
    assert sent["To"] == "billing@example.com"
    assert sent["Subject"] == "Re: Invoice 42 updated"
    sent_copy = db_session.scalar(
        select(Email).where(Email.account_id == account.account_id, Email.folder == "sent")
    )
    assert sent_copy is not None
    assert sent_copy.recipients == "billing@example.com"
    assert sent_copy.subject == "Re: Invoice 42 updated"
    assert sent_copy.gmail_thread_id == "thread-1"
    folders = api_client.get("/api/v1/folders", headers=_headers(owner)).json()
    sent_folder = next(item for item in folders if item["key"] == "sent")
    assert sent_folder["count"] == 1
    listed = api_client.get("/api/v1/emails?folder=sent", headers=_headers(owner)).json()
    assert listed["total"] == 1
    assert listed["items"][0]["recipients"] == "billing@example.com"
    assert listed["items"][0]["subject"] == "Re: Invoice 42 updated"


def test_reply_to_non_gmail_mailbox_uses_users_connected_gmail_account(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = _user(db_session, "local-reply@example.com")
    gmail = _account(db_session, owner)
    local = MailAccount(
        provider="eml",
        address="/data/mail/local-reply",
        auth_type="none",
        owner_user_id=owner.analyst_id,
        status="active",
    )
    db_session.add(local)
    db_session.flush()
    local_email = _email_row(
        db_session,
        local,
        hash_char="l",
        sender="Helpdesk <help@example.test>",
        subject="Local copy question",
        gmail_id="ignored",
    )
    local_email.gmail_thread_id = None
    db_session.flush()
    fake = FakeSendApi()
    monkeypatch.setattr(send_module, "build_gmail_api_client", lambda *_a, **_k: fake)
    headers = _headers(owner)

    replied = api_client.post(
        f"/api/v1/emails/{local_email.email_id}/reply",
        headers=headers,
        json={"body": "Answer from connected Gmail.", "confirmed": True},
    )
    assert replied.status_code == 200, replied.text
    assert len(fake.send_calls) == 1
    raw_b64, thread_id = fake.send_calls[0]
    assert thread_id is None
    sent = _decode_raw(raw_b64)
    assert sent["From"] == gmail.address
    assert sent["To"] == "help@example.test"
    assert sent["Subject"] == "Re: Local copy question"
    assert sent["In-Reply-To"] == "<l@example.test>"


def test_send_rate_limit_and_dedicated_rate_limiter(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = _user(db_session, "rate-send@example.com")
    account = _account(db_session, user)
    email_row = _email_row(db_session, account, hash_char="r")
    fake = FakeSendApi()
    limiter = SendRateLimiter(per_minute=1, per_hour=10, clock=lambda: 100.0)
    service = GmailSendService(
        db_session,
        rate_limiter=limiter,
        client_factory=lambda _account: fake,
    )
    first = service.reply(user, email_row.email_id, ReplyInput(body="first"), confirmed=True)
    assert first.message_id == "sent-1"
    with pytest.raises(GmailSendError) as limited:
        service.reply(user, email_row.email_id, ReplyInput(body="second"), confirmed=True)
    assert limited.value.reason == "rate_limited"
    assert len(fake.send_calls) == 1

    with pytest.raises(GmailSendError) as unconfirmed:
        service.compose(
            user,
            ComposeInput(to=("bob@example.com",), body="hi"),
            confirmed=False,
        )
    assert unconfirmed.value.reason == "confirmation_required"


def test_analyzer_worker_and_report_code_never_sends_email() -> None:
    root = Path(__file__).resolve().parents[1] / "app"
    for folder in ("analyzers", "workers", "reports"):
        for path in (root / folder).rglob("*.py"):
            source = path.read_text(encoding="utf-8")
            assert "send_message" not in source, path
            assert "GmailSendService" not in source, path
            assert "emails/compose" not in source, path
