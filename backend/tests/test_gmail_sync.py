from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings, get_settings
from app.core.crypto import encrypt_secret
from app.db.models import (
    Analyst,
    Email,
    MailAccount,
    MailboxActionAudit,
    ThreatReport,
)
from app.gmail.client import GmailApiError
from app.gmail.sync import GmailSyncError, GmailSyncService
from sqlalchemy import func, select
from sqlalchemy.orm import Session

ALL_SCOPES = (
    "openid email profile "
    "https://www.googleapis.com/auth/gmail.modify "
    "https://www.googleapis.com/auth/gmail.labels "
    "https://www.googleapis.com/auth/gmail.send"
)


def _raw(subject: str, message_id: str, body: str) -> bytes:
    return (
        f"From: Sender <sender@example.test>\r\n"
        f"To: owner@example.test\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: <{message_id}@example.test>\r\n"
        "\r\n"
        f"{body}"
    ).encode()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _make_user(session: Session, email: str) -> Analyst:
    user = Analyst(name="Sync User", email=email, role="user", password_hash="not-used")
    session.add(user)
    session.flush()
    return user


def _make_gmail_account(session: Session, user: Analyst) -> MailAccount:
    account = MailAccount(
        provider="gmail",
        address=user.email,
        auth_type="oauth",
        owner_user_id=user.analyst_id,
        gmail_account_id=f"google-sub-{user.analyst_id}",
        status="active",
        refresh_token_encrypted=encrypt_secret("refresh-token"),
        access_token_encrypted=encrypt_secret("access-token"),
        granted_scopes=ALL_SCOPES,
        token_expires_at=datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1),
        sync_status="idle",
    )
    session.add(account)
    session.flush()
    return account


@pytest.fixture
def mail_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("LINK_FAST_CHECKS_LIVE", "false")
    monkeypatch.setenv("LIVE_LINK_RENDERING", "false")
    monkeypatch.setenv("SANDBOX_ENABLED", "false")
    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


class FakeGmailApi:
    def __init__(self) -> None:
        self.profile_history = "100"
        self.profile_error: Exception | None = None
        self.full_ids: list[str] = ["m1", "m2"]
        self.history_map: dict[str, list[str]] = {}
        self.history_error: Exception | None = None
        self.messages: dict[str, dict[str, Any]] = {
            "m1": {
                "raw": _b64(_raw("Clean hello", "m1", "Hello team, meeting notes.")),
                "threadId": "t1",
                "labelIds": ["INBOX", "UNREAD"],
            },
            "m2": {
                "raw": _b64(
                    _raw(
                        "URGENT verify account",
                        "m2",
                        "Verify your account password immediately. https://paypa1.example/login",
                    )
                ),
                "threadId": "t2",
                "labelIds": ["INBOX"],
            },
        }
        self.watch_calls: list[str] = []
        self.watch_response: dict[str, Any] = {"historyId": "300", "expiration": "9999999999999"}
        self.history_calls: list[str] = []
        self.list_calls: int = 0

    def profile(self) -> dict[str, Any]:
        if self.profile_error is not None:
            raise self.profile_error
        return {"emailAddress": "user@example.com", "historyId": self.profile_history}

    def list_messages(self, **_kwargs: Any) -> dict[str, Any]:
        self.list_calls += 1
        return {"messages": [{"id": item} for item in self.full_ids]}

    def list_history(self, start_history_id: str, **_kwargs: Any) -> dict[str, Any]:
        self.history_calls.append(start_history_id)
        if self.history_error is not None:
            raise self.history_error
        ids = self.history_map.get(start_history_id, [])
        return {
            "history": [{"messagesAdded": [{"message": {"id": message_id}}]} for message_id in ids]
        }

    def get_message_raw(self, message_id: str) -> dict[str, Any]:
        return self.messages[message_id]

    def watch(self, topic_name: str, **_kwargs: Any) -> dict[str, Any]:
        self.watch_calls.append(topic_name)
        return self.watch_response


def test_gmail_full_sync_incremental_sync_duplicates_and_ownership(
    db_session: Session, mail_store: Path
) -> None:
    user = _make_user(db_session, "gmail-user@example.com")
    account = _make_gmail_account(db_session, user)
    fake = FakeGmailApi()
    settings = Settings(
        _env_file=None,
        mail_store_dir=str(mail_store),
        gmail_sync_max_pages=5,
        gmail_sync_max_messages=50,
    )
    service = GmailSyncService(
        db_session,
        settings=settings,
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
    )

    first = service.sync_account(account)
    assert first.mode == "full"
    assert first.received == 2
    assert first.created == 2
    assert first.analyzed == 2
    assert first.duplicates == 0
    assert account.history_cursor == "100"
    assert account.sync_status == "ok"
    assert account.last_error is None
    assert account.last_sync is not None
    assert account.sync_total == 2
    assert account.sync_processed == 2
    assert account.analysis_total == 2
    assert account.analysis_processed == 2
    assert account.sync_phase is None

    emails = db_session.scalars(
        select(Email).where(Email.account_id == account.account_id).order_by(Email.email_id)
    ).all()
    assert [email.gmail_message_id for email in emails] == ["m1", "m2"]
    assert [email.gmail_thread_id for email in emails] == ["t1", "t2"]
    assert all(email.folder == "inbox" for email in emails)
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 2
    assert all(row.account_id == account.account_id and row.folder == "inbox" for row in emails)
    # The phishing-like sample is analyzed (not left unreported) and owned by the user.
    reports = db_session.scalars(select(ThreatReport).order_by(ThreatReport.report_id)).all()
    assert all(not report.is_incomplete for report in reports)

    # Incremental history sync from the stored cursor adds only the new message.
    fake.profile_history = "150"
    fake.history_map = {"100": ["m3"]}
    fake.messages["m3"] = {
        "raw": _b64(_raw("New mail", "m3", "Follow up on the project.")),
        "threadId": "t3",
        "labelIds": ["INBOX"],
    }
    fake.full_ids.append("m3")
    second = service.sync_account(account)
    assert second.mode == "history"
    assert second.received == 1
    assert second.created == 1
    assert second.analyzed == 1
    assert fake.history_calls == ["100"]
    assert account.history_cursor == "150"
    assert db_session.scalar(select(func.count()).select_from(Email)) == 3
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 3

    # Duplicate notification for an already-synced message creates no duplicates.
    fake.profile_history = "160"
    fake.history_map = {"150": ["m3"]}
    third = service.sync_account(account)
    assert third.mode == "history"
    assert third.created == 0
    assert third.duplicates == 1
    assert third.analyzed == 0
    assert db_session.scalar(select(func.count()).select_from(Email)) == 3
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 3

    # Expired history cursor falls back to a full resync without duplicates.
    account.history_cursor = "100"
    db_session.flush()
    fake.history_error = GmailApiError("http_404", 404)
    fake.profile_history = "200"
    calls_before = fake.list_calls
    fallback = service.sync_account(account)
    assert fallback.mode == "full"
    assert fake.list_calls == calls_before + 1
    assert fallback.created == 0
    assert fallback.duplicates == 3
    assert db_session.scalar(select(func.count()).select_from(Email)) == 3
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 3
    assert account.history_cursor == "200"


def test_gmail_sync_failure_is_recorded_without_fake_success(
    db_session: Session, mail_store: Path
) -> None:
    user = _make_user(db_session, "gmail-fail@example.com")
    account = _make_gmail_account(db_session, user)
    fake = FakeGmailApi()
    fake.profile_error = GmailApiError("connection_failed")
    settings = Settings(_env_file=None, mail_store_dir=str(mail_store))
    service = GmailSyncService(
        db_session,
        settings=settings,
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
    )
    with pytest.raises(GmailSyncError) as excinfo:
        service.sync_account(account)
    assert excinfo.value.reason == "connection_failed"
    assert account.sync_status == "error"
    assert account.last_error is not None
    assert "connection_failed" in account.last_error
    assert "access-token" not in account.last_error
    assert "refresh-token" not in account.last_error
    assert db_session.scalar(select(func.count()).select_from(Email)) == 0

    not_connected = MailAccount(
        provider="gmail", address="x@example.com", auth_type="oauth", status="disconnected"
    )
    with pytest.raises(GmailSyncError) as missing:
        service.sync_account(not_connected)
    assert missing.value.reason == "not_connected"


def test_gmail_watch_and_renewal(db_session: Session, mail_store: Path) -> None:
    user = _make_user(db_session, "watch-user@example.com")
    account = _make_gmail_account(db_session, user)
    fake = FakeGmailApi()
    settings = Settings(
        _env_file=None,
        mail_store_dir=str(mail_store),
        gmail_pubsub_topic="projects/demo/topics/gmail",
        gmail_watch_renew_before_hours=24,
    )
    service = GmailSyncService(
        db_session,
        settings=settings,
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
    )
    assert service.ensure_watch(account, client=fake) is True  # type: ignore[arg-type]
    assert fake.watch_calls == ["projects/demo/topics/gmail"]
    assert account.watch_expires_at is not None
    assert account.watch_expires_at > datetime.now(UTC).replace(tzinfo=None)
    audit = db_session.scalar(
        select(MailboxActionAudit).where(MailboxActionAudit.action == "gmail_watch")
    )
    assert audit is not None

    # Expiring watch is renewed; a fresh watch is left alone.
    other = _make_user(db_session, "watch-other@example.com")
    fresh = _make_gmail_account(db_session, other)
    fresh.address = "watch-fresh@example.com"
    fresh.watch_expires_at = datetime.now(UTC).replace(tzinfo=None) + timedelta(days=6)
    account.watch_expires_at = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=2)
    db_session.flush()
    summary = service.renew_expiring_watches()
    assert summary.checked == 2
    assert summary.renewed == 1
    assert summary.failed == 0
    assert len(fake.watch_calls) == 2

    no_topic = GmailSyncService(
        db_session,
        settings=Settings(_env_file=None, mail_store_dir=str(mail_store), gmail_pubsub_topic=""),
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
    )
    assert no_topic.ensure_watch(account) is False
    assert no_topic.renew_expiring_watches().checked == 0


def test_gmail_sync_maps_sent_mail_to_sent_folder_without_analysis(
    db_session: Session, mail_store: Path
) -> None:
    user = _make_user(db_session, "sent-owner@example.com")
    account = _make_gmail_account(db_session, user)
    fake = FakeGmailApi()
    fake.full_ids = ["m1", "m-sent"]
    raw = (
        f"From: {user.email}\r\n"
        "To: Friend <friend@example.test>\r\n"
        "Cc: copy@example.test\r\n"
        "Subject: Sent hello\r\n"
        "Message-ID: <sent1@example.test>\r\n"
        "\r\n"
        "Sent body text."
    ).encode()
    fake.messages["m-sent"] = {
        "raw": _b64(raw),
        "threadId": "t-sent",
        "labelIds": ["SENT"],
    }
    settings = Settings(
        _env_file=None,
        mail_store_dir=str(mail_store),
        gmail_sync_max_pages=5,
        gmail_sync_max_messages=50,
    )
    service = GmailSyncService(
        db_session,
        settings=settings,
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
    )
    summary = service.sync_account(account)
    assert summary.created == 2
    sent = db_session.scalar(
        select(Email).where(
            Email.account_id == account.account_id,
            Email.gmail_message_id == "m-sent",
        )
    )
    assert sent is not None
    assert sent.folder == "sent"
    assert sent.is_read is True
    assert sent.read_at is not None
    assert sent.status == "done"
    assert sent.recipients is not None
    assert "friend@example.test" in sent.recipients
    assert "copy@example.test" in sent.recipients
    assert "Sent body" in (sent.body or "")
    sent_reports = db_session.scalar(
        select(func.count()).select_from(ThreatReport).where(ThreatReport.email_id == sent.email_id)
    )
    assert sent_reports == 0
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 1


def test_gmail_sync_isolates_one_bad_message_and_continues(
    db_session: Session, mail_store: Path
) -> None:
    user = _make_user(db_session, "sync-isolation@example.com")
    account = _make_gmail_account(db_session, user)
    fake = FakeGmailApi()
    # m1 raises KeyError on get_message_raw; m2 must still be ingested and report saved.
    fake.full_ids = ["missing-message", "m2"]
    settings = Settings(
        _env_file=None,
        mail_store_dir=str(mail_store),
        gmail_sync_max_pages=5,
        gmail_sync_max_messages=50,
    )
    service = GmailSyncService(
        db_session,
        settings=settings,
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
    )
    summary = service.sync_account(account)
    assert summary.failed == 1
    assert summary.created == 1
    assert summary.analyzed == 1
    assert summary.received == 2
    emails = db_session.scalars(select(Email).where(Email.account_id == account.account_id)).all()
    assert [email.gmail_message_id for email in emails] == ["m2"]
    assert account.sync_status == "ok"
    assert account.history_cursor == "100"


def test_gmail_sync_ingests_whole_batch_into_unverified_before_analysis(
    db_session: Session, mail_store: Path
) -> None:
    from app.gmail.sync import GmailSyncService
    from app.reports.pipeline import run_analysis_pipeline

    user = _make_user(db_session, "bulk-sync@example.com")
    account = _make_gmail_account(db_session, user)
    fake = FakeGmailApi()
    fake.full_ids = ["m1", "m2", "m3"]
    fake.messages["m3"] = {
        "raw": _b64(_raw("Third mail", "m3", "Latest message body.")),
        "threadId": "t3",
        "labelIds": ["INBOX", "UNREAD"],
    }
    observed: list[tuple[int, str, str | None]] = []

    def runner(session: Session, email_id: int) -> dict[str, Any]:
        from app.db.models import Email as EmailRow
        from app.db.models import MailAccount as MailAccountRow

        pending = session.scalar(
            select(func.count())
            .select_from(EmailRow)
            .where(EmailRow.account_id == account.account_id, EmailRow.folder == "unverified")
        )
        email_row = session.get(EmailRow, email_id)
        acc = session.get(MailAccountRow, account.account_id)
        observed.append((int(pending or 0), email_row.folder if email_row else "", acc.sync_phase))
        return run_analysis_pipeline(session, email_id)

    service = GmailSyncService(
        db_session,
        settings=Settings(
            _env_file=None,
            mail_store_dir=str(mail_store),
            gmail_sync_max_pages=5,
            gmail_sync_max_messages=50,
        ),
        client_factory=lambda _account: fake,  # type: ignore[arg-type]
        pipeline_runner=runner,
    )
    summary = service.sync_account(account)
    assert summary.created == 3
    assert summary.analyzed == 3
    assert [item[0] for item in observed] == [3, 2, 1]
    assert all(item[1] == "unverified" for item in observed)
    assert all(item[2] == "analysing" for item in observed)
    remaining = db_session.scalar(
        select(func.count())
        .select_from(Email)
        .where(Email.account_id == account.account_id, Email.folder == "unverified")
    )
    assert remaining == 0
    assert account.sync_status == "ok"
    assert account.sync_phase is None
    assert account.sync_total == 3 and account.sync_processed == 3
    assert account.analysis_total == 3 and account.analysis_processed == 3


def test_gmail_status_exposes_progress_and_pending_analysis(
    db_session: Session,
) -> None:
    from app.gmail.service import GmailConnectionService

    user = _make_user(db_session, "status-progress@example.com")
    account = _make_gmail_account(db_session, user)
    account.sync_total = 86
    account.sync_processed = 12
    account.sync_phase = "syncing"
    account.analysis_total = 5
    account.analysis_processed = 2
    db_session.add(
        Email(
            account_id=account.account_id,
            message_id="<pending@example.test>",
            message_hash="e" * 64,
            status="parsed",
            folder="unverified",
        )
    )
    db_session.flush()
    status = GmailConnectionService(db_session)._account_status(account)
    assert status["sync_total"] == 86
    assert status["sync_processed"] == 12
    assert status["sync_phase"] == "syncing"
    assert status["analysis_total"] == 5
    assert status["analysis_processed"] == 2
    assert status["last_sync"] is None
