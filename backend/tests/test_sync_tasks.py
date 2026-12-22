from __future__ import annotations

import base64
import hashlib
import io
import logging
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from app.core.config import get_settings
from app.core.crypto import encrypt_secret
from app.db.models import Attachment, Email, Link, MailAccount
from app.ingest.connectors import EmlFolderConnector
from app.ingest.factory import ConnectorConfigError, build_connector
from app.ingest.gmail_connector import GmailConnector
from app.ingest.imap_connector import ImapConnector
from app.ingest.service import ingest_raw_email
from app.ingest.storage import RawMailStore
from app.ingest.sync import sync_account
from app.workers import tasks
from app.workers.celery_app import celery_app
from sqlalchemy import func, select
from sqlalchemy.orm import Session

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"inline-image-payload"
PDF_BYTES = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"


def _b64(data: bytes) -> str:
    return base64.encodebytes(data).decode("ascii").replace("\n", "\r\n").strip()


def _email_with_links_and_attachment() -> bytes:
    html = (
        '<html><body><p>Please <a href="https://evil.example/login">'
        "https://www.paypal.com/signin</a></p></body></html>"
    )
    return (
        "From: Attacker <attacker@evil.example>\r\n"
        "To: victim@example.test\r\n"
        "Subject: Account limited\r\n"
        "Date: Wed, 23 Dec 2026 09:00:00 +0000\r\n"
        "Message-ID: <sync-1@evil.example>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix-bound"\r\n'
        "\r\n"
        "--mix-bound\r\n"
        'Content-Type: multipart/alternative; boundary="alt-bound"\r\n'
        "\r\n"
        "--alt-bound\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "Visit https://plain.example/path to verify.\r\n"
        "--alt-bound\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n'
        "\r\n"
        f"{html}\r\n"
        "--alt-bound--\r\n"
        "--mix-bound\r\n"
        'Content-Type: text/plain; name="../../escape.txt"\r\n'
        'Content-Disposition: attachment; filename="../../escape.txt"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{_b64(b'hello attachment')}\r\n"
        "--mix-bound\r\n"
        'Content-Type: image/png; name="logo.png"\r\n'
        "Content-ID: <logo@example.test>\r\n"
        'Content-Disposition: inline; filename="logo.png"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{_b64(PNG_BYTES)}\r\n"
        "--mix-bound--\r\n"
    ).encode()


def _zip_bomb_email() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.txt", b"0" * (5 * 1024 * 1024))
    return (
        "From: attacker@evil.example\r\n"
        "Subject: Bomb\r\n"
        "Message-ID: <sync-bomb@evil.example>\r\n"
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
        f"{_b64(buffer.getvalue())}\r\n"
        "--mix-bound--\r\n"
    ).encode()


def _many_links_email() -> bytes:
    anchors = "".join(f'<a href="https://host{i}.example/verify">link {i}</a> ' for i in range(60))
    return (
        "From: bulk@example.test\r\n"
        "Subject: Many links\r\n"
        "Message-ID: <sync-many@example.test>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n'
        "\r\n"
        f"<html><body>{anchors}</body></html>\r\n"
    ).encode()


@pytest.fixture
def mail_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


def _eml_account(session: Session, folder: Path) -> MailAccount:
    account = MailAccount(provider="eml", address=str(folder), auth_type="none")
    session.add(account)
    session.flush()
    return account


def test_sync_account_ingests_parses_and_extracts_idempotently(
    db_session: Session, mail_store: Path, tmp_path: Path
) -> None:
    folder = tmp_path / "inbox"
    folder.mkdir()
    (folder / "msg1.eml").write_bytes(_email_with_links_and_attachment())
    account = _eml_account(db_session, folder)

    first = sync_account(db_session, account)
    first_sync = account.last_sync

    assert first.received == 1
    assert first.created == 1
    assert first.parsed == 1
    assert first.failed == 0
    assert first.duplicates == 0
    assert first_sync is not None

    email_row = db_session.scalar(select(Email).where(Email.account_id == account.account_id))
    assert email_row is not None
    assert email_row.status == "parsed"
    assert email_row.subject == "Account limited"
    assert email_row.parse_error is None
    assert email_row.body is not None
    assert "https://plain.example/path" in email_row.body

    links = db_session.scalars(
        select(Link).where(Link.email_id == email_row.email_id).order_by(Link.link_id)
    ).all()
    by_url = {link.url: link for link in links}
    assert set(by_url) == {
        "https://evil.example/login",
        "https://plain.example/path",
    }
    mismatched = by_url["https://evil.example/login"]
    assert mismatched.anchor_text == "https://www.paypal.com/signin"
    assert mismatched.domain == "evil.example"
    assert mismatched.is_domain_mismatch is True
    plain = by_url["https://plain.example/path"]
    assert plain.anchor_text is None
    assert plain.is_domain_mismatch is False

    attachments = db_session.scalars(
        select(Attachment).where(Attachment.email_id == email_row.email_id)
    ).all()
    assert len(attachments) == 2
    by_type = {item.file_type: item for item in attachments}
    assert set(by_type) == {"text/plain", "image/png"}

    text_att = by_type["text/plain"]
    assert text_att.is_inline_image is False
    assert text_att.sha256 == hashlib.sha256(b"hello attachment").hexdigest()
    assert text_att.size == len(b"hello attachment")
    assert text_att.file_name is not None
    assert "/" not in text_att.file_name and "\\" not in text_att.file_name
    assert text_att.file_name.endswith("escape.txt")
    text_path = Path(text_att.file_path or "")
    assert text_path.is_relative_to(mail_store.resolve())
    assert text_path.name == f"{text_att.sha256}.txt"
    assert text_path.read_bytes() == b"hello attachment"
    assert not (tmp_path / "escape.txt").exists()

    image_att = by_type["image/png"]
    assert image_att.is_inline_image is True
    assert image_att.sha256 == hashlib.sha256(PNG_BYTES).hexdigest()
    image_path = Path(image_att.file_path or "")
    assert image_path.is_relative_to(mail_store.resolve())
    assert image_path.name == f"{image_att.sha256}.png"
    assert image_path.read_bytes() == PNG_BYTES

    # Resync against the same folder creates nothing new.
    second = sync_account(db_session, account)

    assert second.created == 0
    assert second.duplicates == 1
    assert second.parsed == 0
    assert account.last_sync is not None and account.last_sync >= first_sync
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1
    assert db_session.scalar(select(func.count()).select_from(Link)) == 2
    assert db_session.scalar(select(func.count()).select_from(Attachment)) == 2


def test_sync_account_records_zip_bomb_as_failed_without_extraction(
    db_session: Session, mail_store: Path, tmp_path: Path
) -> None:
    folder = tmp_path / "inbox"
    folder.mkdir()
    (folder / "bomb.eml").write_bytes(_zip_bomb_email())
    account = _eml_account(db_session, folder)

    result = sync_account(db_session, account)

    assert result.created == 1
    assert result.parsed == 0
    assert result.failed == 1
    row = db_session.scalar(select(Email))
    assert row is not None
    assert row.status == "failed"
    assert row.parse_error is not None
    assert row.parse_error.startswith("zip_bomb: archive_ratio_exceeded")
    assert db_session.scalar(select(func.count()).select_from(Attachment)) == 0
    assert db_session.scalar(select(func.count()).select_from(Link)) == 0


def test_sync_account_caps_links_and_logs_truncation(
    db_session: Session,
    mail_store: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    folder = tmp_path / "inbox"
    folder.mkdir()
    (folder / "many.eml").write_bytes(_many_links_email())
    account = _eml_account(db_session, folder)

    with caplog.at_level(logging.INFO, logger="app.extraction.service"):
        result = sync_account(db_session, account)

    assert result.parsed == 1
    assert db_session.scalar(select(func.count()).select_from(Link)) == 50
    truncated = [r for r in caplog.records if r.getMessage() == "email_links_truncated"]
    assert len(truncated) == 1
    assert truncated[0].links_total == 60
    assert truncated[0].links_kept == 50


def test_sync_account_with_session_and_missing_account(db_session: Session) -> None:
    missing = tasks.sync_account_with_session(db_session, 999_999)
    assert missing == {"account_id": 999_999, "status": "not_found"}


def test_sync_account_task_uses_session_scope_and_reports_errors(
    db_session: Session,
    mail_store: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    @contextmanager
    def scope() -> Iterator[Session]:
        yield db_session

    monkeypatch.setattr(tasks, "session_scope", scope)
    folder = tmp_path / "inbox"
    folder.mkdir()
    (folder / "msg.eml").write_bytes(
        b"From: a@example.test\r\nSubject: Hi\r\nMessage-ID: <task-1@example.test>\r\n\r\n"
        b"body https://plain.example/x"
    )
    account = _eml_account(db_session, folder)

    ok_result = tasks.sync_account_task(account.account_id)

    assert ok_result["status"] == "ok"
    assert ok_result["account_id"] == account.account_id
    assert ok_result["created"] == 1

    broken = MailAccount(provider="pop3", address="x@example.test", auth_type="none")
    db_session.add(broken)
    db_session.flush()
    with caplog.at_level(logging.ERROR, logger="app.workers.tasks"):
        error_result = tasks.sync_account_task(broken.account_id)

    assert error_result == {
        "account_id": broken.account_id,
        "status": "error",
        "error": "ConnectorConfigError",
    }
    failed = [r for r in caplog.records if r.getMessage() == "account_sync_failed"]
    assert len(failed) == 1


def test_parse_email_task_and_missing_email(
    db_session: Session,
    mail_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    @contextmanager
    def scope() -> Iterator[Session]:
        yield db_session

    monkeypatch.setattr(tasks, "session_scope", scope)
    queued: list[int] = []
    monkeypatch.setattr(tasks, "enqueue_email_analysis", queued.append)
    account = MailAccount(provider="eml", address="upload@example.test", auth_type="none")
    db_session.add(account)
    db_session.flush()
    result = ingest_raw_email(
        db_session,
        account,
        b"From: a@example.test\r\nSubject: Parse me\r\nMessage-ID: <parse-task-1@x>\r\n\r\n"
        b"See https://example.test/a",
        store=RawMailStore(get_settings().mail_store_dir),
    )

    parsed = tasks.parse_email_task(result.email.email_id)

    assert parsed["email_id"] == result.email.email_id
    assert parsed["status"] == "parsed"
    assert parsed["error"] is None
    assert queued == [result.email.email_id]
    db_session.refresh(result.email)
    assert result.email.status == "parsed"
    links = db_session.scalars(select(Link).where(Link.email_id == result.email.email_id)).all()
    assert [link.url for link in links] == ["https://example.test/a"]
    assert tasks.parse_email_task(999_999) == {"email_id": 999_999, "status": "not_found"}
    assert queued == [result.email.email_id]  # missing email does not enqueue analysis


def test_sync_all_accounts_queues_only_active_accounts_and_survives_enqueue_errors(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    @contextmanager
    def scope() -> Iterator[Session]:
        yield db_session

    monkeypatch.setattr(tasks, "session_scope", scope)
    active = MailAccount(provider="eml", address="/inbox/active", auth_type="none")
    paused = MailAccount(
        provider="eml", address="/inbox/paused", auth_type="none", status="disabled"
    )
    db_session.add_all([active, paused])
    db_session.flush()

    queued: list[int] = []
    monkeypatch.setattr(tasks, "enqueue_account_sync", queued.append)

    result = tasks.sync_all_accounts()

    assert result == {"accounts": 1, "queued": 1}
    assert queued == [active.account_id]

    def _fail(account_id: int) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(tasks, "enqueue_account_sync", _fail)
    with caplog.at_level(logging.ERROR, logger="app.workers.tasks"):
        failed = tasks.sync_all_accounts()

    assert failed == {"accounts": 1, "queued": 0}
    assert any(r.getMessage() == "sync_enqueue_failed" for r in caplog.records)


def test_enqueue_account_sync_publishes_without_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    class FakeTask:
        def apply_async(self, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(tasks, "sync_account_task", FakeTask())
    tasks.enqueue_account_sync(7)

    assert calls == [{"args": [7], "retry": False}]


def test_celery_beat_schedules_periodic_mailbox_sync() -> None:
    entry = celery_app.conf.beat_schedule["sync-mailboxes"]
    assert entry["task"] == "app.workers.tasks.sync_all_accounts"
    assert entry["schedule"] == timedelta(minutes=15)
    assert "app.workers.tasks" in celery_app.conf.include
    assert celery_app.conf.task_publish_retry is False
    assert tasks.ping() == "pong"


def test_build_connector_for_all_providers_and_misconfiguration(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    eml_account = MailAccount(provider="eml", address=str(tmp_path), auth_type="none")
    eml = build_connector(eml_account)
    assert isinstance(eml, EmlFolderConnector)
    assert eml.folder == tmp_path

    with pytest.raises(ConnectorConfigError):
        build_connector(MailAccount(provider="eml", address="", auth_type="none"))
    with pytest.raises(ConnectorConfigError):
        build_connector(MailAccount(provider="pop3", address="x", auth_type="none"))

    imap_secret = encrypt_secret("imap-plain-SECRET")
    imap_account = MailAccount(
        provider="imap",
        address="user@example.test",
        auth_type="password",
        secret_encrypted=imap_secret,
    )
    try:
        monkeypatch.setenv("IMAP_HOST", "imap.example.test")
        monkeypatch.setenv("IMAP_PORT", "1993")
        get_settings.cache_clear()
        imap = build_connector(imap_account)
    finally:
        monkeypatch.delenv("IMAP_HOST", raising=False)
        monkeypatch.delenv("IMAP_PORT", raising=False)
        get_settings.cache_clear()
    assert isinstance(imap, ImapConnector)
    assert imap.host == "imap.example.test"
    assert imap.port == 1993
    assert imap.username == "user@example.test"
    assert "imap-plain-SECRET" not in repr(imap)

    with pytest.raises(ConnectorConfigError):
        build_connector(imap_account)

    bad_secret_account = MailAccount(
        provider="imap",
        address="user@example.test",
        auth_type="password",
        secret_encrypted="not-a-fernet-token",
    )
    try:
        monkeypatch.setenv("IMAP_HOST", "imap.example.test")
        get_settings.cache_clear()
        with pytest.raises(ConnectorConfigError):
            build_connector(bad_secret_account)
    finally:
        monkeypatch.delenv("IMAP_HOST", raising=False)
        get_settings.cache_clear()

    no_secret_account = MailAccount(
        provider="imap", address="user@example.test", auth_type="password"
    )
    try:
        monkeypatch.setenv("IMAP_HOST", "imap.example.test")
        get_settings.cache_clear()
        with pytest.raises(ConnectorConfigError):
            build_connector(no_secret_account)
    finally:
        monkeypatch.delenv("IMAP_HOST", raising=False)
        get_settings.cache_clear()

    gmail_secret = encrypt_secret("gmail-refresh-SECRET")
    gmail_account = MailAccount(
        provider="gmail",
        address="user@gmail.com",
        auth_type="oauth",
        secret_encrypted=gmail_secret,
    )
    try:
        monkeypatch.setenv("GMAIL_CLIENT_ID", "cid")
        monkeypatch.setenv("GMAIL_CLIENT_SECRET", "csecret")
        get_settings.cache_clear()
        gmail = build_connector(gmail_account)
    finally:
        monkeypatch.delenv("GMAIL_CLIENT_ID", raising=False)
        monkeypatch.delenv("GMAIL_CLIENT_SECRET", raising=False)
        get_settings.cache_clear()
    assert isinstance(gmail, GmailConnector)
    assert "gmail-refresh-SECRET" not in repr(gmail)

    with pytest.raises(ConnectorConfigError):
        build_connector(gmail_account)
