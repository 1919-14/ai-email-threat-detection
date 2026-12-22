from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.db.models import Email, MailAccount
from app.ingest.connectors import (
    EmlFolderConnector,
    IncomingEmail,
    MailConnector,
    MailTooLargeError,
)
from app.ingest.service import (
    UPLOAD_ACCOUNT_ADDRESS,
    compute_message_hash,
    extract_message_id,
    get_or_create_upload_account,
    ingest_connector_emails,
    ingest_raw_email,
)
from app.ingest.storage import RawMailStore
from sqlalchemy import func, select
from sqlalchemy.orm import Session

RAW_WITH_ID = (
    b"Message-ID: <phish-001@example.com>\r\n"
    b"From: attacker@example.com\r\n"
    b"Subject: Verify your account\r\n"
    b"\r\n"
    b"Click here"
)


@pytest.fixture
def store(tmp_path: Path) -> RawMailStore:
    return RawMailStore(tmp_path / "mail")


@pytest.fixture
def account(db_session: Session) -> MailAccount:
    row = MailAccount(provider="eml", address="folder@example.com", auth_type="none")
    db_session.add(row)
    db_session.flush()
    return row


@pytest.fixture
def max_bytes(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[int], None]]:
    def _set(limit: int) -> None:
        monkeypatch.setenv("MAX_EMAIL_BYTES", str(limit))
        get_settings.cache_clear()

    yield _set
    get_settings.cache_clear()


def test_ingest_stores_raw_file_and_row_once(
    db_session: Session, account: MailAccount, store: RawMailStore
) -> None:
    first = ingest_raw_email(db_session, account, RAW_WITH_ID, store=store)
    second = ingest_raw_email(db_session, account, RAW_WITH_ID, store=store)

    assert first.created is True
    assert second.created is False
    assert second.email.email_id == first.email.email_id
    row = first.email
    expected_hash = hashlib.sha256(RAW_WITH_ID).hexdigest()
    assert row.message_hash == expected_hash
    assert row.message_id == "<phish-001@example.com>"
    assert row.status == "fetched"
    assert row.raw_path is not None
    raw_file = Path(row.raw_path)
    assert raw_file.read_bytes() == RAW_WITH_ID
    assert raw_file.is_relative_to(store.base_dir)
    assert raw_file == store.path_for(account.account_id, expected_hash)
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1


def test_same_raw_content_in_different_accounts_is_not_a_duplicate(
    db_session: Session, account: MailAccount, store: RawMailStore
) -> None:
    other = MailAccount(provider="eml", address="other@example.com", auth_type="none")
    db_session.add(other)
    db_session.flush()

    first = ingest_raw_email(db_session, account, RAW_WITH_ID, store=store)
    second = ingest_raw_email(db_session, other, RAW_WITH_ID, store=store)

    assert first.created is True
    assert second.created is True
    assert second.email.email_id != first.email.email_id
    assert second.email.message_hash == first.email.message_hash
    assert db_session.scalar(select(func.count()).select_from(Email)) == 2


def test_duplicate_ingest_restores_missing_raw_file(
    db_session: Session, account: MailAccount, store: RawMailStore
) -> None:
    first = ingest_raw_email(db_session, account, RAW_WITH_ID, store=store)
    assert first.email.raw_path is not None
    Path(first.email.raw_path).unlink()

    second = ingest_raw_email(db_session, account, RAW_WITH_ID, store=store)

    assert second.created is False
    assert Path(first.email.raw_path).read_bytes() == RAW_WITH_ID
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1


def test_message_id_falls_back_to_hash_and_is_truncated() -> None:
    raw_no_id = b"Subject: No id\r\n\r\nhello"
    digest = compute_message_hash(raw_no_id)
    assert extract_message_id(raw_no_id, digest) == digest

    blank_id = b"Message-ID:   \r\nSubject: blank\r\n\r\nhello"
    assert extract_message_id(blank_id, digest) == digest

    long_id = b"Message-ID: <" + b"x" * 600 + b"@example.com>\r\n\r\nhello"
    extracted = extract_message_id(long_id, digest)
    assert len(extracted) == 512
    assert extracted.startswith("<xxx")

    folded = b"Message-ID: <folded\r\n   @example.com>\r\n\r\nhello"
    assert extract_message_id(folded, digest) == "<folded @example.com>"


def test_ingest_rejects_empty_and_oversize_without_side_effects(
    db_session: Session,
    account: MailAccount,
    store: RawMailStore,
    max_bytes: Callable[[int], None],
) -> None:
    max_bytes(32)

    with pytest.raises(ValueError, match="empty"):
        ingest_raw_email(db_session, account, b"", store=store)
    with pytest.raises(MailTooLargeError, match="32 bytes"):
        ingest_raw_email(db_session, account, RAW_WITH_ID, store=store)

    assert db_session.scalar(select(func.count()).select_from(Email)) == 0
    assert not store.base_dir.exists() or list(store.base_dir.rglob("*.eml")) == []


def test_get_or_create_upload_account_is_idempotent(db_session: Session) -> None:
    first = get_or_create_upload_account(db_session)
    second = get_or_create_upload_account(db_session)

    assert first.account_id == second.account_id
    assert first.address == UPLOAD_ACCOUNT_ADDRESS
    assert first.provider == "eml"
    assert first.auth_type == "none"
    assert first.status == "active"
    assert db_session.scalar(select(func.count()).select_from(MailAccount)) == 1


def test_eml_folder_ingest_is_idempotent_on_resync(
    db_session: Session, account: MailAccount, store: RawMailStore, tmp_path: Path
) -> None:
    folder = tmp_path / "inbox"
    folder.mkdir()
    (folder / "one.eml").write_bytes(RAW_WITH_ID)
    (folder / "two.eml").write_bytes(b"Message-ID: <two@example.com>\r\n\r\nsecond")
    (folder / "ignore.txt").write_text("not an email", encoding="utf-8")

    connector = EmlFolderConnector(folder, max_bytes=1024 * 1024)
    first = ingest_connector_emails(db_session, connector, account, store=store)
    second = ingest_connector_emails(db_session, connector, account, store=store)

    assert (first.received, first.created, first.duplicates, first.skipped) == (2, 2, 0, 0)
    assert (second.received, second.created, second.duplicates, second.skipped) == (2, 0, 2, 0)
    assert db_session.scalar(select(func.count()).select_from(Email)) == 2
    rows = db_session.scalars(select(Email).order_by(Email.email_id)).all()
    assert {row.message_id for row in rows} == {
        "<phish-001@example.com>",
        "<two@example.com>",
    }
    assert all(row.raw_path is not None and Path(row.raw_path).is_file() for row in rows)
    assert len(list(store.base_dir.rglob("*.eml"))) == 2


class _StaticConnector(MailConnector):
    def __init__(self, items: list[IncomingEmail]) -> None:
        self._items = items

    def fetch_new_emails(self) -> Iterator[IncomingEmail]:
        yield from self._items


def test_connector_ingest_counts_oversize_as_skipped(
    db_session: Session,
    account: MailAccount,
    store: RawMailStore,
    max_bytes: Callable[[int], None],
) -> None:
    max_bytes(16)
    connector = _StaticConnector(
        [
            IncomingEmail(raw_bytes=b"short mail", source_name="small.eml"),
            IncomingEmail(raw_bytes=b"x" * 100, source_name="big.eml"),
        ]
    )

    summary = ingest_connector_emails(db_session, connector, account, store=store)

    assert (summary.received, summary.created, summary.duplicates, summary.skipped) == (2, 1, 0, 1)
    row = db_session.scalar(select(Email))
    assert row is not None
    assert row.message_id == compute_message_hash(b"short mail")
