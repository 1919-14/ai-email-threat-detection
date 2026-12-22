"""Idempotent raw-email ingest: content hashing, raw storage and DB rows."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import Email, MailAccount
from app.ingest.connectors import MailConnector, MailTooLargeError
from app.ingest.storage import RawMailStore

logger = logging.getLogger(__name__)

UPLOAD_ACCOUNT_ADDRESS = "local-uploads@localhost"
UPLOAD_ACCOUNT_PROVIDER = "eml"
MESSAGE_ID_MAX_LENGTH = 512


@dataclass(frozen=True)
class IngestResult:
    email: Email
    created: bool


@dataclass(frozen=True)
class IngestSummary:
    received: int
    created: int
    duplicates: int
    skipped: int


def compute_message_hash(raw_bytes: bytes) -> str:
    """SHA-256 hex digest of the exact raw MIME bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def extract_message_id(raw_bytes: bytes, fallback: str) -> str:
    """Return the unfolded Message-ID header, or ``fallback`` when absent/unusable.

    Uses the permissive ``compat32`` policy so a folded (or slightly malformed)
    Message-ID is kept whole and normalised to single spaces instead of being
    truncated by the strict header parser.
    """
    value: object | None = None
    try:
        headers = BytesHeaderParser(policy=policy.compat32).parsebytes(raw_bytes)
        value = headers.get("Message-ID")
    except (ValueError, TypeError, IndexError, UnicodeError):
        value = None
    if value is None:
        return fallback
    cleaned = " ".join(str(value).split())
    if not cleaned:
        return fallback
    return cleaned[:MESSAGE_ID_MAX_LENGTH]


def get_or_create_upload_account(session: Session) -> MailAccount:
    """Return the built-in account used for local uploads, creating it if needed."""
    account = session.scalar(
        select(MailAccount).where(MailAccount.address == UPLOAD_ACCOUNT_ADDRESS)
    )
    if account is not None:
        return account

    candidate = MailAccount(
        provider=UPLOAD_ACCOUNT_PROVIDER,
        address=UPLOAD_ACCOUNT_ADDRESS,
        auth_type="none",
        status="active",
    )
    try:
        with session.begin_nested():
            session.add(candidate)
            session.flush()
    except IntegrityError:
        existing = session.scalar(
            select(MailAccount).where(MailAccount.address == UPLOAD_ACCOUNT_ADDRESS)
        )
        if existing is None:
            raise
        return existing
    return candidate


def _find_existing(session: Session, account_id: int, message_hash: str) -> Email | None:
    return session.scalar(
        select(Email).where(Email.account_id == account_id, Email.message_hash == message_hash)
    )


def ingest_raw_email(
    session: Session,
    account: MailAccount,
    raw_bytes: bytes,
    *,
    store: RawMailStore | None = None,
) -> IngestResult:
    """Store raw MIME and insert an ``email`` row exactly once per (account, hash).

    Caller owns the transaction (we only flush / use a savepoint); the route or
    task commits. Returns ``created=False`` with the existing row on duplicates.
    """
    settings = get_settings()
    if not raw_bytes:
        raise ValueError("Raw MIME content is empty")
    if len(raw_bytes) > settings.max_email_bytes:
        raise MailTooLargeError(
            f"Email exceeds the maximum size of {settings.max_email_bytes} bytes"
        )

    message_hash = compute_message_hash(raw_bytes)
    raw_store = store or RawMailStore(settings.mail_store_dir)

    existing = _find_existing(session, account.account_id, message_hash)
    if existing is not None:
        if not existing.raw_path or not Path(existing.raw_path).is_file():
            existing.raw_path = str(raw_store.save(account.account_id, message_hash, raw_bytes))
            session.flush()
        return IngestResult(email=existing, created=False)

    # Content-addressed write is safe to repeat; a later failed insert leaves at
    # most an unreferenced file that a resync will reuse.
    raw_path = raw_store.save(account.account_id, message_hash, raw_bytes)
    email_row = Email(
        account_id=account.account_id,
        message_id=extract_message_id(raw_bytes, message_hash),
        message_hash=message_hash,
        raw_path=str(raw_path),
        status="fetched",
    )
    try:
        with session.begin_nested():
            session.add(email_row)
            session.flush()
    except IntegrityError:
        existing = _find_existing(session, account.account_id, message_hash)
        if existing is None:
            raise
        return IngestResult(email=existing, created=False)
    return IngestResult(email=email_row, created=True)


def ingest_connector_emails(
    session: Session,
    connector: MailConnector,
    account: MailAccount,
    *,
    store: RawMailStore | None = None,
) -> IngestSummary:
    """Ingest everything a connector yields for ``account``; resyncs are no-ops."""
    received = created = duplicates = skipped = 0
    for incoming in connector.fetch_new_emails():
        received += 1
        try:
            result = ingest_raw_email(session, account, incoming.raw_bytes, store=store)
        except MailTooLargeError:
            skipped += 1
            logger.warning(
                "email_skipped_oversize",
                extra={"account_id": account.account_id, "source_name": incoming.source_name},
            )
            continue
        if result.created:
            created += 1
        else:
            duplicates += 1
    return IngestSummary(received=received, created=created, duplicates=duplicates, skipped=skipped)
