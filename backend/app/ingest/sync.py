"""Mailbox sync: fetch read-only, ingest idempotently, parse and extract."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session

from app.db.models import MailAccount
from app.extraction.attachments import AttachmentStore
from app.extraction.service import parse_and_extract_email
from app.ingest.connectors import MailConnector, MailTooLargeError
from app.ingest.factory import build_connector
from app.ingest.service import ingest_raw_email
from app.ingest.storage import RawMailStore

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SyncResult:
    account_id: int
    received: int = 0
    created: int = 0
    duplicates: int = 0
    skipped: int = 0
    parsed: int = 0
    failed: int = 0

    def as_dict(self) -> dict[str, int | str]:
        return {
            "account_id": self.account_id,
            "status": "ok",
            "received": self.received,
            "created": self.created,
            "duplicates": self.duplicates,
            "skipped": self.skipped,
            "parsed": self.parsed,
            "failed": self.failed,
        }


def sync_account(
    session: Session,
    account: MailAccount,
    *,
    connector: MailConnector | None = None,
    store: RawMailStore | None = None,
    attachment_store: AttachmentStore | str | Path | None = None,
) -> SyncResult:
    """Fetch everything from ``account``, ingest once and parse/extract new mail.

    The caller owns the transaction. ``last_sync`` is updated only after the
    connector iteration finishes without error.
    """
    active_connector = connector or build_connector(account)
    received = created = duplicates = skipped = parsed_ok = failed = 0

    for incoming in active_connector.fetch_new_emails():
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
        # New rows are parsed; an existing row left in `fetched` (e.g. a crash
        # between ingest and parse) is parsed here as well.
        if result.created or result.email.status == "fetched":
            outcome = parse_and_extract_email(
                session, result.email, attachment_store=attachment_store
            )
            if outcome.status == "parsed":
                parsed_ok += 1
            else:
                failed += 1

    account.last_sync = datetime.now(UTC).replace(tzinfo=None)
    session.flush()
    summary = SyncResult(
        account_id=account.account_id,
        received=received,
        created=created,
        duplicates=duplicates,
        skipped=skipped,
        parsed=parsed_ok,
        failed=failed,
    )
    logger.info(
        "mailbox_synced",
        extra={
            "account_id": account.account_id,
            "received_count": received,
            "created_count": created,
            "duplicate_count": duplicates,
            "skipped_count": skipped,
            "parsed_count": parsed_ok,
            "failed_count": failed,
        },
    )
    return summary
