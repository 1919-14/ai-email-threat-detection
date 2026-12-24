"""Gmail full/incremental sync, message ingestion and watch renewal."""

from __future__ import annotations

import base64
import binascii
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email import message_from_bytes
from email import policy as email_policy
from typing import Any

from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import Email, MailAccount, MailboxActionAudit, ThreatReport
from app.extraction.service import parse_and_extract_email
from app.gmail.client import GmailApiClient, GmailApiError
from app.gmail.factory import build_gmail_api_client
from app.ingest.service import ingest_raw_email
from app.reports.pipeline import run_analysis_pipeline

logger = logging.getLogger(__name__)

WATCH_FALLBACK_SECONDS = 7 * 24 * 60 * 60


class GmailSyncError(RuntimeError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class GmailSyncSummary:
    account_id: int
    mode: str
    received: int = 0
    created: int = 0
    duplicates: int = 0
    skipped: int = 0
    analyzed: int = 0
    failed: int = 0
    history_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "status": "ok",
            "mode": self.mode,
            "received": self.received,
            "created": self.created,
            "duplicates": self.duplicates,
            "skipped": self.skipped,
            "analyzed": self.analyzed,
            "failed": self.failed,
            "history_id": self.history_id,
        }


@dataclass
class WatchRenewSummary:
    checked: int = 0
    renewed: int = 0
    failed: int = 0
    details: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "checked": self.checked,
            "renewed": self.renewed,
            "failed": self.failed,
            "details": self.details[:20],
        }


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def decode_gmail_raw(encoded: str) -> bytes | None:
    if not isinstance(encoded, str) or not encoded:
        return None
    cleaned = "".join(encoded.split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        if "-" in padded or "_" in padded:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        return base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None


def extract_sent_recipients(raw: bytes) -> str | None:
    """Return the To/Cc header summary for a Gmail SENT-folder message."""
    try:
        message = message_from_bytes(raw, policy=email_policy.default)
        parts = [message.get("To"), message.get("Cc")]
        joined = ", ".join(str(part).strip() for part in parts if part and str(part).strip())
        return joined[:2048] or None
    except Exception:
        return None


def _expiration_datetime(value: Any, now: datetime) -> datetime:
    try:
        millis = int(str(value))
        if millis > 0:
            parsed = datetime.fromtimestamp(millis / 1000.0, tz=UTC).replace(tzinfo=None)
            if parsed > now:
                return parsed
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    return now + timedelta(seconds=WATCH_FALLBACK_SECONDS)


class GmailSyncService:
    def __init__(
        self,
        session: Session,
        *,
        settings: Settings | None = None,
        client_factory: Callable[[MailAccount], GmailApiClient] | None = None,
        oauth_client: Any = None,
        pipeline_runner: Callable[[Session, int], dict[str, Any]] = run_analysis_pipeline,
    ) -> None:
        self._session = session
        self._settings = settings or get_settings()
        self._client_factory = client_factory or (
            lambda account: build_gmail_api_client(
                self._session, account, settings=self._settings, oauth_client=oauth_client
            )
        )
        self._pipeline_runner = pipeline_runner

    def _full_message_ids(self, client: GmailApiClient) -> list[str]:
        ids: list[str] = []
        seen: set[str] = set()
        token: str | None = None
        max_messages = max(1, int(self._settings.gmail_sync_max_messages))
        for _ in range(max(1, int(self._settings.gmail_sync_max_pages))):
            payload = client.list_messages(max_results=100, page_token=token)
            entries = payload.get("messages")
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    message_id = entry.get("id")
                    if isinstance(message_id, str) and message_id and message_id not in seen:
                        seen.add(message_id)
                        ids.append(message_id)
                        if len(ids) >= max_messages:
                            return ids
            next_token = payload.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                break
            token = next_token
        return ids

    def _history_message_ids(self, client: GmailApiClient, start_history_id: str) -> list[str]:
        ids: list[str] = []
        seen: set[str] = set()
        token: str | None = None
        max_messages = max(1, int(self._settings.gmail_sync_max_messages))
        for _ in range(max(1, int(self._settings.gmail_sync_max_pages))):
            payload = client.list_history(start_history_id, max_results=100, page_token=token)
            history = payload.get("history")
            if isinstance(history, list):
                for record in history:
                    if not isinstance(record, dict):
                        continue
                    added = record.get("messagesAdded")
                    if not isinstance(added, list):
                        continue
                    for item in added:
                        if not isinstance(item, dict):
                            continue
                        message = item.get("message")
                        if not isinstance(message, dict):
                            continue
                        message_id = message.get("id")
                        if isinstance(message_id, str) and message_id and message_id not in seen:
                            seen.add(message_id)
                            ids.append(message_id)
                            if len(ids) >= max_messages:
                                return ids
            next_token = payload.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                break
            token = next_token
        return ids

    def _ingest_message(
        self, account: MailAccount, client: GmailApiClient, gmail_id: str
    ) -> tuple[bool, bool, bool, bool]:
        """Ingest+parse one Gmail message; return (created, duplicate, skipped, parse_failed).

        New received mail lands in the local ``unverified`` folder first and is
        analysed later (newest first) after the whole batch has been ingested.
        """
        existing = self._session.scalar(
            select(Email).where(
                Email.account_id == account.account_id,
                Email.gmail_message_id == gmail_id,
            )
        )
        if existing is not None:
            return False, True, False, False
        detail = client.get_message_raw(gmail_id)
        raw_encoded = detail.get("raw")
        if not isinstance(raw_encoded, str) or not raw_encoded:
            logger.warning("gmail_message_without_raw", extra={"message_id": gmail_id})
            return False, False, True, False
        raw = decode_gmail_raw(raw_encoded)
        if not raw:
            logger.warning("gmail_raw_decode_failed", extra={"message_id": gmail_id})
            return False, False, True, False
        if len(raw) > self._settings.max_email_bytes:
            logger.warning(
                "gmail_skipped_oversize",
                extra={"message_id": gmail_id, "size": len(raw)},
            )
            return False, False, True, False
        result = ingest_raw_email(self._session, account, raw)
        email_row = result.email
        label_ids = detail.get("labelIds")
        safe_labels = (
            [str(item) for item in label_ids if isinstance(item, str)]
            if isinstance(label_ids, list)
            else []
        )
        thread_id = detail.get("threadId")
        if not result.created:
            if email_row.gmail_message_id is None:
                email_row.gmail_message_id = gmail_id
                email_row.gmail_thread_id = thread_id if isinstance(thread_id, str) else None
                email_row.gmail_label_ids = safe_labels
                self._session.flush()
            return False, True, False, False

        is_sent = "SENT" in safe_labels and "INBOX" not in safe_labels
        email_row.gmail_message_id = gmail_id
        email_row.gmail_thread_id = thread_id if isinstance(thread_id, str) else None
        email_row.gmail_label_ids = safe_labels
        email_row.folder = "sent" if is_sent else "unverified"
        if is_sent:
            email_row.is_read = True
            email_row.read_at = utcnow()
            email_row.recipients = extract_sent_recipients(raw)
        self._session.flush()
        if email_row.status == "fetched":
            parse_and_extract_email(self._session, email_row)
        if email_row.status == "failed" or email_row.parse_error:
            email_row.folder = "inbox"
            self._session.flush()
            return True, False, False, True
        if is_sent:
            # Sent-folder mail is read, unanalyzed local history, never auto-routed.
            email_row.status = "done"
            email_row.folder = "sent"
            self._session.flush()
            return True, False, False, False
        return True, False, False, False

    def sync_account(
        self,
        account: MailAccount,
        *,
        history_id: str | None = None,
        full_resync: bool = False,
    ) -> GmailSyncSummary:
        if (account.provider or "").lower() != "gmail" or not account.refresh_token_encrypted:
            raise GmailSyncError("not_connected")
        account_id = account.account_id
        client = self._client_factory(account)
        account.sync_status = "syncing"
        account.last_error = None
        account.sync_total = None
        account.sync_processed = 0
        account.sync_started_at = utcnow()
        account.sync_phase = "syncing"
        account.analysis_total = None
        account.analysis_processed = None
        self._session.flush()
        # Commit the status immediately: a full mailbox sync can take minutes and
        # must not hold locks on mail_account while per-message work progresses.
        self._session.commit()
        loaded_account = self._session.get(MailAccount, account_id)
        if loaded_account is None:
            raise GmailSyncError("account_missing")
        account = loaded_account
        try:
            profile = client.profile()
            current_history = profile.get("historyId")
            current_cursor = (
                str(current_history).strip() if current_history is not None else None
            ) or None
            cursor = history_id or account.history_cursor
            mode = "full"
            message_ids: list[str] = []
            if cursor and not full_resync:
                mode = "history"
                try:
                    message_ids = self._history_message_ids(client, cursor)
                except GmailApiError as exc:
                    if exc.status_code in {404, 410} or exc.reason in {"http_404", "http_410"}:
                        mode = "full"
                        message_ids = self._full_message_ids(client)
                    else:
                        raise
            else:
                message_ids = self._full_message_ids(client)

            received = len(message_ids)
            created = duplicates = skipped = analyzed = failed = 0
            processed = 0
            account.sync_total = received
            account.sync_processed = 0
            self._session.flush()
            self._session.commit()
            account = self._session.get(MailAccount, account_id) or account

            # Phase 1: ingest + parse every message quickly into the local
            # "Unverified" holding folder. New mail is visible immediately and
            # the progress bar can show "x of y emails synced".
            for gmail_id in message_ids:
                try:
                    was_created, was_duplicate, was_skipped, was_failed = self._ingest_message(
                        account, client, gmail_id
                    )
                    processed += 1
                    account.sync_processed = processed
                    self._session.flush()
                    self._session.commit()
                except Exception as exc:
                    self._session.rollback()
                    failed += 1
                    processed += 1
                    logger.warning(
                        "gmail_message_ingest_failed",
                        extra={
                            "account_id": account_id,
                            "message_id": gmail_id,
                            "error_type": type(exc).__name__,
                        },
                    )
                    reloaded = self._session.get(MailAccount, account_id)
                    if reloaded is None:
                        raise GmailSyncError("account_missing") from exc
                    account = reloaded
                    account.sync_processed = processed
                    try:
                        self._session.flush()
                        self._session.commit()
                    except Exception:
                        self._session.rollback()
                    continue
                account = self._session.get(MailAccount, account_id) or account
                if was_created:
                    created += 1
                elif was_duplicate:
                    duplicates += 1
                elif was_skipped:
                    skipped += 1
                if was_failed:
                    failed += 1
                if mode == "history" and current_cursor and (created + duplicates) % 25 == 0:
                    account.history_cursor = current_cursor[:64]
                    self._session.flush()
                    self._session.commit()

            # Phase 2: analyse pending Unverified mail one by one (newest first).
            # Each finished report auto-routes the message to AI-Verified,
            # AI-Quarantine, Spam, Special Queue or Inbox; medium/pending or
            # failed-routing messages fall back to Inbox locally.
            pending = list(
                self._session.scalars(
                    select(Email)
                    .where(
                        Email.account_id == account_id,
                        Email.folder == "unverified",
                        Email.status.in_(("fetched", "parsed", "analyzing")),
                    )
                    .order_by(
                        case((Email.received_at.is_(None), 1), else_=0),
                        Email.received_at.desc(),
                        Email.email_id.asc(),
                    )
                ).all()
            )
            if current_cursor:
                account.history_cursor = current_cursor[:64]
            account.sync_phase = "analysing"
            account.analysis_total = len(pending)
            account.analysis_processed = 0
            self._session.flush()
            self._session.commit()
            account = self._session.get(MailAccount, account_id) or account
            for index, pending_email in enumerate(pending, start=1):
                try:
                    pending_id = pending_email.email_id
                    existing_report = self._session.scalar(
                        select(ThreatReport.report_id).where(ThreatReport.email_id == pending_id)
                    )
                    if existing_report is None:
                        outcome = self._pipeline_runner(self._session, pending_id)
                        if outcome.get("status") == "failed":
                            failed += 1
                        else:
                            analyzed += 1
                    email_after = self._session.get(Email, pending_id)
                    if email_after is not None and email_after.folder == "unverified":
                        email_after.folder = "inbox"
                        self._session.flush()
                    account = self._session.get(MailAccount, account_id) or account
                    account.analysis_processed = index
                    self._session.flush()
                    self._session.commit()
                except Exception as exc:
                    self._session.rollback()
                    failed += 1
                    logger.warning(
                        "gmail_analysis_failed",
                        extra={
                            "account_id": account_id,
                            "email_id": pending_email.email_id,
                            "error_type": type(exc).__name__,
                        },
                    )
                    reloaded = self._session.get(MailAccount, account_id)
                    if reloaded is None:
                        raise GmailSyncError("account_missing") from exc
                    account = reloaded
                    account.analysis_processed = index
                    try:
                        self._session.flush()
                        self._session.commit()
                    except Exception:
                        self._session.rollback()
                    continue
                account = self._session.get(MailAccount, account_id) or account
            account.sync_status = "ok"
            account.sync_phase = None
            account.last_error = None
            account.last_sync = utcnow()
            self._session.flush()
            self._session.commit()
            summary = GmailSyncSummary(
                account_id=account.account_id,
                mode=mode,
                received=received,
                created=created,
                duplicates=duplicates,
                skipped=skipped,
                analyzed=analyzed,
                failed=failed,
                history_id=account.history_cursor,
            )
            logger.info(
                "gmail_account_synced",
                extra={
                    "account_id": account.account_id,
                    "mode": mode,
                    "received_count": received,
                    "created_count": created,
                    "duplicate_count": duplicates,
                    "analyzed_count": analyzed,
                    "failed_count": failed,
                },
            )
            return summary
        except Exception as exc:
            reason = (
                exc.reason if isinstance(exc, (GmailApiError, GmailSyncError)) else "sync_failed"
            )
            try:
                self._session.rollback()
                account = self._session.get(MailAccount, account_id) or account
                account.sync_status = "error"
                account.sync_phase = None
                account.last_error = f"{type(exc).__name__}: {reason}"[:500]
                self._session.flush()
                self._session.commit()
            except Exception:
                self._session.rollback()
            logger.error(
                "gmail_account_sync_failed",
                extra={"account_id": account.account_id, "error_type": type(exc).__name__},
            )
            if isinstance(exc, GmailSyncError):
                raise
            raise GmailSyncError(reason) from exc

    def ensure_watch(self, account: MailAccount, *, client: GmailApiClient | None = None) -> bool:
        topic = self._settings.gmail_pubsub_topic.strip()
        if not topic:
            return False
        if (account.provider or "").lower() != "gmail" or not account.refresh_token_encrypted:
            return False
        api = client or self._client_factory(account)
        response = api.watch(topic)
        now = utcnow()
        account.watch_expires_at = _expiration_datetime(response.get("expiration"), now)
        account.last_error = None
        self._session.add(
            MailboxActionAudit(
                user_id=account.owner_user_id,
                account_id=account.account_id,
                action="gmail_watch",
                result="ok",
                detail="watch renewed",
            )
        )
        self._session.flush()
        return True

    def renew_expiring_watches(self) -> WatchRenewSummary:
        summary = WatchRenewSummary()
        if not self._settings.gmail_pubsub_topic.strip():
            return summary
        now = utcnow()
        margin = timedelta(hours=max(1, int(self._settings.gmail_watch_renew_before_hours)))
        accounts = self._session.scalars(
            select(MailAccount)
            .where(
                MailAccount.provider == "gmail",
                MailAccount.status == "active",
                MailAccount.refresh_token_encrypted.is_not(None),
            )
            .order_by(MailAccount.account_id)
        ).all()
        for account in accounts:
            summary.checked += 1
            if account.watch_expires_at is not None and account.watch_expires_at > now + margin:
                continue
            try:
                renewed = self.ensure_watch(account)
                if renewed:
                    summary.renewed += 1
            except Exception as exc:
                summary.failed += 1
                account.last_error = f"watch_renewal_failed: {type(exc).__name__}"[:500]
                self._session.flush()
                summary.details.append(f"account {account.account_id}: {type(exc).__name__}")
                logger.warning(
                    "gmail_watch_renewal_failed",
                    extra={"account_id": account.account_id, "error_type": type(exc).__name__},
                )
        return summary
