"""Per-account Gmail label provisioning and cache (Phase 9.4)."""

from __future__ import annotations

import logging
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import GmailLabel, MailAccount
from app.gmail.client import GmailApiClient, GmailApiError

logger = logging.getLogger(__name__)

AI_QUARANTINE = "AI-Quarantine"
AI_VERIFIED = "AI-Verified"
SPECIAL_QUEUE = "Special-Queue"
SYSTEM_LABEL_NAMES: tuple[str, ...] = (AI_QUARANTINE, AI_VERIFIED, SPECIAL_QUEUE)
CUSTOM_LABEL_PREFIX = "AI-Folder-"
SYSTEM_GMAIL_LABEL_IDS: frozenset[str] = frozenset(
    {"INBOX", "SPAM", "UNREAD", "STARRED", "IMPORTANT"}
)

_LABEL_NAME_RE = re.compile(r"^[\w .-]{1,80}$", re.UNICODE)


class LabelError(ValueError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def sanitize_custom_label_name(raw: str) -> str:
    if not isinstance(raw, str):
        raise LabelError("invalid_label_name")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise LabelError("invalid_label_name")
    cleaned = " ".join(raw.split())
    if not cleaned or len(cleaned) > 80:
        raise LabelError("invalid_label_name")
    if cleaned in SYSTEM_LABEL_NAMES:
        raise LabelError("reserved_label_name")
    if not _LABEL_NAME_RE.fullmatch(cleaned):
        raise LabelError("invalid_label_name")
    if not cleaned.lower().startswith("ai-"):
        cleaned = f"{CUSTOM_LABEL_PREFIX}{cleaned}"[:80]
    if cleaned in SYSTEM_LABEL_NAMES:
        raise LabelError("reserved_label_name")
    return cleaned


class LabelService:
    def __init__(self, session: Session) -> None:
        self._session = session

    def _cached(self, account_id: int) -> dict[str, GmailLabel]:
        rows = self._session.scalars(
            select(GmailLabel).where(GmailLabel.account_id == account_id)
        ).all()
        return {row.name: row for row in rows}

    def ensure_system_labels(
        self, account: MailAccount, client: GmailApiClient | None = None
    ) -> dict[str, str]:
        """Return name -> Gmail label id, creating any missing AI-* labels once."""
        cached = self._cached(account.account_id)
        if all(name in cached for name in SYSTEM_LABEL_NAMES):
            return {name: cached[name].gmail_label_id for name in SYSTEM_LABEL_NAMES}
        if client is None:
            raise LabelError("gmail_client_required")
        try:
            existing_labels = client.list_labels()
        except GmailApiError:
            raise
        by_name = {
            str(item.get("name")): str(item.get("id"))
            for item in existing_labels
            if isinstance(item, dict) and item.get("name") and item.get("id")
        }
        mapping: dict[str, str] = {}
        for name in SYSTEM_LABEL_NAMES:
            row = cached.get(name)
            if row is not None:
                mapping[name] = row.gmail_label_id
                continue
            label_id = by_name.get(name)
            if not label_id:
                try:
                    created = client.create_label(name)
                    label_id = str(created.get("id") or "")
                except GmailApiError as exc:
                    if exc.status_code == 409:
                        refreshed = client.list_labels()
                        label_id = next(
                            (
                                str(item.get("id"))
                                for item in refreshed
                                if isinstance(item, dict) and item.get("name") == name
                            ),
                            "",
                        )
                    else:
                        raise
                if not label_id:
                    raise LabelError("label_provision_failed")
                by_name[name] = label_id
            row = GmailLabel(
                account_id=account.account_id,
                name=name,
                gmail_label_id=label_id,
                kind="system",
            )
            self._session.add(row)
            mapping[name] = label_id
        self._session.flush()
        return mapping

    def ensure_custom_label(
        self, account: MailAccount, raw_name: str, client: GmailApiClient | None = None
    ) -> GmailLabel:
        name = sanitize_custom_label_name(raw_name)
        cached = self._cached(account.account_id)
        if name in cached:
            return cached[name]
        if client is None:
            raise LabelError("gmail_client_required")
        try:
            created = client.create_label(name)
            label_id = str(created.get("id") or "")
        except GmailApiError as exc:
            if exc.status_code == 409:
                existing = client.list_labels()
                label_id = next(
                    (
                        str(item.get("id"))
                        for item in existing
                        if isinstance(item, dict) and item.get("name") == name
                    ),
                    "",
                )
            else:
                raise
        if not label_id:
            raise LabelError("label_provision_failed")
        row = GmailLabel(
            account_id=account.account_id,
            name=name,
            gmail_label_id=label_id,
            kind="custom",
        )
        self._session.add(row)
        self._session.flush()
        return row

    def label_name_for_id(self, account_id: int, label_id: str) -> str:
        if label_id in SYSTEM_GMAIL_LABEL_IDS:
            return label_id
        cached = self._cached(account_id)
        for row in cached.values():
            if row.gmail_label_id == label_id:
                return row.name
        return label_id
