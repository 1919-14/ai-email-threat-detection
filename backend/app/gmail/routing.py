"""Mailbox folder/label routing: approved Gmail modify calls + audit trail."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import AnalysisResult, Email, MailAccount, MailboxActionAudit, ThreatReport
from app.gmail.client import GmailApiClient, GmailApiError
from app.gmail.factory import build_gmail_api_client
from app.gmail.labels import (
    AI_QUARANTINE,
    AI_VERIFIED,
    SPECIAL_QUEUE,
    LabelError,
    LabelService,
)

logger = logging.getLogger(__name__)

FOLDER_INBOX = "inbox"
FOLDER_SENT = "sent"
FOLDER_SPECIAL_QUEUE = "special_queue"
FOLDER_VERIFIED = "verified"
FOLDER_QUARANTINE = "quarantine"
FOLDER_SPAM = "spam"
FOLDER_UNVERIFIED = "unverified"
STANDARD_FOLDERS: tuple[str, ...] = (
    FOLDER_INBOX,
    FOLDER_UNVERIFIED,
    FOLDER_SENT,
    FOLDER_SPECIAL_QUEUE,
    FOLDER_VERIFIED,
    FOLDER_QUARANTINE,
    FOLDER_SPAM,
)
FOLDER_DISPLAY_NAMES: dict[str, str] = {
    FOLDER_INBOX: "Inbox",
    FOLDER_SENT: "Sent",
    FOLDER_SPECIAL_QUEUE: "Special Queue",
    FOLDER_VERIFIED: "AI-Verified",
    FOLDER_QUARANTINE: "AI-Quarantine",
    FOLDER_SPAM: "Spam",
    FOLDER_UNVERIFIED: "Unverified",
}
FOLDER_LABEL_NAMES: dict[str, str | None] = {
    FOLDER_INBOX: None,
    FOLDER_SENT: "SENT",
    FOLDER_SPECIAL_QUEUE: SPECIAL_QUEUE,
    FOLDER_VERIFIED: AI_VERIFIED,
    FOLDER_QUARANTINE: AI_QUARANTINE,
    FOLDER_SPAM: "SPAM",
    FOLDER_UNVERIFIED: None,
}


class RoutingActionError(RuntimeError):
    def __init__(self, reason: str, *, retryable: bool = True) -> None:
        self.reason = reason
        self.retryable = retryable
        super().__init__(reason)


@dataclass(frozen=True)
class RoutingResult:
    email_id: int
    folder: str
    action: str
    changed: bool
    labels_before: tuple[str, ...]
    labels_after: tuple[str, ...]
    audit_id: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "email_id": self.email_id,
            "folder": self.folder,
            "action": self.action,
            "changed": self.changed,
            "labels_before": list(self.labels_before),
            "labels_after": list(self.labels_after),
        }


def _folder_plan(
    folder: str,
    *,
    extra_add_names: tuple[str, ...] = (),
    custom_label_name: str | None = None,
) -> tuple[set[str], set[str], str | None]:
    """Return (add names, remove names, folder_label_name) for a target folder."""
    if folder == FOLDER_QUARANTINE:
        add = {AI_QUARANTINE}
        remove = {AI_VERIFIED, SPECIAL_QUEUE, "INBOX"}
        label_name = AI_QUARANTINE
    elif folder == FOLDER_VERIFIED:
        add = {AI_VERIFIED, "INBOX"}
        remove = {AI_QUARANTINE, SPECIAL_QUEUE, "SPAM"}
        label_name = AI_VERIFIED
    elif folder == FOLDER_SPAM:
        add = {"SPAM", AI_QUARANTINE}
        remove = {"INBOX", AI_VERIFIED, SPECIAL_QUEUE}
        label_name = "SPAM"
    elif folder == FOLDER_SPECIAL_QUEUE:
        add = {SPECIAL_QUEUE, "INBOX"}
        remove = {AI_QUARANTINE, "SPAM", AI_VERIFIED}
        label_name = SPECIAL_QUEUE
    elif folder == FOLDER_INBOX:
        add = {"INBOX"}
        remove = {AI_QUARANTINE, "SPAM", SPECIAL_QUEUE}
        label_name = None
    elif folder == FOLDER_UNVERIFIED:
        # Local-only holding folder while the email is being analysed; Gmail is
        # not modified until the report is finalised and auto-routed.
        add = set()
        remove = set()
        label_name = None
    elif folder == FOLDER_SENT:
        add = {"SENT"}
        remove = {AI_QUARANTINE, AI_VERIFIED, SPECIAL_QUEUE, "SPAM", "INBOX"}
        label_name = "SENT"
    elif folder.startswith("custom:") and custom_label_name:
        add = {custom_label_name}
        remove = {AI_QUARANTINE, "SPAM"}
        label_name = custom_label_name
    else:
        raise RoutingActionError("invalid_folder", retryable=False)
    add.update(extra_add_names)
    return add, remove, label_name


def _labels_from_ids(account_id: int, label_ids: list[str], session: Session) -> list[str]:
    service = LabelService(session)
    return sorted({service.label_name_for_id(account_id, item) for item in label_ids})


def _audit(
    session: Session,
    *,
    email_row: Email,
    account: MailAccount,
    actor_user_id: int | None,
    action: str,
    labels_before: list[str],
    labels_after: list[str],
    result: str,
    detail: str | None = None,
) -> MailboxActionAudit:
    row = MailboxActionAudit(
        user_id=actor_user_id if actor_user_id is not None else account.owner_user_id,
        account_id=account.account_id,
        action=action,
        message_id=email_row.gmail_message_id or email_row.message_id or str(email_row.email_id),
        labels_before=labels_before,
        labels_after=labels_after,
        result=result,
        detail=detail[:500] if detail else None,
    )
    session.add(row)
    session.flush()
    return row


def apply_folder(
    session: Session,
    email_row: Email,
    folder: str,
    *,
    actor_user_id: int | None = None,
    action: str | None = None,
    extra_add_names: tuple[str, ...] = (),
    client: GmailApiClient | None = None,
    settings: Settings | None = None,
    audit: bool = True,
) -> RoutingResult:
    """Move a message to ``folder`` (Gmail modify when connected + DB + audit)."""
    if folder not in STANDARD_FOLDERS and not folder.startswith("custom:"):
        raise RoutingActionError("invalid_folder", retryable=False)
    account = session.get(MailAccount, email_row.account_id)
    if account is None:
        raise RoutingActionError("account_missing", retryable=False)
    config = settings or get_settings()
    action_name = action or f"move_{folder.split(':', 1)[0]}"
    custom_label_name: str | None = None
    if folder.startswith("custom:"):
        from app.gmail.labels import sanitize_custom_label_name

        try:
            custom_label_name = sanitize_custom_label_name(folder.split(":", 1)[1])
        except LabelError as exc:
            raise RoutingActionError(exc.reason, retryable=False) from exc
    add_names, remove_names, folder_label_name = _folder_plan(
        folder, extra_add_names=extra_add_names, custom_label_name=custom_label_name
    )
    current_ids = [str(item) for item in (email_row.gmail_label_ids or []) if isinstance(item, str)]
    before_labels = _labels_from_ids(account.account_id, current_ids, session)
    gmail_connected = bool(
        account.provider == "gmail"
        and account.refresh_token_encrypted
        and email_row.gmail_message_id
    )
    new_ids = list(current_ids)
    changed = email_row.folder != folder and not folder.startswith("custom:")
    if gmail_connected:
        try:
            api = client or build_gmail_api_client(
                session,
                account,
                settings=config,
                oauth_client=None,
            )
            label_service = LabelService(session)
            system_map = label_service.ensure_system_labels(account, api)
            name_to_id: dict[str, str] = dict(system_map)
            for name in add_names | remove_names:
                if name in {"INBOX", "SPAM"}:
                    name_to_id[name] = name
            if custom_label_name is not None and custom_label_name not in name_to_id:
                row = label_service.ensure_custom_label(account, custom_label_name, api)
                name_to_id[row.name] = row.gmail_label_id
            add_ids = {name_to_id[name] for name in add_names if name in name_to_id}
            remove_ids = {name_to_id[name] for name in remove_names if name in name_to_id}
            actual_add = sorted(add_ids - set(current_ids))
            actual_remove = sorted(remove_ids & set(current_ids))
            if actual_add or actual_remove:
                modified = api.modify_message(
                    email_row.gmail_message_id or "",
                    add_label_ids=actual_add,
                    remove_label_ids=actual_remove,
                )
                returned = modified.get("labelIds")
                if isinstance(returned, list):
                    new_ids = [str(item) for item in returned if isinstance(item, str)]
                else:
                    new_ids = sorted((set(current_ids) - set(actual_remove)) | set(actual_add))
                changed = True
        except GmailApiError as exc:
            if audit:
                _audit(
                    session,
                    email_row=email_row,
                    account=account,
                    actor_user_id=actor_user_id,
                    action=action_name,
                    labels_before=before_labels,
                    labels_after=before_labels,
                    result="error",
                    detail=f"gmail_error:{exc.reason}",
                )
            retryable = exc.status_code in {429, 500, 502, 503, 504} or exc.reason in {
                "timeout",
                "connection_failed",
                "rate_limited",
                "token_unavailable",
            }
            raise RoutingActionError(exc.reason, retryable=retryable) from exc
        except LabelError as exc:
            if audit:
                _audit(
                    session,
                    email_row=email_row,
                    account=account,
                    actor_user_id=actor_user_id,
                    action=action_name,
                    labels_before=before_labels,
                    labels_after=before_labels,
                    result="error",
                    detail=f"label_error:{exc.reason}",
                )
            raise RoutingActionError(exc.reason, retryable=True) from exc

    after_labels = _labels_from_ids(account.account_id, new_ids, session)
    if new_ids != current_ids:
        email_row.gmail_label_ids = new_ids
    if email_row.folder != folder:
        email_row.folder = folder
        changed = True
    if folder_label_name and folder_label_name not in after_labels and not gmail_connected:
        after_labels = sorted(set(after_labels) | {folder_label_name})
    session.flush()
    audit_id: int | None = None
    if audit:
        audit_row = _audit(
            session,
            email_row=email_row,
            account=account,
            actor_user_id=actor_user_id,
            action=action_name,
            labels_before=before_labels,
            labels_after=after_labels,
            result="ok",
            detail="changed" if changed else "noop",
        )
        audit_id = audit_row.audit_id
    return RoutingResult(
        email_id=email_row.email_id,
        folder=folder,
        action=action_name,
        changed=changed,
        labels_before=tuple(before_labels),
        labels_after=tuple(after_labels),
        audit_id=audit_id,
    )


PHISHING_EVIDENCE_CODES: frozenset[str] = frozenset(
    {
        "text_credential_request",
        "text_q_credential_request",
        "text_q_is_phishing",
        "brand_clone_wrong_domain",
        "link_brand_lookalike",
        "link_brand_clone",
    }
)


def _looks_like_spam(session: Session, report: ThreatReport) -> bool:
    """Return True for high/critical bulk-spam style reports (not phishing/credential bait).

    Spam signals are a Laya spam category / high p(is_spam), or a financial lure combined
    with urgency/threat wording. Any credential or brand-clone phishing signal keeps the
    message in AI-Quarantine instead.
    """
    if report.risk_level not in ("high", "critical"):
        return False
    results = session.scalars(
        select(AnalysisResult).where(AnalysisResult.report_id == report.report_id)
    ).all()
    codes: set[str] = set()
    for result in results:
        raw_evidence: Any = result.evidence
        if isinstance(raw_evidence, list):
            items: list[Any] = raw_evidence
        elif isinstance(raw_evidence, dict):
            items = [raw_evidence]
        else:
            items = []
        for item in items:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "").lower()
            detail = str(item.get("detail") or "").lower()
            severity = str(item.get("severity") or "").lower()
            if not code:
                continue
            codes.add(code)
            if code == "text_q_category" and "category=spam" in detail:
                return True
            if code == "text_q_is_spam" and severity in ("high", "critical"):
                return True
    if codes & PHISHING_EVIDENCE_CODES:
        return False
    return "text_financial_lure" in codes and bool(
        codes & {"text_urgency_language", "text_threat_language", "text_spam"}
    )


def route_after_report(
    session: Session,
    email_row: Email,
    report: ThreatReport,
    *,
    actor_user_id: int | None = None,
    settings: Settings | None = None,
    client: GmailApiClient | None = None,
    audit: bool = True,
) -> RoutingResult | None:
    """Risk-based auto routing: spam -> Spam, high/critical -> AI-Quarantine, low -> AI-Verified."""
    extra: tuple[str, ...] = ("SPAM",) if str(report.risk_level) == "critical" else ()
    folder: str | None
    action: str
    if _looks_like_spam(session, report):
        folder = FOLDER_SPAM
        action = "route_spam"
        extra = ()
    else:
        folders: dict[str, str] = {
            "high": FOLDER_QUARANTINE,
            "critical": FOLDER_QUARANTINE,
            "low": FOLDER_VERIFIED,
        }
        folder = folders.get(str(report.risk_level))
        if folder is None:
            return None
        action = "route_quarantine" if folder == FOLDER_QUARANTINE else "route_verified"
    try:
        return apply_folder(
            session,
            email_row,
            folder,
            actor_user_id=actor_user_id,
            action=action,
            extra_add_names=extra,
            client=client,
            settings=settings,
            audit=audit,
        )
    except RoutingActionError as exc:
        logger.warning(
            "report_routing_failed",
            extra={"email_id": email_row.email_id, "reason": exc.reason},
        )
        return None


__all__ = [
    "FOLDER_DISPLAY_NAMES",
    "FOLDER_INBOX",
    "FOLDER_LABEL_NAMES",
    "FOLDER_QUARANTINE",
    "FOLDER_SENT",
    "FOLDER_SPAM",
    "FOLDER_SPECIAL_QUEUE",
    "FOLDER_UNVERIFIED",
    "FOLDER_VERIFIED",
    "STANDARD_FOLDERS",
    "RoutingActionError",
    "RoutingResult",
    "apply_folder",
    "route_after_report",
]
