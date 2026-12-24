"""Read-side SOC queries: global aggregate metrics, threat queue, account health, audit."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    AllowedSender,
    AnalysisResult,
    Analyst,
    Email,
    MailAccount,
    MailboxActionAudit,
    ThreatReport,
)
from app.schemas.soc import (
    SocAccountHealthOut,
    SocAuditOut,
    SocOverviewOut,
    SocThreatOut,
)

_FOLDER_LABEL_ALIASES: dict[str, str] = {
    "inbox": "inbox",
    "INBOX": "inbox",
    "sent": "sent",
    "SENT": "sent",
    "Sent": "sent",
    "special_queue": "special_queue",
    "Special-Queue": "special_queue",
    "special-queue": "special_queue",
    "verified": "verified",
    "AI-Verified": "verified",
    "ai-verified": "verified",
    "quarantine": "quarantine",
    "AI-Quarantine": "quarantine",
    "ai-quarantine": "quarantine",
    "spam": "spam",
    "SPAM": "spam",
}


def _count(session: Session, statement: Select[Any]) -> int:
    return int(session.scalar(statement) or 0)


def soc_overview(session: Session) -> SocOverviewOut:
    folder_rows = session.execute(select(Email.folder, func.count()).group_by(Email.folder)).all()
    folder_counts: dict[str, int] = {}
    for folder, count in folder_rows:
        key = str(folder or "inbox")
        if key.startswith("custom:"):
            folder_counts["custom"] = folder_counts.get("custom", 0) + int(count)
        else:
            folder_counts[key] = folder_counts.get(key, 0) + int(count)

    now = datetime.now(UTC).replace(tzinfo=None)
    last_sync = session.scalar(select(func.max(MailAccount.last_sync)))
    return SocOverviewOut(
        emails_total=_count(session, select(func.count()).select_from(Email)),
        emails_processed=_count(
            session,
            select(func.count()).select_from(Email).where(Email.status.in_(("done", "failed"))),
        ),
        reports_total=_count(session, select(func.count()).select_from(ThreatReport)),
        incomplete_reports=_count(
            session,
            select(func.count())
            .select_from(ThreatReport)
            .where(ThreatReport.is_incomplete.is_(True)),
        ),
        high_critical=_count(
            session,
            select(func.count())
            .select_from(ThreatReport)
            .where(ThreatReport.risk_level.in_(("high", "critical"))),
        ),
        inbox=folder_counts.get("inbox", 0),
        special_queue=folder_counts.get("special_queue", 0),
        verified=folder_counts.get("verified", 0),
        quarantined=folder_counts.get("quarantine", 0),
        spam=folder_counts.get("spam", 0),
        custom_folders=folder_counts.get("custom", 0),
        allowlisted=_count(session, select(func.count()).select_from(AllowedSender)),
        failed_modules=_count(
            session,
            select(func.count())
            .select_from(AnalysisResult)
            .where(AnalysisResult.status == "failed"),
        ),
        accounts_total=_count(session, select(func.count()).select_from(MailAccount)),
        gmail_connected=_count(
            session,
            select(func.count())
            .select_from(MailAccount)
            .where(
                MailAccount.provider == "gmail",
                MailAccount.refresh_token_encrypted.is_not(None),
                MailAccount.status != "disconnected",
            ),
        ),
        sync_errors=_count(
            session,
            select(func.count()).select_from(MailAccount).where(MailAccount.sync_status == "error"),
        ),
        watch_active=_count(
            session,
            select(func.count())
            .select_from(MailAccount)
            .where(MailAccount.watch_expires_at.is_not(None), MailAccount.watch_expires_at > now),
        ),
        audit_events=_count(session, select(func.count()).select_from(MailboxActionAudit)),
        last_sync=last_sync,
    )


def _normalize_folder_filter(folder: str | None, label: str | None) -> str | None:
    raw = (folder or "").strip()
    if not raw and label:
        raw = label.strip()
    if not raw or raw.lower() == "all":
        return None
    if raw.startswith("custom:"):
        return raw
    if raw.startswith("AI-Folder-"):
        return f"custom:{raw}"
    if raw in _FOLDER_LABEL_ALIASES:
        return _FOLDER_LABEL_ALIASES[raw]
    return raw[:64]


def list_soc_threats(
    session: Session,
    *,
    level: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    folder: str | None = None,
    label: str | None = None,
    incomplete: bool | None = None,
    search: str | None = None,
    owner_email: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> tuple[list[SocThreatOut], int]:
    base = (
        select(ThreatReport, Email, MailAccount, Analyst.email)
        .join(Email, Email.email_id == ThreatReport.email_id)
        .join(MailAccount, MailAccount.account_id == Email.account_id)
        .outerjoin(Analyst, Analyst.analyst_id == MailAccount.owner_user_id)
    )
    if level is not None:
        base = base.where(ThreatReport.risk_level == level)
    effective_date = func.coalesce(Email.received_at, ThreatReport.created_at)
    if date_from is not None:
        base = base.where(effective_date >= datetime.combine(date_from, time.min))
    if date_to is not None:
        base = base.where(effective_date < datetime.combine(date_to + timedelta(days=1), time.min))
    folder_filter = _normalize_folder_filter(folder, label)
    if folder_filter is not None:
        base = base.where(Email.folder == folder_filter)
    if incomplete is not None:
        base = base.where(ThreatReport.is_incomplete.is_(incomplete))
    if search and search.strip():
        term = search.strip()[:200]
        base = base.where(
            or_(
                Email.subject.contains(term, autoescape=True),
                Email.sender.contains(term, autoescape=True),
                Email.body.contains(term, autoescape=True),
                MailAccount.address.contains(term, autoescape=True),
            )
        )
    if owner_email and owner_email.strip():
        base = base.where(func.lower(Analyst.email) == owner_email.strip().lower())
    total = int(session.scalar(select(func.count()).select_from(base.subquery())) or 0)
    rows = session.execute(
        base.order_by(Email.email_id.desc(), ThreatReport.report_id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    items = [
        SocThreatOut(
            report_id=report.report_id,
            email_id=email.email_id,
            subject=email.subject,
            sender=email.sender,
            received_at=email.received_at,
            created_at=report.created_at,
            risk_score=float(report.risk_score),
            risk_level=report.risk_level,
            is_incomplete=bool(report.is_incomplete),
            folder=email.folder or "inbox",
            owner_email=owner_email_value,
            account_address=account.address,
        )
        for report, email, account, owner_email_value in rows
    ]
    return items, total


def soc_accounts_health(session: Session) -> list[SocAccountHealthOut]:
    now = datetime.now(UTC).replace(tzinfo=None)
    rows = session.execute(
        select(MailAccount, Analyst.email)
        .outerjoin(Analyst, Analyst.analyst_id == MailAccount.owner_user_id)
        .order_by(MailAccount.account_id.asc())
    ).all()
    return [
        SocAccountHealthOut(
            account_id=account.account_id,
            provider=account.provider,
            address=account.address,
            auth_type=account.auth_type,
            status=account.status,
            owner_user_id=account.owner_user_id,
            owner_email=owner_email,
            last_sync=account.last_sync,
            sync_status=account.sync_status or "idle",
            last_error=account.last_error,
            watch_expires_at=account.watch_expires_at,
            watch_active=bool(
                account.watch_expires_at is not None and account.watch_expires_at > now
            ),
            token_expires_at=account.token_expires_at,
            has_gmail_tokens=bool(
                account.refresh_token_encrypted or account.access_token_encrypted
            ),
        )
        for account, owner_email in rows
    ]


def list_soc_audit(
    session: Session,
    *,
    action: str | None = None,
    result: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[SocAuditOut], int]:
    base = (
        select(MailboxActionAudit, Analyst.email, MailAccount.address)
        .outerjoin(Analyst, Analyst.analyst_id == MailboxActionAudit.user_id)
        .outerjoin(MailAccount, MailAccount.account_id == MailboxActionAudit.account_id)
    )
    if action and action.strip():
        base = base.where(MailboxActionAudit.action == action.strip()[:64])
    if result and result.strip():
        base = base.where(MailboxActionAudit.result == result.strip()[:32])
    total = int(session.scalar(select(func.count()).select_from(base.subquery())) or 0)
    rows = session.execute(
        base.order_by(MailboxActionAudit.audit_id.desc()).limit(limit).offset(offset)
    ).all()
    items = [
        SocAuditOut(
            audit_id=audit.audit_id,
            user_id=audit.user_id,
            user_email=user_email,
            account_id=audit.account_id,
            account_address=account_address,
            action=audit.action,
            message_id=audit.message_id,
            labels_before=list(audit.labels_before or []),
            labels_after=list(audit.labels_after or []),
            result=audit.result,
            detail=audit.detail,
            created_at=audit.created_at,
        )
        for audit, user_email, account_address in rows
    ]
    return items, total
