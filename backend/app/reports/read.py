"""Read-side queries that back the email and report APIs."""

from __future__ import annotations

import re
from datetime import date, datetime, time, timedelta
from typing import Any

from sqlalchemy import Select, case, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.sanitize import plain_text_body
from app.db.models import Email, MailAccount, ThreatReport
from app.extraction.remote_images import remote_images_for_email
from app.intel.headers import analyze_headers
from app.reports.safe_images import images_restricted, safe_image_attachment_ids
from app.schemas.report import (
    AttachmentOut,
    AuthResultsOut,
    EmailDetailOut,
    EmailListItem,
    EvidenceOut,
    HeaderAnomalyOut,
    LinkOut,
    ModuleResultOut,
    RecipientSuggestionOut,
    RemoteImageOut,
    ReportBrief,
    ReportDetailOut,
    ReportListItem,
    SenderGeoOut,
    ThreadMessageOut,
)
from app.schemas.verdict import VERDICT_MODULES

READ_FILTER_LEVELS = ("low", "medium", "high", "critical")


def _decimal_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _brief_from_report(report: ThreatReport | None) -> ReportBrief | None:
    if report is None:
        return None
    return ReportBrief(
        report_id=report.report_id,
        risk_score=_decimal_float(report.risk_score),
        risk_level=report.risk_level,
        is_incomplete=bool(report.is_incomplete),
    )


def _snippet(body: str | None, limit: int = 180) -> str | None:
    text = plain_text_body(body)
    if not text:
        return None
    compact = " ".join(text.split())
    if not compact:
        return None
    return compact[:limit] + ("..." if len(compact) > limit else "")


def _email_base(email_row: Email, report: ThreatReport | None) -> EmailListItem:
    return EmailListItem(
        email_id=email_row.email_id,
        account_id=email_row.account_id,
        message_id=email_row.message_id,
        subject=email_row.subject,
        sender=email_row.sender,
        received_at=email_row.received_at,
        status=email_row.status,
        parse_error=email_row.parse_error,
        folder=email_row.folder or "inbox",
        snippet=_snippet(email_row.body),
        is_read=bool(email_row.is_read),
        read_at=email_row.read_at,
        recipients=email_row.recipients,
        report=_brief_from_report(report),
    )


def list_emails(
    session: Session,
    *,
    limit: int = 20,
    offset: int = 0,
    owner_user_id: int | None = None,
    folder: str | None = None,
    search: str | None = None,
    unread: bool | None = None,
    level: str | None = None,
    incomplete: bool | None = None,
) -> tuple[list[EmailListItem], int]:
    """Newest first; each row carries its report summary when one exists."""
    base = select(Email, ThreatReport).outerjoin(
        ThreatReport, ThreatReport.email_id == Email.email_id
    )
    if owner_user_id is not None:
        base = base.join(MailAccount, MailAccount.account_id == Email.account_id).where(
            MailAccount.owner_user_id == owner_user_id
        )
    if folder:
        base = base.where(Email.folder == folder)
    if unread is not None:
        base = base.where(Email.is_read.is_(not unread))
    if level:
        base = base.where(ThreatReport.risk_level == level)
    if incomplete is not None:
        base = base.where(ThreatReport.is_incomplete.is_(incomplete))
    if search and search.strip():
        term = search.strip()[:200]
        base = base.where(
            or_(
                Email.subject.contains(term, autoescape=True),
                Email.sender.contains(term, autoescape=True),
                Email.body.contains(term, autoescape=True),
            )
        )
    total = int(session.scalar(select(func.count()).select_from(base.subquery())) or 0)
    rows = session.execute(base.order_by(Email.email_id.desc()).limit(limit).offset(offset)).all()
    return [_email_base(email_row, report) for email_row, report in rows], total


_SUBJECT_PREFIX_RE = re.compile(r"^\s*((re|fwd|fw)\s*:\s*)+", re.IGNORECASE)
_THREAD_LOAD_OPTIONS = (
    selectinload(Email.links),
    selectinload(Email.attachments),
    selectinload(Email.sender_geo),
    selectinload(Email.threat_report),
)
_THREAD_ORDER = (
    case((Email.received_at.is_(None), 1), else_=0),
    Email.received_at.asc(),
    Email.email_id.asc(),
)


def normalize_thread_subject(subject: str | None) -> str:
    """Subject key used for local/upload threads without a Gmail thread id."""
    cleaned = _SUBJECT_PREFIX_RE.sub("", (subject or "").strip())
    return " ".join(cleaned.split()).casefold()


def get_thread_emails(session: Session, email_row: Email, *, limit: int = 50) -> list[Email]:
    """Return conversation messages in chronological order (oldest first)."""
    if email_row.gmail_thread_id:
        statement = (
            select(Email)
            .where(
                Email.account_id == email_row.account_id,
                Email.gmail_thread_id == email_row.gmail_thread_id,
            )
            .options(*_THREAD_LOAD_OPTIONS)
            .order_by(*_THREAD_ORDER)
            .limit(limit)
        )
        rows = list(session.scalars(statement).all())
        if email_row not in rows:
            rows.append(email_row)
            rows.sort(
                key=lambda row: (
                    row.received_at is None,
                    row.received_at or datetime.max,
                    row.email_id or 0,
                )
            )
        return rows
    key = normalize_thread_subject(email_row.subject)
    if not key:
        return [email_row]
    candidates = session.scalars(
        select(Email)
        .where(Email.account_id == email_row.account_id, Email.subject.is_not(None))
        .options(*_THREAD_LOAD_OPTIONS)
        .order_by(*_THREAD_ORDER)
    ).all()
    rows = [row for row in candidates if normalize_thread_subject(row.subject) == key]
    if email_row not in rows:
        rows.append(email_row)
        rows.sort(
            key=lambda row: (
                row.received_at is None,
                row.received_at or datetime.max,
                row.email_id or 0,
            )
        )
    return rows[:limit]


def _thread_message_out(session: Session, email_row: Email) -> ThreadMessageOut:
    detail = _build_email_detail(session, email_row)
    return ThreadMessageOut(
        email_id=detail.email_id,
        subject=detail.subject,
        sender=detail.sender,
        recipients=detail.recipients,
        received_at=detail.received_at,
        status=detail.status,
        folder=detail.folder,
        is_read=detail.is_read,
        read_at=detail.read_at,
        body=detail.body,
        sender_ip=detail.sender_ip,
        sender_geo=detail.sender_geo,
        auth_results=detail.auth_results,
        header_anomalies=detail.header_anomalies,
        links=detail.links,
        attachments=detail.attachments,
        report=detail.report,
        gmail_thread_id=detail.gmail_thread_id,
        remote_images=detail.remote_images,
        images_restricted=detail.images_restricted,
    )


def _build_email_detail(
    session: Session,
    email_row: Email,
    *,
    thread: list[ThreadMessageOut] | None = None,
) -> EmailDetailOut:
    links = sorted(email_row.links, key=lambda item: item.link_id or 0)
    attachments = sorted(email_row.attachments, key=lambda item: item.attachment_id or 0)
    safe_images = safe_image_attachment_ids(session, email_row) if attachments else set()
    restricted = images_restricted(session, email_row)
    remote_refs = remote_images_for_email(email_row)
    header_analysis = analyze_headers(email_row.raw_headers or "")
    geo_row = email_row.sender_geo
    sender_ip = (
        (geo_row.sender_ip if geo_row is not None else None)
        or email_row.sender_ip
        or header_analysis.sender_ip
    )
    sender_geo: SenderGeoOut | None = None
    if sender_ip:
        sender_geo = SenderGeoOut(
            sender_ip=sender_ip,
            country=geo_row.country if geo_row is not None else None,
            city=geo_row.city if geo_row is not None else None,
            latitude=float(geo_row.latitude) if geo_row and geo_row.latitude is not None else None,
            longitude=(
                float(geo_row.longitude) if geo_row and geo_row.longitude is not None else None
            ),
        )
    return EmailDetailOut(
        **_email_base(email_row, email_row.threat_report).model_dump(),
        body=plain_text_body(email_row.body),
        sender_ip=sender_ip,
        sender_geo=sender_geo,
        auth_results=AuthResultsOut(
            spf=header_analysis.auth.spf,
            dkim=header_analysis.auth.dkim,
            dmarc=header_analysis.auth.dmarc,
        ),
        header_anomalies=[
            HeaderAnomalyOut(code=item.code, detail=item.detail)
            for item in header_analysis.anomalies
        ],
        links=[
            LinkOut(
                link_id=link.link_id,
                url=link.url,
                domain=link.domain,
                anchor_text=link.anchor_text,
                is_domain_mismatch=bool(link.is_domain_mismatch),
            )
            for link in links
        ],
        attachments=[
            AttachmentOut(
                attachment_id=item.attachment_id,
                file_name=item.file_name,
                file_type=item.file_type,
                sha256=item.sha256,
                size=item.size,
                is_inline_image=bool(item.is_inline_image),
                safe_image=item.attachment_id in safe_images,
            )
            for item in attachments
        ],
        gmail_thread_id=email_row.gmail_thread_id,
        remote_images=[
            RemoteImageOut(
                url=ref.url,
                domain=ref.domain,
                alt=ref.alt,
                width=ref.width,
                height=ref.height,
                is_tracking=ref.is_tracking,
            )
            for ref in remote_refs
        ],
        images_restricted=restricted,
        thread=thread or [],
    )


def get_email_detail(
    session: Session,
    email_id: int,
    *,
    owner_user_id: int | None = None,
) -> EmailDetailOut | None:
    statement = select(Email).where(Email.email_id == email_id)
    if owner_user_id is not None:
        statement = statement.join(MailAccount, MailAccount.account_id == Email.account_id).where(
            MailAccount.owner_user_id == owner_user_id
        )
    email_row = session.scalar(statement.options(*_THREAD_LOAD_OPTIONS))
    if email_row is None:
        return None
    thread_rows = get_thread_emails(session, email_row)
    thread = [_thread_message_out(session, row) for row in thread_rows]
    return _build_email_detail(session, email_row, thread=thread)


def _report_filters(
    statement: Select[ThreatReport, Email],
    *,
    level: str | None,
    date_from: date | None,
    date_to: date | None,
) -> Select[ThreatReport, Email]:
    if level is not None:
        statement = statement.where(ThreatReport.risk_level == level)
    effective_date = func.coalesce(Email.received_at, ThreatReport.created_at)
    if date_from is not None:
        statement = statement.where(effective_date >= datetime.combine(date_from, time.min))
    if date_to is not None:
        next_day = datetime.combine(date_to + timedelta(days=1), time.min)
        statement = statement.where(effective_date < next_day)
    return statement


def recipient_suggestions(
    session: Session,
    *,
    owner_user_id: int | None,
    query: str = "",
    limit: int = 8,
) -> list[RecipientSuggestionOut]:
    """Suggest recipient addresses known from the user's mailbox senders and allowlist."""
    from email.utils import parseaddr

    from app.db.models import AllowedSender

    term = query.strip().lower()
    found: dict[str, tuple[str | None, int]] = {}
    statement = (
        select(Email.sender)
        .join(MailAccount, MailAccount.account_id == Email.account_id)
        .where(Email.sender.is_not(None))
    )
    if owner_user_id is not None:
        statement = statement.where(MailAccount.owner_user_id == owner_user_id)
    senders = session.scalars(statement.order_by(Email.email_id.desc()).limit(500)).all()
    for raw in senders:
        name, address = parseaddr(raw or "")
        candidate = address.strip().lower()
        if not candidate or "@" not in candidate or len(candidate) > 320:
            continue
        if "@" in candidate and candidate.split("@", 1)[1] == "localhost":
            continue
        existing_name, count = found.get(candidate, (None, 0))
        found[candidate] = (name.strip() or existing_name, count + 1)
    if owner_user_id is not None:
        allowed = session.scalars(
            select(AllowedSender).where(
                AllowedSender.user_id == owner_user_id,
                AllowedSender.kind == "email",
            )
        ).all()
        for entry in allowed:
            allowed_address = entry.value.strip().lower()
            if allowed_address and "@" in allowed_address:
                existing_allowed_name, allowed_count = found.get(allowed_address, (None, 0))
                found[allowed_address] = (existing_allowed_name, allowed_count + 1)
    matches = [
        (address, name, count)
        for address, (name, count) in found.items()
        if not term or term in address or (name and term in name.lower())
    ]
    matches.sort(key=lambda item: (-item[2], item[0]))
    return [
        RecipientSuggestionOut(email=address, name=name)
        for address, name, _count in matches[: max(1, min(limit, 20))]
    ]


def list_reports(
    session: Session,
    *,
    level: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    limit: int = 20,
    offset: int = 0,
    owner_user_id: int | None = None,
    folder: str | None = None,
    search: str | None = None,
) -> tuple[list[ReportListItem], int]:
    """Reports newest first with optional risk-level and received-date filters."""
    base = select(ThreatReport, Email).join(Email, Email.email_id == ThreatReport.email_id)
    if owner_user_id is not None:
        base = base.join(MailAccount, MailAccount.account_id == Email.account_id).where(
            MailAccount.owner_user_id == owner_user_id
        )
    if folder:
        base = base.where(Email.folder == folder)
    if search and search.strip():
        term = search.strip()[:200]
        base = base.where(
            or_(
                Email.subject.contains(term, autoescape=True),
                Email.sender.contains(term, autoescape=True),
                Email.body.contains(term, autoescape=True),
            )
        )
    filtered = _report_filters(base, level=level, date_from=date_from, date_to=date_to)
    count_statement = select(func.count()).select_from(filtered.subquery())
    total = int(session.scalar(count_statement) or 0)
    rows = session.execute(
        filtered.order_by(ThreatReport.created_at.desc(), ThreatReport.report_id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    items: list[ReportListItem] = []
    for report, email_row in rows:
        items.append(
            ReportListItem(
                report_id=report.report_id,
                email_id=email_row.email_id,
                subject=email_row.subject,
                sender=email_row.sender,
                received_at=email_row.received_at,
                risk_score=_decimal_float(report.risk_score),
                risk_level=report.risk_level,
                is_incomplete=bool(report.is_incomplete),
                created_at=report.created_at,
                folder=email_row.folder or "inbox",
            )
        )
    return items, total


def _evidence_out(raw: Any) -> list[EvidenceOut]:
    if not isinstance(raw, list):
        return []
    items: list[EvidenceOut] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        items.append(
            EvidenceOut(
                code=str(entry.get("code", "unknown")),
                severity=str(entry.get("severity", "info")),
                detail=str(entry.get("detail", "")),
            )
        )
    return items


def _module_sort_key(module: str, fallback: int) -> tuple[int, int]:
    try:
        return (VERDICT_MODULES.index(module), fallback)
    except ValueError:
        return (len(VERDICT_MODULES), fallback)


def get_report_detail(
    session: Session,
    report_id: int,
    *,
    owner_user_id: int | None = None,
) -> ReportDetailOut | None:
    statement = select(ThreatReport).where(ThreatReport.report_id == report_id)
    if owner_user_id is not None:
        statement = (
            statement.join(Email, Email.email_id == ThreatReport.email_id)
            .join(MailAccount, MailAccount.account_id == Email.account_id)
            .where(MailAccount.owner_user_id == owner_user_id)
        )
    report = session.scalar(
        statement.options(
            selectinload(ThreatReport.analysis_results),
            selectinload(ThreatReport.email).selectinload(Email.links),
            selectinload(ThreatReport.email).selectinload(Email.attachments),
            selectinload(ThreatReport.email).selectinload(Email.sender_geo),
            selectinload(ThreatReport.email).selectinload(Email.threat_report),
        )
    )
    if report is None:
        return None
    email_detail = get_email_detail(session, report.email_id, owner_user_id=owner_user_id)
    if email_detail is None:  # pragma: no cover - FK guarantees the email exists
        return None
    results = sorted(
        report.analysis_results,
        key=lambda row: _module_sort_key(row.module, row.result_id or 0),
    )
    modules = [
        ModuleResultOut(
            module=row.module,
            status=row.status,
            label=row.verdict,
            score=float(row.score) if row.score is not None else None,
            evidence=_evidence_out(row.evidence),
            model_version=row.model_version,
        )
        for row in results
    ]
    return ReportDetailOut(
        report_id=report.report_id,
        email_id=report.email_id,
        subject=report.email.subject,
        sender=report.email.sender,
        received_at=report.email.received_at,
        risk_score=_decimal_float(report.risk_score),
        risk_level=report.risk_level,
        is_incomplete=bool(report.is_incomplete),
        created_at=report.created_at,
        folder=report.email.folder or "inbox",
        summary=report.summary,
        modules=modules,
        email=email_detail,
    )
