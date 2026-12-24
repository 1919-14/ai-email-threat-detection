"""Persist extracted links/attachments and drive parse + extraction together."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import Attachment, Email, Link
from app.extraction.attachments import AttachmentStore
from app.extraction.filetype import detect_file_type, extension_for, safe_display_name
from app.extraction.links import extract_links
from app.extraction.remote_images import extract_remote_images
from app.intel.service import enrich_sender_headers
from app.parsing.parser import EmailParser, ParsedEmail
from app.parsing.service import ParseOutcome, parse_email_row

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ExtractionSummary:
    link_count: int
    attachment_count: int
    total_links_found: int
    links_truncated: bool


def _resolve_store(store: AttachmentStore | str | Path | None) -> AttachmentStore:
    if isinstance(store, AttachmentStore):
        return store
    if store is not None:
        return AttachmentStore(store)
    return AttachmentStore(get_settings().mail_store_dir)


def persist_extraction(
    session: Session,
    email_row: Email,
    parsed: ParsedEmail,
    *,
    attachment_store: AttachmentStore | str | Path | None = None,
    max_links: int | None = None,
) -> ExtractionSummary:
    """Replace link/attachment rows for ``email_row`` with freshly parsed data.

    Re-running is deterministic: existing rows for the email are deleted first
    and attachment files are content-addressed. The caller owns the transaction.
    """
    settings = get_settings()
    limit = settings.max_links_per_email if max_links is None else max_links
    extraction = extract_links(parsed.html_body, parsed.text_body, max_links=limit)
    email_row.remote_images = [item.as_dict() for item in extract_remote_images(parsed.html_body)]
    if extraction.truncated:
        logger.info(
            "email_links_truncated",
            extra={
                "email_id": email_row.email_id,
                "links_kept": len(extraction.links),
                "links_total": extraction.total_found,
            },
        )

    session.execute(delete(Link).where(Link.email_id == email_row.email_id))
    session.execute(delete(Attachment).where(Attachment.email_id == email_row.email_id))

    for item in extraction.links:
        session.add(
            Link(
                email_id=email_row.email_id,
                url=item.url,
                domain=item.domain,
                anchor_text=item.anchor_text,
                is_domain_mismatch=item.is_domain_mismatch,
            )
        )

    store = _resolve_store(attachment_store)
    for attachment in parsed.attachments:
        detected_type = detect_file_type(attachment.data, attachment.content_type)
        file_path = store.save(attachment.sha256, extension_for(detected_type), attachment.data)
        session.add(
            Attachment(
                email_id=email_row.email_id,
                file_name=safe_display_name(attachment.file_name),
                file_type=detected_type,
                sha256=attachment.sha256,
                size=attachment.size,
                is_inline_image=attachment.is_inline_image,
                file_path=str(file_path),
            )
        )
    session.flush()
    return ExtractionSummary(
        link_count=len(extraction.links),
        attachment_count=len(parsed.attachments),
        total_links_found=extraction.total_found,
        links_truncated=extraction.truncated,
    )


def parse_and_extract_email(
    session: Session,
    email_row: Email,
    *,
    parser: EmailParser | None = None,
    attachment_store: AttachmentStore | str | Path | None = None,
) -> ParseOutcome:
    """Parse the stored MIME for ``email_row`` then persist links and attachments.

    A parser rejection or an extraction failure marks the email ``failed`` with
    a recorded reason (never leaves it looking clean/parsed).
    """
    outcome = parse_email_row(session, email_row, parser=parser)
    if outcome.status != "parsed" or outcome.parsed is None:
        return outcome
    try:
        enrich_sender_headers(session, email_row, outcome.parsed.raw_headers)
    except Exception as exc:
        # Header intel/geodata is best-effort and must never fail parsing.
        logger.warning(
            "email_header_intel_failed",
            extra={"email_id": email_row.email_id, "error_type": type(exc).__name__},
        )
    try:
        summary = persist_extraction(
            session, email_row, outcome.parsed, attachment_store=attachment_store
        )
    except Exception as exc:
        detail = f"extraction_failed: {type(exc).__name__}"[:255]
        email_row.status = "failed"
        email_row.parse_error = detail
        session.flush()
        logger.error(
            "email_extraction_failed",
            extra={"email_id": email_row.email_id, "error_type": type(exc).__name__},
        )
        return ParseOutcome(status="failed", parsed=None, error=detail)
    logger.info(
        "email_extracted",
        extra={
            "email_id": email_row.email_id,
            "link_count": summary.link_count,
            "attachment_count": summary.attachment_count,
            "links_truncated": summary.links_truncated,
        },
    )
    return outcome
