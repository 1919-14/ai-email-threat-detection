"""Analyzer input snapshot loaded from persisted email, links and attachments."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Attachment, Email, Link


@dataclass(frozen=True)
class EmailLink:
    url: str
    domain: str | None
    anchor_text: str | None
    is_domain_mismatch: bool = False


@dataclass(frozen=True)
class EmailAttachment:
    file_name: str | None
    file_type: str | None
    sha256: str
    size: int
    is_inline_image: bool
    data: bytes | None = None


@dataclass(frozen=True)
class EmailContext:
    email_id: int
    subject: str
    sender: str | None
    body: str
    raw_headers: str = ""
    links: tuple[EmailLink, ...] = ()
    attachments: tuple[EmailAttachment, ...] = ()


def _read_attachment_file(path: str | None) -> bytes | None:
    if not path:
        return None
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def load_email_context(session: Session, email_row: Email) -> EmailContext:
    """Load links and attachment bytes for ``email_row`` into an immutable snapshot."""
    link_rows = session.scalars(
        select(Link).where(Link.email_id == email_row.email_id).order_by(Link.link_id)
    ).all()
    attachment_rows = session.scalars(
        select(Attachment)
        .where(Attachment.email_id == email_row.email_id)
        .order_by(Attachment.attachment_id)
    ).all()
    return EmailContext(
        email_id=email_row.email_id,
        subject=email_row.subject or "",
        sender=email_row.sender,
        body=email_row.body or "",
        raw_headers=email_row.raw_headers or "",
        links=tuple(
            EmailLink(
                url=row.url,
                domain=row.domain,
                anchor_text=row.anchor_text,
                is_domain_mismatch=bool(row.is_domain_mismatch),
            )
            for row in link_rows
        ),
        attachments=tuple(
            EmailAttachment(
                file_name=row.file_name,
                file_type=row.file_type,
                sha256=row.sha256,
                size=int(row.size or 0),
                is_inline_image=bool(row.is_inline_image),
                data=_read_attachment_file(row.file_path),
            )
            for row in attachment_rows
        ),
    )
