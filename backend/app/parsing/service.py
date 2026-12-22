"""Persist parser results on an ``email`` row and record rejection reasons."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.orm import Session

from app.db.models import Email
from app.parsing.parser import EmailParser, ParsedEmail, ParseError

logger = logging.getLogger(__name__)

PARSE_ERROR_MAX_LENGTH = 255


@dataclass(frozen=True)
class ParseOutcome:
    status: str
    parsed: ParsedEmail | None
    error: str | None


def _fail(session: Session, email_row: Email, reason: str, message: str) -> ParseOutcome:
    detail = f"{reason}: {message}" if message and message != reason else reason
    detail = detail[:PARSE_ERROR_MAX_LENGTH]
    email_row.status = "failed"
    email_row.parse_error = detail
    session.flush()
    logger.warning(
        "email_parse_failed",
        extra={"email_id": email_row.email_id, "reason": reason},
    )
    return ParseOutcome(status="failed", parsed=None, error=detail)


def parse_email_row(
    session: Session,
    email_row: Email,
    *,
    parser: EmailParser | None = None,
) -> ParseOutcome:
    """Parse the stored raw MIME for ``email_row``; never raises ParseError.

    On success updates status to ``parsed`` and stores subject, sender,
    received_at, raw_headers and body (plain text, falling back to HTML).
    On rejection marks status ``failed`` and records ``parse_error``. The
    caller owns the transaction (we only flush).
    """
    if not email_row.raw_path:
        return _fail(session, email_row, "raw_file_missing", "email has no raw_path")
    try:
        raw_bytes = Path(email_row.raw_path).read_bytes()
    except OSError:
        return _fail(session, email_row, "raw_file_missing", "raw MIME file is unreadable")

    active_parser = parser or EmailParser()
    try:
        parsed = active_parser.parse(raw_bytes)
    except ParseError as exc:
        return _fail(session, email_row, exc.reason, exc.message)

    if parsed.message_id:
        email_row.message_id = parsed.message_id[:512]
    email_row.subject = parsed.subject
    email_row.sender = parsed.sender
    email_row.received_at = parsed.received_at
    email_row.raw_headers = parsed.raw_headers
    email_row.body = parsed.text_body if parsed.text_body else parsed.html_body
    email_row.status = "parsed"
    email_row.parse_error = None
    session.flush()
    logger.info(
        "email_parsed",
        extra={
            "email_id": email_row.email_id,
            "parts": parsed.parts_count,
            "attachments": len(parsed.attachments),
            "nested_messages": parsed.nested_messages,
        },
    )
    return ParseOutcome(status="parsed", parsed=parsed, error=None)
