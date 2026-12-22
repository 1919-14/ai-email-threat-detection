"""Email parsing: MIME walking, limits and archive bomb guards."""

from app.parsing.archive import ArchiveGuard, ArchiveLimitError, ArchiveLimits, archive_kind
from app.parsing.parser import EmailParser, ParsedAttachment, ParsedEmail, ParseError
from app.parsing.service import ParseOutcome, parse_email_row

__all__ = [
    "ArchiveGuard",
    "ArchiveLimitError",
    "ArchiveLimits",
    "EmailParser",
    "ParseError",
    "ParseOutcome",
    "ParsedAttachment",
    "ParsedEmail",
    "archive_kind",
    "parse_email_row",
]
