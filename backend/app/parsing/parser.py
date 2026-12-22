"""MIME email parser with strict safety limits.

Hostile mail is untrusted input: parsing is bounded by mail size, part count,
attachment count, MIME nesting depth, body text caps and archive bomb guards.
Archive limits are rejected with a recorded :class:`ParseError` reason.
"""

from __future__ import annotations

import binascii
import hashlib
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

from app.core.config import Settings, get_settings
from app.ingest.service import extract_message_id
from app.parsing.archive import ArchiveGuard, ArchiveLimitError, ArchiveLimits, archive_kind

logger = logging.getLogger(__name__)

MAX_RAW_HEADERS_CHARS = 1_000_000
MAX_BODY_CHARS = 2_000_000
MAX_FILENAME_CHARS = 512
TRUNCATION_MARKER = "\n[truncated]"
_HEADER_BODY_SEPARATOR = re.compile(rb"\r?\n\r?\n")


class ParseError(Exception):
    """Raised when an email is rejected by a safety limit or is unparseable."""

    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        self.message = message or reason
        text = f"{reason}: {self.message}" if message else reason
        super().__init__(text)


@dataclass(frozen=True)
class ParsedAttachment:
    file_name: str | None
    content_type: str
    data: bytes
    sha256: str
    size: int
    is_inline_image: bool
    content_id: str | None


@dataclass(frozen=True)
class ParsedEmail:
    message_id: str | None
    subject: str | None
    sender: str | None
    received_at: datetime | None
    raw_headers: str
    text_body: str
    html_body: str
    attachments: tuple[ParsedAttachment, ...] = field(default_factory=tuple)
    headers: dict[str, tuple[str, ...]] = field(default_factory=dict)
    parts_count: int = 0
    nested_messages: int = 0


def _clean_text(value: object) -> str:
    try:
        return " ".join(str(value).split())
    except (ValueError, TypeError, UnicodeError):
        return ""


class _WalkState:
    def __init__(self, guard: ArchiveGuard) -> None:
        self.guard = guard
        self.parts = 0
        self.nested_messages = 0
        self.text_parts: list[str] = []
        self.html_parts: list[str] = []
        self.text_chars = 0
        self.html_chars = 0
        self.attachments: list[ParsedAttachment] = []

    def append_text(self, part: str, *, html: bool) -> None:
        used = self.html_chars if html else self.text_chars
        remaining = MAX_BODY_CHARS - used
        if remaining <= 0:
            return
        piece = part
        if len(piece) > remaining:
            piece = piece[:remaining] + TRUNCATION_MARKER
        if html:
            self.html_parts.append(piece)
            self.html_chars += len(piece)
        else:
            self.text_parts.append(piece)
            self.text_chars += len(piece)


def _extract_raw_headers(raw_bytes: bytes) -> str:
    match = _HEADER_BODY_SEPARATOR.search(raw_bytes)
    block = raw_bytes[: match.start()] if match else raw_bytes
    block = block[:MAX_RAW_HEADERS_CHARS]
    text = block.decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _decode_bytes(payload: bytes, charset: str | None) -> str:
    if charset:
        try:
            return payload.decode(charset)
        except LookupError:
            pass
        except UnicodeDecodeError:
            return payload.decode(charset, errors="replace")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return payload.decode("latin-1", errors="replace")


def _parse_date(message: Message) -> datetime | None:
    value = message.get("Date")
    if value is None:
        return None
    raw = _clean_text(value)
    if not raw:
        return None
    try:
        parsed = parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError, IndexError):
        return None
    if parsed.tzinfo is None:
        return parsed
    return parsed.astimezone(UTC).replace(tzinfo=None)


def _collect_headers(message: Message) -> dict[str, tuple[str, ...]]:
    collected: dict[str, list[str]] = {}
    seen: set[str] = set()
    try:
        keys = list(message.keys())
    except (ValueError, TypeError, IndexError):
        keys = []
    for key in keys:
        name = str(key).lower()
        if name in seen:
            continue
        seen.add(name)
        try:
            values = message.get_all(key, [])
        except (ValueError, TypeError, IndexError):
            values = []
        cleaned = []
        for value in values:
            text = _clean_text(value)
            if text:
                cleaned.append(text)
        collected[name] = cleaned
    return {name: tuple(values) for name, values in collected.items()}


class EmailParser:
    """Parses raw MIME bytes into headers, decoded text/HTML and attachments."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def parse(self, raw_bytes: bytes) -> ParsedEmail:
        max_bytes = self.settings.max_email_bytes
        if len(raw_bytes) > max_bytes:
            raise ParseError("email_too_large", f"{len(raw_bytes)} bytes exceeds {max_bytes}")
        if not raw_bytes.strip():
            raise ParseError("empty_email", "message is empty")

        try:
            message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        except (ValueError, TypeError, IndexError, UnicodeError, EOFError) as exc:
            raise ParseError("malformed_mime", "email could not be parsed") from exc

        guard = ArchiveGuard(
            ArchiveLimits(
                max_depth=self.settings.max_archive_depth,
                max_ratio=self.settings.max_archive_ratio,
                max_entries=self.settings.max_archive_entries,
                max_archive_bytes=self.settings.max_archive_uncompressed_bytes,
                max_total_bytes=self.settings.max_total_uncompressed_bytes,
            )
        )
        state = _WalkState(guard)
        self._walk(message, state, depth=0)

        subject = self._header(message, "Subject")
        sender = self._header(message, "From") or self._header(message, "Sender")
        message_id = extract_message_id(raw_bytes, "") or None

        return ParsedEmail(
            message_id=message_id,
            subject=subject,
            sender=sender[:512] if sender else None,
            received_at=_parse_date(message),
            raw_headers=_extract_raw_headers(raw_bytes),
            text_body="\n".join(state.text_parts),
            html_body="\n".join(state.html_parts),
            attachments=tuple(state.attachments),
            headers=_collect_headers(message),
            parts_count=state.parts,
            nested_messages=state.nested_messages,
        )

    @staticmethod
    def _header(message: Message, name: str) -> str | None:
        try:
            value = message.get(name)
        except (ValueError, TypeError, IndexError, UnicodeError):
            return None
        if value is None:
            return None
        cleaned = _clean_text(value)
        return cleaned or None

    def _walk(self, part: Message, state: _WalkState, *, depth: int) -> None:
        if depth > self.settings.max_mime_depth:
            raise ParseError(
                "mime_too_deep", f"nesting exceeds {self.settings.max_mime_depth} levels"
            )
        state.parts += 1
        if state.parts > self.settings.max_email_parts:
            raise ParseError(
                "too_many_parts", f"more than {self.settings.max_email_parts} MIME parts"
            )

        content_type = self._content_type(part)
        if content_type == "message/rfc822":
            state.nested_messages += 1
            try:
                payload = part.get_payload()
            except (ValueError, TypeError, IndexError):
                payload = None
            if isinstance(payload, list):
                for nested in payload:
                    if isinstance(nested, Message):
                        self._walk(nested, state, depth=depth + 1)
            return

        try:
            is_multipart = part.is_multipart()
        except (ValueError, TypeError, IndexError):
            is_multipart = False
        if is_multipart:
            try:
                payload = part.get_payload()
            except (ValueError, TypeError, IndexError):
                payload = None
            if isinstance(payload, list):
                for child in payload:
                    if isinstance(child, Message):
                        self._walk(child, state, depth=depth + 1)
            return

        disposition = self._content_disposition(part)
        file_name = self._file_name(part)
        is_text_body = (
            content_type in ("text/plain", "text/html")
            and disposition != "attachment"
            and not file_name
        )
        if is_text_body:
            decoded = self._decode_text(part)
            state.append_text(decoded, html=content_type == "text/html")
            return

        if len(state.attachments) >= self.settings.max_email_attachments:
            raise ParseError(
                "too_many_attachments",
                f"more than {self.settings.max_email_attachments} attachments",
            )
        data = self._decode_payload(part)
        content_id = self._header(part, "Content-ID")
        if archive_kind(data, file_name) is not None:
            try:
                state.guard.inspect(data, file_name)
            except ArchiveLimitError as exc:
                raise ParseError("zip_bomb", f"{exc.code}: {exc.message}") from exc
        is_inline_image = content_type.startswith("image/") and (
            disposition == "inline" or bool(content_id)
        )
        state.attachments.append(
            ParsedAttachment(
                file_name=file_name,
                content_type=content_type,
                data=data,
                sha256=hashlib.sha256(data).hexdigest(),
                size=len(data),
                is_inline_image=is_inline_image,
                content_id=content_id,
            )
        )

    @staticmethod
    def _content_type(part: Message) -> str:
        try:
            return part.get_content_type()
        except (ValueError, TypeError, IndexError, AttributeError):
            return "application/octet-stream"

    @staticmethod
    def _content_disposition(part: Message) -> str | None:
        try:
            disposition = part.get_content_disposition()
        except (ValueError, TypeError, IndexError, AttributeError):
            return None
        return disposition.lower() if isinstance(disposition, str) else None

    @staticmethod
    def _file_name(part: Message) -> str | None:
        try:
            name = part.get_filename()
        except (ValueError, TypeError, IndexError, LookupError, UnicodeError):
            return None
        if not name:
            return None
        cleaned = str(name).replace("\\", "_").replace("/", "_").strip()
        return cleaned[:MAX_FILENAME_CHARS] or None

    @staticmethod
    def _decode_payload(part: Message) -> bytes:
        try:
            payload = part.get_payload(decode=True)
        except (
            ValueError,
            TypeError,
            IndexError,
            LookupError,
            UnicodeError,
            binascii.Error,
        ):
            payload = None
        if isinstance(payload, bytes):
            return payload
        try:
            raw = part.get_payload()
        except (ValueError, TypeError, IndexError):
            return b""
        if isinstance(raw, bytes):
            return raw
        if isinstance(raw, str):
            return raw.encode("utf-8", errors="replace")
        return b""

    @staticmethod
    def _decode_text(part: Message) -> str:
        try:
            payload = part.get_payload(decode=True)
        except (
            ValueError,
            TypeError,
            IndexError,
            LookupError,
            UnicodeError,
            binascii.Error,
        ):
            payload = None
        if isinstance(payload, bytes):
            try:
                charset = part.get_content_charset()
            except (ValueError, TypeError, IndexError, LookupError, UnicodeError):
                charset = None
            return _decode_bytes(payload, charset)
        try:
            raw = part.get_payload()
        except (ValueError, TypeError, IndexError):
            return ""
        if isinstance(raw, bytes):
            return _decode_bytes(raw, None)
        return raw if isinstance(raw, str) else ""
