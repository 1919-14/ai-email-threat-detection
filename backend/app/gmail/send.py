"""Explicit-action Gmail compose/reply/send service (Phase 9.6).

Sending happens only when a user calls the compose/reply endpoints with explicit
confirmation; no analyzer, agent or background task imports this module.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email import message_from_bytes
from email import policy as email_policy
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.sanitize import html_to_plain_text, looks_like_html
from app.db.models import Analyst, Email, MailAccount, MailboxActionAudit
from app.gmail.client import GmailApiError
from app.gmail.factory import build_gmail_api_client
from app.google.oauth import GoogleOAuthClient

logger = logging.getLogger(__name__)

GMAIL_SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
MAX_SUBJECT_CHARS = 998
MAX_BODY_CHARS = 50_000
MAX_RECIPIENTS = 50
MAX_ATTACHMENTS = 5
MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024
MAX_TOTAL_ATTACHMENT_BYTES = 5 * 1024 * 1024
ALLOWED_ATTACHMENT_TYPES: frozenset[str] = frozenset(
    {
        "application/pdf",
        "text/plain",
        "text/csv",
        "image/png",
        "image/jpeg",
        "image/gif",
        "application/zip",
    }
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]")


class SendApiClient(Protocol):
    def send_message(self, raw_base64: str, *, thread_id: str | None = None) -> dict[str, Any]: ...


class GmailSendError(RuntimeError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class AttachmentInput:
    filename: str
    content_type: str
    data: bytes


@dataclass(frozen=True)
class ComposeInput:
    to: tuple[str, ...]
    cc: tuple[str, ...] = ()
    bcc: tuple[str, ...] = ()
    subject: str = ""
    body: str = ""
    attachments: tuple[AttachmentInput, ...] = ()
    account_id: int | None = None


@dataclass(frozen=True)
class ReplyInput:
    body: str
    attachments: tuple[AttachmentInput, ...] = ()
    to: str | None = None
    subject: str | None = None


@dataclass(frozen=True)
class SendResult:
    message_id: str
    thread_id: str | None
    status: str = "sent"
    audit_id: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "status": self.status,
        }


class SendRateLimiter:
    def __init__(
        self,
        *,
        per_minute: int = 5,
        per_hour: int = 20,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.per_minute = max(1, per_minute)
        self.per_hour = max(1, per_hour)
        self._clock = clock
        self._entries: dict[int, deque[float]] = {}
        self._lock = threading.Lock()

    def acquire(self, user_id: int) -> tuple[bool, str | None]:
        now = self._clock()
        with self._lock:
            history = self._entries.setdefault(user_id, deque())
            while history and now - history[0] >= 3600.0:
                history.popleft()
            recent = sum(1 for stamp in history if now - stamp < 60.0)
            if len(history) >= self.per_hour:
                return False, "hour_limit"
            if recent >= self.per_minute:
                return False, "minute_limit"
            history.append(now)
            return True, None


_DEFAULT_RATE_LIMITER = SendRateLimiter()


def _clean_addresses(values: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if len(values) > MAX_RECIPIENTS:
        raise GmailSendError("too_many_recipients")
    joined = ", ".join(values)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in joined):
        raise GmailSendError("invalid_recipient")
    parsed = getaddresses(values)
    cleaned: list[str] = []
    for _name, address in parsed:
        candidate = address.strip()
        if not candidate or len(candidate) > 320 or not _EMAIL_RE.fullmatch(candidate):
            raise GmailSendError("invalid_recipient")
        if candidate.lower() not in [item.lower() for item in cleaned]:
            cleaned.append(candidate)
    if not cleaned or len(cleaned) > MAX_RECIPIENTS:
        raise GmailSendError("invalid_recipient")
    return tuple(cleaned)


def _clean_subject(raw: str | None) -> str:
    subject = raw if isinstance(raw, str) else ""
    if len(subject) > MAX_SUBJECT_CHARS:
        raise GmailSendError("invalid_subject")
    if any(ord(ch) < 32 and ch not in "\t" for ch in subject):
        raise GmailSendError("invalid_subject")
    return " ".join(subject.split())


def _clean_body(raw: str | None) -> str:
    text = raw if isinstance(raw, str) else ""
    if looks_like_html(text):
        text = html_to_plain_text(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        raise GmailSendError("invalid_body")
    if len(text) > MAX_BODY_CHARS:
        raise GmailSendError("body_too_long")
    return text


def _decode_attachment(*, filename: str, content_type: str, data_base64: str) -> AttachmentInput:
    content = (content_type or "application/octet-stream").split(";", 1)[0].strip().lower()
    if content not in ALLOWED_ATTACHMENT_TYPES:
        raise GmailSendError("invalid_attachment_type")
    safe_name = _FILENAME_RE.sub("_", (filename or "attachment").replace("\\", "/").split("/")[-1])
    safe_name = safe_name.strip(" .")[:120] or "attachment"
    if not data_base64 or len(data_base64) > 8_000_000:
        raise GmailSendError("attachment_too_large")
    cleaned = "".join(data_base64.split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        if "-" in padded or "_" in padded:
            data = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            data = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise GmailSendError("invalid_attachment") from exc
    if not data or len(data) > MAX_ATTACHMENT_BYTES:
        raise GmailSendError("attachment_too_large")
    return AttachmentInput(filename=safe_name, content_type=content, data=data)


def _validate_attachments(attachments: tuple[AttachmentInput, ...]) -> tuple[AttachmentInput, ...]:
    if len(attachments) > MAX_ATTACHMENTS:
        raise GmailSendError("too_many_attachments")
    total = sum(len(item.data) for item in attachments)
    if total > MAX_TOTAL_ATTACHMENT_BYTES:
        raise GmailSendError("attachment_too_large")
    return attachments


def decode_attachment_input(
    *, filename: str, content_type: str, data_base64: str
) -> AttachmentInput:
    return _decode_attachment(filename=filename, content_type=content_type, data_base64=data_base64)


def _attach(message: EmailMessage, attachments: tuple[AttachmentInput, ...]) -> None:
    for item in attachments:
        maintype, _, subtype = item.content_type.partition("/")
        if not maintype or not subtype:
            raise GmailSendError("invalid_attachment_type")
        message.add_attachment(
            item.data, maintype=maintype, subtype=subtype, filename=item.filename
        )


def build_compose_mime(*, from_address: str, compose: ComposeInput) -> tuple[bytes, str]:
    to = _clean_addresses(compose.to)
    cc = _clean_addresses(compose.cc) if compose.cc else ()
    bcc = _clean_addresses(compose.bcc) if compose.bcc else ()
    subject = _clean_subject(compose.subject)
    body = _clean_body(compose.body)
    attachments = _validate_attachments(compose.attachments)
    message = EmailMessage(policy=email_policy.SMTP)
    message["From"] = from_address
    message["To"] = ", ".join(to)
    if cc:
        message["Cc"] = ", ".join(cc)
    if bcc:
        message["Bcc"] = ", ".join(bcc)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid()
    message.set_content(body)
    _attach(message, attachments)
    return message.as_bytes(), subject


def build_reply_mime(
    *,
    from_address: str,
    to_address: str,
    original_subject: str | None,
    original_message_id: str | None,
    body: str,
    attachments: tuple[AttachmentInput, ...] = (),
    subject_override: str | None = None,
) -> tuple[bytes, str]:
    to = _clean_addresses([to_address])
    cleaned_body = _clean_body(body)
    cleaned_attachments = _validate_attachments(attachments)
    override = _clean_subject(subject_override) if subject_override is not None else ""
    if override:
        subject = override
    else:
        base_subject = _clean_subject(original_subject or "")
        subject = (
            base_subject
            if base_subject.lower().startswith("re:")
            else f"Re: {base_subject}"[:MAX_SUBJECT_CHARS]
        )
    message = EmailMessage(policy=email_policy.SMTP)
    message["From"] = from_address
    message["To"] = ", ".join(to)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=False)
    reference = (original_message_id or "").strip()
    if reference and any(ord(ch) < 32 or ord(ch) == 127 for ch in reference):
        raise GmailSendError("invalid_original_message")
    if reference:
        if not reference.startswith("<"):
            reference = f"<{reference}>"
        message["In-Reply-To"] = reference
        message["References"] = reference
    message["Message-ID"] = make_msgid()
    message.set_content(cleaned_body)
    _attach(message, cleaned_attachments)
    return message.as_bytes(), subject


def encode_raw_mime(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _audit_send(
    session: Session,
    *,
    user_id: int,
    account_id: int,
    status: str,
    detail: str | None,
    message_id: str | None = None,
) -> MailboxActionAudit:
    row = MailboxActionAudit(
        user_id=user_id,
        account_id=account_id,
        action="send",
        message_id=message_id,
        labels_before=None,
        labels_after=None,
        result=status,
        detail=detail[:500] if detail else None,
    )
    session.add(row)
    session.flush()
    return row


class GmailSendService:
    def __init__(
        self,
        session: Session,
        *,
        settings: Settings | None = None,
        oauth_client: GoogleOAuthClient | None = None,
        rate_limiter: SendRateLimiter | None = None,
        client_factory: Callable[[MailAccount], SendApiClient] | None = None,
    ) -> None:
        self._session = session
        self._settings = settings or get_settings()
        self._oauth = oauth_client
        self._rate_limiter = rate_limiter or _DEFAULT_RATE_LIMITER
        self._client_factory = client_factory or (
            lambda account: build_gmail_api_client(
                self._session, account, settings=self._settings, oauth_client=self._oauth
            )
        )

    def _owned_gmail_account(self, user: Analyst, account_id: int | None) -> MailAccount | None:
        statement = select(MailAccount).where(
            MailAccount.owner_user_id == user.analyst_id,
            MailAccount.provider == "gmail",
            MailAccount.refresh_token_encrypted.is_not(None),
        )
        if account_id is not None:
            statement = statement.where(MailAccount.account_id == account_id)
        accounts = list(self._session.scalars(statement.order_by(MailAccount.account_id)).all())
        if not accounts:
            return None
        return accounts[0]

    def _require_send_scope(self, account: MailAccount) -> None:
        scopes = set((account.granted_scopes or "").split())
        if GMAIL_SEND_SCOPE not in scopes:
            raise GmailSendError("missing_scope")

    def _record_sent_copy(
        self,
        *,
        account: MailAccount,
        raw: bytes,
        subject: str,
        recipients: str,
        gmail_message_id: str,
        thread_id: str | None,
    ) -> None:
        """Save a local Sent-folder copy after Gmail accepted the message."""
        existing = self._session.scalar(
            select(Email).where(
                Email.account_id == account.account_id,
                Email.gmail_message_id == gmail_message_id[:128],
            )
        )
        if existing is not None:
            return
        body_text = ""
        try:
            parsed = message_from_bytes(raw, policy=email_policy.default)
            body_part = parsed.get_body(preferencelist=("plain",))
            if body_part is not None:
                body_text = body_part.get_content()
        except Exception:
            body_text = ""
        now = datetime.now(UTC).replace(tzinfo=None)
        message_hash = hashlib.sha256(gmail_message_id.encode("utf-8") + b"|" + raw).hexdigest()
        row = Email(
            account_id=account.account_id,
            message_id=f"<{gmail_message_id}@gmail.local>",
            sender=account.address[:512],
            recipients=(recipients or "")[:2048] or None,
            subject=subject,
            body=body_text,
            message_hash=message_hash,
            status="done",
            folder="sent",
            is_read=True,
            read_at=now,
            received_at=now,
            gmail_message_id=gmail_message_id[:128],
            gmail_thread_id=thread_id[:128] if thread_id else None,
            gmail_label_ids=["SENT"],
        )
        self._session.add(row)
        self._session.flush()

    def _send(
        self,
        *,
        user: Analyst,
        account: MailAccount,
        raw: bytes,
        thread_id: str | None,
        audit_detail: str,
        subject: str | None = None,
        recipients: str | None = None,
    ) -> SendResult:
        self._require_send_scope(account)
        allowed, _reason = self._rate_limiter.acquire(user.analyst_id)
        if not allowed:
            _audit_send(
                self._session,
                user_id=user.analyst_id,
                account_id=account.account_id,
                status="error",
                detail="rate_limited",
            )
            raise GmailSendError("rate_limited")
        try:
            client = self._client_factory(account)
            response = client.send_message(encode_raw_mime(raw), thread_id=thread_id)
        except GmailApiError as exc:
            _audit_send(
                self._session,
                user_id=user.analyst_id,
                account_id=account.account_id,
                status="error",
                detail=f"gmail_error:{exc.reason}",
            )
            raise GmailSendError("send_failed") from exc
        except GmailSendError:
            raise
        except Exception as exc:
            logger.info("gmail_send_unexpected_error", extra={"error_type": type(exc).__name__})
            _audit_send(
                self._session,
                user_id=user.analyst_id,
                account_id=account.account_id,
                status="error",
                detail=f"send_error:{type(exc).__name__}",
            )
            raise GmailSendError("send_failed") from exc
        if not isinstance(response, dict) or not response.get("id"):
            _audit_send(
                self._session,
                user_id=user.analyst_id,
                account_id=account.account_id,
                status="error",
                detail="invalid_send_response",
            )
            raise GmailSendError("send_failed")
        message_id = str(response["id"])
        result_thread = response.get("threadId")
        thread = (
            str(result_thread) if isinstance(result_thread, str) and result_thread else thread_id
        )
        # Gmail has already accepted the message: local audit/Sent persistence must
        # never turn a successful send into a failure (e.g. transient DB lock wait).
        audit_id = self._persist_sent_success(
            user_id=user.analyst_id,
            account_id=account.account_id,
            audit_detail=audit_detail,
            raw=raw,
            subject=subject or "(no subject)",
            recipients=recipients or "",
            gmail_message_id=message_id,
            thread_id=thread,
        )
        return SendResult(
            message_id=message_id,
            thread_id=thread,
            audit_id=audit_id,
        )

    def _persist_sent_success(
        self,
        *,
        user_id: int,
        account_id: int,
        audit_detail: str,
        raw: bytes,
        subject: str,
        recipients: str,
        gmail_message_id: str,
        thread_id: str | None,
    ) -> int | None:
        for attempt in range(3):
            try:
                account = self._session.get(MailAccount, account_id)
                if account is None:
                    logger.warning(
                        "gmail_sent_copy_account_missing",
                        extra={"account_id": account_id},
                    )
                    return None
                audit = _audit_send(
                    self._session,
                    user_id=user_id,
                    account_id=account_id,
                    status="ok",
                    detail=audit_detail,
                    message_id=gmail_message_id,
                )
                audit_id = audit.audit_id
                try:
                    with self._session.begin_nested():
                        self._record_sent_copy(
                            account=account,
                            raw=raw,
                            subject=subject,
                            recipients=recipients,
                            gmail_message_id=gmail_message_id,
                            thread_id=thread_id,
                        )
                except Exception as exc:
                    logger.warning(
                        "gmail_sent_copy_failed",
                        extra={"error_type": type(exc).__name__},
                    )
                self._session.commit()
                return audit_id
            except OperationalError as exc:
                self._session.rollback()
                logger.warning(
                    "gmail_send_persist_retry",
                    extra={
                        "attempt": attempt + 1,
                        "error_type": type(exc).__name__,
                    },
                )
                if attempt < 2:
                    time.sleep(0.2 * (attempt + 1))
        logger.error("gmail_send_persist_failed_after_send", extra={"message_id": gmail_message_id})
        return None

    def compose(self, user: Analyst, compose: ComposeInput, *, confirmed: bool) -> SendResult:
        if not confirmed:
            raise GmailSendError("confirmation_required")
        account = self._owned_gmail_account(user, compose.account_id)
        if account is None:
            raise GmailSendError("not_connected")
        self._require_send_scope(account)
        cleaned_to = _clean_addresses(compose.to)
        cleaned_cc = _clean_addresses(compose.cc) if compose.cc else ()
        raw, subject = build_compose_mime(from_address=account.address, compose=compose)
        recipient_count = len(cleaned_to)
        return self._send(
            user=user,
            account=account,
            raw=raw,
            thread_id=None,
            audit_detail=f"compose sent to {recipient_count} recipient(s)",
            subject=subject,
            recipients=", ".join([*cleaned_to, *cleaned_cc]),
        )

    def reply(
        self,
        user: Analyst,
        email_id: int,
        reply: ReplyInput,
        *,
        confirmed: bool,
    ) -> SendResult:
        if not confirmed:
            raise GmailSendError("confirmation_required")
        email_row = self._session.scalar(
            select(Email)
            .join(MailAccount, MailAccount.account_id == Email.account_id)
            .where(
                Email.email_id == email_id,
                MailAccount.owner_user_id == user.analyst_id,
            )
        )
        if email_row is None:
            raise GmailSendError("email_not_found")
        account = self._session.get(MailAccount, email_row.account_id)
        if (
            account is None
            or account.provider != "gmail"
            or not account.refresh_token_encrypted
            or account.owner_user_id != user.analyst_id
        ):
            # Uploaded/legacy email rows may not belong to the Gmail account; fall back to the
            # user's own connected Gmail mailbox so Reply still works from any reader view.
            fallback = self._owned_gmail_account(user, None)
            if fallback is None:
                raise GmailSendError("not_connected")
            account = fallback
        self._require_send_scope(account)
        recipient_source = (
            reply.to.strip() if isinstance(reply.to, str) and reply.to.strip() else email_row.sender
        )
        original_to = _reply_recipient(recipient_source)
        if original_to is None:
            raise GmailSendError("invalid_recipient")
        attachments = _validate_attachments(reply.attachments)
        raw, subject = build_reply_mime(
            from_address=account.address,
            to_address=original_to,
            original_subject=email_row.subject,
            original_message_id=email_row.message_id,
            body=reply.body,
            attachments=attachments,
            subject_override=reply.subject,
        )
        reply_thread_id = (
            email_row.gmail_thread_id if account.account_id == email_row.account_id else None
        )
        return self._send(
            user=user,
            account=account,
            raw=raw,
            thread_id=reply_thread_id,
            audit_detail=f"reply sent for email {email_row.email_id}",
            subject=subject,
            recipients=original_to,
        )


def _reply_recipient(sender: str | None) -> str | None:
    if not sender:
        return None
    addresses = getaddresses([sender])
    if not addresses:
        return None
    address = addresses[0][1].strip()
    if not address or len(address) > 320 or not _EMAIL_RE.fullmatch(address):
        return None
    return address
