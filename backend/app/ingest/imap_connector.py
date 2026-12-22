"""Read-only IMAP mailbox connector over TLS.

Uses ``BODY.PEEK[]`` and ``select(..., readonly=True)`` so fetching mail never
sets ``\\Seen``, moves or deletes messages. Passwords are supplied decrypted by
the caller and are never logged or included in error messages.
"""

from __future__ import annotations

import contextlib
import imaplib
import logging
import ssl
from collections.abc import Callable, Iterator
from typing import Any

from app.core.config import get_settings
from app.ingest.connectors import IncomingEmail, MailConnector

logger = logging.getLogger(__name__)

FETCH_SPEC = "(RFC822.SIZE BODY.PEEK[])"


class ImapError(RuntimeError):
    """Raised when an IMAP connection, login or mailbox selection fails."""


class ImapConnector(MailConnector):
    """Fetches raw messages from an IMAP over TLS mailbox without modifying it."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        port: int = 993,
        mailbox: str = "INBOX",
        timeout: float = 30.0,
        max_bytes: int | None = None,
        ssl_context: ssl.SSLContext | None = None,
        imap_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not host:
            raise ValueError("IMAP host is required")
        if not username:
            raise ValueError("IMAP username is required")
        self.host = host
        self.username = username
        self._password = password
        self.port = port
        self.mailbox = mailbox
        self.timeout = timeout
        self._max_bytes = max_bytes
        self._ssl_context = ssl_context
        self._imap_factory = imap_factory

    def __repr__(self) -> str:
        return (
            f"ImapConnector(host={self.host!r}, username={self.username!r}, "
            f"port={self.port!r}, mailbox={self.mailbox!r})"
        )

    @property
    def max_bytes(self) -> int:
        if self._max_bytes is not None:
            return self._max_bytes
        return get_settings().max_email_bytes

    def _connect(self) -> Any:
        context = self._ssl_context or ssl.create_default_context()
        factory = self._imap_factory or imaplib.IMAP4_SSL
        try:
            return factory(self.host, self.port, ssl_context=context, timeout=self.timeout)
        except (OSError, imaplib.IMAP4.error) as exc:
            raise ImapError("Could not connect to the IMAP server over TLS") from exc

    @staticmethod
    def _payload_from_fetch(data: list[Any] | None) -> bytes | None:
        for item in data or []:
            if (
                isinstance(item, tuple)
                and len(item) >= 2
                and isinstance(item[1], (bytes, bytearray))
            ):
                return bytes(item[1])
            if isinstance(item, (bytes, bytearray)) and b"RFC822" in item:
                # Some servers return a header-only bytes item; ignore it.
                continue
        return None

    def fetch_new_emails(self) -> Iterator[IncomingEmail]:
        max_bytes = self.max_bytes
        connection: Any = None
        try:
            connection = self._connect()
            try:
                status, _ = connection.login(self.username, self._password)
            except imaplib.IMAP4.error as exc:
                raise ImapError("IMAP login failed") from exc
            if status != "OK":
                raise ImapError("IMAP login failed")

            try:
                status, _ = connection.select(self.mailbox, readonly=True)
            except imaplib.IMAP4.error as exc:
                raise ImapError("Could not open IMAP mailbox read-only") from exc
            if status != "OK":
                raise ImapError("Could not open IMAP mailbox read-only")

            try:
                status, search_data = connection.uid("search", None, "ALL")
            except imaplib.IMAP4.error as exc:
                raise ImapError("IMAP message search failed") from exc
            if status != "OK":
                raise ImapError("IMAP message search failed")

            uids: list[str] = []
            for chunk in search_data or []:
                if isinstance(chunk, bytes):
                    uids.extend(chunk.decode("ascii", errors="ignore").split())
            uids = sorted({uid for uid in uids if uid.isdigit()}, key=int)

            for uid in uids:
                try:
                    status, fetch_data = connection.uid("fetch", uid, FETCH_SPEC)
                except imaplib.IMAP4.error as exc:
                    raise ImapError(f"IMAP fetch failed for UID {uid}") from exc
                if status != "OK":
                    logger.warning("imap_fetch_failed", extra={"uid": uid})
                    continue
                raw = self._payload_from_fetch(fetch_data)
                if raw is None:
                    logger.warning("imap_fetch_empty", extra={"uid": uid})
                    continue
                if len(raw) > max_bytes:
                    logger.warning(
                        "imap_skipped_oversize",
                        extra={"uid": uid, "size": len(raw), "max_bytes": max_bytes},
                    )
                    continue
                yield IncomingEmail(raw_bytes=raw, source_name=f"imap:{uid}")
        finally:
            if connection is not None:
                with contextlib.suppress(Exception):
                    connection.close()
                with contextlib.suppress(Exception):
                    connection.logout()
