"""Mail connector interface and the local ``.eml`` folder connector.

Connectors are strictly read-only: they never mark mail as read, move messages
or modify mailbox contents.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class MailTooLargeError(ValueError):
    """Raised when a raw message exceeds the configured maximum size."""


@dataclass(frozen=True)
class IncomingEmail:
    """Raw MIME bytes fetched from a mailbox or folder."""

    raw_bytes: bytes
    source_name: str | None = None


class MailConnector(ABC):
    """Common interface for Gmail, IMAP and local ``.eml`` sources."""

    @abstractmethod
    def fetch_new_emails(self) -> Iterator[IncomingEmail]:
        """Yield messages from the source without modifying it."""
        raise NotImplementedError


class EmlFolderConnector(MailConnector):
    """Reads ``*.eml`` files from a local folder (non-recursive, sorted by name)."""

    def __init__(self, folder: str | Path, max_bytes: int | None = None) -> None:
        self.folder = Path(folder)
        self._max_bytes = max_bytes

    @property
    def max_bytes(self) -> int:
        if self._max_bytes is not None:
            return self._max_bytes
        return get_settings().max_email_bytes

    def fetch_new_emails(self) -> Iterator[IncomingEmail]:
        if not self.folder.is_dir():
            raise FileNotFoundError(f"E-mail folder does not exist: {self.folder}")
        root = self.folder.resolve()
        max_bytes = self.max_bytes
        for path in sorted(self.folder.iterdir(), key=lambda item: item.name.lower()):
            if not path.is_file() or path.suffix.lower() != ".eml":
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(root):
                logger.warning("eml_skipped_outside_folder", extra={"source_name": path.name})
                continue
            size = resolved.stat().st_size
            if size > max_bytes:
                logger.warning(
                    "eml_skipped_oversize",
                    extra={"source_name": path.name, "size": size, "max_bytes": max_bytes},
                )
                continue
            raw = resolved.read_bytes()
            if len(raw) > max_bytes:
                logger.warning(
                    "eml_skipped_oversize",
                    extra={"source_name": path.name, "size": len(raw), "max_bytes": max_bytes},
                )
                continue
            yield IncomingEmail(raw_bytes=raw, source_name=path.name)
