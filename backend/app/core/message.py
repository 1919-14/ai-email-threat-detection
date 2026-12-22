"""Shared message header helpers used by ingest and parsing layers."""

from __future__ import annotations

import hashlib
from email import policy
from email.parser import BytesHeaderParser

MESSAGE_ID_MAX_LENGTH = 512


def compute_message_hash(raw_bytes: bytes) -> str:
    """SHA-256 hex digest of the exact raw MIME bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def extract_message_id(raw_bytes: bytes, fallback: str) -> str:
    """Return the unfolded Message-ID header, or ``fallback`` when absent/unusable.

    Uses the permissive ``compat32`` policy so a folded (or slightly malformed)
    Message-ID is kept whole and normalised to single spaces instead of being
    truncated by the strict header parser.
    """
    value: object | None = None
    try:
        headers = BytesHeaderParser(policy=policy.compat32).parsebytes(raw_bytes)
        value = headers.get("Message-ID")
    except (ValueError, TypeError, IndexError, UnicodeError):
        value = None
    if value is None:
        return fallback
    cleaned = " ".join(str(value).split())
    if not cleaned:
        return fallback
    return cleaned[:MESSAGE_ID_MAX_LENGTH]
