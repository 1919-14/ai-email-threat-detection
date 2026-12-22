"""Structured JSON logging with secret redaction.

Secrets (passwords, tokens, API keys, cookies, keys) are replaced with
``"[REDACTED]"`` before a record leaves the process. Email content should never
be logged at INFO level.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|authorization|cookie|jwt|fernet|credential|session)",
    re.IGNORECASE,
)

# Common value shapes that should never appear in logs even inside free text.
SENSITIVE_VALUE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1" + REDACTED),
    (re.compile(r"\bgsk_[A-Za-z0-9]{8,}\b"), REDACTED),
    (re.compile(r"\bgh[opusr]_[A-Za-z0-9]{8,}\b"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    (re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)=([^&\s]+)"), r"\1=" + REDACTED),
]

_RESERVED_RECORD_KEYS = set(logging.makeLogRecord({}).__dict__.keys())


def redact_text(text: str) -> str:
    """Scrub known secret patterns from a string."""
    result = text
    for pattern, replacement in SENSITIVE_VALUE_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact(value: Any, *, key: str | None = None) -> Any:
    """Recursively redact sensitive keys and scrub secret-looking strings."""
    if key is not None and SENSITIVE_KEY_RE.search(key):
        return REDACTED
    if isinstance(value, dict):
        return {str(k): redact(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


class JsonFormatter(logging.Formatter):
    """One JSON object per log line, with secrets redacted."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED_RECORD_KEYS or key.startswith("_"):
                continue
            payload[key] = redact(value, key=key)
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    """Configure the root logger with a single JSON handler on stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
    # Keep third-party loggers from flooding stdout while still going through our handler.
    for noisy in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(max(logging.WARNING, root.level))
