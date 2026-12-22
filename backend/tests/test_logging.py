from __future__ import annotations

import json
import logging

from app.core.logging import REDACTED, JsonFormatter, redact, redact_text


def test_redact_hides_sensitive_keys_recursively() -> None:
    payload = {
        "user": "analyst@example.com",
        "password": "hunter2",
        "nested": {"api_key": "abc123", "safe": "visible"},
        "items": [{"jwt_token": "xyz"}, {"name": "ok"}],
    }

    cleaned = redact(payload)

    assert cleaned["user"] == "analyst@example.com"
    assert cleaned["password"] == REDACTED
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["nested"]["safe"] == "visible"
    assert cleaned["items"][0]["jwt_token"] == REDACTED
    assert cleaned["items"][1]["name"] == "ok"


def test_redact_text_scrubs_known_secret_shapes() -> None:
    text = (
        "Authorization: Bearer abc.def.ghi "
        "key gsk_1234567890abcdef password=letmein "
        "ghp_abcdefgh12345678"
    )

    cleaned = redact_text(text)

    assert "abc.def.ghi" not in cleaned
    assert "gsk_1234567890abcdef" not in cleaned
    assert "letmein" not in cleaned
    assert "ghp_abcdefgh12345678" not in cleaned
    assert REDACTED in cleaned


def test_json_formatter_emits_redacted_json() -> None:
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="app.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="login attempt for %s",
        args=("analyst@example.com",),
        exc_info=None,
    )
    record.api_key = "should-not-leak"
    record.email = "analyst@example.com"

    rendered = json.loads(formatter.format(record))

    assert rendered["level"] == "INFO"
    assert rendered["logger"] == "app.test"
    assert rendered["message"] == "login attempt for analyst@example.com"
    assert rendered["api_key"] == REDACTED
    assert rendered["email"] == "analyst@example.com"
    assert "should-not-leak" not in json.dumps(rendered)
