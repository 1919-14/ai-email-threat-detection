from __future__ import annotations

import imaplib
import logging
import ssl
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from app.core.config import get_settings
from app.db.models import Email, MailAccount
from app.ingest.imap_connector import ImapConnector, ImapError
from app.ingest.sync import sync_account
from sqlalchemy import func, select
from sqlalchemy.orm import Session


class FakeImap:
    def __init__(self, messages: dict[str, bytes], *, login_error: str | None = None) -> None:
        self.messages = messages
        self.login_error = login_error
        self.calls: list[tuple[Any, ...]] = []

    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        self.calls.append(("login", user, password))
        if self.login_error is not None:
            raise imaplib.IMAP4.error(self.login_error)
        return "OK", [b"logged in"]

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, list[bytes]]:
        self.calls.append(("select", mailbox, readonly))
        return "OK", [b"1"]

    def uid(self, command: str, *args: Any) -> tuple[str, list[Any]]:
        self.calls.append(("uid", command, *args))
        if command == "search":
            uids = sorted(self.messages, key=int)
            return "OK", [" ".join(uids).encode("ascii")]
        if command == "fetch":
            uid = str(args[0])
            raw = self.messages[uid]
            header = f"{uid} (UID {uid} RFC822 {{{len(raw)}}} BODY[]".encode("ascii")
            return "OK", [(header, raw), b")"]
        raise AssertionError(f"unexpected IMAP uid command: {command}")

    def close(self) -> tuple[str, list[bytes]]:
        self.calls.append(("close",))
        return "OK", [b"closed"]

    def logout(self) -> tuple[str, list[bytes]]:
        self.calls.append(("logout",))
        return "BYE", [b"bye"]


def _connector_with(
    fake: FakeImap,
    created: list[dict[str, Any]],
    **kwargs: Any,
) -> ImapConnector:
    def factory(host: str, port: int, *, ssl_context: Any = None, timeout: float = 0) -> FakeImap:
        created.append({"host": host, "port": port, "ssl_context": ssl_context, "timeout": timeout})
        return fake

    return ImapConnector(
        "imap.example.test",
        "user@example.test",
        "pw-SUPER-secret",
        port=993,
        timeout=12.5,
        imap_factory=factory,
        **kwargs,
    )


def test_imap_connector_uses_tls_readonly_and_body_peek(caplog: pytest.LogCaptureFixture) -> None:
    messages = {
        "10": b"Message-ID: <ten@example.test>\r\nSubject: ten\r\n\r\nbody ten",
        "2": b"Message-ID: <two@example.test>\r\nSubject: two\r\n\r\nbody two",
    }
    fake = FakeImap(messages)
    created: list[dict[str, Any]] = []
    connector = _connector_with(fake, created)

    with caplog.at_level(logging.DEBUG):
        fetched = list(connector.fetch_new_emails())

    assert [item.raw_bytes for item in fetched] == [messages["2"], messages["10"]]
    assert [item.source_name for item in fetched] == ["imap:2", "imap:10"]
    assert len(created) == 1
    assert created[0]["host"] == "imap.example.test"
    assert created[0]["port"] == 993
    assert created[0]["timeout"] == 12.5
    assert isinstance(created[0]["ssl_context"], ssl.SSLContext)
    assert created[0]["ssl_context"].verify_mode == ssl.CERT_REQUIRED

    assert ("login", "user@example.test", "pw-SUPER-secret") in fake.calls
    assert ("select", "INBOX", True) in fake.calls
    fetch_calls = [call for call in fake.calls if call[:2] == ("uid", "fetch")]
    assert len(fetch_calls) == 2
    for call in fetch_calls:
        assert call[3] == "(RFC822.SIZE BODY.PEEK[])"
        assert "BODY[]" not in call[3].replace("BODY.PEEK[]", "")
    forbidden = {"store", "expunge", "copy", "move", "delete", "create", "deleteacl"}
    assert not any(call[0] in forbidden for call in fake.calls)
    assert fake.calls[-1] == ("logout",)
    assert "logout" in [call[0] for call in fake.calls]

    assert "pw-SUPER-secret" not in repr(connector)
    assert "pw-SUPER-secret" not in caplog.text
    assert "pw-SUPER-secret" not in str(fetched)


def test_imap_connector_skips_oversize_and_logs_without_secret(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fake = FakeImap({"1": b"x" * 50, "2": b"y" * 5})
    connector = _connector_with(fake, [], max_bytes=10)

    with caplog.at_level(logging.WARNING, logger="app.ingest.imap_connector"):
        fetched = list(connector.fetch_new_emails())

    assert [item.raw_bytes for item in fetched] == [b"y" * 5]
    skipped = [r for r in caplog.records if r.getMessage() == "imap_skipped_oversize"]
    assert len(skipped) == 1
    assert "pw-SUPER-secret" not in caplog.text


def test_imap_login_failure_raises_without_leaking_password() -> None:
    fake = FakeImap({}, login_error="LOGIN failed for pw-SUPER-secret")
    connector = _connector_with(fake, [])

    with pytest.raises(ImapError) as excinfo:
        list(connector.fetch_new_emails())

    assert str(excinfo.value) == "IMAP login failed"
    assert "pw-SUPER-secret" not in str(excinfo.value)
    assert fake.calls[-1] == ("logout",)


def test_imap_connect_failure_raises_generic_error() -> None:
    def factory(*args: Any, **kwargs: Any) -> Any:
        raise OSError("connection refused")

    connector = ImapConnector("imap.example.test", "user", "pw-SUPER-secret", imap_factory=factory)

    with pytest.raises(ImapError) as excinfo:
        list(connector.fetch_new_emails())

    assert "TLS" in str(excinfo.value)
    assert "pw-SUPER-secret" not in str(excinfo.value)


@pytest.fixture
def mail_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


def test_imap_resync_creates_no_duplicates(db_session: Session, mail_store: Path) -> None:
    raw = (
        b"From: sender@example.test\r\n"
        b"Subject: Hello\r\n"
        b"Message-ID: <imap-resync@example.test>\r\n"
        b"\r\n"
        b"Visit https://example.test/page"
    )
    fake = FakeImap({"1": raw})
    account = MailAccount(
        provider="imap",
        address="user@example.test",
        auth_type="password",
        secret_encrypted="unused",
    )
    db_session.add(account)
    db_session.flush()

    first = sync_account(db_session, account, connector=_connector_with(fake, []))
    second = sync_account(db_session, account, connector=_connector_with(fake, []))

    assert first.created == 1 and first.parsed == 1
    assert second.created == 0 and second.duplicates == 1 and second.parsed == 0
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1
    row = db_session.scalar(select(Email))
    assert row is not None and row.status == "parsed"
    fetch_calls = [call for call in fake.calls if call[:2] == ("uid", "fetch")]
    assert len(fetch_calls) == 2
    assert all(call[3] == "(RFC822.SIZE BODY.PEEK[])" for call in fetch_calls)
