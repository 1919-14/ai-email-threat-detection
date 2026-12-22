from __future__ import annotations

import base64
import io
import zipfile
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.db.models import Email, MailAccount
from app.ingest.service import ingest_raw_email
from app.ingest.storage import RawMailStore
from app.parsing.service import parse_email_row
from sqlalchemy.orm import Session

FIXTURES = Path(__file__).parent / "fixtures" / "emails"


@pytest.fixture
def store_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


@pytest.fixture
def account(db_session: Session) -> MailAccount:
    row = MailAccount(provider="eml", address="parse@example.com", auth_type="none")
    db_session.add(row)
    db_session.flush()
    return row


def _ingest(db_session: Session, account: MailAccount, raw: bytes) -> Email:
    return ingest_raw_email(
        db_session, account, raw, store=RawMailStore(get_settings().mail_store_dir)
    ).email


def test_parse_email_row_stores_headers_body_and_status(
    db_session: Session, account: MailAccount, store_dir: Path
) -> None:
    raw = (FIXTURES / "multipart_alternative.eml").read_bytes()
    row = _ingest(db_session, account, raw)
    assert row.status == "fetched"

    outcome = parse_email_row(db_session, row)

    assert outcome.status == "parsed"
    assert outcome.error is None
    assert outcome.parsed is not None
    assert row.status == "parsed"
    assert row.parse_error is None
    assert row.subject == "Urgent: verify your account"
    assert row.sender is not None and "security@acme.example" in row.sender
    assert row.received_at == datetime(2026, 12, 22, 10, 30, 0)
    assert row.raw_headers is not None
    assert row.raw_headers.startswith('From: "Acme Security" <security@acme.example>')
    assert row.body is not None
    assert "Hello ✓ please verify: https://acme.example/login?x=1" in row.body


def test_parse_html_only_falls_back_to_html_body(
    db_session: Session, account: MailAccount, store_dir: Path
) -> None:
    row = _ingest(db_session, account, (FIXTURES / "html_only.eml").read_bytes())

    outcome = parse_email_row(db_session, row)

    assert outcome.status == "parsed"
    assert row.body is not None
    assert "Account locked" in row.body
    assert outcome.parsed is not None
    assert outcome.parsed.text_body == ""


def test_parse_email_row_records_zip_bomb_rejection(
    db_session: Session, account: MailAccount, store_dir: Path
) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.txt", b"0" * (5 * 1024 * 1024))
    encoded = base64.encodebytes(buffer.getvalue()).decode("ascii").replace("\n", "\r\n")
    raw = (
        "From: attacker@example.com\r\n"
        "Subject: Bomb\r\n"
        "Message-ID: <bomb-svc@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix-bound"\r\n'
        "\r\n"
        "--mix-bound\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "body\r\n"
        "--mix-bound\r\n"
        'Content-Type: application/zip; name="bomb.zip"\r\n'
        'Content-Disposition: attachment; filename="bomb.zip"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded}\r\n"
        "--mix-bound--\r\n"
    ).encode()
    row = _ingest(db_session, account, raw)
    raw_file = Path(row.raw_path or "")

    outcome = parse_email_row(db_session, row)

    assert outcome.status == "failed"
    assert outcome.parsed is None
    assert outcome.error is not None and outcome.error.startswith("zip_bomb:")
    assert row.status == "failed"
    assert row.parse_error is not None
    assert row.parse_error.startswith("zip_bomb: archive_ratio_exceeded")
    assert len(row.parse_error) <= 255
    assert row.body is None
    assert raw_file.is_file()


def test_parse_email_row_missing_raw_file_marks_failed(
    db_session: Session, account: MailAccount, store_dir: Path
) -> None:
    row = _ingest(db_session, account, b"Subject: x\r\n\r\nbody")
    assert row.raw_path is not None
    Path(row.raw_path).unlink()

    outcome = parse_email_row(db_session, row)

    assert outcome.status == "failed"
    assert outcome.error == "raw_file_missing: raw MIME file is unreadable"
    assert row.status == "failed"
    assert row.parse_error == "raw_file_missing: raw MIME file is unreadable"
