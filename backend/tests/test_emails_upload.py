from __future__ import annotations

import base64
import hashlib
import io
import logging
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.core.security import create_access_token
from app.db.models import Analyst, Attachment, Email, Link, MailAccount
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

RAW_UPLOAD = (
    b"Message-ID: <upload-1@example.com>\r\n"
    b"From: sender@example.com\r\n"
    b"Subject: Invoice attached\r\n"
    b"\r\n"
    b"UNIQUE-BODY-TOKEN-123 Please review the invoice."
)


class _RecordHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@contextmanager
def capture_logs(name: str) -> Iterator[list[logging.LogRecord]]:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    handler = _RecordHandler()
    logger.addHandler(handler)
    try:
        yield handler.records
    finally:
        logger.removeHandler(handler)


def _log_text(records: list[logging.LogRecord]) -> str:
    parts: list[str] = []
    for record in records:
        parts.append(record.getMessage())
        parts.extend(f"{key}={value}" for key, value in record.__dict__.items())
    return " ".join(parts)


def make_user(session: Session, email: str, role: str) -> Analyst:
    user = Analyst(name=role.title(), email=email, role=role, password_hash="not-used-in-api-tests")
    session.add(user)
    session.flush()
    return user


def headers_for(user: Analyst) -> dict[str, str]:
    token = create_access_token(user.analyst_id, user.role)
    return {"Authorization": f"Bearer {token}"}


def configure_storage(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, max_bytes: int = 1024 * 1024
) -> Path:
    store_dir = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(store_dir))
    monkeypatch.setenv("MAX_EMAIL_BYTES", str(max_bytes))
    get_settings.cache_clear()
    return store_dir


def upload(client: TestClient, headers: dict[str, str], raw: bytes, name: str = "sample.eml"):
    return client.post(
        "/api/v1/emails/upload",
        headers=headers,
        files={"file": (name, raw, "message/rfc822")},
    )


@pytest.fixture(autouse=True)
def queued_analysis(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Capture analysis enqueue calls so upload tests never touch the broker."""
    from app.api import emails as emails_api

    queued: list[int] = []
    monkeypatch.setattr(emails_api, "enqueue_email_analysis", queued.append)
    return queued


def test_analyst_upload_stores_row_raw_file_and_is_idempotent(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    queued_analysis: list[int],
) -> None:
    store_dir = configure_storage(monkeypatch, tmp_path)
    analyst = make_user(db_session, "analyst@example.com", "user")
    headers = headers_for(analyst)

    with capture_logs("app.api.emails") as records:
        first = upload(api_client, headers, RAW_UPLOAD)
        second = upload(api_client, headers, RAW_UPLOAD)

    expected_hash = hashlib.sha256(RAW_UPLOAD).hexdigest()
    assert first.status_code == 201
    first_body = first.json()
    assert first_body["email_id"] > 0
    assert first_body["account_id"] > 0
    assert first_body["message_id"] == "<upload-1@example.com>"
    assert first_body["message_hash"] == expected_hash
    assert first_body["status"] == "parsed"
    assert first_body["duplicate"] is False
    assert first_body["parse_error"] is None
    # Analysis is queued only while no report exists yet (both uploads here have none).
    assert queued_analysis.count(first_body["email_id"]) == 2
    assert set(first_body) == {
        "email_id",
        "account_id",
        "message_id",
        "message_hash",
        "status",
        "duplicate",
        "parse_error",
    }
    assert "raw_path" not in first_body

    assert second.status_code == 200
    second_body = second.json()
    assert second_body["email_id"] == first_body["email_id"]
    assert second_body["duplicate"] is True
    assert second_body["status"] == "parsed"
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1

    row = db_session.get(Email, first_body["email_id"])
    assert row is not None
    assert row.status == "parsed"
    assert row.parse_error is None
    assert row.subject == "Invoice attached"
    assert row.sender == "sender@example.com"
    assert row.body == "UNIQUE-BODY-TOKEN-123 Please review the invoice."
    assert row.raw_headers is not None and "From: sender@example.com" in row.raw_headers
    assert row.raw_path is not None
    raw_file = Path(row.raw_path)
    assert raw_file.read_bytes() == RAW_UPLOAD
    assert raw_file.is_relative_to(store_dir)
    assert raw_file.name == f"{expected_hash}.eml"
    assert len(list(store_dir.rglob("*.eml"))) == 1

    account = db_session.get(MailAccount, first_body["account_id"])
    assert account is not None
    assert account.address == f"local-uploads+{analyst.analyst_id}@localhost"
    assert account.owner_user_id == analyst.analyst_id
    assert account.provider == "eml"
    assert account.secret_encrypted is None

    log_text = _log_text(records)
    assert "email_ingested" in log_text
    assert "UNIQUE-BODY-TOKEN-123" not in log_text
    assert "UNIQUE-BODY-TOKEN-123" not in first.text
    assert "UNIQUE-BODY-TOKEN-123" not in second.text


def test_admin_and_user_uploads_use_owned_upload_accounts(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    configure_storage(monkeypatch, tmp_path)
    admin = make_user(db_session, "admin@example.com", "admin")
    analyst = make_user(db_session, "analyst@example.com", "user")

    admin_response = upload(api_client, headers_for(admin), RAW_UPLOAD, name="UPPER.EML")
    analyst_response = upload(api_client, headers_for(analyst), b"Subject: two\r\n\r\nother")

    assert admin_response.status_code == 201
    assert analyst_response.status_code == 201
    assert admin_response.json()["account_id"] != analyst_response.json()["account_id"]
    assert db_session.scalar(select(func.count()).select_from(MailAccount)) == 2
    assert db_session.scalar(select(func.count()).select_from(Email)) == 2
    accounts = db_session.scalars(select(MailAccount)).all()
    assert {account.owner_user_id for account in accounts} == {
        admin.analyst_id,
        analyst.analyst_id,
    }
    assert {account.address for account in accounts} == {
        f"local-uploads+{admin.analyst_id}@localhost",
        f"local-uploads+{analyst.analyst_id}@localhost",
    }


def test_upload_enforces_size_limit_while_reading(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store_dir = configure_storage(monkeypatch, tmp_path, max_bytes=64)
    analyst = make_user(db_session, "analyst@example.com", "user")

    response = upload(api_client, headers_for(analyst), b"a" * 200)

    assert response.status_code == 413
    assert response.json()["detail"] == "Email exceeds the maximum size of 64 bytes"
    assert db_session.scalar(select(func.count()).select_from(Email)) == 0
    assert db_session.scalar(select(func.count()).select_from(MailAccount)) == 0
    assert not store_dir.exists() or list(store_dir.rglob("*.eml")) == []


def test_upload_accepts_file_exactly_at_limit(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    exact = b"Message-ID: <exact@example.com>\r\n\r\nbody"
    configure_storage(monkeypatch, tmp_path, max_bytes=len(exact))
    analyst = make_user(db_session, "analyst@example.com", "user")

    response = upload(api_client, headers_for(analyst), exact)

    assert response.status_code == 201
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1


def test_upload_rejects_bad_extension_empty_file_and_missing_file(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    configure_storage(monkeypatch, tmp_path)
    analyst = make_user(db_session, "analyst@example.com", "user")
    headers = headers_for(analyst)

    bad_extension = upload(api_client, headers, b"Subject: x\r\n\r\nbody", name="notes.txt")
    empty = upload(api_client, headers, b"", name="empty.eml")
    missing = api_client.post("/api/v1/emails/upload", headers=headers)

    assert bad_extension.status_code == 422
    assert bad_extension.json()["detail"] == "Only .eml files are accepted"
    assert empty.status_code == 422
    assert empty.json()["detail"] == "Uploaded .eml file is empty"
    assert missing.status_code == 422
    assert db_session.scalar(select(func.count()).select_from(Email)) == 0
    assert db_session.scalar(select(func.count()).select_from(MailAccount)) == 0


def test_upload_requires_authentication(api_client: TestClient) -> None:
    response = upload(api_client, {}, RAW_UPLOAD)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def _zip_bomb_eml() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.txt", b"0" * (5 * 1024 * 1024))
    encoded = base64.encodebytes(buffer.getvalue()).decode("ascii").replace("\n", "\r\n")
    return (
        "From: attacker@example.com\r\n"
        "Subject: Bomb\r\n"
        "Message-ID: <bomb-001@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix-bound"\r\n'
        "\r\n"
        "--mix-bound\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "See attached.\r\n"
        "--mix-bound\r\n"
        'Content-Type: application/zip; name="bomb.zip"\r\n'
        'Content-Disposition: attachment; filename="bomb.zip"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded}\r\n"
        "--mix-bound--\r\n"
    ).encode()


def test_upload_zip_bomb_is_recorded_as_failed_not_reported_safe(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    configure_storage(monkeypatch, tmp_path)
    analyst = make_user(db_session, "analyst@example.com", "user")
    headers = headers_for(analyst)
    raw = _zip_bomb_eml()

    first = upload(api_client, headers, raw, name="bomb.eml")
    second = upload(api_client, headers, raw, name="bomb.eml")

    assert first.status_code == 201
    first_body = first.json()
    assert first_body["status"] == "failed"
    assert first_body["duplicate"] is False
    assert first_body["parse_error"] is not None
    assert first_body["parse_error"].startswith("zip_bomb: archive_ratio_exceeded")
    assert len(first_body["parse_error"]) <= 255

    assert second.status_code == 200
    assert second.json()["duplicate"] is True
    assert second.json()["status"] == "failed"
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1
    row = db_session.get(Email, first_body["email_id"])
    assert row is not None
    assert row.status == "failed"
    assert row.parse_error is not None and row.parse_error.startswith("zip_bomb:")
    assert row.body is None
    assert db_session.scalar(select(func.count()).select_from(Attachment)) == 0
    assert db_session.scalar(select(func.count()).select_from(Link)) == 0


def test_upload_parses_and_extracts_links_and_attachments(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store_dir = configure_storage(monkeypatch, tmp_path)
    analyst = make_user(db_session, "analyst@example.com", "user")
    headers = headers_for(analyst)
    pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
    encoded_pdf = base64.encodebytes(pdf).decode("ascii").replace("\n", "\r\n").strip()
    raw = (
        "From: sender@evil.example\r\n"
        "To: victim@example.com\r\n"
        "Subject: Extracted upload\r\n"
        "Message-ID: <upload-extract-1@evil.example>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix-bound"\r\n'
        "\r\n"
        "--mix-bound\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n'
        "\r\n"
        '<a href="https://evil.example/login">https://www.paypal.com/signin</a>\r\n'
        "--mix-bound\r\n"
        'Content-Type: application/octet-stream; name="../../invoice.pdf"\r\n'
        'Content-Disposition: attachment; filename="../../invoice.pdf"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded_pdf}\r\n"
        "--mix-bound--\r\n"
    ).encode()

    first = upload(api_client, headers, raw, name="extract.eml")

    assert first.status_code == 201
    body = first.json()
    assert body["status"] == "parsed"
    email_id = body["email_id"]
    links = db_session.scalars(select(Link).where(Link.email_id == email_id)).all()
    assert len(links) == 1
    assert links[0].url == "https://evil.example/login"
    assert links[0].is_domain_mismatch is True

    attachments = db_session.scalars(
        select(Attachment).where(Attachment.email_id == email_id)
    ).all()
    assert len(attachments) == 1
    attachment = attachments[0]
    assert attachment.file_type == "application/pdf"
    assert attachment.file_name is not None
    assert "/" not in attachment.file_name and "\\" not in attachment.file_name
    assert attachment.file_path is not None
    stored = Path(attachment.file_path)
    assert stored.is_relative_to(store_dir.resolve())
    assert stored.read_bytes() == pdf
    assert stored.name == f"{attachment.sha256}.pdf"
    assert not (tmp_path / "invoice.pdf").exists()

    duplicate = upload(api_client, headers, raw, name="extract.eml")
    assert duplicate.status_code == 200
    assert duplicate.json()["duplicate"] is True
    assert db_session.scalar(select(func.count()).select_from(Link)) == 1
    assert db_session.scalar(select(func.count()).select_from(Attachment)) == 1
