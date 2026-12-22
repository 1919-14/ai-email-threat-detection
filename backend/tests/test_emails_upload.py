from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.core.security import create_access_token
from app.db.models import Analyst, Email, MailAccount
from app.ingest.service import UPLOAD_ACCOUNT_ADDRESS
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


def test_analyst_upload_stores_row_raw_file_and_is_idempotent(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store_dir = configure_storage(monkeypatch, tmp_path)
    analyst = make_user(db_session, "analyst@example.com", "analyst")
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
    assert first_body["status"] == "fetched"
    assert first_body["duplicate"] is False
    assert set(first_body) == {
        "email_id",
        "account_id",
        "message_id",
        "message_hash",
        "status",
        "duplicate",
    }
    assert "raw_path" not in first_body

    assert second.status_code == 200
    second_body = second.json()
    assert second_body["email_id"] == first_body["email_id"]
    assert second_body["duplicate"] is True
    assert db_session.scalar(select(func.count()).select_from(Email)) == 1

    row = db_session.get(Email, first_body["email_id"])
    assert row is not None
    assert row.raw_path is not None
    raw_file = Path(row.raw_path)
    assert raw_file.read_bytes() == RAW_UPLOAD
    assert raw_file.is_relative_to(store_dir)
    assert raw_file.name == f"{expected_hash}.eml"
    assert len(list(store_dir.rglob("*.eml"))) == 1

    account = db_session.get(MailAccount, first_body["account_id"])
    assert account is not None
    assert account.address == UPLOAD_ACCOUNT_ADDRESS
    assert account.provider == "eml"
    assert account.secret_encrypted is None

    log_text = _log_text(records)
    assert "email_ingested" in log_text
    assert "UNIQUE-BODY-TOKEN-123" not in log_text
    assert "UNIQUE-BODY-TOKEN-123" not in first.text
    assert "UNIQUE-BODY-TOKEN-123" not in second.text


def test_admin_upload_uses_same_upload_account(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    configure_storage(monkeypatch, tmp_path)
    admin = make_user(db_session, "admin@example.com", "admin")
    analyst = make_user(db_session, "analyst@example.com", "analyst")

    admin_response = upload(api_client, headers_for(admin), RAW_UPLOAD, name="UPPER.EML")
    analyst_response = upload(api_client, headers_for(analyst), b"Subject: two\r\n\r\nother")

    assert admin_response.status_code == 201
    assert analyst_response.status_code == 201
    assert admin_response.json()["account_id"] == analyst_response.json()["account_id"]
    assert db_session.scalar(select(func.count()).select_from(MailAccount)) == 1
    assert db_session.scalar(select(func.count()).select_from(Email)) == 2


def test_upload_enforces_size_limit_while_reading(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store_dir = configure_storage(monkeypatch, tmp_path, max_bytes=64)
    analyst = make_user(db_session, "analyst@example.com", "analyst")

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
    analyst = make_user(db_session, "analyst@example.com", "analyst")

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
    analyst = make_user(db_session, "analyst@example.com", "analyst")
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
