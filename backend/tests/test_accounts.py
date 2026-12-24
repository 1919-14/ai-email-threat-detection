from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime

import pytest
from app.api import accounts as accounts_module
from app.api import status as status_module
from app.core.config import get_settings
from app.core.crypto import decrypt_secret
from app.core.security import create_access_token
from app.db.models import Analyst, MailAccount
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

ACCOUNT_PAYLOAD = {
    "provider": "imap",
    "address": "inbox@example.com",
    "auth_type": "password",
    "secret": "imap-app-password-SUPER-secret-123",
}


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


def test_admin_can_create_and_list_accounts_without_leaking_secret(
    api_client: TestClient, db_session: Session
) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    secret = str(ACCOUNT_PAYLOAD["secret"])

    with capture_logs("app.api.accounts") as records:
        created = api_client.post("/api/v1/accounts", json=ACCOUNT_PAYLOAD, headers=headers)

    assert created.status_code == 201
    body = created.json()
    assert body == {
        "account_id": body["account_id"],
        "provider": "imap",
        "address": "inbox@example.com",
        "auth_type": "password",
        "last_sync": None,
        "status": "active",
        "has_secret": True,
    }
    assert secret not in created.text
    assert "secret_encrypted" not in created.text

    row = db_session.get(MailAccount, body["account_id"])
    assert row is not None
    assert row.secret_encrypted is not None
    assert row.secret_encrypted != secret
    assert secret not in row.secret_encrypted
    assert decrypt_secret(row.secret_encrypted) == secret

    listed = api_client.get("/api/v1/accounts", headers=headers)
    assert listed.status_code == 200
    assert listed.json() == [body]
    assert secret not in listed.text
    assert "secret_encrypted" not in listed.text
    assert row.secret_encrypted not in listed.text

    messages = [record.getMessage() for record in records]
    assert "account_created" in messages
    log_text = _log_text(records)
    assert secret not in log_text
    assert row.secret_encrypted not in log_text


def test_gmail_accounts_cannot_be_created_with_raw_secrets(
    api_client: TestClient, db_session: Session
) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    response = api_client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "provider": "gmail",
            "address": "raw-gmail@example.com",
            "auth_type": "password",
            "secret": "raw-password",
        },
    )
    assert response.status_code == 400
    assert "oauth" in response.json()["detail"].lower()
    assert "raw-password" not in response.text


def test_account_without_secret_reports_has_secret_false(
    api_client: TestClient, db_session: Session
) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)

    created = api_client.post(
        "/api/v1/accounts",
        json={"provider": "eml", "address": "/data/mail/demo", "auth_type": "none"},
        headers=headers,
    )

    assert created.status_code == 201
    body = created.json()
    assert body["has_secret"] is False
    row = db_session.get(MailAccount, body["account_id"])
    assert row is not None
    assert row.secret_encrypted is None


def test_duplicate_account_address_returns_409(api_client: TestClient, db_session: Session) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    first = api_client.post("/api/v1/accounts", json=ACCOUNT_PAYLOAD, headers=headers)
    assert first.status_code == 201

    duplicate_payload = {**ACCOUNT_PAYLOAD, "provider": "gmail", "secret": "other-secret"}
    duplicate = api_client.post("/api/v1/accounts", json=duplicate_payload, headers=headers)

    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "An account with this address already exists"
    assert "other-secret" not in duplicate.text
    assert len(db_session.scalars(select(MailAccount)).all()) == 1


def test_create_account_validation_errors(api_client: TestClient, db_session: Session) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)

    bad_provider = api_client.post(
        "/api/v1/accounts", json={**ACCOUNT_PAYLOAD, "provider": "pop3"}, headers=headers
    )
    blank_address = api_client.post(
        "/api/v1/accounts", json={**ACCOUNT_PAYLOAD, "address": "   "}, headers=headers
    )
    long_address = api_client.post(
        "/api/v1/accounts", json={**ACCOUNT_PAYLOAD, "address": "a" * 321}, headers=headers
    )
    bad_auth_type = api_client.post(
        "/api/v1/accounts", json={**ACCOUNT_PAYLOAD, "auth_type": "carrier-pigeon"}, headers=headers
    )

    assert bad_provider.status_code == 422
    assert blank_address.status_code == 422
    assert long_address.status_code == 422
    assert bad_auth_type.status_code == 422
    assert db_session.scalars(select(MailAccount)).all() == []


def test_create_account_returns_503_when_fernet_missing(
    api_client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    monkeypatch.setenv("FERNET_KEY", "")
    get_settings.cache_clear()

    response = api_client.post("/api/v1/accounts", json=ACCOUNT_PAYLOAD, headers=headers)

    assert response.status_code == 503
    assert response.json()["detail"] == "Secret encryption is not configured"
    assert str(ACCOUNT_PAYLOAD["secret"]) not in response.text
    assert db_session.scalars(select(MailAccount)).all() == []


def test_sync_endpoint_queues_task_and_returns_404_for_unknown_account(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queued: list[int] = []
    monkeypatch.setattr(accounts_module, "enqueue_account_sync", queued.append)
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    created = api_client.post("/api/v1/accounts", json=ACCOUNT_PAYLOAD, headers=headers)
    account_id = created.json()["account_id"]

    accepted = api_client.post(f"/api/v1/accounts/{account_id}/sync", headers=headers)
    missing = api_client.post("/api/v1/accounts/999999/sync", headers=headers)

    assert accepted.status_code == 202
    assert accepted.json() == {"account_id": account_id, "status": "queued"}
    assert queued == [account_id]
    assert ACCOUNT_PAYLOAD["secret"] not in accepted.text
    assert missing.status_code == 404
    assert missing.json()["detail"] == "Account not found"
    assert queued == [account_id]


def test_sync_endpoint_returns_503_when_queue_unavailable(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _unavailable(account_id: int) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(accounts_module, "enqueue_account_sync", _unavailable)
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    created = api_client.post("/api/v1/accounts", json=ACCOUNT_PAYLOAD, headers=headers)
    account_id = created.json()["account_id"]

    response = api_client.post(f"/api/v1/accounts/{account_id}/sync", headers=headers)

    assert response.status_code == 503
    assert response.json()["detail"] == "Mailbox sync queue is unavailable"


def test_admin_status_returns_health_counts_and_last_sync(
    api_client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = make_user(db_session, "admin@example.com", "admin")
    headers = headers_for(admin)
    fake_health = {
        "status": "ok",
        "service": "api",
        "version": "0.1.0",
        "dependencies": {"database": "ok", "redis": "ok"},
    }
    monkeypatch.setattr(status_module, "collect_health", lambda _settings: fake_health)

    empty = api_client.get("/api/v1/status", headers=headers)
    assert empty.status_code == 200
    assert empty.json() == {
        "status": "ok",
        "version": "0.1.0",
        "dependencies": {"database": "ok", "redis": "ok"},
        "account_count": 0,
        "last_sync": None,
    }

    first = api_client.post(
        "/api/v1/accounts",
        json={"provider": "eml", "address": "/data/mail/one", "auth_type": "none"},
        headers=headers,
    )
    api_client.post("/api/v1/accounts", json=ACCOUNT_PAYLOAD, headers=headers)
    later = datetime(2026, 12, 23, 10, 30, 0)
    row = db_session.get(MailAccount, first.json()["account_id"])
    assert row is not None
    row.last_sync = later
    db_session.flush()

    response = api_client.get("/api/v1/status", headers=headers)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["dependencies"] == {"database": "ok", "redis": "ok"}
    assert body["account_count"] == 2
    assert body["last_sync"] == "2026-12-23T10:30:00"
    assert str(ACCOUNT_PAYLOAD["secret"]) not in response.text


def test_analyst_and_anonymous_cannot_use_admin_routes(
    api_client: TestClient, db_session: Session
) -> None:
    analyst = make_user(db_session, "analyst@example.com", "user")
    analyst_headers = headers_for(analyst)
    routes = [
        ("get", "/api/v1/accounts", None),
        ("post", "/api/v1/accounts", ACCOUNT_PAYLOAD),
        ("post", "/api/v1/accounts/1/sync", None),
        ("get", "/api/v1/status", None),
    ]

    for method, path, payload in routes:
        request_kwargs = {"json": payload} if payload is not None else {}
        anonymous = getattr(api_client, method)(path, **request_kwargs)
        forbidden = getattr(api_client, method)(path, headers=analyst_headers, **request_kwargs)
        assert anonymous.status_code == 401, f"{method} {path}"
        assert forbidden.status_code == 403, f"{method} {path}"
        assert forbidden.json()["detail"] == "Insufficient permissions"

    assert db_session.scalars(select(MailAccount)).all() == []


def test_admin_token_for_deleted_user_rejected(api_client: TestClient) -> None:
    ghost_headers = {
        "Authorization": f"Bearer {create_access_token(999_999, 'admin')}",
    }

    response = api_client.get("/api/v1/accounts", headers=ghost_headers)

    assert response.status_code == 401
