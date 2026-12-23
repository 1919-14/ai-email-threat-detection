from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from app.api import gmail as gmail_api
from app.core.config import Settings, get_settings
from app.core.crypto import encrypt_secret
from app.core.security import create_access_token
from app.db.models import Analyst, GmailPushEvent, MailAccount, MailboxActionAudit
from app.gmail.pubsub import DefaultPubSubVerifier
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session


def _envelope(email: str, history_id: str = "999", message_id: str = "pubsub-1") -> dict:
    data = base64.b64encode(
        json.dumps({"emailAddress": email, "historyId": history_id}).encode()
    ).decode("ascii")
    return {
        "message": {"data": data, "messageId": message_id, "publishTime": "2026-12-23T00:00:00Z"},
        "subscription": "projects/demo/subscriptions/gmail-push",
    }


def _seed_account(session: Session) -> MailAccount:
    user = Analyst(name="Push User", email="push@example.com", role="user", password_hash="x")
    session.add(user)
    session.flush()
    account = MailAccount(
        provider="gmail",
        address="push@example.com",
        auth_type="oauth",
        owner_user_id=user.analyst_id,
        gmail_account_id="sub-push",
        status="active",
        refresh_token_encrypted=encrypt_secret("refresh-secret"),
        granted_scopes="https://www.googleapis.com/auth/gmail.modify",
        token_expires_at=datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1),
    )
    session.add(account)
    session.flush()
    return account


def test_pubsub_webhook_auth_payload_replay_unknown_account_and_queue_failure(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    account = _seed_account(db_session)
    monkeypatch.setenv("GMAIL_PUBSUB_SHARED_SECRET", "shared-secret-value")
    monkeypatch.setenv("GMAIL_PUBSUB_TOPIC", "projects/demo/topics/gmail")
    get_settings.cache_clear()
    queued: list[tuple[int, str]] = []
    monkeypatch.setattr(
        gmail_api,
        "enqueue_gmail_incremental_sync",
        lambda account_id, history_id: queued.append((account_id, history_id)),
    )
    try:
        # Missing/invalid auth is rejected.
        assert (
            api_client.post("/api/v1/gmail/pubsub", json=_envelope("push@example.com")).status_code
            == 401
        )
        assert (
            api_client.post(
                "/api/v1/gmail/pubsub",
                json=_envelope("push@example.com"),
                headers={"X-Pubsub-Secret": "wrong"},
            ).status_code
            == 401
        )

        ok = api_client.post(
            "/api/v1/gmail/pubsub",
            json=_envelope("push@example.com", "999", "msg-1"),
            headers={"X-Pubsub-Secret": "shared-secret-value"},
        )
        assert ok.status_code == 202, ok.text
        assert ok.json() == {
            "status": "queued",
            "account_id": account.account_id,
            "history_id": "999",
        }
        assert queued == [(account.account_id, "999")]
        assert db_session.scalar(select(func.count()).select_from(GmailPushEvent)) == 1

        # Replay/duplicate messageId is ignored and not enqueued again.
        duplicate = api_client.post(
            "/api/v1/gmail/pubsub?secret=shared-secret-value",
            json=_envelope("push@example.com", "999", "msg-1"),
        )
        assert duplicate.status_code == 200
        assert duplicate.json()["reason"] == "duplicate"
        assert queued == [(account.account_id, "999")]

        # Query-string shared secret also works for a new event.
        new_event = api_client.post(
            "/api/v1/gmail/pubsub?secret=shared-secret-value",
            json=_envelope("push@example.com", "1000", "msg-2"),
        )
        assert new_event.status_code == 202
        assert queued[-1] == (account.account_id, "1000")

        # Unknown account is ignored quickly (200, no enqueue, no event stored).
        unknown = api_client.post(
            "/api/v1/gmail/pubsub",
            json=_envelope("nobody@example.com", "1000", "msg-3"),
            headers={"X-Pubsub-Secret": "shared-secret-value"},
        )
        assert unknown.status_code == 200
        assert unknown.json()["reason"] == "unknown_account"
        assert len(queued) == 2

        # Malformed payloads rejected without enqueue.
        for malformed in (
            {"message": {"data": "!!!not-base64!!!", "messageId": "bad-1"}},
            {"message": {"data": base64.b64encode(b"not-json").decode(), "messageId": "bad-2"}},
            _envelope("push@example.com", "not-a-history-id", "bad-3"),
            {"message": {"data": _envelope("push@example.com", "1", "x")["message"]["data"]}},
            {"not": "an envelope"},
        ):
            response = api_client.post(
                "/api/v1/gmail/pubsub",
                json=malformed,
                headers={"X-Pubsub-Secret": "shared-secret-value"},
            )
            assert response.status_code == 400, malformed
        assert len(queued) == 2

        # Queue failure returns 503 (retryable) and does not leave the event recorded.
        def broken_enqueue(_account_id: int, _history_id: str) -> None:
            raise RuntimeError("redis down")

        monkeypatch.setattr(gmail_api, "enqueue_gmail_incremental_sync", broken_enqueue)
        failed = api_client.post(
            "/api/v1/gmail/pubsub",
            json=_envelope("push@example.com", "1001", "msg-retry"),
            headers={"X-Pubsub-Secret": "shared-secret-value"},
        )
        assert failed.status_code == 503
        assert db_session.get(GmailPushEvent, "msg-retry") is None

        monkeypatch.setattr(
            gmail_api,
            "enqueue_gmail_incremental_sync",
            lambda account_id, history_id: queued.append((account_id, history_id)),
        )
        retried = api_client.post(
            "/api/v1/gmail/pubsub",
            json=_envelope("push@example.com", "1001", "msg-retry"),
            headers={"X-Pubsub-Secret": "shared-secret-value"},
        )
        assert retried.status_code == 202
        assert queued[-1] == (account.account_id, "1001")
        assert "refresh-secret" not in ok.text
    finally:
        monkeypatch.delenv("GMAIL_PUBSUB_SHARED_SECRET", raising=False)
        monkeypatch.delenv("GMAIL_PUBSUB_TOPIC", raising=False)
        get_settings.cache_clear()


def test_pubsub_verifier_rejects_when_unconfigured_or_bad_bearer() -> None:
    verifier = DefaultPubSubVerifier(
        Settings(
            _env_file=None,
            gmail_pubsub_shared_secret="",
            gmail_pubsub_audience="",
        )
    )
    assert verifier.verify(None, None) is False
    assert verifier.verify("anything", "Bearer invalid") is False
    oidc = DefaultPubSubVerifier(
        Settings(
            _env_file=None,
            gmail_pubsub_shared_secret="",
            gmail_pubsub_audience="https://example.com/gmail-pubsub",
            google_jwks_uri="https://example.invalid/certs",
        )
    )
    assert oidc.verify(None, None) is False
    assert oidc.verify(None, "Basic abc") is False
    assert oidc.verify(None, "Bearer not-a-jwt") is False
    shared = DefaultPubSubVerifier(Settings(_env_file=None, gmail_pubsub_shared_secret="s3cret"))
    assert shared.verify("s3cret", None) is True
    assert shared.verify("wrong", None) is False


def test_gmail_sync_now_endpoint_tenant_scoped(
    api_client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _seed_account(db_session)
    owner = db_session.get(Analyst, account.owner_user_id)
    assert owner is not None
    other = Analyst(name="Other", email="other-push@example.com", role="user", password_hash="x")
    db_session.add(other)
    db_session.flush()
    queued: list[tuple[int, str | None]] = []
    monkeypatch.setattr(
        gmail_api,
        "enqueue_gmail_sync",
        lambda account_id, history_id=None: queued.append((account_id, history_id)),
    )
    owner_headers = {"Authorization": f"Bearer {create_access_token(owner.analyst_id, 'user')}"}
    other_headers = {"Authorization": f"Bearer {create_access_token(other.analyst_id, 'user')}"}
    assert api_client.post("/api/v1/gmail/accounts/1/sync").status_code == 401
    assert (
        api_client.post(
            f"/api/v1/gmail/accounts/{account.account_id}/sync", headers=other_headers
        ).status_code
        == 404
    )
    response = api_client.post(
        f"/api/v1/gmail/accounts/{account.account_id}/sync", headers=owner_headers
    )
    assert response.status_code == 202
    assert response.json() == {"account_id": account.account_id, "status": "queued"}
    assert queued == [(account.account_id, None)]
    audit_count = db_session.scalar(select(func.count()).select_from(MailboxActionAudit))
    assert audit_count == 0
