from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from app.core.config import Settings, get_settings
from app.core.crypto import decrypt_secret
from app.core.security import create_access_token, hash_password
from app.db.models import Analyst, MailAccount, MailboxActionAudit
from app.gmail.service import GmailConnectionService
from app.google.oauth import (
    GoogleOAuthError,
    GoogleToken,
    GoogleUser,
    HttpGoogleOAuthClient,
    get_google_oauth_client,
)
from app.google.state import sanitize_next_path
from app.main import app
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

ALL_SCOPES = (
    "openid email profile "
    "https://www.googleapis.com/auth/gmail.modify "
    "https://www.googleapis.com/auth/gmail.labels "
    "https://www.googleapis.com/auth/gmail.send"
)


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        google_client_id="test-google-client",
        google_client_secret="test-google-secret",
        google_redirect_uri="http://127.0.0.1:3000/api/v1/auth/google/callback",
        google_oauth_scopes=ALL_SCOPES,
        frontend_base_url="http://127.0.0.1:3000",
    )


def _configure_google(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-google-client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-google-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://127.0.0.1:3000/api/v1/auth/google/callback")
    monkeypatch.setenv("GOOGLE_OAUTH_SCOPES", ALL_SCOPES)
    monkeypatch.setenv("FRONTEND_BASE_URL", "http://127.0.0.1:3000")
    get_settings.cache_clear()


def test_sanitize_next_path_blocks_open_redirects() -> None:
    assert sanitize_next_path("/reports/7?tab=details") == "/reports/7?tab=details"
    assert sanitize_next_path("/inbox") == "/inbox"
    for bad in (
        "https://evil.example/steal",
        "//evil.example/phish",
        "/\\evil.example",
        "javascript:alert(1)",
        "inbox",
        "/inbox\r\nX-Injected: 1",
        None,
        "",
    ):
        assert sanitize_next_path(bad) == "/inbox", bad
    assert sanitize_next_path("/" + "a" * 600) == "/inbox"


def test_http_google_oauth_client_flow_and_errors() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/token"):
            form = parse_qs(request.content.decode())
            if form.get("grant_type") == ["refresh_token"]:
                return httpx.Response(
                    200,
                    json={
                        "access_token": "new-access-token",
                        "expires_in": 1800,
                        "scope": ALL_SCOPES,
                        "token_type": "Bearer",
                    },
                )
            assert form["grant_type"] == ["authorization_code"]
            assert form["code"] == ["auth-code-1"]
            assert form["code_verifier"] == ["verifier-1"]
            assert form["client_id"] == ["test-google-client"]
            assert form["client_secret"] == ["test-google-secret"]
            assert form["redirect_uri"] == ["http://127.0.0.1:3000/api/v1/auth/google/callback"]
            return httpx.Response(
                200,
                json={
                    "access_token": "access-token-1",
                    "refresh_token": "refresh-token-1",
                    "expires_in": 3600,
                    "scope": ALL_SCOPES,
                    "token_type": "Bearer",
                },
            )
        if request.url.path.endswith("/userinfo"):
            assert request.headers["authorization"] == "Bearer access-token-1"
            return httpx.Response(
                200,
                json={
                    "sub": "google-sub-1",
                    "email": "New.User@Example.com",
                    "email_verified": True,
                    "name": "New User",
                },
            )
        if request.url.path.endswith("/revoke"):
            assert "token=refresh-token-1" in request.content.decode()
            return httpx.Response(200, json={})
        return httpx.Response(404)

    client = HttpGoogleOAuthClient(_settings(), transport=httpx.MockTransport(handler))
    token = client.exchange_code("auth-code-1", "verifier-1")
    assert token.access_token == "access-token-1"
    assert token.refresh_token == "refresh-token-1"
    assert token.expires_in == 3600
    assert "gmail.send" in token.scope

    refreshed = client.refresh("refresh-token-1")
    assert refreshed.access_token == "new-access-token"
    assert refreshed.refresh_token is None
    assert refreshed.expires_in == 1800

    info = client.userinfo("access-token-1")
    assert info.sub == "google-sub-1"
    assert info.email == "new.user@example.com"
    assert info.email_verified is True
    client.revoke("refresh-token-1")
    assert len(requests) == 4

    def make(handler_fn: Any) -> HttpGoogleOAuthClient:
        return HttpGoogleOAuthClient(_settings(), transport=httpx.MockTransport(handler_fn))

    with pytest.raises(GoogleOAuthError) as rate:
        make(lambda _r: httpx.Response(429)).exchange_code("c", "v")
    assert rate.value.reason == "rate_limited"

    with pytest.raises(GoogleOAuthError) as bad:
        make(lambda _r: httpx.Response(400, json={"error": "invalid_grant"})).exchange_code(
            "c", "v"
        )
    assert bad.value.reason == "token_exchange_failed"

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(GoogleOAuthError) as timed_out:
        make(timeout).exchange_code("c", "v")
    assert timed_out.value.reason == "timeout"

    with pytest.raises(GoogleOAuthError) as missing_key:
        HttpGoogleOAuthClient(Settings(_env_file=None)).exchange_code("c", "v")
    assert missing_key.value.reason == "not_configured"

    with pytest.raises(GoogleOAuthError) as userinfo_error:
        make(lambda _r: httpx.Response(500)).userinfo("access")
    assert userinfo_error.value.reason == "userinfo_failed"


class FakeGoogleOAuthClient:
    def __init__(self) -> None:
        self.exchange_calls: list[tuple[str, str]] = []
        self.refresh_calls: list[str] = []
        self.revoked: list[str] = []
        self.exchange_error: Exception | None = None
        self.user = GoogleUser(
            sub="google-sub-1",
            email="google.user@example.com",
            email_verified=True,
            name="Google User",
        )
        self.token = GoogleToken(
            access_token="access-secret-123",
            refresh_token="refresh-secret-123",
            expires_in=3600,
            scope=ALL_SCOPES,
            token_type="Bearer",
        )

    def exchange_code(self, code: str, code_verifier: str) -> GoogleToken:
        self.exchange_calls.append((code, code_verifier))
        if self.exchange_error is not None:
            raise self.exchange_error
        return self.token

    def refresh(self, refresh_token: str) -> GoogleToken:
        self.refresh_calls.append(refresh_token)
        return GoogleToken(
            access_token="refreshed-access-456",
            refresh_token=None,
            expires_in=1800,
            scope=ALL_SCOPES,
        )

    def userinfo(self, access_token: str) -> GoogleUser:
        assert access_token == self.token.access_token or access_token == "refreshed-access-456"
        return self.user

    def revoke(self, token: str) -> None:
        self.revoked.append(token)


def _start_params(location: str) -> dict[str, list[str]]:
    parsed = urlparse(location)
    return parse_qs(parsed.query)


def test_google_login_callback_exchange_and_state_replay_rejected(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_google(monkeypatch)
    fake = FakeGoogleOAuthClient()
    app.dependency_overrides[get_google_oauth_client] = lambda: fake
    try:
        start = api_client.get(
            "/api/v1/auth/google/start?next=https://evil.example/steal",
            follow_redirects=False,
        )
        assert start.status_code == 302
        location = start.headers["location"]
        assert location.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        params = _start_params(location)
        assert params["client_id"] == ["test-google-client"]
        assert params["response_type"] == ["code"]
        assert params["code_challenge_method"] == ["S256"]
        assert len(params["code_challenge"][0]) >= 40
        assert params["state"][0]
        assert "gmail.modify" in params["scope"][0]
        assert "gmail.labels" in params["scope"][0]
        assert "gmail.send" in params["scope"][0]
        assert "test-google-secret" not in start.text
        state = params["state"][0]

        bad_state = api_client.get(
            "/api/v1/auth/google/callback?code=abc&state=wrong-state",
            follow_redirects=False,
        )
        assert bad_state.status_code == 400
        assert fake.exchange_calls == []

        callback = api_client.get(
            f"/api/v1/auth/google/callback?code=auth-code-1&state={state}",
            follow_redirects=False,
        )
        assert callback.status_code == 302, callback.text
        redirect = callback.headers["location"]
        assert redirect.startswith("http://127.0.0.1:3000/#/oauth?code=")
        assert "next=%2Finbox" in redirect or "next=/inbox" in redirect
        assert "evil.example" not in redirect
        assert "access-secret-123" not in redirect
        fragment_query = redirect.split("#/oauth?", 1)[1]
        exchange_code = parse_qs(fragment_query)["code"][0]
        assert fake.exchange_calls and fake.exchange_calls[0][1]

        # Same state cannot be replayed.
        replay = api_client.get(
            f"/api/v1/auth/google/callback?code=auth-code-1&state={state}",
            follow_redirects=False,
        )
        assert replay.status_code == 400

        exchanged = api_client.post("/api/v1/auth/google/exchange", json={"code": exchange_code})
        assert exchanged.status_code == 200, exchanged.text
        body = exchanged.json()
        assert body["token_type"] == "bearer"
        assert body["user"]["email"] == "google.user@example.com"
        assert body["user"]["role"] == "user"
        assert body["access_token"].count(".") == 2
        user = db_session.scalar(select(Analyst).where(Analyst.email == "google.user@example.com"))
        assert user is not None and user.google_sub == "google-sub-1"
        # Google sign-in also connects the customer's Gmail mailbox automatically.
        connected = db_session.scalar(
            select(MailAccount).where(MailAccount.owner_user_id == user.analyst_id)
        )
        assert connected is not None
        assert connected.provider == "gmail"
        assert connected.auth_type == "oauth"
        assert connected.gmail_account_id == "google-sub-1"
        assert connected.refresh_token_encrypted not in (None, "refresh-secret-123")

        me = api_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json()["email"] == "google.user@example.com"

        # Exchange code is single-use.
        again = api_client.post("/api/v1/auth/google/exchange", json={"code": exchange_code})
        assert again.status_code == 400

        # Provider error path and exchange failure.
        denied = api_client.get(
            "/api/v1/auth/google/callback?error=access_denied", follow_redirects=False
        )
        assert denied.status_code == 400
    finally:
        app.dependency_overrides.pop(get_google_oauth_client, None)
        get_settings.cache_clear()


def test_google_login_promotes_configured_admin_email(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner_email = "owner.google@example.com"
    monkeypatch.setenv("ADMIN_EMAIL", owner_email)
    _configure_google(monkeypatch)
    existing = Analyst(
        name="Existing Owner",
        email=owner_email,
        role="user",
        password_hash=hash_password("pw"),
    )
    db_session.add(existing)
    db_session.flush()
    fake = FakeGoogleOAuthClient()
    fake.user = GoogleUser(
        sub="owner-google-sub",
        email=owner_email,
        email_verified=True,
        name="Owner Google",
    )
    app.dependency_overrides[get_google_oauth_client] = lambda: fake
    try:
        start = api_client.get("/api/v1/auth/google/start?next=/soc", follow_redirects=False)
        assert start.status_code == 302
        state = _start_params(start.headers["location"])["state"][0]
        callback = api_client.get(
            f"/api/v1/auth/google/callback?code=owner-code&state={state}",
            follow_redirects=False,
        )
        assert callback.status_code == 302, callback.text
        redirect = callback.headers["location"]
        fragment_query = redirect.split("#/oauth?", 1)[1]
        exchange_code = parse_qs(fragment_query)["code"][0]

        exchanged = api_client.post("/api/v1/auth/google/exchange", json={"code": exchange_code})
        assert exchanged.status_code == 200, exchanged.text
        body = exchanged.json()
        assert body["user"]["email"] == owner_email
        assert body["user"]["role"] == "admin"
        db_session.refresh(existing)
        assert existing.role == "admin"
        assert existing.google_sub == "owner-google-sub"
    finally:
        app.dependency_overrides.pop(get_google_oauth_client, None)
        get_settings.cache_clear()


def test_google_login_requires_configuration_and_handles_exchange_failure(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "")
    get_settings.cache_clear()
    try:
        missing = api_client.get("/api/v1/auth/google/status")
        assert missing.status_code == 200
        assert missing.json() == {"configured": False}
        start_missing = api_client.get("/api/v1/auth/google/start", follow_redirects=False)
        assert start_missing.status_code == 503
        assert "not configured" in start_missing.json()["detail"].lower()
    finally:
        get_settings.cache_clear()

    _configure_google(monkeypatch)
    ready = api_client.get("/api/v1/auth/google/status")
    assert ready.status_code == 200
    assert ready.json() == {"configured": True}
    fake = FakeGoogleOAuthClient()
    fake.exchange_error = GoogleOAuthError("token_exchange_failed")
    app.dependency_overrides[get_google_oauth_client] = lambda: fake
    try:
        start = api_client.get("/api/v1/auth/google/start", follow_redirects=False)
        state = _start_params(start.headers["location"])["state"][0]
        failed = api_client.get(
            f"/api/v1/auth/google/callback?code=bad&state={state}",
            follow_redirects=False,
        )
        assert failed.status_code == 502
        assert "bad" not in failed.text
    finally:
        app.dependency_overrides.pop(get_google_oauth_client, None)
        get_settings.cache_clear()


def test_gmail_connect_status_refresh_disconnect_and_tenant_isolation(
    api_client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_google(monkeypatch)
    fake = FakeGoogleOAuthClient()
    app.dependency_overrides[get_google_oauth_client] = lambda: fake
    user = Analyst(
        name="Mail User",
        email="mail.user@example.com",
        role="user",
        password_hash=hash_password("pw"),
    )
    other = Analyst(
        name="Other User",
        email="other.user@example.com",
        role="user",
        password_hash=hash_password("pw"),
    )
    db_session.add_all([user, other])
    db_session.flush()
    headers = {"Authorization": f"Bearer {create_access_token(user.analyst_id, 'user')}"}
    other_headers = {"Authorization": f"Bearer {create_access_token(other.analyst_id, 'user')}"}
    try:
        assert api_client.get("/api/v1/gmail/status").status_code == 401
        assert api_client.post("/api/v1/gmail/connect").status_code == 401

        connect = api_client.post("/api/v1/gmail/connect", headers=headers, json={})
        assert connect.status_code == 200, connect.text
        authorize_url = connect.json()["authorize_url"]
        assert authorize_url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        state = _start_params(authorize_url)["state"][0]

        callback = api_client.get(
            f"/api/v1/auth/google/callback?code=connect-code&state={state}",
            follow_redirects=False,
        )
        assert callback.status_code == 302, callback.text
        assert callback.headers["location"].startswith(
            "http://127.0.0.1:3000/#/inbox?gmail=connected"
        )
        assert "access-secret-123" not in callback.text
        assert "refresh-secret-123" not in callback.text

        account = db_session.scalar(
            select(MailAccount).where(MailAccount.owner_user_id == user.analyst_id)
        )
        assert account is not None
        assert account.provider == "gmail"
        assert account.auth_type == "oauth"
        assert account.address == "google.user@example.com"
        assert account.gmail_account_id == "google-sub-1"
        assert account.status == "active"
        assert account.refresh_token_encrypted not in (None, "refresh-secret-123")
        assert account.access_token_encrypted not in (None, "access-secret-123")
        assert decrypt_secret(account.refresh_token_encrypted or "") == "refresh-secret-123"
        assert decrypt_secret(account.access_token_encrypted or "") == "access-secret-123"
        assert "https://www.googleapis.com/auth/gmail.send" in (account.granted_scopes or "")
        assert account.token_expires_at is not None
        audit = db_session.scalar(
            select(MailboxActionAudit).where(
                MailboxActionAudit.action == "gmail_connect",
                MailboxActionAudit.account_id == account.account_id,
            )
        )
        assert audit is not None and audit.result == "ok"

        status = api_client.get("/api/v1/gmail/status", headers=headers)
        assert status.status_code == 200
        payload = status.json()
        assert payload["connected"] is True
        assert payload["accounts"][0]["account_id"] == account.account_id
        assert (
            "https://www.googleapis.com/auth/gmail.modify"
            in payload["accounts"][0]["granted_scopes"]
        )
        for secret in (
            "access-secret-123",
            "refresh-secret-123",
            account.access_token_encrypted or "",
            account.refresh_token_encrypted or "",
        ):
            assert secret not in status.text
        assert (
            api_client.get("/api/v1/gmail/status", headers=other_headers).json()["connected"]
            is False
        )
        assert (
            api_client.post(
                "/api/v1/gmail/disconnect",
                headers=other_headers,
                json={"account_id": account.account_id},
            ).status_code
            == 404
        )

        # Expired access token refreshes via encrypted refresh token.
        account.token_expires_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=5)
        db_session.flush()
        service = GmailConnectionService(db_session, oauth_client=fake, settings=_settings())
        refreshed = service.refresh_access_token(account)
        assert refreshed == "refreshed-access-456"
        assert fake.refresh_calls == ["refresh-secret-123"]
        assert decrypt_secret(account.access_token_encrypted or "") == "refreshed-access-456"
        assert account.token_expires_at is not None
        assert account.token_expires_at > datetime.now(UTC).replace(tzinfo=None)
        assert service.refresh_access_token(account) == "refreshed-access-456"
        assert len(fake.refresh_calls) == 1

        disconnected = api_client.post("/api/v1/gmail/disconnect", headers=headers, json={})
        assert disconnected.status_code == 200, disconnected.text
        assert disconnected.json()["connected"] is False
        assert account.refresh_token_encrypted is None
        assert account.access_token_encrypted is None
        assert account.granted_scopes is None
        assert account.status == "disconnected"
        assert fake.revoked == ["refresh-secret-123"]
        disconnect_audit = db_session.scalar(
            select(MailboxActionAudit).where(
                MailboxActionAudit.action == "gmail_disconnect",
                MailboxActionAudit.account_id == account.account_id,
            )
        )
        assert disconnect_audit is not None
    finally:
        app.dependency_overrides.pop(get_google_oauth_client, None)
        get_settings.cache_clear()
