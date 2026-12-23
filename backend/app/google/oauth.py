"""Google OAuth 2.0 client (authorization code + PKCE) with injectable HTTP.

Never logs client secrets, authorization codes or tokens; errors carry only a
short machine-readable reason.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

REQUIRED_GOOGLE_SCOPES: tuple[str, ...] = (
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.labels",
    "https://www.googleapis.com/auth/gmail.send",
)


class GoogleOAuthError(RuntimeError):
    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


@dataclass(frozen=True)
class GoogleToken:
    access_token: str
    refresh_token: str | None = None
    expires_in: int = 3600
    scope: str = ""
    token_type: str = "Bearer"


@dataclass(frozen=True)
class GoogleUser:
    sub: str
    email: str
    email_verified: bool
    name: str | None = None


class GoogleOAuthClient(Protocol):
    def exchange_code(self, code: str, code_verifier: str) -> GoogleToken: ...

    def refresh(self, refresh_token: str) -> GoogleToken: ...

    def userinfo(self, access_token: str) -> GoogleUser: ...

    def revoke(self, token: str) -> None: ...


class HttpGoogleOAuthClient:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._transport = transport

    @property
    def _client_id(self) -> str:
        return self._settings.google_client_id

    @property
    def _client_secret(self) -> str:
        return self._settings.google_client_secret

    @property
    def _redirect_uri(self) -> str:
        return self._settings.google_redirect_uri

    @property
    def _timeout(self) -> float:
        return float(self._settings.google_oauth_timeout_seconds)

    def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                return client.request(method, url, **kwargs)
        except httpx.TimeoutException as exc:
            raise GoogleOAuthError("timeout") from exc
        except httpx.HTTPError as exc:
            logger.info("google_oauth_http_error", extra={"error_type": type(exc).__name__})
            raise GoogleOAuthError("connection_failed") from exc

    def _token_request(self, form: dict[str, str]) -> GoogleToken:
        response = self._request("POST", self._settings.google_token_uri, data=form)
        if response.status_code == 429:
            raise GoogleOAuthError("rate_limited")
        if response.status_code != 200:
            logger.info("google_token_http_status", extra={"status_code": response.status_code})
            raise GoogleOAuthError("token_exchange_failed")
        try:
            payload = response.json()
        except ValueError as exc:
            raise GoogleOAuthError("invalid_response") from exc
        if not isinstance(payload, dict):
            raise GoogleOAuthError("invalid_response")
        access = payload.get("access_token")
        if not isinstance(access, str) or not access:
            raise GoogleOAuthError("invalid_response")
        refresh = payload.get("refresh_token")
        if not isinstance(refresh, str) or not refresh:
            refresh = None
        scope = payload.get("scope")
        expires_in = payload.get("expires_in", 3600)
        try:
            expires = int(expires_in)
        except (TypeError, ValueError):
            expires = 3600
        token_type = payload.get("token_type")
        return GoogleToken(
            access_token=access,
            refresh_token=refresh,
            expires_in=expires if expires > 0 else 3600,
            scope=scope if isinstance(scope, str) else "",
            token_type=token_type if isinstance(token_type, str) else "Bearer",
        )

    def exchange_code(self, code: str, code_verifier: str) -> GoogleToken:
        if not self._client_id or not self._client_secret or not self._redirect_uri:
            raise GoogleOAuthError("not_configured")
        return self._token_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._redirect_uri,
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "code_verifier": code_verifier,
            }
        )

    def refresh(self, refresh_token: str) -> GoogleToken:
        if not self._client_id or not self._client_secret:
            raise GoogleOAuthError("not_configured")
        return self._token_request(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": self._client_id,
                "client_secret": self._client_secret,
            }
        )

    def userinfo(self, access_token: str) -> GoogleUser:
        response = self._request(
            "GET",
            self._settings.google_userinfo_uri,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        if response.status_code == 429:
            raise GoogleOAuthError("rate_limited")
        if response.status_code != 200:
            logger.info("google_userinfo_http_status", extra={"status_code": response.status_code})
            raise GoogleOAuthError("userinfo_failed")
        try:
            payload = response.json()
        except ValueError as exc:
            raise GoogleOAuthError("invalid_response") from exc
        if not isinstance(payload, dict):
            raise GoogleOAuthError("invalid_response")
        sub = payload.get("sub")
        email = payload.get("email")
        verified = payload.get("email_verified")
        if not isinstance(sub, str) or not sub or not isinstance(email, str) or not email:
            raise GoogleOAuthError("invalid_response")
        if isinstance(verified, str):
            verified_flag = verified.strip().lower() == "true"
        else:
            verified_flag = bool(verified)
        name = payload.get("name")
        return GoogleUser(
            sub=sub,
            email=email.strip().lower(),
            email_verified=verified_flag,
            name=name if isinstance(name, str) else None,
        )

    def revoke(self, token: str) -> None:
        response = self._request("POST", self._settings.google_revoke_uri, data={"token": token})
        if response.status_code not in {200, 400}:
            raise GoogleOAuthError("revoke_failed")


def get_google_oauth_client() -> GoogleOAuthClient:
    return HttpGoogleOAuthClient()
