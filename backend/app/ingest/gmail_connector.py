"""Read-only Gmail API connector (``gmail.readonly`` OAuth scope).

Only two read-only endpoints are ever called: ``users.messages.list`` and
``users.messages.get?format=raw``. The connector has no code path that
modifies labels, marks mail read, trashes or sends anything. Refresh tokens are
used only against the OAuth token endpoint and never logged.
"""

from __future__ import annotations

import base64
import binascii
import logging
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import get_settings
from app.ingest.connectors import IncomingEmail, MailConnector

logger = logging.getLogger(__name__)

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
DEFAULT_API_BASE = "https://gmail.googleapis.com/gmail/v1"


class GmailError(RuntimeError):
    """Raised when OAuth refresh or a read-only Gmail API call fails."""


class GmailConnector(MailConnector):
    """Fetches raw Gmail messages read-only using a refresh token."""

    def __init__(
        self,
        refresh_token: str,
        *,
        client_id: str,
        client_secret: str,
        max_bytes: int | None = None,
        timeout: float = 30.0,
        client: httpx.Client | None = None,
        token_uri: str = DEFAULT_TOKEN_URI,
        api_base: str = DEFAULT_API_BASE,
        max_results: int = 100,
        max_pages: int = 10,
    ) -> None:
        if not refresh_token:
            raise ValueError("Gmail refresh token is required")
        if not client_id or not client_secret:
            raise ValueError("Gmail OAuth client credentials are required")
        self._refresh_token = refresh_token
        self._client_id = client_id
        self._client_secret = client_secret
        self._access_token: str | None = None
        self._max_bytes = max_bytes
        self.timeout = timeout
        self._client = client
        self.token_uri = token_uri
        self.api_base = api_base.rstrip("/")
        self.max_results = max_results
        self.max_pages = max_pages

    def __repr__(self) -> str:
        return f"GmailConnector(api_base={self.api_base!r}, max_results={self.max_results!r})"

    @property
    def max_bytes(self) -> int:
        if self._max_bytes is not None:
            return self._max_bytes
        return get_settings().max_email_bytes

    def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if self._client is not None:
            return self._client.request(method, url, **kwargs)
        with httpx.Client(timeout=self.timeout) as client:
            return client.request(method, url, **kwargs)

    def _refresh_access_token(self) -> str:
        if self._access_token:
            return self._access_token
        form = {
            "grant_type": "refresh_token",
            "refresh_token": self._refresh_token,
            "client_id": self._client_id,
            "client_secret": self._client_secret,
        }
        try:
            response = self._request("POST", self.token_uri, data=form, timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise GmailError("OAuth token refresh request failed") from exc
        if response.status_code != 200:
            raise GmailError(f"OAuth token refresh failed (status {response.status_code})")
        try:
            payload = response.json()
        except ValueError as exc:
            raise GmailError("OAuth token response was not JSON") from exc
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise GmailError("OAuth token response did not include an access token")
        self._access_token = token
        return token

    def _api_get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        for attempt in range(2):
            token = self._refresh_access_token()
            headers = {"Authorization": f"Bearer {token}"}
            try:
                response = self._request(
                    "GET",
                    f"{self.api_base}{path}",
                    params=params,
                    headers=headers,
                    timeout=self.timeout,
                )
            except httpx.HTTPError as exc:
                raise GmailError("Gmail API request failed") from exc
            if response.status_code == 401 and attempt == 0:
                self._access_token = None
                continue
            if response.status_code != 200:
                raise GmailError(f"Gmail API request failed (status {response.status_code})")
            try:
                payload = response.json()
            except ValueError as exc:
                raise GmailError("Gmail API response was not JSON") from exc
            if not isinstance(payload, dict):
                raise GmailError("Gmail API response had an unexpected shape")
            return payload
        raise GmailError("Gmail API request was not authorized")

    @staticmethod
    def _decode_raw(encoded: str) -> bytes | None:
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return None

    def fetch_new_emails(self) -> Iterator[IncomingEmail]:
        max_bytes = self.max_bytes
        page_token: str | None = None
        for _ in range(max(1, self.max_pages)):
            params: dict[str, str] = {"maxResults": str(self.max_results)}
            if page_token:
                params["pageToken"] = page_token
            listing = self._api_get("/users/me/messages", params=params)
            entries = listing.get("messages") or []
            if not isinstance(entries, list):
                break
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                message_id = entry.get("id")
                if not isinstance(message_id, str) or not message_id:
                    continue
                safe_id = quote(message_id, safe="")
                detail = self._api_get(f"/users/me/messages/{safe_id}", params={"format": "raw"})
                raw_encoded = detail.get("raw")
                if not isinstance(raw_encoded, str) or not raw_encoded:
                    logger.warning("gmail_message_without_raw", extra={"message_id": message_id})
                    continue
                raw = self._decode_raw(raw_encoded)
                if not raw:
                    logger.warning("gmail_raw_decode_failed", extra={"message_id": message_id})
                    continue
                if len(raw) > max_bytes:
                    logger.warning(
                        "gmail_skipped_oversize",
                        extra={
                            "message_id": message_id,
                            "size": len(raw),
                            "max_bytes": max_bytes,
                        },
                    )
                    continue
                yield IncomingEmail(raw_bytes=raw, source_name=message_id)
            next_token = listing.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                break
            page_token = next_token
