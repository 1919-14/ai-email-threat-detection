"""Gmail API v1 client for the approved mailbox actions.

Only read, label-management, modify, watch/stop and explicit send endpoints are
implemented. Permanent deletion/trash endpoints do not exist in this client.
All calls are bounded (timeout, retry/backoff on 429/5xx/network, single retry
after refreshing an expired access token).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)


class GmailApiError(RuntimeError):
    def __init__(self, reason: str, status_code: int | None = None) -> None:
        self.reason = reason
        self.status_code = status_code
        super().__init__(reason)


class GmailApiClient:
    def __init__(
        self,
        token_provider: Callable[[bool], str],
        *,
        settings: Settings | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        backoff_seconds: float | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        config = settings or get_settings()
        self._token_provider = token_provider
        self._base_url = (base_url or config.gmail_api_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else config.gmail_api_timeout_seconds
        self._max_retries = max_retries if max_retries is not None else config.gmail_api_max_retries
        self._backoff = (
            backoff_seconds if backoff_seconds is not None else config.gmail_api_backoff_seconds
        )
        self._transport = transport
        self._sleep = sleep
        self._max_retries = max(0, self._max_retries)
        self._backoff = max(0.0, self._backoff)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Any = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        retries = 0
        refreshed_401 = False
        force_refresh = False
        last_reason = "request_failed"
        while True:
            try:
                token = self._token_provider(force_refresh)
            except Exception as exc:
                logger.info("gmail_token_provider_failed", extra={"error_type": type(exc).__name__})
                raise GmailApiError("token_unavailable") from exc
            force_refresh = False
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            if json_body is not None:
                headers["Content-Type"] = "application/json"
            try:
                with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                    response = client.request(
                        method,
                        f"{self._base_url}{path}",
                        params=params,
                        headers=headers,
                        json=json_body,
                    )
            except httpx.TimeoutException:
                last_reason = "timeout"
                if retries < self._max_retries:
                    self._sleep(self._backoff * (2**retries))
                    retries += 1
                    continue
                raise GmailApiError("timeout") from None
            except httpx.HTTPError as exc:
                logger.info("gmail_api_http_error", extra={"error_type": type(exc).__name__})
                last_reason = "connection_failed"
                if retries < self._max_retries:
                    self._sleep(self._backoff * (2**retries))
                    retries += 1
                    continue
                raise GmailApiError("connection_failed") from exc

            if response.status_code == 401 and not refreshed_401:
                refreshed_401 = True
                force_refresh = True
                continue
            if response.status_code == 429:
                last_reason = "rate_limited"
                if retries < self._max_retries:
                    self._sleep(self._backoff * (2**retries))
                    retries += 1
                    continue
                raise GmailApiError("rate_limited", 429)
            if 500 <= response.status_code < 600:
                last_reason = f"http_{response.status_code}"
                if retries < self._max_retries:
                    self._sleep(self._backoff * (2**retries))
                    retries += 1
                    continue
                raise GmailApiError(last_reason, response.status_code)
            if response.status_code >= 400:
                logger.info(
                    "gmail_api_http_status",
                    extra={"status_code": response.status_code, "method": method},
                )
                raise GmailApiError(f"http_{response.status_code}", response.status_code)
            if response.status_code in {204} or not response.content:
                return {}
            try:
                payload = response.json()
            except ValueError as exc:
                raise GmailApiError("invalid_response", response.status_code) from exc
            if not isinstance(payload, dict):
                raise GmailApiError("invalid_response", response.status_code)
            return payload

    # --- read-only endpoints ----------------------------------------------------
    def profile(self) -> dict[str, Any]:
        return self._request("GET", "/users/me/profile")

    def list_messages(
        self,
        *,
        query: str | None = None,
        label_ids: Sequence[str] | None = None,
        max_results: int = 100,
        page_token: str | None = None,
    ) -> dict[str, Any]:
        params: list[tuple[str, str]] = [("maxResults", str(max(1, min(500, max_results))))]
        if query:
            params.append(("q", query))
        for label_id in label_ids or ():
            params.append(("labelIds", label_id))
        if page_token:
            params.append(("pageToken", page_token))
        return self._request("GET", "/users/me/messages", params=params)

    def get_message_raw(self, message_id: str) -> dict[str, Any]:
        safe = quote(message_id, safe="")
        return self._request("GET", f"/users/me/messages/{safe}", params={"format": "raw"})

    def list_history(
        self,
        start_history_id: str,
        *,
        history_types: Sequence[str] | None = None,
        max_results: int = 100,
        page_token: str | None = None,
    ) -> dict[str, Any]:
        params: list[tuple[str, str]] = [
            ("startHistoryId", start_history_id),
            ("maxResults", str(max(1, min(500, max_results)))),
        ]
        for kind in history_types or ("messageAdded",):
            params.append(("historyTypes", kind))
        if page_token:
            params.append(("pageToken", page_token))
        return self._request("GET", "/users/me/history", params=params)

    def list_labels(self) -> list[dict[str, Any]]:
        payload = self._request("GET", "/users/me/labels")
        labels = payload.get("labels")
        if not isinstance(labels, list):
            return []
        return [item for item in labels if isinstance(item, dict)]

    # --- approved write endpoints ----------------------------------------------
    def create_label(
        self,
        name: str,
        *,
        label_list_visibility: str = "labelShow",
        message_list_visibility: str = "show",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/users/me/labels",
            json_body={
                "name": name,
                "labelListVisibility": label_list_visibility,
                "messageListVisibility": message_list_visibility,
            },
        )

    def modify_message(
        self,
        message_id: str,
        *,
        add_label_ids: Sequence[str] = (),
        remove_label_ids: Sequence[str] = (),
    ) -> dict[str, Any]:
        add = [str(label_id) for label_id in add_label_ids if str(label_id)]
        remove = [str(label_id) for label_id in remove_label_ids if str(label_id)]
        if not add and not remove:
            return {}
        safe = quote(message_id, safe="")
        return self._request(
            "POST",
            f"/users/me/messages/{safe}/modify",
            json_body={"addLabelIds": add, "removeLabelIds": remove},
        )

    def send_message(self, raw_base64: str, *, thread_id: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"raw": raw_base64}
        if thread_id:
            body["threadId"] = thread_id
        return self._request("POST", "/users/me/messages/send", json_body=body)

    def watch(self, topic_name: str, *, label_ids: Sequence[str] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"topicName": topic_name}
        if label_ids:
            body["labelIds"] = [str(label_id) for label_id in label_ids]
        return self._request("POST", "/users/me/watch", json_body=body)

    def stop_watch(self) -> dict[str, Any]:
        return self._request("POST", "/users/me/stop", json_body={})
