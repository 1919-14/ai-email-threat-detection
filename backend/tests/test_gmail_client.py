from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from app.gmail.client import GmailApiClient, GmailApiError


def _client(
    handler: Any,
    *,
    max_retries: int = 2,
    backoff: float = 0.1,
) -> tuple[GmailApiClient, list[httpx.Request], list[float], list[bool]]:
    requests: list[httpx.Request] = []
    sleeps: list[float] = []
    provider_calls: list[bool] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    current_token = ["token-1"]

    def provider(force: bool) -> str:
        provider_calls.append(force)
        if force:
            current_token[0] = "token-2"
        return current_token[0]

    client = GmailApiClient(
        provider,
        base_url="https://gmail.test/gmail/v1",
        timeout=2.0,
        max_retries=max_retries,
        backoff_seconds=backoff,
        transport=httpx.MockTransport(wrapped),
        sleep=sleeps.append,
    )
    return client, requests, sleeps, provider_calls


def test_gmail_client_read_label_modify_send_watch_stop_calls() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": "u@example.com", "historyId": "100"})
        if path.endswith("/messages") and request.method == "GET":
            return httpx.Response(200, json={"messages": [{"id": "m1"}], "nextPageToken": "p2"})
        if path.endswith("/messages/m1") and request.method == "GET":
            return httpx.Response(
                200, json={"id": "m1", "threadId": "t1", "raw": "UkFX", "labelIds": ["INBOX"]}
            )
        if path.endswith("/history"):
            return httpx.Response(200, json={"history": [], "historyId": "101"})
        if path.endswith("/labels") and request.method == "GET":
            return httpx.Response(200, json={"labels": [{"id": "L1", "name": "INBOX"}]})
        if path.endswith("/labels") and request.method == "POST":
            return httpx.Response(
                200, json={"id": "L9", "name": json.loads(request.content)["name"]}
            )
        if path.endswith("/messages/m1/modify"):
            return httpx.Response(200, json={"id": "m1", "labelIds": ["AI-Quarantine"]})
        if path.endswith("/messages/send"):
            return httpx.Response(200, json={"id": "sent-1", "threadId": "t9"})
        if path.endswith("/watch"):
            return httpx.Response(200, json={"historyId": "200", "expiration": "9999999999999"})
        if path.endswith("/stop"):
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"error": "not_found"})

    client, requests, _, _ = _client(handler)
    assert client.profile()["historyId"] == "100"

    listed = client.list_messages(query="is:unread", label_ids=["INBOX", "L1"], page_token="p1")
    assert listed["messages"] == [{"id": "m1"}]
    list_req = requests[-1]
    assert list_req.headers["authorization"] == "Bearer token-1"
    query = list_req.url.params
    assert query["maxResults"] == "100"
    assert query["q"] == "is:unread"
    assert query["pageToken"] == "p1"
    assert query.get_list("labelIds") == ["INBOX", "L1"]

    detail = client.get_message_raw("m1")
    assert detail["raw"] == "UkFX"
    assert requests[-1].url.params["format"] == "raw"

    client.list_history("150", history_types=["messageAdded"], page_token="h2")
    history_params = requests[-1].url.params
    assert history_params["startHistoryId"] == "150"
    assert history_params["historyTypes"] == "messageAdded"
    assert history_params["pageToken"] == "h2"

    assert client.list_labels() == [{"id": "L1", "name": "INBOX"}]
    created = client.create_label("AI-Quarantine")
    assert created["id"] == "L9"
    create_body = json.loads(requests[-1].content)
    assert create_body["name"] == "AI-Quarantine"
    assert create_body["labelListVisibility"] == "labelShow"
    assert create_body["messageListVisibility"] == "show"

    modified = client.modify_message("m1", add_label_ids=["L9"], remove_label_ids=["INBOX", "L2"])
    assert modified["labelIds"] == ["AI-Quarantine"]
    modify_body = json.loads(requests[-1].content)
    assert modify_body == {"addLabelIds": ["L9"], "removeLabelIds": ["INBOX", "L2"]}
    before_noop = len(requests)
    assert client.modify_message("m1") == {}
    assert len(requests) == before_noop

    sent = client.send_message("UkFX", thread_id="t1")
    assert sent["id"] == "sent-1"
    send_body = json.loads(requests[-1].content)
    assert send_body == {"raw": "UkFX", "threadId": "t1"}

    watched = client.watch("projects/p/topics/gmail")
    assert watched["historyId"] == "200"
    assert json.loads(requests[-1].content) == {"topicName": "projects/p/topics/gmail"}
    client.stop_watch()
    assert requests[-1].url.path.endswith("/users/me/stop")


def test_gmail_client_retries_401_and_transient_errors_but_not_404() -> None:
    statuses = iter([401, 429, 500, 200])

    def handler(request: httpx.Request) -> httpx.Response:
        status = next(statuses, 200)
        if status == 200:
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(status, json={"error": "x"})

    client, requests, sleeps, provider_calls = _client(handler, backoff=0.25)
    assert client.profile() == {"ok": True}
    assert len(requests) == 4
    assert provider_calls == [False, True, False, False]
    assert requests[2].headers["authorization"] == "Bearer token-2"
    assert requests[3].headers["authorization"] == "Bearer token-2"
    assert sleeps == [0.25, 0.5]

    def not_found(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": "missing"})

    client_404, requests_404, sleeps_404, _ = _client(not_found, backoff=0.1)
    with pytest.raises(GmailApiError) as excinfo:
        client_404.get_message_raw("missing")
    assert excinfo.value.reason == "http_404"
    assert excinfo.value.status_code == 404
    assert len(requests_404) == 1
    assert sleeps_404 == []


def test_gmail_client_rate_limit_exhaustion_and_network_errors() -> None:
    def always_429(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    client, requests, sleeps, _ = _client(always_429, max_retries=1, backoff=0.5)
    with pytest.raises(GmailApiError) as exhausted:
        client.profile()
    assert exhausted.value.reason == "rate_limited"
    assert len(requests) == 2
    assert sleeps == [0.5]

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    timed_out, _, _, _ = _client(timeout, max_retries=0)
    with pytest.raises(GmailApiError) as timeout_error:
        timed_out.profile()
    assert timeout_error.value.reason == "timeout"

    def bad_json(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    invalid, _, _, _ = _client(bad_json, max_retries=0)
    with pytest.raises(GmailApiError) as invalid_error:
        invalid.profile()
    assert invalid_error.value.reason == "invalid_response"

    def bad_token(_force: bool) -> str:
        raise RuntimeError("token broken")

    token_fail = GmailApiClient(
        bad_token,
        base_url="https://gmail.test/gmail/v1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
    )
    with pytest.raises(GmailApiError) as token_error:
        token_fail.profile()
    assert token_error.value.reason == "token_unavailable"


def test_gmail_client_has_no_delete_or_trash_code_path() -> None:
    source = inspect.getsource(GmailApiClient).lower()
    assert "/delete" not in source
    assert "/trash" not in source
    assert "delete_message" not in source
    assert "trash_message" not in source
    public = {name for name in dir(GmailApiClient) if not name.startswith("_")}
    assert not any("delete" in name or "trash" in name for name in public)
    client_source = Path("app/gmail/client.py").read_text(encoding="utf-8").lower()
    assert "messages/delete" not in client_source
    assert '"/trash' not in client_source
    assert "'/trash" not in client_source
    assert 'f"/users/me/messages/{safe}/trash' not in client_source
    assert '"/users/me/messages/{safe}/delete' not in client_source
