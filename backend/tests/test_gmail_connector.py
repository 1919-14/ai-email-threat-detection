from __future__ import annotations

import base64
import logging

import httpx
import pytest
from app.ingest.gmail_connector import GMAIL_READONLY_SCOPE, GmailConnector, GmailError


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def test_gmail_connector_fetches_raw_readonly_and_paginates() -> None:
    raw_one = (
        b"From: a@example.test\r\nSubject: one\r\nMessage-ID: <m1@example.test>\r\n\r\nbody one"
    )
    raw_two = (
        b"From: b@example.test\r\nSubject: two\r\nMessage-ID: <m2@example.test>\r\n\r\nbody two"
    )
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == "oauth2.googleapis.com":
            assert request.method == "POST"
            body = request.content.decode("utf-8")
            assert "grant_type=refresh_token" in body
            assert "refresh_token=refresh-SUPER-secret" in body
            return httpx.Response(200, json={"access_token": "access-token-1"})
        assert request.url.host == "gmail.googleapis.com"
        assert request.headers["authorization"] == "Bearer access-token-1"
        if request.url.path == "/gmail/v1/users/me/messages":
            if request.url.params.get("pageToken") == "page-2":
                return httpx.Response(200, json={"messages": [{"id": "m2"}]})
            return httpx.Response(
                200,
                json={"messages": [{"id": "m1"}], "nextPageToken": "page-2"},
            )
        if request.url.path == "/gmail/v1/users/me/messages/m1":
            assert request.url.params.get("format") == "raw"
            return httpx.Response(200, json={"id": "m1", "raw": _b64url(raw_one)})
        if request.url.path == "/gmail/v1/users/me/messages/m2":
            assert request.url.params.get("format") == "raw"
            return httpx.Response(200, json={"id": "m2", "raw": _b64url(raw_two)})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    connector = GmailConnector(
        "refresh-SUPER-secret",
        client_id="client-id",
        client_secret="client-SECRET",
        client=client,
    )

    fetched = list(connector.fetch_new_emails())

    assert [item.raw_bytes for item in fetched] == [raw_one, raw_two]
    assert [item.source_name for item in fetched] == ["m1", "m2"]
    assert GMAIL_READONLY_SCOPE == "https://www.googleapis.com/auth/gmail.readonly"

    gmail_requests = [r for r in requests if r.url.host == "gmail.googleapis.com"]
    assert len(gmail_requests) == 4
    assert all(r.method == "GET" for r in gmail_requests)
    for request in gmail_requests:
        path = request.url.path
        assert path == "/gmail/v1/users/me/messages" or path.startswith(
            "/gmail/v1/users/me/messages/"
        )
        assert request.method == "GET"
        lower = str(request.url).lower()
        for forbidden in ("modify", "labels", "trash", "batch", "send", "drafts", "delete"):
            assert forbidden not in lower

    token_requests = [r for r in requests if r.url.host == "oauth2.googleapis.com"]
    assert len(token_requests) == 1
    assert "refresh-SUPER-secret" not in repr(connector)
    assert "client-SECRET" not in repr(connector)


def test_gmail_connector_skips_oversize_and_invalid_raw(
    caplog: pytest.LogCaptureFixture,
) -> None:
    small = b"From: ok@example.test\r\n\r\nsmall body"
    big = b"x" * 64

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            return httpx.Response(200, json={"access_token": "token"})
        if request.url.path == "/gmail/v1/users/me/messages":
            return httpx.Response(
                200,
                json={"messages": [{"id": "big"}, {"id": "bad"}, {"id": "small"}]},
            )
        if request.url.path.endswith("/big"):
            return httpx.Response(200, json={"id": "big", "raw": _b64url(big)})
        if request.url.path.endswith("/bad"):
            return httpx.Response(200, json={"id": "bad", "raw": "é-not-base64"})
        if request.url.path.endswith("/small"):
            return httpx.Response(200, json={"id": "small", "raw": _b64url(small)})
        raise AssertionError(f"unexpected request: {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    connector = GmailConnector(
        "refresh-token",
        client_id="id",
        client_secret="secret",
        client=client,
        max_bytes=60,
    )

    with caplog.at_level(logging.WARNING, logger="app.ingest.gmail_connector"):
        fetched = list(connector.fetch_new_emails())

    assert [item.raw_bytes for item in fetched] == [small]
    assert any(r.getMessage() == "gmail_skipped_oversize" for r in caplog.records)
    assert any(r.getMessage() == "gmail_raw_decode_failed" for r in caplog.records)
    assert "refresh-token" not in caplog.text


def test_gmail_connector_refreshes_once_on_401() -> None:
    token_calls: list[str] = []
    api_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            token = f"token-{len(token_calls) + 1}"
            token_calls.append(token)
            return httpx.Response(200, json={"access_token": token})
        auth = request.headers["authorization"]
        api_calls.append(auth)
        if auth == "Bearer token-1":
            return httpx.Response(401, json={"error": "expired"})
        return httpx.Response(200, json={"messages": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    connector = GmailConnector(
        "refresh-token", client_id="id", client_secret="secret", client=client
    )

    assert list(connector.fetch_new_emails()) == []
    assert token_calls == ["token-1", "token-2"]
    assert api_calls == ["Bearer token-1", "Bearer token-2"]


def test_gmail_token_failure_and_api_failure_raise_without_secrets() -> None:
    def token_fail(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "invalid_grant"})

    connector = GmailConnector(
        "refresh-SUPER-secret",
        client_id="id",
        client_secret="client-SECRET",
        client=httpx.Client(transport=httpx.MockTransport(token_fail)),
    )
    with pytest.raises(GmailError) as excinfo:
        list(connector.fetch_new_emails())
    assert "status 400" in str(excinfo.value)
    assert "refresh-SUPER-secret" not in str(excinfo.value)
    assert "client-SECRET" not in str(excinfo.value)

    def api_fail(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            return httpx.Response(200, json={"access_token": "token"})
        return httpx.Response(500, json={"error": "boom"})

    failing_api = GmailConnector(
        "refresh-token",
        client_id="id",
        client_secret="secret",
        client=httpx.Client(transport=httpx.MockTransport(api_fail)),
    )
    with pytest.raises(GmailError) as api_exc:
        list(failing_api.fetch_new_emails())
    assert "status 500" in str(api_exc.value)
    assert "token" not in str(api_exc.value).replace("Gmail API", "")
