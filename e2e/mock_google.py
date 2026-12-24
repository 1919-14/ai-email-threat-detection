"""Local Google OAuth, Gmail API and Pub/Sub simulator for offline tests/demo (P9.9).

Test/dev only. It never talks to Google and seeds only synthetic sample emails from
/samples (or built-in fallbacks). Real tokens and email content must never be
committed here.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

HOST = "0.0.0.0"
PORT = int(os.environ.get("MOCK_GOOGLE_PORT", "8000"))

CLIENT_ID = os.environ.get("MOCK_GOOGLE_CLIENT_ID", "e2e-google-client-id")
CLIENT_SECRET = os.environ.get("MOCK_GOOGLE_CLIENT_SECRET", "e2e-google-client-secret")
DEFAULT_REDIRECT_URI = os.environ.get(
    "MOCK_GOOGLE_REDIRECT_URI",
    "http://127.0.0.1:3000/api/v1/auth/google/callback",
)
ALLOWED_REDIRECT_PREFIXES = (
    "http://127.0.0.1:3000/",
    "http://localhost:3000/",
)
USER = {
    "sub": os.environ.get("MOCK_GOOGLE_SUB", "e2e-google-sub-1"),
    "email": os.environ.get("MOCK_GOOGLE_EMAIL", "e2e.customer@example.test"),
    "email_verified": True,
    "name": os.environ.get("MOCK_GOOGLE_NAME", "E2E Customer"),
}

SAMPLES_DIR = Path("/samples")
SEED_FILES = [
    ("clean.eml", "mock-msg-clean", "mock-thread-clean"),
    ("phishing-text.eml", "mock-msg-phish", "mock-thread-phish"),
    ("spam.eml", "mock-msg-spam", "mock-thread-spam"),
]

FALLBACK_MESSAGES = {
    "clean.eml": (
        "From: Priya Sharma <priya.sharma@example.org>\r\n"
        "To: customer@example.test\r\n"
        "Subject: Project sync notes - Friday\r\n"
        "Message-ID: <mock-clean@example.org>\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        "Hi team,\r\n\r\nHere are the notes from Friday's project sync.\r\n"
    ),
    "phishing-text.eml": (
        "From: Account Security <security-alert@paypa1.example>\r\n"
        "To: customer@example.test\r\n"
        "Subject: URGENT: Your account will be suspended within 24 hours\r\n"
        "Message-ID: <mock-phish@paypa1.example>\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        "URGENT: verify your account password immediately or it will be suspended.\r\n"
    ),
    "spam.eml": (
        "From: Rewards Center <rewards@promo-offers.example>\r\n"
        "To: customer@example.test\r\n"
        "Subject: FINAL NOTICE: claim your prize today!\r\n"
        "Message-ID: <mock-spam@promo-offers.example>\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        "Act now and claim your prize before the offer expires today. "
        "Reply with a bank transfer reference; your account will be closed.\r\n"
    ),
}

_lock = threading.Lock()
_state: dict[str, Any] = {}


def _new_state() -> dict[str, Any]:
    labels = {
        "INBOX": "INBOX",
        "SPAM": "SPAM",
        "UNREAD": "UNREAD",
        "SENT": "SENT",
        "STARRED": "STARRED",
        "IMPORTANT": "IMPORTANT",
    }
    messages: dict[str, dict[str, Any]] = {}
    history: list[dict[str, Any]] = []
    history_id = 100
    for filename, message_id, thread_id in SEED_FILES:
        path = SAMPLES_DIR / filename
        if path.exists():
            raw = path.read_bytes()
        else:
            raw = FALLBACK_MESSAGES[filename].encode("utf-8")
        messages[message_id] = {
            "id": message_id,
            "threadId": thread_id,
            "raw": base64.urlsafe_b64encode(raw).decode("ascii"),
            "labelIds": ["INBOX", "UNREAD"],
            "internalDate": str(int(time.time() * 1000)),
        }
        history_id += 1
        history.append(
            {
                "id": str(history_id),
                "messagesAdded": [{"message": {"id": message_id, "threadId": thread_id}}],
            }
        )
    return {
        "labels": labels,
        "messages": messages,
        "history": history,
        "history_id": history_id,
        "pending_codes": {},
        "access_tokens": {},
        "refresh_tokens": {},
        "revoked_tokens": set(),
        "code_sequence": 0,
        "token_sequence": 0,
        "label_sequence": 0,
        "send_sequence": 0,
        "stats": {
            "token_exchanges": 0,
            "refreshes": 0,
            "reviews": 0,
            "modify_calls": 0,
            "send_calls": 0,
            "watch_calls": 0,
            "label_creates": 0,
            "list_messages_calls": 0,
            "get_message_calls": 0,
            "revokes": 0,
        },
    }


_state.update(_new_state())


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(payload).encode("utf-8")


def _pkce_matches(verifier: str, challenge: str) -> bool:
    digest = hashlib.sha256(verifier.encode("ascii", "ignore")).digest()
    computed = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return hmac_compare(computed, challenge.rstrip("="))


def hmac_compare(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    result = 0
    for a, b in zip(left.encode("ascii"), right.encode("ascii"), strict=False):
        result |= a ^ b
    return result == 0


def _redirect_allowed(uri: str) -> bool:
    if uri == DEFAULT_REDIRECT_URI:
        return True
    return any(uri.startswith(prefix) for prefix in ALLOWED_REDIRECT_PREFIXES) and uri.endswith(
        "/api/v1/auth/google/callback"
    )


def _bearer_token(headers: Any) -> str | None:
    raw = headers.get("Authorization") or ""
    parts = raw.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _valid_access_token(token: str | None) -> str | None:
    if not token:
        return None
    with _lock:
        if token in _state["revoked_tokens"]:
            return None
        return _state["access_tokens"].get(token)


class Handler(BaseHTTPRequestHandler):
    server_version = "AETDMockGoogle/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Any) -> None:
        body = _json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _read_body(self, limit: int = 2_000_000) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        return self.rfile.read(min(max(length, 0), limit))

    def _read_json(self) -> dict[str, Any] | None:
        raw = self._read_body()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def _google_authenticated(self) -> tuple[str | None, dict[str, Any] | None]:
        token = _bearer_token(self.headers)
        sub = _valid_access_token(token)
        if sub is None:
            self._send_json(
                401,
                {
                    "error": {
                        "code": 401,
                        "message": "Invalid Credentials",
                        "status": "UNAUTHENTICATED",
                    }
                },
            )
            return None, None
        if sub == USER["sub"]:
            return sub, USER
        return sub, {"sub": sub, "email": f"{sub}@example.test", "name": "Mock User"}

    # --- GET ------------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/health":
            self._send_json(200, {"status": "ok", "service": "mock-google"})
            return
        if path == "/__sim/state":
            with _lock:
                snapshot = {
                    "message_count": len(_state["messages"]),
                    "label_count": len(_state["labels"]),
                    "history_id": _state["history_id"],
                    "send_count": _state["stats"]["send_calls"],
                    "modify_calls": _state["stats"]["modify_calls"],
                    "stats": dict(_state["stats"]),
                    "sent": [
                        item
                        for item in _state["messages"].values()
                        if item["id"].startswith("sent-")
                    ],
                }
            self._send_json(200, snapshot)
            return
        if path == "/o/oauth2/v2/auth":
            self._oauth_authorize(query)
            return
        if path in {"/userinfo", "/v1/userinfo", "/oauth2/v3/userinfo"}:
            token = _bearer_token(self.headers)
            sub = _valid_access_token(token)
            if sub is None:
                self._send_json(401, {"error": "invalid_token"})
                return
            user = USER if sub == USER["sub"] else {"sub": sub, "email": f"{sub}@example.test"}
            self._send_json(
                200,
                {
                    "sub": user["sub"],
                    "email": user["email"],
                    "email_verified": True,
                    "name": user.get("name", "Mock User"),
                },
            )
            return
        if path.startswith("/gmail/v1/"):
            self._gmail_get(path.removeprefix("/gmail/v1"), query)
            return
        self._send_json(404, {"error": "not_found"})

    def _oauth_authorize(self, query: dict[str, list[str]]) -> None:
        def first(name: str, default: str = "") -> str:
            return (query.get(name) or [default])[0]

        client_id = first("client_id")
        redirect_uri = first("redirect_uri")
        response_type = first("response_type")
        state = first("state")
        scope = first("scope")
        code_challenge = first("code_challenge")
        challenge_method = first("code_challenge_method")
        approve = first("approve")
        if client_id != CLIENT_ID:
            self._send_html(400, "<h1>Invalid client_id</h1>")
            return
        if response_type != "code" or not _redirect_allowed(redirect_uri):
            self._send_html(400, "<h1>Invalid redirect_uri or response_type</h1>")
            return
        if not state or not code_challenge or challenge_method != "S256":
            self._send_html(400, "<h1>Missing PKCE or state</h1>")
            return
        if approve != "1":
            hidden_fields = "".join(
                f'<input type="hidden" name="{html.escape(key)}" value="{html.escape(value)}" />'
                for key, value in [
                    ("client_id", client_id),
                    ("redirect_uri", redirect_uri),
                    ("response_type", response_type),
                    ("scope", scope),
                    ("state", state),
                    ("code_challenge", code_challenge),
                    ("code_challenge_method", challenge_method),
                ]
            )
            page = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Mock Google sign-in</title></head>
<body style="font-family: sans-serif; max-width: 520px; margin: 60px auto; padding: 24px;">
  <h1>Mock Google sign-in</h1>
  <p>Local simulator only &mdash; no real Google account or token is used.</p>
  <p><strong>{html.escape(USER['email'])}</strong></p>
  <p style="font-size: 13px; color: #555;">Requested scopes: {html.escape(scope)}</p>
  <form method="get" action="/o/oauth2/v2/auth">
    {hidden_fields}
    <input type="hidden" name="approve" value="1" />
    <button type="submit" style="padding: 10px 18px; font-size: 16px;">Allow access</button>
  </form>
</body></html>"""
            with _lock:
                _state["stats"]["reviews"] += 1
            self._send_html(200, page)
            return
        with _lock:
            _state["code_sequence"] += 1
            code = f"mock-auth-code-{_state['code_sequence']}"
            _state["pending_codes"][code] = {
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "scope": scope,
                "sub": USER["sub"],
            }
        location = f"{redirect_uri}?{urlencode({'code': code, 'state': state})}"
        self._redirect(location)

    # --- Gmail GET ------------------------------------------------------------
    def _gmail_get(self, path: str, query: dict[str, list[str]]) -> None:
        _sub, _user = self._google_authenticated()
        if _sub is None:
            return
        if path == "/users/me/profile":
            with _lock:
                payload = {
                    "emailAddress": USER["email"],
                    "messagesTotal": len(_state["messages"]),
                    "threadsTotal": len({m["threadId"] for m in _state["messages"].values()}),
                    "historyId": str(_state["history_id"]),
                }
            self._send_json(200, payload)
            return
        if path == "/users/me/labels":
            with _lock:
                labels = [
                    {
                        "id": label_id,
                        "name": name,
                        "type": "system" if label_id == name else "user",
                    }
                    for name, label_id in sorted(_state["labels"].items())
                ]
            self._send_json(200, {"labels": labels})
            return
        if path == "/users/me/messages":
            self._gmail_list_messages(query)
            return
        if path == "/users/me/history":
            self._gmail_list_history(query)
            return
        if path.startswith("/users/me/messages/"):
            message_id = path.rsplit("/", 1)[-1]
            with _lock:
                message = _state["messages"].get(message_id)
                _state["stats"]["get_message_calls"] += 1
            if message is None:
                self._send_json(404, {"error": {"code": 404, "message": "Not Found"}})
                return
            self._send_json(
                200,
                {
                    "id": message["id"],
                    "threadId": message["threadId"],
                    "labelIds": list(message["labelIds"]),
                    "raw": message["raw"],
                    "internalDate": message["internalDate"],
                },
            )
            return
        self._send_json(404, {"error": {"code": 404, "message": "Not Found"}})

    def _gmail_list_messages(self, query: dict[str, list[str]]) -> None:
        q = (query.get("q") or [""])[0].lower()
        label_filter = query.get("labelIds") or []
        try:
            max_results = int((query.get("maxResults") or ["100"])[0])
        except ValueError:
            max_results = 100
        max_results = max(1, min(500, max_results))
        with _lock:
            _state["stats"]["list_messages_calls"] += 1
            items = list(_state["messages"].values())
        if label_filter:
            items = [
                item
                for item in items
                if all(label in item["labelIds"] for label in label_filter)
            ]
        if q:
            items = [item for item in items if q in item["id"].lower() or q == "in:inbox"]
        items = sorted(items, key=lambda item: item["id"])
        start = int((query.get("pageToken") or ["0"])[0] or 0)
        page = items[start : start + max_results]
        payload: dict[str, Any] = {
            "messages": [{"id": item["id"], "threadId": item["threadId"]} for item in page],
            "resultSizeEstimate": len(items),
        }
        if start + max_results < len(items):
            payload["nextPageToken"] = str(start + max_results)
        self._send_json(200, payload)

    def _gmail_list_history(self, query: dict[str, list[str]]) -> None:
        raw_start = (query.get("startHistoryId") or [""])[0]
        if not raw_start.isdigit():
            self._send_json(400, {"error": {"code": 400, "message": "Invalid startHistoryId"}})
            return
        start = int(raw_start)
        with _lock:
            history = [
                record
                for record in _state["history"]
                if int(record["id"]) > start
            ]
            current = str(_state["history_id"])
        self._send_json(200, {"history": history, "historyId": current})

    # --- POST -----------------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/__sim/reset":
            with _lock:
                _state.clear()
                _state.update(_new_state())
            self._send_json(200, {"status": "reset"})
            return
        if path == "/token":
            self._oauth_token()
            return
        if path == "/revoke":
            self._oauth_revoke()
            return
        if path.startswith("/gmail/v1/"):
            self._gmail_post(path.removeprefix("/gmail/v1"))
            return
        self._send_json(404, {"error": "not_found"})

    def _oauth_token(self) -> None:
        form = parse_qs(self._read_body().decode("utf-8", "replace"))
        first = lambda key: (form.get(key) or [""])[0]  # noqa: E731
        if first("client_id") != CLIENT_ID or first("client_secret") != CLIENT_SECRET:
            self._send_json(400, {"error": "invalid_client"})
            return
        grant_type = first("grant_type")
        if grant_type == "authorization_code":
            code = first("code")
            with _lock:
                pending = _state["pending_codes"].pop(code, None)
            if pending is None:
                self._send_json(400, {"error": "invalid_grant"})
                return
            if first("redirect_uri") != pending["redirect_uri"]:
                self._send_json(400, {"error": "invalid_grant"})
                return
            if not _pkce_matches(first("code_verifier"), pending["code_challenge"]):
                self._send_json(400, {"error": "invalid_grant"})
                return
            with _lock:
                _state["token_sequence"] += 1
                sequence = _state["token_sequence"]
                access = f"mock-access-{sequence}"
                refresh = f"mock-refresh-{sequence}"
                _state["access_tokens"][access] = pending["sub"]
                _state["refresh_tokens"][refresh] = pending["sub"]
                _state["stats"]["token_exchanges"] += 1
            self._send_json(
                200,
                {
                    "access_token": access,
                    "refresh_token": refresh,
                    "expires_in": 3600,
                    "scope": pending["scope"],
                    "token_type": "Bearer",
                },
            )
            return
        if grant_type == "refresh_token":
            refresh = first("refresh_token")
            with _lock:
                sub = _state["refresh_tokens"].get(refresh)
                if sub is None or refresh in _state["revoked_tokens"]:
                    sub = None
            if sub is None:
                self._send_json(400, {"error": "invalid_grant"})
                return
            with _lock:
                _state["token_sequence"] += 1
                access = f"mock-access-{_state['token_sequence']}"
                _state["access_tokens"][access] = sub
                _state["stats"]["refreshes"] += 1
            self._send_json(
                200,
                {
                    "access_token": access,
                    "refresh_token": refresh,
                    "expires_in": 3600,
                    "scope": "",
                    "token_type": "Bearer",
                },
            )
            return
        self._send_json(400, {"error": "unsupported_grant_type"})

    def _oauth_revoke(self) -> None:
        form = parse_qs(self._read_body().decode("utf-8", "replace"))
        token = (form.get("token") or [""])[0]
        with _lock:
            _state["revoked_tokens"].add(token)
            _state["stats"]["revokes"] += 1
        self._send_json(200, {})

    def _gmail_post(self, path: str) -> None:
        sub, _user = self._google_authenticated()
        if sub is None:
            return
        if path == "/users/me/labels":
            payload = self._read_json() or {}
            name = str(payload.get("name") or "").strip()
            if not name or len(name) > 225:
                self._send_json(400, {"error": {"code": 400, "message": "Invalid label name"}})
                return
            with _lock:
                existing = _state["labels"].get(name)
                if existing:
                    self._send_json(
                        409,
                        {"error": {"code": 409, "message": "Label name exists"}},
                    )
                    return
                _state["label_sequence"] += 1
                label_id = f"Label_{_state['label_sequence']}"
                _state["labels"][name] = label_id
                _state["stats"]["label_creates"] += 1
            self._send_json(200, {"id": label_id, "name": name, "type": "user"})
            return
        if path == "/users/me/messages/send":
            payload = self._read_json() or {}
            raw = payload.get("raw")
            if not isinstance(raw, str) or not raw:
                self._send_json(400, {"error": {"code": 400, "message": "Missing raw MIME"}})
                return
            thread_id = payload.get("threadId")
            if not isinstance(thread_id, str) or not thread_id:
                thread_id = f"mock-sent-thread-{_state['send_sequence'] + 1}"
            with _lock:
                _state["send_sequence"] += 1
                message_id = f"sent-{_state['send_sequence']}"
                _state["messages"][message_id] = {
                    "id": message_id,
                    "threadId": thread_id,
                    "raw": raw,
                    "labelIds": ["SENT"],
                    "internalDate": str(int(time.time() * 1000)),
                }
                _state["history_id"] += 1
                _state["history"].append(
                    {
                        "id": str(_state["history_id"]),
                        "messagesAdded": [{"message": {"id": message_id, "threadId": thread_id}}],
                    }
                )
                _state["stats"]["send_calls"] += 1
            self._send_json(200, {"id": message_id, "threadId": thread_id, "labelIds": ["SENT"]})
            return
        if path.startswith("/users/me/messages/") and path.endswith("/modify"):
            parts = path.strip("/").split("/")
            if len(parts) != 5:
                self._send_json(404, {"error": {"code": 404, "message": "Not Found"}})
                return
            message_id = parts[3]
            payload = self._read_json() or {}
            add_ids = payload.get("addLabelIds")
            remove_ids = payload.get("removeLabelIds")
            add = [str(item) for item in add_ids if isinstance(item, str)] if isinstance(add_ids, list) else []
            remove = [str(item) for item in remove_ids if isinstance(item, str)] if isinstance(remove_ids, list) else []
            with _lock:
                message = _state["messages"].get(message_id)
                if message is None:
                    self._send_json(404, {"error": {"code": 404, "message": "Not Found"}})
                    return
                labels = [label for label in message["labelIds"] if label not in set(remove)]
                for label in add:
                    if label not in labels:
                        labels.append(label)
                message["labelIds"] = labels
                _state["stats"]["modify_calls"] += 1
            self._send_json(
                200,
                {
                    "id": message_id,
                    "threadId": message["threadId"],
                    "labelIds": list(message["labelIds"]),
                },
            )
            return
        if path == "/users/me/watch":
            payload = self._read_json() or {}
            if not str(payload.get("topicName") or "").strip():
                self._send_json(400, {"error": {"code": 400, "message": "Missing topicName"}})
                return
            expiration = str(int((time.time() + 7 * 24 * 3600) * 1000))
            with _lock:
                _state["stats"]["watch_calls"] += 1
                history_id = str(_state["history_id"])
            self._send_json(200, {"historyId": history_id, "expiration": expiration})
            return
        if path == "/users/me/stop":
            self._send_json(200, {})
            return
        self._send_json(404, {"error": {"code": 404, "message": "Not Found"}})

    # --- explicit no delete/trash surface ------------------------------------
    def do_DELETE(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "delete_not_supported"})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
