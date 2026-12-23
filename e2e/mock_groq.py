"""Deterministic local mock of the Groq chat-completions endpoint for e2e tests.

Counts explanation requests so Playwright can assert that the second Explain
click reused the saved explanation instead of calling Groq again.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
PORT = 8000

_lock = threading.Lock()
_state = {"explain_calls": 0, "other_calls": 0, "requests": 0}


class Handler(BaseHTTPRequestHandler):
    server_version = "AETDMockGroq/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] in {"/stats", "/health"}:
            with _lock:
                snapshot = dict(_state)
            self._send_json(200, snapshot if self.path.startswith("/stats") else {"status": "ok"})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self.path.endswith("/chat/completions"):
            self._send_json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 1_000_000))
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        messages = payload.get("messages") if isinstance(payload, dict) else None
        if not isinstance(messages, list):
            messages = []
        system_text = " ".join(
            str(item.get("content", ""))
            for item in messages
            if isinstance(item, dict) and item.get("role") == "system"
        )
        is_explain = "explain email threat reports" in system_text.lower()
        with _lock:
            _state["requests"] += 1
            if is_explain:
                _state["explain_calls"] += 1
            else:
                _state["other_calls"] += 1
        content = (
            "E2E mock explanation: this report was scored from the evidence, and this "
            "saved explanation is reused when Explain is clicked again."
            if is_explain
            else "E2E mock response."
        )
        self._send_json(
            200,
            {
                "id": "chatcmpl-e2e-mock",
                "object": "chat.completion",
                "model": payload.get("model", "mock") if isinstance(payload, dict) else "mock",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }
                ],
            },
        )


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
