"""Local test-only HTTP fixture server for clean and brand-clone pages.

Binds to 127.0.0.1 on an ephemeral port. It only exists for tests and the
offline fixture metrics script; production link analysis never depends on it.
"""

from __future__ import annotations

import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

PAGES_DIR = Path(__file__).resolve().parent / "pages"


class _FixtureHandler(BaseHTTPRequestHandler):
    server_version = "AETDLinkFixture/1.0"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if not parsed.path.startswith("/pages/"):
            self.send_error(404, "page not found")
            return
        name = Path(unquote(parsed.path)).name
        if "/" in name or "\\" in name or not name.endswith(".html"):
            self.send_error(404, "page not found")
            return
        target = PAGES_DIR / name
        if not target.is_file():
            self.send_error(404, "page not found")
            return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Fixture-Page", name)
        self.send_header("X-Fixture-Host", self.headers.get("Host", ""))
        self.end_headers()
        self.wfile.write(body)


class FixtureServer:
    """Context manager wrapping a loopback-only fixture HTTP server."""

    def __init__(self) -> None:
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.requests: list[tuple[str, str]] = []

    def start(self) -> FixtureServer:
        if self._httpd is not None:
            return self
        parent = self

        class _Handler(_FixtureHandler):
            def do_GET(self) -> None:
                parent.requests.append((self.headers.get("Host", ""), self.path))
                super().do_GET()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("fixture server has not been started")
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def fetch_page(
        self, page: str, *, host: str = "fixture.local"
    ) -> tuple[int, bytes, dict[str, str]]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.request("GET", f"/pages/{page}", headers={"Host": host})
            response = connection.getresponse()
            body = response.read()
            headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, body, headers
        finally:
            connection.close()

    def stop(self) -> None:
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)
        self._httpd = None
        self._thread = None

    def __enter__(self) -> FixtureServer:
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()
