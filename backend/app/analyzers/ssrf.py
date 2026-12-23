"""SSRF-safe HTTP fetcher for untrusted URLs.

Policy:
- Only ``http`` and ``https`` URLs are accepted.
- Hostnames are resolved once per hop; every resolved address must be public
  (private, loopback, link-local, CGNAT, multicast, reserved, documentation,
  cloud metadata and IPv4-mapped/transition IPv6 ranges are blocked).
- The validated IP is pinned for the connection (DNS rebinding cannot swap the
  target between validation and connect), and the hostname is kept for ``Host``
  and TLS SNI.
- Every redirect is resolved and validated again; redirect count, response size
  and socket timeouts are bounded.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import re
import socket
import ssl
import time
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_MAX_HEADER_BYTES = 65_536
MAX_URL_LENGTH = 4_096
REQUEST_HEADERS: dict[str, str] = {
    "User-Agent": "AETD-SafeFetcher/1.0 (phishing-analysis; https://github.com/1919-14/ai-email-threat-detection)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Encoding": "identity",
    "Connection": "close",
}

_NUM_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Explicitly blocked networks (belt and braces on top of ipaddress.is_global).
_BLOCKED_V4 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_BLOCKED_V6 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "::/128",
        "::1/128",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


class SSRFError(ValueError):
    """Raised when a URL or redirect target violates the SSRF policy."""

    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


class FetchError(RuntimeError):
    """Raised when a validated fetch fails (DNS, connect, timeout, protocol)."""

    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


class Resolver(Protocol):
    def resolve(self, host: str, port: int) -> list[str]: ...


class SystemResolver:
    """Resolve A/AAAA records using the system resolver."""

    def resolve(self, host: str, port: int) -> list[str]:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses: list[str] = []
        for info in infos:
            address = info[4][0]
            if isinstance(address, str) and address not in addresses:
                addresses.append(address)
        return addresses


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str
    port: int
    ip: str


@dataclass(frozen=True)
class RawResponse:
    status_code: int
    headers: Mapping[str, str]
    body: bytes = b""
    truncated: bool = False


@dataclass(frozen=True)
class FetchResult:
    url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    history: tuple[str, ...] = ()
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class HttpTransport(Protocol):
    def request(
        self,
        target: ValidatedTarget,
        *,
        timeout: float,
        max_bytes: int,
        headers: Mapping[str, str],
    ) -> RawResponse: ...


def _is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _is_public_address(address.ipv4_mapped)
        # Block IPv4/IPv6 transition forms that could hide a private v4 address.
        if address.sixtofour is not None or address.teredo is not None:
            return False
        if any(address in network for network in _BLOCKED_V6):
            return False
    else:
        if any(address in network for network in _BLOCKED_V4):
            return False
    return bool(address.is_global)


def is_public_ip(value: str) -> bool:
    """True only for globally routable unicast addresses (no metadata/private ranges)."""
    text = value.strip().strip("[]")
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return _is_public_address(address)


def is_blocked_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    return not is_public_ip(value)


def _parse_int_part(part: str) -> int:
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8)
        return int(part, 10)
    except ValueError as exc:
        raise SSRFError("invalid_host", "Invalid numeric host component") from exc


def parse_legacy_ipv4(host: str) -> str | None:
    """Parse decimal/octal/hex/short IPv4 notation into a canonical address.

    Examples: ``2130706433``, ``0x7f000001``, ``0177.0.0.1`` and ``127.1`` all
    normalize to blocked loopback form ``127.0.0.1``. Returns ``None`` when the
    host is not a numeric IPv4 literal.
    """
    candidate = host.rstrip(".")
    if not candidate:
        return None
    parts = candidate.split(".")
    if len(parts) > 4:
        if all(_NUM_PART_RE.match(part) for part in parts):
            raise SSRFError("invalid_host", "Invalid numeric IPv4 literal")
        return None
    if not all(_NUM_PART_RE.match(part) for part in parts):
        return None
    values = [_parse_int_part(part) for part in parts]
    if len(values) == 1:
        if values[0] > 0xFFFFFFFF:
            raise SSRFError("invalid_host", "Numeric IPv4 literal out of range")
        number = values[0]
    elif len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            raise SSRFError("invalid_host", "Numeric IPv4 literal out of range")
        number = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            raise SSRFError("invalid_host", "Numeric IPv4 literal out of range")
        number = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if any(value > 0xFF for value in values):
            raise SSRFError("invalid_host", "Numeric IPv4 literal out of range")
        number = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
    return str(ipaddress.IPv4Address(number))


def normalize_host(host: str) -> tuple[str, str | None]:
    """Return ``(ascii_host, ip_literal_or_none)`` after validation/normalization."""
    raw = (host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise SSRFError("invalid_host", "URL host is empty or contains control characters")
    if "%" in raw:
        # Zone identifiers and percent-encoded host tricks are not needed for web URLs.
        raise SSRFError("invalid_host", "URL host contains an unsupported '%' escape")
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        legacy = parse_legacy_ipv4(raw)
        if legacy is not None:
            return legacy, legacy
        try:
            ascii_host = raw.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise SSRFError("invalid_host", "URL host is not valid IDNA") from exc
    else:
        canonical = str(address)
        return canonical, canonical
    if ":" in ascii_host or "/" in ascii_host or "\\" in ascii_host or "@" in ascii_host:
        raise SSRFError("invalid_host", "URL host contains forbidden characters")
    if not ascii_host or len(ascii_host) > 253:
        raise SSRFError("invalid_host", "URL host has an invalid length")
    labels = ascii_host.split(".")
    if any(not label or not _HOST_LABEL_RE.match(label) for label in labels):
        raise SSRFError("invalid_host", "URL host has invalid DNS labels")
    if all(label.isdigit() for label in labels) and len(labels) > 1:
        raise SSRFError("invalid_host", "Malformed numeric URL host")
    return ascii_host, None


def _validate_host(host: str, port: int, resolver: Resolver) -> tuple[str, str]:
    ascii_host, literal = normalize_host(host)
    if literal is not None:
        if not is_public_ip(literal):
            raise SSRFError("blocked_ip", f"Target IP is not public: {literal}")
        return ascii_host, literal

    try:
        addresses = resolver.resolve(ascii_host, port)
    except SSRFError:
        raise
    except (OSError, socket.gaierror, UnicodeError) as exc:
        raise FetchError("dns_failed", f"DNS resolution failed for {ascii_host}") from exc
    if not addresses:
        raise FetchError("dns_failed", f"No addresses returned for {ascii_host}")

    canonical_ips: list[str] = []
    for value in addresses:
        try:
            parsed = ipaddress.ip_address(str(value).strip().strip("[]").split("%", 1)[0])
        except ValueError as exc:
            raise SSRFError("invalid_resolved_ip", "Resolver returned a non-IP address") from exc
        canonical_ips.append(str(parsed))

    for ip in canonical_ips:
        if not is_public_ip(ip):
            raise SSRFError("blocked_ip", f"Host {ascii_host} resolves to non-public address {ip}")
    return ascii_host, canonical_ips[0]


def validate_target(url: str, *, resolver: Resolver | None = None) -> ValidatedTarget:
    """Validate a URL and return the pinned connection target."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFError("invalid_url", "URL is empty")
    raw_url = url.strip()
    if len(raw_url) > MAX_URL_LENGTH:
        raise SSRFError("invalid_url", "URL is too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_url) or "\\" in raw_url:
        raise SSRFError("invalid_url", "URL contains control characters or backslashes")
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError as exc:
        raise SSRFError("invalid_url", "URL is malformed") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFError(
            "unsupported_scheme", f"Only http/https URLs are allowed, got {scheme or 'none'}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("userinfo_not_allowed", "URL credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise SSRFError("invalid_url", "URL has no host")
    default_port = 443 if scheme == "https" else 80
    effective_port = default_port if port is None else int(port)
    if effective_port < 1 or effective_port > 65535:
        raise SSRFError("invalid_url", "URL port is out of range")

    ascii_host, ip = _validate_host(host, effective_port, resolver or SystemResolver())
    host_part = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = host_part if effective_port == default_port else f"{host_part}:{effective_port}"
    path = parsed.path or "/"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))
    return ValidatedTarget(
        url=normalized_url,
        scheme=scheme,
        host=ascii_host,
        port=effective_port,
        ip=ip,
    )


def _decode_chunked(data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    output = bytearray()
    index = 0
    truncated = False
    while index < len(data):
        line_end = data.find(b"\r\n", index)
        if line_end == -1:
            truncated = True
            break
        size_line = data[index:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError as exc:
            raise FetchError("protocol_error", "Malformed chunked response") from exc
        index = line_end + 2
        if size == 0:
            break
        available = len(data) - index
        if available < size + 2:
            take = min(available, max(0, max_bytes - len(output)))
            output.extend(data[index : index + take])
            truncated = True
            break
        chunk = data[index : index + size]
        remaining = max_bytes - len(output)
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            output.extend(chunk[:remaining])
            truncated = True
            break
        output.extend(chunk)
        index += size + 2
    return bytes(output), truncated


def _decode_content(body: bytes, encoding: str, max_bytes: int) -> tuple[bytes, bool]:
    normalized = encoding.lower().strip()
    if not normalized or normalized == "identity":
        return body, False
    try:
        if "gzip" in normalized:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif "deflate" in normalized:
            decompressor = zlib.decompressobj()
        else:
            return body, False
        decoded = decompressor.decompress(body, max_bytes)
        truncated = bool(decompressor.unconsumed_tail) or not decompressor.eof
        return decoded, truncated
    except zlib.error:
        return body, False


class PinnedHttpTransport:
    """Minimal HTTP/1.1 client using a pre-validated, pinned IP address."""

    def __init__(self, *, ssl_context: ssl.SSLContext | None = None) -> None:
        self._ssl_context = ssl_context

    def request(
        self,
        target: ValidatedTarget,
        *,
        timeout: float,
        max_bytes: int,
        headers: Mapping[str, str],
    ) -> RawResponse:
        started = time.monotonic()
        deadline = started + max(timeout, 0.001)
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((target.ip, target.port), timeout=timeout)
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            if target.scheme == "https":
                context = self._ssl_context or ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=target.host)
                sock.settimeout(max(0.001, deadline - time.monotonic()))

            parsed = urlsplit(target.url)
            request_target = parsed.path or "/"
            if parsed.query:
                request_target = f"{request_target}?{parsed.query}"
            request_target = quote(request_target, safe="/:@!$&'()*+,;=%-._~")
            default_port = 443 if target.scheme == "https" else 80
            host_header = target.host
            if ":" in host_header and not host_header.startswith("["):
                host_header = f"[{host_header}]"
            if target.port != default_port:
                host_header = f"{host_header}:{target.port}"

            request_lines = [f"GET {request_target} HTTP/1.1"]
            for key, value in headers.items():
                request_lines.append(f"{key}: {value}")
            request_lines.append(f"Host: {host_header}")
            request_lines.extend(["", ""])
            payload = "\r\n".join(request_lines).encode("ascii", errors="replace")
            sock.sendall(payload)

            buffer = bytearray()
            while b"\r\n\r\n" not in buffer:
                if time.monotonic() > deadline:
                    raise FetchError("timeout", "Timed out reading response headers")
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buffer.extend(chunk)
                if len(buffer) > DEFAULT_MAX_HEADER_BYTES:
                    raise FetchError("headers_too_large", "Response headers exceeded the limit")
            header_bytes, separator, rest = bytes(buffer).partition(b"\r\n\r\n")
            if not separator:
                raise FetchError("protocol_error", "Response headers were incomplete")

            lines = header_bytes.split(b"\r\n")
            status_parts = lines[0].decode("iso-8859-1", errors="replace").split(" ", 2)
            if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/"):
                raise FetchError("protocol_error", "Invalid HTTP status line")
            try:
                status_code = int(status_parts[1])
            except ValueError as exc:
                raise FetchError("protocol_error", "Invalid HTTP status code") from exc
            response_headers: dict[str, str] = {}
            for line in lines[1:]:
                if b":" not in line:
                    continue
                raw_key, raw_value = line.split(b":", 1)
                key = raw_key.decode("iso-8859-1", errors="replace").strip().lower()
                value = raw_value.decode("iso-8859-1", errors="replace").strip()
                if key in response_headers:
                    response_headers[key] = f"{response_headers[key]}, {value}"
                else:
                    response_headers[key] = value

            content_length: int | None = None
            if "content-length" in response_headers:
                try:
                    content_length = max(0, int(response_headers["content-length"]))
                except ValueError:
                    content_length = None
            read_limit = (
                min(content_length, max_bytes + 1) if content_length is not None else max_bytes + 1
            )
            body_buffer = bytearray(rest[:read_limit])
            while len(body_buffer) < read_limit:
                if time.monotonic() > deadline:
                    raise FetchError("timeout", "Timed out reading response body")
                sock.settimeout(max(0.001, deadline - time.monotonic()))
                chunk = sock.recv(min(65_536, read_limit - len(body_buffer)))
                if not chunk:
                    break
                body_buffer.extend(chunk)
            raw_body = bytes(body_buffer)

            truncated = False
            if "chunked" in response_headers.get("transfer-encoding", "").lower():
                body, truncated = _decode_chunked(raw_body, max_bytes)
            else:
                truncated = len(raw_body) > max_bytes or (
                    content_length is not None and content_length > max_bytes
                )
                body = raw_body[:max_bytes]
            if response_headers.get("content-encoding"):
                body, decode_truncated = _decode_content(
                    body, response_headers["content-encoding"], max_bytes
                )
                truncated = truncated or decode_truncated
            return RawResponse(
                status_code=status_code,
                headers=response_headers,
                body=body,
                truncated=truncated,
            )
        finally:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()


class SafeFetcher:
    """Fetch untrusted URLs with SSRF validation, redirect limits and size caps."""

    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        transport: HttpTransport | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_redirects < 0:
            raise ValueError("max_redirects must be non-negative")
        if max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self._resolver: Resolver = resolver or SystemResolver()
        self._transport: HttpTransport = transport or PinnedHttpTransport()
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.max_bytes = max_bytes

    def fetch(
        self,
        url: str,
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> FetchResult:
        effective_timeout = self.timeout if timeout is None else timeout
        effective_max = self.max_bytes if max_bytes is None else max_bytes
        if effective_timeout <= 0:
            raise ValueError("timeout must be positive")
        if effective_max < 1:
            raise ValueError("max_bytes must be positive")

        current_url = url
        history: list[str] = []
        redirects = 0
        while True:
            target = validate_target(current_url, resolver=self._resolver)
            try:
                raw = self._transport.request(
                    target,
                    timeout=effective_timeout,
                    max_bytes=effective_max,
                    headers=REQUEST_HEADERS,
                )
            except (SSRFError, FetchError):
                raise
            except TimeoutError as exc:
                raise FetchError("timeout", "Request timed out") from exc
            except (OSError, ssl.SSLError) as exc:
                raise FetchError(
                    "connect_failed", f"Connection failed: {type(exc).__name__}"
                ) from exc
            except Exception as exc:
                raise FetchError(
                    "transport_error", f"Transport failed: {type(exc).__name__}"
                ) from exc

            response_headers = {str(key).lower(): str(value) for key, value in raw.headers.items()}
            if raw.status_code in REDIRECT_STATUSES and response_headers.get("location"):
                if redirects >= self.max_redirects:
                    raise SSRFError("too_many_redirects", "Too many redirects")
                redirects += 1
                history.append(target.url)
                current_url = urljoin(target.url, response_headers["location"].strip())
                continue

            body = raw.body
            truncated = raw.truncated
            if len(body) > effective_max:
                body = body[:effective_max]
                truncated = True
            return FetchResult(
                url=target.url,
                status_code=raw.status_code,
                headers=response_headers,
                body=body,
                history=tuple(history),
                truncated=bool(truncated),
            )


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_REDIRECTS",
    "DEFAULT_TIMEOUT_SECONDS",
    "FetchError",
    "FetchResult",
    "HttpTransport",
    "PinnedHttpTransport",
    "RawResponse",
    "Resolver",
    "SSRFError",
    "SafeFetcher",
    "SystemResolver",
    "ValidatedTarget",
    "is_blocked_ip",
    "is_public_ip",
    "normalize_host",
    "parse_legacy_ipv4",
    "validate_target",
]
