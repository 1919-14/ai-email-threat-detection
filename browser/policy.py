"""SSRF policy for the isolated browser renderer.

The browser container has external egress, so every navigation and subrequest
is validated here before Playwright is allowed to continue it. Only public
http/https targets are allowed; private, loopback, link-local, CGNAT,
multicast, reserved, documentation, metadata, IPv4-mapped and transition IPv6
ranges are rejected. A local fixture allowlist is honoured only when
``BROWSER_TEST_MODE=1``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from urllib.parse import urlsplit

_NUM_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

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


class BlockedURL(ValueError):
    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


def _is_public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _is_public(address.ipv4_mapped)
        if address.sixtofour is not None or address.teredo is not None:
            return False
        if any(address in network for network in _BLOCKED_V6):
            return False
    else:
        if any(address in network for network in _BLOCKED_V4):
            return False
    return bool(address.is_global)


def is_public_ip(value: str) -> bool:
    text = value.strip().strip("[]")
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        return _is_public(ipaddress.ip_address(text))
    except ValueError:
        return False


def _parse_int_part(part: str) -> int:
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8)
        return int(part, 10)
    except ValueError as exc:
        raise BlockedURL("invalid_host") from exc


def parse_legacy_ipv4(host: str) -> str | None:
    candidate = host.rstrip(".")
    if not candidate:
        return None
    parts = candidate.split(".")
    if len(parts) > 4:
        if all(_NUM_PART_RE.match(part) for part in parts):
            raise BlockedURL("invalid_host")
        return None
    if not all(_NUM_PART_RE.match(part) for part in parts):
        return None
    values = [_parse_int_part(part) for part in parts]
    if len(values) == 1:
        if values[0] > 0xFFFFFFFF:
            raise BlockedURL("invalid_host")
        number = values[0]
    elif len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            raise BlockedURL("invalid_host")
        number = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            raise BlockedURL("invalid_host")
        number = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if any(value > 0xFF for value in values):
            raise BlockedURL("invalid_host")
        number = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
    return str(ipaddress.IPv4Address(number))


def normalize_host(host: str) -> tuple[str, str | None]:
    raw = (host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or "%" in raw:
        raise BlockedURL("invalid_host")
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        legacy = parse_legacy_ipv4(raw)
        if legacy is not None:
            return legacy, legacy
        try:
            ascii_host = raw.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise BlockedURL("invalid_host") from exc
    else:
        canonical = str(address)
        return canonical, canonical
    if ":" in ascii_host or "/" in ascii_host or "\\" in ascii_host or "@" in ascii_host:
        raise BlockedURL("invalid_host")
    if not ascii_host or len(ascii_host) > 253:
        raise BlockedURL("invalid_host")
    labels = ascii_host.split(".")
    if any(not label or not _HOST_LABEL_RE.match(label) for label in labels):
        raise BlockedURL("invalid_host")
    return ascii_host, None


def _test_allowed(host: str, port: int) -> bool:
    if os.environ.get("BROWSER_TEST_MODE") != "1":
        return False
    raw = os.environ.get("BROWSER_TEST_ALLOWED_HOSTS", "")
    allowed = {item.strip().lower() for item in raw.split(",") if item.strip()}
    return host in allowed or f"{host}:{port}" in allowed


def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, socket.gaierror) as exc:
        raise BlockedURL("dns_failed") from exc
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if isinstance(address, str) and address not in addresses:
            addresses.append(address)
    return addresses


def validate_public_url(url: str) -> tuple[str, str, int, str]:
    """Validate a URL for browser navigation; return (scheme, host, port, ip)."""
    if not isinstance(url, str) or not url.strip():
        raise BlockedURL("invalid_url")
    raw = url.strip()
    if len(raw) > 4096:
        raise BlockedURL("invalid_url")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or "\\" in raw:
        raise BlockedURL("invalid_url")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise BlockedURL("invalid_url") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise BlockedURL("unsupported_scheme")
    if parsed.username is not None or parsed.password is not None:
        raise BlockedURL("userinfo_not_allowed")
    host = parsed.hostname
    if not host:
        raise BlockedURL("invalid_url")
    default_port = 443 if scheme == "https" else 80
    effective_port = default_port if port is None else int(port)
    if effective_port < 1 or effective_port > 65535:
        raise BlockedURL("invalid_url")

    ascii_host, literal = normalize_host(host)
    if literal is not None:
        if not is_public_ip(literal) and not _test_allowed(ascii_host, effective_port):
            raise BlockedURL("blocked_ip")
        return scheme, ascii_host, effective_port, literal

    addresses = _resolve(ascii_host, effective_port)
    if not addresses:
        raise BlockedURL("dns_failed")
    for address in addresses:
        if not is_public_ip(address) and not _test_allowed(ascii_host, effective_port):
            raise BlockedURL("blocked_ip")
    return scheme, ascii_host, effective_port, addresses[0]


def is_allowed_request_url(url: str) -> bool:
    try:
        validate_public_url(url)
    except BlockedURL:
        return False
    return True


__all__ = [
    "BlockedURL",
    "is_allowed_request_url",
    "is_public_ip",
    "normalize_host",
    "parse_legacy_ipv4",
    "validate_public_url",
]
