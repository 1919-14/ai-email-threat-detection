"""Domain-token normalization and allowlist matching for reference pages."""

from __future__ import annotations

import re
from collections.abc import Iterable

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    """Normalize one allowed-domain token (no scheme/path/wildcards)."""
    raw = (value or "").strip().lower().rstrip(".")
    if not raw:
        raise ValueError("domain must not be blank")
    if "://" in raw or "/" in raw or "@" in raw or any(ch.isspace() for ch in raw):
        raise ValueError("domain must be a bare hostname")
    if "*" in raw:
        raise ValueError("wildcards are not supported in allowed_domains")
    try:
        ascii_host = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("domain is not valid IDNA") from exc
    if len(ascii_host) > 253:
        raise ValueError("domain is too long")
    labels = ascii_host.split(".")
    if not labels or any(not label or not _LABEL_RE.match(label) for label in labels):
        raise ValueError("domain has invalid DNS labels")
    return ascii_host


def normalize_allowed_domains(values: Iterable[str]) -> list[str]:
    """Validate, normalize and deduplicate an allowed-domain list."""
    normalized: list[str] = []
    for value in values:
        domain = normalize_domain(str(value))
        if domain not in normalized:
            normalized.append(domain)
    if not normalized:
        raise ValueError("at least one allowed domain is required")
    return normalized


def _strip_www(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def host_matches_domains(host: str | None, allowed_domains: Iterable[str]) -> bool:
    """True when ``host`` equals (or is a subdomain of) an allowed domain."""
    if not host:
        return False
    try:
        candidate = _strip_www(normalize_domain(host))
    except ValueError:
        return False
    for value in allowed_domains:
        try:
            domain = _strip_www(normalize_domain(value))
        except ValueError:
            continue
        if candidate == domain or candidate.endswith(f".{domain}"):
            return True
    return False


def domains_from_json(raw: object) -> list[str]:
    """Read list/dict JSON allowed_domains defensively into a normalized list."""
    values: list[str] = []
    if isinstance(raw, list):
        values = [str(item) for item in raw if isinstance(item, str)]
    elif isinstance(raw, dict):
        values = [str(key) for key in raw if isinstance(key, str)]
    normalized: list[str] = []
    for value in values:
        try:
            domain = normalize_domain(value)
        except ValueError:
            continue
        if domain not in normalized:
            normalized.append(domain)
    return normalized
