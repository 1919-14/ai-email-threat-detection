"""Injectable fixture clients for the labelled link fast-check evaluation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.analyzers.link_checks import (
    DnsRecords,
    DomainInfo,
    LinkFastChecks,
    TlsInfo,
    registrable_domain,
)
from app.analyzers.ssrf import FetchResult

from ml.fixtures.links.server import FixtureServer

LABELS_PATH = Path(__file__).resolve().parent / "labels.jsonl"
REQUIRED_FIELDS = ("id", "url", "label", "page")


@dataclass(frozen=True)
class LinkFixture:
    id: str
    url: str
    label: int
    category: str
    page: str
    redirects: tuple[str, ...]
    raw: dict[str, Any]

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower().rstrip(".")


def load_link_fixtures(path: Path = LABELS_PATH) -> list[LinkFixture]:
    fixtures: list[LinkFixture] = []
    seen_ids: set[str] = set()
    seen_urls: set[str] = set()
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on line {line_number}") from exc
            if not isinstance(raw, dict):
                raise ValueError(f"line {line_number} is not a JSON object")
            missing = [field for field in REQUIRED_FIELDS if field not in raw]
            if missing:
                raise ValueError(f"line {line_number} missing fields: {missing}")
            fixture_id = str(raw["id"])
            url = str(raw["url"])
            label = int(raw["label"])
            if label not in (0, 1):
                raise ValueError(f"line {line_number}: label must be 0 or 1")
            if fixture_id in seen_ids:
                raise ValueError(f"duplicate fixture id: {fixture_id}")
            if url in seen_urls:
                raise ValueError(f"duplicate fixture url: {url}")
            seen_ids.add(fixture_id)
            seen_urls.add(url)
            redirects_raw = raw.get("redirects") or []
            if not isinstance(redirects_raw, list):
                raise ValueError(f"line {line_number}: redirects must be a list")
            fixtures.append(
                LinkFixture(
                    id=fixture_id,
                    url=url,
                    label=label,
                    category=str(raw.get("category") or "uncategorized"),
                    page=str(raw["page"]),
                    redirects=tuple(str(item) for item in redirects_raw),
                    raw=raw,
                )
            )
    return fixtures


def _now(value: datetime | None) -> datetime:
    moment = value or datetime.now(UTC)
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


class FixtureDnsClient:
    def __init__(self, fixtures: list[LinkFixture]) -> None:
        self._by_host: dict[str, dict[str, Any]] = {}
        for fixture in fixtures:
            self._by_host.setdefault(fixture.host, fixture.raw.get("dns") or {})
        self.calls: list[str] = []

    def lookup(self, host: str) -> DnsRecords:
        normalized = host.lower().rstrip(".")
        self.calls.append(normalized)
        data = self._by_host.get(normalized, {})
        if not isinstance(data, dict):
            return DnsRecords(error="nxdomain")
        return DnsRecords(
            a=tuple(str(item) for item in data.get("a") or []),
            mx=tuple(str(item) for item in data.get("mx") or []),
            ns=tuple(str(item) for item in data.get("ns") or []),
            txt=tuple(str(item) for item in data.get("txt") or []),
            error=data.get("error"),
        )


class FixtureRdapClient:
    def __init__(self, fixtures: list[LinkFixture], *, now: datetime | None = None) -> None:
        self._now = _now(now)
        self._by_domain: dict[str, dict[str, Any]] = {}
        for fixture in fixtures:
            domain = registrable_domain(fixture.host)
            if domain is not None:
                self._by_domain.setdefault(domain, fixture.raw.get("rdap") or {})
        self.calls: list[str] = []

    def lookup_domain(self, domain: str) -> DomainInfo:
        normalized = domain.lower().rstrip(".")
        self.calls.append(normalized)
        data = self._by_domain.get(normalized, {})
        if not isinstance(data, dict):
            return DomainInfo(domain=normalized, error="rdap_error")
        error = data.get("error")
        registered_at = None
        if data.get("registered_days_ago") is not None:
            registered_at = self._now - timedelta(days=int(data["registered_days_ago"]))
        expires_at = None
        if data.get("expires_days_ahead") is not None:
            expires_at = self._now + timedelta(days=int(data["expires_days_ahead"]))
        return DomainInfo(
            domain=normalized,
            registered_at=registered_at,
            expires_at=expires_at,
            registrar=data.get("registrar"),
            statuses=tuple(str(item) for item in data.get("statuses") or []),
            error=str(error) if error else None,
        )


class FixtureTlsInspector:
    def __init__(self, fixtures: list[LinkFixture], *, now: datetime | None = None) -> None:
        self._now = _now(now)
        self._by_host: dict[str, dict[str, Any]] = {}
        for fixture in fixtures:
            self._by_host.setdefault(fixture.host, fixture.raw.get("tls") or {})
        self.calls: list[str] = []

    def inspect(self, host: str, port: int = 443) -> TlsInfo:
        normalized = host.lower().rstrip(".")
        self.calls.append(normalized)
        data = self._by_host.get(normalized, {})
        if not isinstance(data, dict):
            return TlsInfo(host=normalized, valid=False, error="certificate_verification_failed")
        not_before = self._now - timedelta(days=int(data.get("days_old", 30)))
        not_after = self._now + timedelta(days=int(data.get("not_after_days_ahead", 300)))
        return TlsInfo(
            host=normalized,
            valid=bool(data.get("valid", True)),
            issuer=data.get("issuer"),
            subject=data.get("subject"),
            not_before=not_before,
            not_after=not_after,
            error=data.get("error"),
        )


class FixtureFetcher:
    """Serve the labelled fixture page from the local test-only HTTP server."""

    def __init__(self, server: FixtureServer, fixtures: list[LinkFixture]) -> None:
        self._server = server
        self._by_url = {fixture.url: fixture for fixture in fixtures}
        self.calls: list[str] = []

    def fetch(self, url: str) -> FetchResult:
        fixture = self._by_url.get(url)
        if fixture is None:
            raise ValueError(f"no fixture page for URL: {url}")
        self.calls.append(url)
        if fixture.redirects:
            final_url = fixture.redirects[-1]
            history = (url, *fixture.redirects[:-1])
        else:
            final_url = url
            history = ()
        final_host = (urlsplit(final_url).hostname or "fixture.local").lower().rstrip(".")
        try:
            host_header = final_host.encode("idna").decode("ascii")
        except UnicodeError:
            host_header = "fixture.local"
        status, body, headers = self._server.fetch_page(fixture.page, host=host_header)
        return FetchResult(
            url=final_url,
            status_code=status,
            headers=headers,
            body=body,
            history=history,
            truncated=False,
        )


def build_fixture_checks(
    server: FixtureServer,
    fixtures: list[LinkFixture],
    *,
    now: datetime | None = None,
) -> LinkFastChecks:
    return LinkFastChecks(
        dns=FixtureDnsClient(fixtures),
        rdap=FixtureRdapClient(fixtures, now=now),
        tls=FixtureTlsInspector(fixtures, now=now),
        fetcher=FixtureFetcher(server, fixtures),
    )


__all__ = [
    "LABELS_PATH",
    "FixtureDnsClient",
    "FixtureFetcher",
    "FixtureRdapClient",
    "FixtureTlsInspector",
    "LinkFixture",
    "build_fixture_checks",
    "load_link_fixtures",
]
