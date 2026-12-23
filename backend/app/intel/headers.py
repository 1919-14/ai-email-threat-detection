"""Sender IP trace from ``Received`` headers and SPF/DKIM/DMARC results.

Hostile mail can contain arbitrary headers. We walk ``Received`` headers from
the trusted top end (the receiving MTA's header) towards the sender, skip
private/loopback/link-local addresses, and skip provider-owned hops (Gmail,
Outlook, Yahoo, ESP relays, ...). The first public IP outside those hops is
reported as the *sending server* address. When a provider hides the origin IP
(or there are no public hops) the analysis is honestly ``unavailable``.

Header forgery notes (suspicious chain, ``from unknown``) are reported as
anomalies; they never crash parsing and the IP itself is still flagged as
untrusted evidence in the UI.
"""

from __future__ import annotations

import ipaddress
import itertools
import re
from dataclasses import dataclass

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
_BRACKET_RE = re.compile(r"\[([^\[\]]{2,100})\]")
_FROM_RE = re.compile(r"(?:^|\s)from\s+([^\s;]+)", re.IGNORECASE)
_BY_RE = re.compile(r"(?:^|\s)by\s+([^\s;]+)", re.IGNORECASE)
_HELO_RE = re.compile(r"\bhelo[=\s]+([^\s;)]+)", re.IGNORECASE)
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)

# Non-public ranges. RFC 5737/3849 documentation ranges are deliberately not
# blocked so local fixtures can use them as synthetic public addresses.
_NON_PUBLIC_V4 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_NON_PUBLIC_V6 = tuple(
    ipaddress.ip_network(net) for net in ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
)

# Mailbox providers and bulk-send relays whose own hops are not the sender.
PROVIDER_DOMAINS: tuple[str, ...] = (
    "google.com",
    "googlemail.com",
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "microsoft.com",
    "office365.com",
    "outbound.protection.outlook.com",
    "yahoo.com",
    "ymail.com",
    "icloud.com",
    "me.com",
    "protonmail.com",
    "proton.me",
    "zoho.com",
    "sendgrid.net",
    "mailgun.org",
    "mailgun.net",
    "amazonses.com",
    "amazonaws.com",
    "qq.com",
    "163.com",
    "mail.ru",
    "yandex.ru",
)


@dataclass(frozen=True)
class AuthResults:
    """SPF/DKIM/DMARC results parsed from ``Authentication-Results`` headers."""

    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None

    @property
    def present(self) -> bool:
        return any(value is not None for value in (self.spf, self.dkim, self.dmarc))


@dataclass(frozen=True)
class HeaderAnomaly:
    code: str
    detail: str


@dataclass(frozen=True)
class ReceivedHop:
    index: int
    raw: str
    from_host: str | None
    by_host: str | None
    helo: str | None
    ips: tuple[str, ...]
    is_provider: bool


@dataclass(frozen=True)
class HeaderAnalysis:
    sender_ip: str | None
    status: str
    reason: str | None
    hops: tuple[ReceivedHop, ...]
    auth: AuthResults
    anomalies: tuple[HeaderAnomaly, ...] = ()

    @property
    def available(self) -> bool:
        return self.sender_ip is not None


def extract_header_values(raw_headers: str, name: str) -> list[str]:
    """Return unfolded values for header ``name`` in order of appearance."""
    target = name.strip().lower()
    values: list[str] = []
    current_match = False
    current_parts: list[str] = []

    def flush() -> None:
        if current_match and current_parts:
            value = " ".join(" ".join(current_parts).split())
            if value:
                values.append(value)

    for line in (raw_headers or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith((" ", "\t")) and (current_match or current_parts):
            if current_match:
                current_parts.append(line.strip())
            continue
        flush()
        current_parts = []
        current_match = False
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        if key.strip().lower() == target:
            current_match = True
            current_parts = [value.strip()]
    flush()
    return values


def is_public_ip(value: str) -> bool:
    """True for routable-looking addresses, excluding private/local/CGNAT ranges."""
    try:
        address = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return not any(address in network for network in _NON_PUBLIC_V4)
    return not any(address in network for network in _NON_PUBLIC_V6)


def _canonical_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return None


def _extract_ips(text: str) -> tuple[str, ...]:
    found: list[tuple[int, str]] = []
    bracket_spans: list[tuple[int, int]] = []
    for match in _BRACKET_RE.finditer(text):
        bracket_spans.append(match.span())
        content = match.group(1).strip()
        if content.lower().startswith("ipv6:"):
            content = content[5:]
        canonical = _canonical_ip(content)
        if canonical is not None:
            found.append((match.start(), canonical))
    for regex in (_IPV4_RE, _IPV6_RE):
        for match in regex.finditer(text):
            if any(start <= match.start() < end for start, end in bracket_spans):
                continue
            canonical = _canonical_ip(match.group(0))
            if canonical is not None:
                found.append((match.start(), canonical))
    ordered: list[str] = []
    for _, ip in sorted(found, key=lambda item: item[0]):
        if ip not in ordered:
            ordered.append(ip)
    return tuple(ordered)


def _clean_host(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip().strip("<>[]();,").rstrip(".,;:")
    return cleaned or None


def _normalise_host(value: str | None) -> str | None:
    cleaned = _clean_host(value)
    if cleaned is None:
        return None
    lowered = cleaned.lower().rstrip(".")
    if lowered.startswith("ipv6:"):
        lowered = lowered[5:]
    return lowered or None


def _is_provider_host(host: str | None) -> bool:
    normalised = _normalise_host(host)
    if normalised is None:
        return False
    return any(
        normalised == domain or normalised.endswith(f".{domain}") for domain in PROVIDER_DOMAINS
    )


def _parse_hop(raw: str, index: int) -> ReceivedHop:
    from_match = _FROM_RE.search(raw)
    by_match = _BY_RE.search(raw)
    helo_match = _HELO_RE.search(raw)
    from_host = _clean_host(from_match.group(1)) if from_match else None
    by_host = _clean_host(by_match.group(1)) if by_match else None
    helo = _clean_host(helo_match.group(1)) if helo_match else None
    is_provider = _is_provider_host(from_host) or _is_provider_host(helo)
    return ReceivedHop(
        index=index,
        raw=raw,
        from_host=from_host,
        by_host=by_host,
        helo=helo,
        ips=_extract_ips(raw),
        is_provider=is_provider,
    )


def parse_auth_results(raw_headers: str) -> AuthResults:
    """Parse the first SPF/DKIM/DMARC result from ``Authentication-Results``."""
    parsed: dict[str, str] = {}
    for header in extract_header_values(raw_headers, "authentication-results"):
        for mechanism, result in _AUTH_RE.findall(header):
            key = mechanism.lower()
            if key not in parsed:
                parsed[key] = result.lower()
    return AuthResults(
        spf=parsed.get("spf"),
        dkim=parsed.get("dkim"),
        dmarc=parsed.get("dmarc"),
    )


def _chain_anomalies(hops: tuple[ReceivedHop, ...]) -> list[HeaderAnomaly]:
    anomalies: list[HeaderAnomaly] = []
    for hop in hops:
        if (hop.from_host or "").lower() == "unknown":
            anomalies.append(
                HeaderAnomaly(
                    code="header_from_unknown",
                    detail=f"Received hop {hop.index + 1} uses 'from unknown'",
                )
            )
    for upper, lower in itertools.pairwise(hops):
        upper_from = _normalise_host(upper.from_host)
        lower_by = _normalise_host(lower.by_host)
        if upper_from is None or lower_by is None:
            continue
        if upper_from != lower_by:
            anomalies.append(
                HeaderAnomaly(
                    code="header_chain_mismatch",
                    detail=(
                        f"Received hop {upper.index + 1} from '{upper.from_host}' does not "
                        f"match hop {lower.index + 1} by '{lower.by_host}'"
                    ),
                )
            )
    return anomalies


def analyze_headers(raw_headers: str) -> HeaderAnalysis:
    """Trace the sending server IP and parse authentication results from headers."""
    received = extract_header_values(raw_headers, "received")
    hops = tuple(_parse_hop(value, index) for index, value in enumerate(received))
    auth = parse_auth_results(raw_headers)
    anomalies = tuple(_chain_anomalies(hops))

    sender_ip: str | None = None
    provider_public_skipped = False
    for hop in hops:
        if hop.is_provider:
            if any(is_public_ip(ip) for ip in hop.ips):
                provider_public_skipped = True
            continue
        for ip in hop.ips:
            if is_public_ip(ip):
                sender_ip = ip
                break
        if sender_ip is not None:
            break

    if sender_ip is not None:
        return HeaderAnalysis(
            sender_ip=sender_ip,
            status="ok",
            reason=None,
            hops=hops,
            auth=auth,
            anomalies=anomalies,
        )
    if not hops:
        reason = "no_received_headers"
    elif provider_public_skipped:
        reason = "provider_hidden"
    else:
        reason = "no_public_ip"
    return HeaderAnalysis(
        sender_ip=None,
        status="unavailable",
        reason=reason,
        hops=hops,
        auth=auth,
        anomalies=anomalies,
    )
