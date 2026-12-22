"""Rule-based v0 link analyzer: offline lexical signals only.

No network requests are made here. Live DNS/RDAP/TLS, rendering, visual brand
matching and the Groq agent arrive in later phases behind this same Analyzer
interface; the ``rules-v0`` baseline covers the signals docs/04 lists as fast
local checks that need no I/O.
"""

from __future__ import annotations

import ipaddress
from typing import ClassVar
from urllib.parse import urlsplit

from app.analyzers.base import Analyzer, FindingAccumulator, make_verdict
from app.analyzers.context import EmailContext, EmailLink
from app.analyzers.registry import register_analyzer
from app.schemas.verdict import ModuleName, Verdict

MODEL_VERSION = "rules-v0"

# Known registrable domains for major brands targeted by phishing. A host that
# is the domain (or a subdomain of it) is legitimate; brand tokens appearing in
# any other registrable domain are look-alikes.
BRAND_DOMAINS: tuple[tuple[str, str], ...] = (
    ("paypal", "paypal.com"),
    ("microsoft", "microsoft.com"),
    ("apple", "apple.com"),
    ("icloud", "icloud.com"),
    ("google", "google.com"),
    ("gmail", "gmail.com"),
    ("amazon", "amazon.com"),
    ("netflix", "netflix.com"),
    ("facebook", "facebook.com"),
    ("instagram", "instagram.com"),
    ("whatsapp", "whatsapp.com"),
    ("linkedin", "linkedin.com"),
    ("dropbox", "dropbox.com"),
    ("adobe", "adobe.com"),
    ("chase", "chase.com"),
    ("bankofamerica", "bankofamerica.com"),
    ("wellsfargo", "wellsfargo.com"),
    ("citibank", "citibank.com"),
    ("hsbc", "hsbc.com"),
    ("dhl", "dhl.com"),
    ("fedex", "fedex.com"),
    ("usps", "usps.com"),
    ("steamcommunity", "steamcommunity.com"),
    ("binance", "binance.com"),
    ("coinbase", "coinbase.com"),
    ("outlook", "outlook.com"),
    ("office365", "office365.com"),
)
_BRAND_AFFIXES = frozenset(
    {
        "secure",
        "security",
        "login",
        "signin",
        "verify",
        "verification",
        "support",
        "service",
        "account",
        "accounts",
        "online",
        "billing",
        "update",
        "wallet",
        "help",
        "team",
        "mail",
    }
)

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "t.ly",
        "bit.do",
        "adf.ly",
        "bl.ink",
        "rebrand.ly",
        "tiny.cc",
        "v.gd",
        "clck.ru",
        "s.id",
        "lnkd.in",
        "soo.gd",
        "shorte.st",
        "x.co",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "zip",
        "mov",
        "top",
        "xyz",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "work",
        "click",
        "buzz",
        "monster",
        "quest",
        "rest",
        "cam",
        "sbs",
        "cfd",
        "icu",
        "lol",
        "autos",
        "boats",
        "cyou",
        "bond",
        "hair",
        "skin",
    }
)
_STANDARD_PORTS = frozenset({80, 443})
_MAX_DETAIL_URL = 200


def _bounded_levenshtein(left: str, right: str, max_distance: int) -> int:
    """Levenshtein distance, early-exiting once it must exceed ``max_distance``."""
    if abs(len(left) - len(right)) > max_distance:
        return max_distance + 1
    if left == right:
        return 0
    previous = list(range(len(right) + 1))
    for i, lch in enumerate(left, start=1):
        current = [i]
        row_min = i
        for j, rch in enumerate(right, start=1):
            cost = 0 if lch == rch else 1
            value = min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + cost,
            )
            current.append(value)
            if value < row_min:
                row_min = value
        if row_min > max_distance:
            return max_distance + 1
        previous = current
    return previous[-1]


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _is_shortener(host: str) -> bool:
    normalized = host.lower().rstrip(".")
    return any(
        normalized == shortener or normalized.endswith(f".{shortener}")
        for shortener in SHORTENER_DOMAINS
    )


# Legitimate brand-owned domains whose hostname happens to contain a brand
# token plus an affix (so the affix rule below would otherwise flag them).
_TRUSTED_BRAND_DOMAINS = frozenset(
    {
        "microsoftonline.com",
        "googleusercontent.com",
        "sharepoint.com",
        "live.com",
        "office.com",
    }
)

_DIGIT_LOOKALIKES = str.maketrans("01345789", "oleastbg")


def _normalize_digits(token: str) -> str:
    return token.translate(_DIGIT_LOOKALIKES)


def _looks_like_brand_typo(token: str, brand: str) -> bool:
    """Conservatively match digit swaps (paypa1) and one-edit long-brand typos.

    Short brands (<= 5 chars) only match exact tokens or digit swaps so common
    words such as "mail" or "phase" are not mistaken for "gmail" or "chase".
    """
    if token == brand:
        return True
    if any(ch.isdigit() for ch in token) and _normalize_digits(token) == brand:
        return True
    return bool(
        len(brand) >= 6
        and len(token) >= 4
        and token[0] == brand[0]
        and abs(len(token) - len(brand)) <= 1
        and _bounded_levenshtein(token, brand, 1) <= 1
    )


def _brand_lookalike(host: str) -> str | None:
    """Return the impersonated brand domain if ``host`` looks like a clone."""
    normalized = host.lower().rstrip(".")
    if not normalized or _is_ip_host(normalized):
        return None
    for trusted in _TRUSTED_BRAND_DOMAINS:
        if normalized == trusted or normalized.endswith(f".{trusted}"):
            return None
    labels = normalized.split(".")
    if len(labels) < 2:
        return None
    tokens: list[str] = []
    for label in labels[:-1]:
        for token in label.replace("_", "-").split("-"):
            if token and token != "www":
                tokens.append(token)
    if not tokens:
        return None
    for brand, brand_domain in BRAND_DOMAINS:
        if normalized == brand_domain or normalized.endswith(f".{brand_domain}"):
            continue
        for token in tokens:
            if _looks_like_brand_typo(token, brand):
                return brand_domain
            if len(token) >= len(brand) + 2:
                if token.startswith(brand) and token[len(brand) :] in _BRAND_AFFIXES:
                    return brand_domain
                if token.endswith(brand) and token[: -len(brand)] in _BRAND_AFFIXES:
                    return brand_domain
    return None


def _short_url(url: str) -> str:
    return url if len(url) <= _MAX_DETAIL_URL else url[: _MAX_DETAIL_URL - 3] + "..."


def _analyze_link(link: EmailLink, findings: FindingAccumulator) -> None:
    url = link.url
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        findings.add("link_malformed_url", "medium", 0.4, _short_url(url))
        return
    host = (parsed.hostname or "").lower().rstrip(".")
    display = _short_url(url)

    if parsed.scheme.lower() == "http":
        findings.add("link_insecure_http", "low", 0.15, display)
    if parsed.username is not None or parsed.password is not None:
        findings.add(
            "link_userinfo_obfuscation",
            "high",
            0.5,
            f"{display} (host shown to user may differ from {host or 'target'})",
        )
    if port is not None and port not in _STANDARD_PORTS:
        findings.add("link_nonstandard_port", "low", 0.15, f"{display} (port {port})")
    if not host:
        return
    if _is_ip_host(host):
        findings.add("link_ip_host", "high", 0.5, display)
        return
    if any(label.startswith("xn--") for label in host.split(".")):
        findings.add("link_punycode_host", "high", 0.45, display)
    if _is_shortener(host):
        findings.add("link_shortener", "medium", 0.35, display)
    brand = _brand_lookalike(host)
    if brand is not None:
        findings.add(
            "link_brand_lookalike",
            "high",
            0.6,
            f"{display} (resembles {brand})",
        )
    if link.is_domain_mismatch:
        anchor = (link.anchor_text or "").strip()
        findings.add(
            "link_domain_mismatch",
            "high",
            0.55,
            f"{display} (anchor text: {anchor[:120]})" if anchor else display,
        )
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        findings.add("link_suspicious_tld", "medium", 0.25, f"{display} (.{tld})")


@register_analyzer
class LinkAnalyzer(Analyzer):
    """v0 lexical link checks: IP hosts, shorteners, punycode, look-alikes, mismatches."""

    module: ClassVar[ModuleName] = "link"
    model_version: ClassVar[str] = MODEL_VERSION

    def analyze(self, email: EmailContext) -> Verdict:
        if not email.links:
            return make_verdict(self.module, [], model_version=MODEL_VERSION, skipped=True)
        findings = FindingAccumulator()
        for link in email.links:
            _analyze_link(link, findings)
        return make_verdict(self.module, findings.findings(), model_version=MODEL_VERSION)
