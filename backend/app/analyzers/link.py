"""Link analyzer: lexical checks, optional fast checks, source analysis and bounded agent.

The deterministic lexical rules always run offline. Optional DNS/RDAP/TLS/
redirect fast checks are injected or enabled with ``LINK_FAST_CHECKS_LIVE``;
page-source analysis, visual matching and the bounded Groq tool-calling agent
run behind the same Analyzer interface, with a deterministic fixed tool
sequence whenever Groq is absent, fails or hits limits.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import urlsplit

from app.analyzers.base import Analyzer, FindingAccumulator, make_verdict
from app.analyzers.browser_client import LinkRenderService
from app.analyzers.context import EmailContext, EmailLink
from app.analyzers.link_agent import GroqLinkAgent, LinkToolBox
from app.analyzers.link_checks import LinkCheckReport, LinkFastChecks, registrable_domain
from app.analyzers.registry import register_analyzer
from app.analyzers.source import CodeClassifier, LayaCodeClassifier
from app.analyzers.visual import VisualMatcher, load_default_embedding_provider
from app.core.config import get_settings
from app.schemas.verdict import ModuleName, Verdict

MODEL_VERSION = "rules-v0"
FAST_MODEL_VERSION = "link-fast-v1"
AGENT_MODEL_VERSION = "link-agent-v1"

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
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        ascii_host = host
    if ascii_host != host:
        findings.add("link_punycode_host", "high", 0.45, display)
    host = ascii_host
    labels = [label for label in host.split(".") if label]
    if len(labels) >= 5:
        findings.add(
            "link_excessive_subdomains",
            "medium",
            0.3,
            f"{display} ({len(labels)} labels)",
        )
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


def _analyze_fast_checks(
    report: LinkCheckReport, findings: FindingAccumulator, *, now: datetime
) -> None:
    host = report.host or "unknown-host"
    display = _short_url(report.url)

    dns = report.dns
    if dns is not None:
        if dns.error == "nxdomain":
            findings.add("link_dns_nxdomain", "high", 0.65, f"{host} ({display})")
        elif dns.error in {"timeout", "no_nameservers", "dns_error", "dnspython_unavailable"}:
            findings.add("link_dns_unavailable", "low", 0.05, f"{host} ({dns.error})")
        else:
            if not dns.a:
                findings.add("link_dns_no_a", "medium", 0.35, f"{host} has no A record")
            if not dns.mx:
                findings.add("link_dns_no_mx", "low", 0.1, f"{host} has no MX record")

    domain = report.domain
    if domain is not None:
        if domain.error:
            findings.add("link_rdap_unavailable", "info", 0.0, f"{host} ({domain.error})")
        else:
            age = domain.age_days(now)
            if age is not None and age < 30:
                findings.add(
                    "link_domain_new",
                    "high",
                    0.65,
                    f"{host} registered {max(age, 0)} day(s) ago",
                )
            elif age is not None and age < 180:
                findings.add(
                    "link_domain_young",
                    "medium",
                    0.35,
                    f"{host} registered {age} day(s) ago",
                )
            expires_in = domain.expires_in_days(now)
            if expires_in is not None and expires_in < 0:
                findings.add(
                    "link_domain_expired",
                    "high",
                    0.5,
                    f"{host} registration expired {abs(expires_in)} day(s) ago",
                )

    tls = report.tls
    if tls is not None:
        if tls.error and tls.error.startswith("blocked_target"):
            findings.add("link_blocked_target", "high", 0.5, f"{host} ({tls.error})")
        elif tls.not_after is not None and now > tls.not_after:
            findings.add(
                "link_tls_expired",
                "high",
                0.5,
                f"{host} certificate expired {tls.not_after.date().isoformat()}",
            )
        elif not tls.valid:
            if tls.error in {"timeout", "connect_failed", "tls_error", "no_certificate"}:
                findings.add("link_tls_unavailable", "low", 0.05, f"{host} ({tls.error})")
            else:
                findings.add(
                    "link_tls_invalid",
                    "high",
                    0.45,
                    f"{host} ({tls.error or 'invalid certificate'})",
                )
        else:
            days_old = tls.days_old(now)
            if days_old is not None and 0 <= days_old < 7:
                findings.add(
                    "link_tls_new_certificate",
                    "medium",
                    0.2,
                    f"{host} certificate issued {days_old} day(s) ago",
                )

    fetch = report.fetch
    if fetch is not None:
        final_host = ""
        try:
            final_host = (urlsplit(fetch.url).hostname or "").lower().rstrip(".")
        except ValueError:
            final_host = ""
        if len(fetch.history) >= 3:
            findings.add(
                "link_redirect_chain",
                "medium",
                0.25,
                f"{display} ({len(fetch.history)} redirects)",
            )
        if final_host and final_host != report.host:
            if _is_ip_host(final_host):
                findings.add("link_redirect_to_ip", "high", 0.5, f"{host} -> {final_host}")
            else:
                initial_domain = report.registrable_domain
                final_domain = registrable_domain(final_host)
                if initial_domain and final_domain and initial_domain != final_domain:
                    findings.add(
                        "link_redirect_cross_domain",
                        "medium",
                        0.35,
                        f"{host} -> {final_host}",
                    )
        if fetch.status_code >= 400:
            findings.add("link_http_error", "low", 0.1, f"{display} (HTTP {fetch.status_code})")
    else:
        fetch_errors = [entry for entry in report.errors if entry.startswith("fetch:")]
        if fetch_errors:
            reason = fetch_errors[0].split(":", 1)[1]
            if reason in {"blocked_ip", "unsupported_scheme"}:
                findings.add("link_fetch_blocked", "high", 0.6, f"{display} ({reason})")
            elif reason in {"dns_failed", "too_many_redirects"}:
                findings.add("link_fetch_failed", "medium", 0.3, f"{display} ({reason})")
            else:
                findings.add("link_fetch_unavailable", "low", 0.05, f"{display} ({reason})")


@register_analyzer
class LinkAnalyzer(Analyzer):
    """Lexical link checks plus optional DNS/RDAP/TLS/redirect fast checks."""

    module: ClassVar[ModuleName] = "link"
    model_version: ClassVar[str] = MODEL_VERSION

    def __init__(
        self,
        fast_checks: LinkFastChecks | None = None,
        *,
        use_live: bool | None = None,
        now: datetime | None = None,
        renderer: Any | None = None,
        visual_matcher: VisualMatcher | None = None,
        agent: Any | None = None,
        use_agent: bool | None = None,
        code_classifier: CodeClassifier | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self._fast_checks = fast_checks
        self._use_live = use_live
        self._now = now
        self._renderer = renderer
        self._visual_matcher = visual_matcher
        self._agent = agent
        self._use_agent = use_agent
        self._code_classifier = code_classifier
        self._timeout_seconds = timeout_seconds
        self._cache: dict[str, LinkCheckReport] = {}
        self._agent_cache: dict[str, Any] = {}

    def _resolve_fast_checks(self) -> LinkFastChecks | None:
        if self._fast_checks is not None:
            return self._fast_checks
        if self._use_live is False:
            return None
        try:
            live = self._use_live or get_settings().link_fast_checks_live
        except Exception:
            live = bool(self._use_live)
        if live:
            self._fast_checks = LinkFastChecks()
            return self._fast_checks
        return None

    def _resolve_agent(self) -> Any | None:
        if self._agent is not None:
            return self._agent
        if self._use_agent is False:
            return None
        try:
            enabled = bool(get_settings().link_agent_enabled)
        except Exception:
            enabled = False
        if self._use_agent is not True and not enabled:
            return None
        self._agent = GroqLinkAgent(timeout_seconds=self._timeout_seconds)
        return self._agent

    def _resolve_renderer(self) -> Any | None:
        if self._renderer is not None:
            return self._renderer
        try:
            return LinkRenderService()
        except Exception:
            return None

    def _resolve_visual_matcher(self) -> VisualMatcher:
        if self._visual_matcher is not None:
            return self._visual_matcher
        try:
            settings = get_settings()
            max_distance = settings.visual_phash_max_distance
            provider = load_default_embedding_provider(enabled=settings.visual_embeddings_enabled)
        except Exception:
            max_distance = 10
            provider = None
        self._visual_matcher = VisualMatcher(
            phash_max_distance=max_distance, embedding_provider=provider
        )
        return self._visual_matcher

    def _resolve_code_classifier(self) -> CodeClassifier | None:
        if self._code_classifier is not None:
            return self._code_classifier
        try:
            enabled = bool(get_settings().link_code_classifier_enabled)
        except Exception:
            enabled = False
        if enabled:
            self._code_classifier = LayaCodeClassifier()
        return self._code_classifier

    def analyze(self, email: EmailContext) -> Verdict:
        if not email.links:
            return make_verdict(self.module, [], model_version=AGENT_MODEL_VERSION, skipped=True)
        findings = FindingAccumulator()
        fast_checks = self._resolve_fast_checks()
        agent = self._resolve_agent()
        renderer = self._resolve_renderer() if agent is not None else None
        visual_matcher = self._resolve_visual_matcher() if agent is not None else None
        code_classifier = self._resolve_code_classifier() if agent is not None else None
        now = self._now or datetime.now(UTC)
        for link in email.links:
            _analyze_link(link, findings)
            report: LinkCheckReport | None = None
            if fast_checks is not None:
                report = self._cache.get(link.url)
                if report is None:
                    report = fast_checks.inspect(link.url)
                    self._cache[link.url] = report
                _analyze_fast_checks(report, findings, now=now)
            if agent is not None:
                result = self._agent_cache.get(link.url)
                if result is None:
                    toolbox = LinkToolBox(
                        link.url,
                        fast_checks=fast_checks,
                        initial_report=report,
                        renderer=renderer,
                        visual_matcher=visual_matcher,
                        references=getattr(email, "reference_images", ()),
                        code_classifier=code_classifier,
                    )
                    result = agent.run(link.url, toolbox)
                    self._agent_cache[link.url] = result
                for item in result.findings:
                    findings.add(item.code, item.severity, item.weight, item.detail)
                if result.used_fallback and result.fallback_reason:
                    findings.add(
                        "link_agent_fallback",
                        "low",
                        0.0,
                        f"Groq agent fallback: {result.fallback_reason}",
                    )
        if agent is not None:
            version = AGENT_MODEL_VERSION
        elif fast_checks is not None:
            version = FAST_MODEL_VERSION
        else:
            version = MODEL_VERSION
        return make_verdict(self.module, findings.findings(), model_version=version)
