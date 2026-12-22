"""Link extraction from HTML anchors and plain text.

Extracts ``href`` targets with their visible anchor text and bare URLs from the
plain-text/HTML body, normalises IDN hosts to punycode, flags anchor-text
domains that disagree with the real target domain and deduplicates by
canonical URL.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import ClassVar
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 8192
MAX_ANCHOR_CHARS = 2000
MAX_DOMAIN_LENGTH = 255

# http(s) URLs and www.-prefixed bare hosts in plain text.
_PLAIN_URL_RE = re.compile(r"(?i)(?<![\w@.-])(?:https?://|www\.)[^\s<>\"'`]+")
# Domain-like tokens inside anchor text, e.g. "paypal.com", "https://a.b.co/x".
_ANCHOR_DOMAIN_RE = re.compile(
    r"(?i)(?:https?://)?((?:[a-z0-9\u00a1-\uffff](?:[a-z0-9\u00a1-\uffff-]{0,61}"
    r"[a-z0-9\u00a1-\uffff])?\.)+(?=[a-z0-9\u00a1-\uffff-]*[a-z\u00a1-\uffff])"
    r"[a-z0-9\u00a1-\uffff-]{2,63})"
)
_TRAILING_PUNCTUATION = ".,;:!?\"'"
_BRACKETS = {")": "(", "]": "[", "}": "{"}
_ALLOWED_SCHEMES = {"http", "https"}


@dataclass(frozen=True)
class ExtractedLink:
    url: str
    domain: str
    anchor_text: str | None
    is_domain_mismatch: bool


@dataclass(frozen=True)
class LinkExtraction:
    links: list[ExtractedLink]
    total_found: int
    truncated: bool


def _idna_host(host: str) -> str | None:
    value = host.strip().rstrip(".").lower()
    if not value:
        return None
    if ":" in value:  # IPv6 literal
        return value[:MAX_DOMAIN_LENGTH]
    try:
        ascii_host = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    ascii_host = ascii_host.rstrip(".")
    if not ascii_host or len(ascii_host) > 253:
        return None
    return ascii_host


def _strip_trailing(url: str) -> str:
    while url:
        last = url[-1]
        if last in _TRAILING_PUNCTUATION:
            url = url[:-1]
            continue
        if last in _BRACKETS and url.count(_BRACKETS[last]) < url.count(last):
            url = url[:-1]
            continue
        break
    return url


def normalize_url(raw: str) -> tuple[str, str] | None:
    """Return ``(normalized_url, ascii_domain)`` or ``None`` if not an http(s) URL."""
    value = raw.strip()
    if not value:
        return None
    lower = value.lower()
    if lower.startswith("www."):
        value = "http://" + value
    elif "://" not in value:
        return None
    if len(value) > MAX_URL_LENGTH:
        return None
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if scheme not in _ALLOWED_SCHEMES or not host:
        return None
    ascii_host = _idna_host(host)
    if ascii_host is None:
        return None
    netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    if port is not None:
        if not 0 < port < 65536:
            return None
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    url = urlunsplit((scheme, netloc, path, parts.query, ""))
    if len(url) > MAX_URL_LENGTH:
        return None
    return url, ascii_host


def _clean_anchor(text: str) -> str | None:
    cleaned = " ".join(text.split())
    if not cleaned:
        return None
    return cleaned[:MAX_ANCHOR_CHARS]


def _anchor_domains(text: str) -> list[str]:
    domains: list[str] = []
    for match in _ANCHOR_DOMAIN_RE.finditer(text):
        host = _idna_host(match.group(1))
        if host is None:
            continue
        # Skip IPv4-looking or purely numeric tokens such as version numbers.
        labels = host.rsplit(".", 1)
        if len(labels) == 2 and labels[1].isdigit():
            continue
        domains.append(host.lstrip("."))
    return domains


def _strip_www(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _domains_compatible(anchor_domain: str, link_host: str) -> bool:
    anchor = _strip_www(anchor_domain)
    host = _strip_www(link_host)
    if anchor == host:
        return True
    return host.endswith("." + anchor) or anchor.endswith("." + host)


def has_domain_mismatch(anchor_text: str | None, link_host: str) -> bool:
    """True when the visible anchor mentions a domain that differs from the target."""
    if not anchor_text:
        return False
    for anchor_domain in _anchor_domains(anchor_text):
        if not _domains_compatible(anchor_domain, link_host):
            return True
    return False


class _AnchorHTMLParser(HTMLParser):
    _SKIP_TEXT_TAGS: ClassVar[frozenset[str]] = frozenset({"script", "style", "head"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self.text_chunks: list[str] = []
        self._stack: list[tuple[str, list[str]]] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = tag.lower()
        if name in self._SKIP_TEXT_TAGS:
            self._skip_depth += 1
            return
        if name in ("a", "area"):
            href = None
            for key, value in attrs:
                if key.lower() == "href" and value is not None:
                    href = value
                    break
            if href is not None:
                self._stack.append((href, []))

    def handle_endtag(self, tag: str) -> None:
        name = tag.lower()
        if name in self._SKIP_TEXT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if name in ("a", "area") and self._stack:
            href, chunks = self._stack.pop()
            self.anchors.append((href, " ".join(chunks)))

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if not self._stack:
            self.text_chunks.append(data)
        for _href, chunks in self._stack:
            chunks.append(data)

    def close(self) -> None:
        while self._stack:
            href, chunks = self._stack.pop()
            self.anchors.append((href, " ".join(chunks)))
        super().close()


def extract_links(
    html_body: str | None,
    text_body: str | None,
    *,
    max_links: int | None = None,
) -> LinkExtraction:
    """Extract, normalise, flag and deduplicate links from an email body."""
    parser = _AnchorHTMLParser()
    try:
        parser.feed(html_body or "")
        parser.close()
    except Exception:  # HTMLParser is tolerant, but never fail extraction on markup
        pass

    ordered: list[ExtractedLink] = []
    index_by_url: dict[str, int] = {}

    def add(raw_url: str, anchor_text: str | None) -> None:
        normalized = normalize_url(raw_url)
        if normalized is None:
            return
        url, domain = normalized
        anchor = _clean_anchor(anchor_text) if anchor_text else None
        existing_index = index_by_url.get(url)
        if existing_index is not None:
            existing = ordered[existing_index]
            if existing.anchor_text is None and anchor is not None:
                ordered[existing_index] = ExtractedLink(
                    url=existing.url,
                    domain=existing.domain,
                    anchor_text=anchor,
                    is_domain_mismatch=has_domain_mismatch(anchor, existing.domain),
                )
            return
        index_by_url[url] = len(ordered)
        ordered.append(
            ExtractedLink(
                url=url,
                domain=domain[:MAX_DOMAIN_LENGTH],
                anchor_text=anchor,
                is_domain_mismatch=has_domain_mismatch(anchor, domain),
            )
        )

    for href, anchor_text in parser.anchors:
        stripped = href.strip()
        if not stripped or stripped.startswith("#"):
            continue
        add(stripped, anchor_text)

    visible_text = "\n".join(parser.text_chunks)
    for chunk in (text_body or "", visible_text):
        for match in _PLAIN_URL_RE.finditer(chunk):
            add(_strip_trailing(match.group(0)), None)

    total_found = len(ordered)
    if max_links is not None and total_found > max_links:
        truncated = ordered[: max(0, max_links)]
        return LinkExtraction(links=truncated, total_found=total_found, truncated=True)
    return LinkExtraction(links=ordered, total_found=total_found, truncated=False)
