"""Extract remote <img src="http..."> references from sanitized email HTML.

These URLs are never fetched during ingestion/analysis; they are stored as
metadata for the image analyzer and fetched lazily through an SSRF-safe proxy
endpoint only when the reader explicitly renders an email that was not flagged
malicious.
"""

from __future__ import annotations

from dataclasses import dataclass
from email import message_from_bytes
from email import policy as email_policy
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.extraction.links import normalize_url
from app.parsing.parser import EmailParser, ParsedEmail

MAX_REMOTE_IMAGES = 30
MAX_ALT_CHARS = 200
_TRACKING_WORDS = ("pixel", "track", "open", "beacon", "analytics", "metrics")


@dataclass(frozen=True)
class RemoteImageRef:
    url: str
    domain: str
    alt: str | None = None
    width: int | None = None
    height: int | None = None
    is_tracking: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "domain": self.domain,
            "alt": self.alt,
            "width": self.width,
            "height": self.height,
            "is_tracking": self.is_tracking,
        }


def _dimension(value: str | None) -> int | None:
    if not value:
        return None
    cleaned = value.strip().lower().removesuffix("px")
    if cleaned.isdigit():
        number = int(cleaned)
        if 0 < number <= 100_000:
            return number
    return None


class _ImgCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "img":
            return
        data = {key.lower(): value for key, value in attrs}
        src = data.get("src")
        if not src:
            return
        alt = data.get("alt")
        self.items.append(
            {
                "src": src,
                "alt": alt[:MAX_ALT_CHARS] if alt else None,
                "width": data.get("width"),
                "height": data.get("height"),
            }
        )


def extract_remote_images(html: str | None) -> list[RemoteImageRef]:
    """Return normalized, deduplicated remote image references from HTML."""
    if not html:
        return []
    collector = _ImgCollector()
    try:
        collector.feed(html)
        collector.close()
    except Exception:
        return []
    seen: set[str] = set()
    refs: list[RemoteImageRef] = []
    for item in collector.items:
        src = item.get("src")
        if not isinstance(src, str):
            continue
        normalized = normalize_url(src)
        if normalized is None:
            continue
        url, domain = normalized
        if url in seen:
            continue
        seen.add(url)
        width = _dimension(item.get("width"))
        height = _dimension(item.get("height"))
        path_query = (urlsplit(url).path + "?" + urlsplit(url).query).lower()
        tracking = (width == 1 and height == 1) or any(
            word in path_query for word in _TRACKING_WORDS
        )
        refs.append(
            RemoteImageRef(
                url=url,
                domain=domain,
                alt=item.get("alt"),
                width=width,
                height=height,
                is_tracking=tracking,
            )
        )
        if len(refs) >= MAX_REMOTE_IMAGES:
            break
    return refs


def parse_remote_images_stored(raw: Any) -> list[RemoteImageRef]:
    if not isinstance(raw, list):
        return []
    refs: list[RemoteImageRef] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        url = entry.get("url")
        if not isinstance(url, str) or not url:
            continue
        refs.append(
            RemoteImageRef(
                url=url,
                domain=str(entry.get("domain") or ""),
                alt=str(entry.get("alt")) if entry.get("alt") else None,
                width=int(entry["width"]) if isinstance(entry.get("width"), int) else None,
                height=int(entry["height"]) if isinstance(entry.get("height"), int) else None,
                is_tracking=bool(entry.get("is_tracking")),
            )
        )
    return refs


def remote_images_from_raw(raw: bytes) -> list[RemoteImageRef]:
    try:
        parsed: ParsedEmail = EmailParser().parse(raw)
        return extract_remote_images(parsed.html_body)
    except Exception:
        try:
            message = message_from_bytes(raw, policy=email_policy.default)
            html = ""
            for part in message.walk():
                if part.get_content_type() == "text/html":
                    try:
                        html += str(part.get_content())
                    except Exception:
                        continue
            return extract_remote_images(html)
        except Exception:
            return []


def remote_images_for_email(email_row: Any) -> list[RemoteImageRef]:
    """Stored remote images, falling back to parsing raw MIME for older rows."""
    stored = getattr(email_row, "remote_images", None)
    if isinstance(stored, list):
        return parse_remote_images_stored(stored)
    raw_path = getattr(email_row, "raw_path", None)
    if not raw_path:
        return []
    try:
        path = Path(raw_path)
        if not path.is_file():
            return []
        return remote_images_from_raw(path.read_bytes())
    except OSError:
        return []
