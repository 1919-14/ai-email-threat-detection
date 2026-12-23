"""Output sanitisation helpers for untrusted email content.

The dashboard never renders email HTML. When an email only had an HTML part the
parser stored that HTML as ``email.body``; the API converts it to plain text
before returning it so clients receive text only.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

MAX_BODY_CHARS = 200_000

_HTML_TAG_RE = re.compile(
    r"<\s*(?:!doctype|html|head|body|div|p|br|span|a|table|tr|td|ul|ol|li|"
    r"script|style|meta|link|img|h[1-6]|strong|em|b|i|pre|blockquote)\b",
    re.IGNORECASE,
)

_SKIP_TAGS = frozenset({"script", "style", "head", "noscript", "template"})
_BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "div",
        "footer",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "tr",
        "ul",
    }
)


def looks_like_html(value: str) -> bool:
    return bool(_HTML_TAG_RE.search(value))


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if lowered in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered in _SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if lowered in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self.parts.append(data)


def _normalise_lines(text: str) -> str:
    lines: list[str] = []
    blank = False
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = re.sub(r"[ \t\f\v\u00a0]+", " ", raw_line).strip()
        if not line:
            if lines and not blank:
                lines.append("")
            blank = True
            continue
        lines.append(line)
        blank = False
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines)


def html_to_plain_text(html: str) -> str:
    """Strip markup/scripts from an HTML document, keeping readable text."""
    parser = _TextExtractor()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # pragma: no cover - HTMLParser is very tolerant
        return _normalise_lines(re.sub(r"<[^>]*>", " ", html))
    return _normalise_lines("".join(parser.parts))


def plain_text_body(body: str | None) -> str | None:
    """Return a plain-text body safe for literal display (never HTML)."""
    if body is None:
        return None
    text = html_to_plain_text(body) if looks_like_html(body) else body
    if len(text) > MAX_BODY_CHARS:
        return text[:MAX_BODY_CHARS] + "\n[truncated]"
    return text
