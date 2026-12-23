"""Public corpus loaders for the text classifier dataset.

Every loader is deliberately polite: archives are cached under ``ml/data/raw``
(gitignored), downloads are streamed to a temporary file, and the Enron mirror
is read as a stream that stops once enough ham rows are collected. Raw corpora
are never committed to the repository.
"""

from __future__ import annotations

import email
import hashlib
import json
import logging
import tarfile
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from email import policy
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

USER_AGENT = "AETD-dataset-builder/1.0 (academic project; contact: project maintainers)"

MAX_BODY_CHARS = 12_000
MAX_SUBJECT_CHARS = 500
MAX_ATTACHMENT_BYTES = 1_000_000

SPAMASSASSIN_BASE_URL = "https://spamassassin.apache.org/old/publiccorpus/"
SPAMASSASSIN_ARCHIVES: tuple[tuple[str, int, str], ...] = (
    ("20030228_easy_ham.tar.bz2", 0, "ham"),
    ("20030228_easy_ham_2.tar.bz2", 0, "ham"),
    ("20030228_hard_ham.tar.bz2", 0, "ham"),
    ("20030228_spam.tar.bz2", 1, "spam"),
    ("20030228_spam_2.tar.bz2", 1, "spam"),
    ("20050311_spam_2.tar.bz2", 1, "spam"),
)

NAZARIO_BASE_URL = "https://monkey.org/~jose/phishing/"
NAZARIO_MBOXES: tuple[str, ...] = (
    "phishing0.mbox",
    "phishing1.mbox",
    "phishing2.mbox",
)

ENRON_HF_URL = "https://huggingface.co/datasets/SetFit/enron_spam/resolve/main/train.jsonl"

SOURCE_LICENSES: tuple[dict[str, str], ...] = (
    {
        "source": "spamassassin",
        "name": "Apache SpamAssassin public mail corpus",
        "url": SPAMASSASSIN_BASE_URL,
        "license": "Apache License 2.0 (Apache Software Foundation); corpus described as available for public use",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "redistribution": "Raw emails are downloaded to a gitignored cache and not committed; attribution: Apache SpamAssassin public corpus.",
    },
    {
        "source": "enron",
        "name": "Enron Spam Dataset (Metsis, Androutsopoulos & Paliouras, 2006)",
        "url": "https://huggingface.co/datasets/SetFit/enron_spam",
        "license": "Public research corpus derived from the CMU Enron Email Dataset; no single OSI licence is declared upstream - treated as research use only",
        "license_url": "http://www2.aueb.gr/users/ion/data/enron-spam/readme.txt",
        "redistribution": "Only the processed mirror's ham rows are streamed into a gitignored cache; raw emails are not committed. Contains real (historical) employee email text; handled as sensitive research data.",
    },
    {
        "source": "nazario",
        "name": "Nazario phishing corpus (Jose Nazario)",
        "url": NAZARIO_BASE_URL,
        "license": "CC-BY-4.0 (Attribution 4.0 International) per LICENSE.txt/README.txt in the corpus",
        "license_url": "https://monkey.org/~jose/phishing/LICENSE.txt",
        "redistribution": "Raw mbox files are downloaded to a gitignored cache and not committed; attribution: Jose Nazario phishing corpus.",
    },
    {
        "source": "synthetic",
        "name": "AETD synthetic fallback samples",
        "url": "ml/data/synthetic/synthetic.jsonl",
        "license": "Original content generated for this project (same licence as the repository); reserved example domains only",
        "license_url": "",
        "redistribution": "Committed in-repo as the offline fallback dataset.",
    },
)


def _collapse(value: str) -> str:
    return " ".join(value.split())


class _HtmlTextExtractor(HTMLParser):
    _SKIP = frozenset({"script", "style", "head", "noscript", "template"})
    _BLOCK = frozenset({"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered in self._SKIP:
            self._skip += 1
        elif lowered in self._BLOCK and self._skip == 0:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered in self._SKIP:
            self._skip = max(0, self._skip - 1)
        elif lowered in self._BLOCK and self._skip == 0:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip == 0:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _HtmlTextExtractor()
    try:
        parser.feed(html)
        parser.close()
        text = "".join(parser.parts)
    except Exception:  # pragma: no cover - HTMLParser is tolerant
        text = html
    lines = [_collapse(line) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def _decode_part(part: email.message.Message, max_chars: int) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content[:max_chars]
        if isinstance(content, bytes):
            return content[:max_chars].decode("utf-8", errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload[:max_chars].decode("utf-8", errors="replace")
    return ""


def extract_email_text(raw: bytes) -> tuple[str, str]:
    """Return ``(subject, body)`` from a raw RFC 822 message, safely."""
    try:
        message = email.message_from_bytes(raw, policy=policy.default)
    except Exception:
        return "", ""
    subject = _collapse(str(message.get("Subject", "") or ""))[:MAX_SUBJECT_CHARS]
    plain_parts: list[str] = []
    html_parts: list[str] = []
    try:
        parts = list(message.walk())
    except Exception:
        parts = [message]
    for part in parts:
        if part.is_multipart():
            continue
        try:
            if part.get_content_disposition() == "attachment":
                continue
            content_type = part.get_content_type()
        except Exception:
            continue
        if content_type == "text/plain" and len("".join(plain_parts)) < MAX_BODY_CHARS:
            plain_parts.append(_decode_part(part, MAX_BODY_CHARS))
        elif content_type == "text/html" and len("".join(html_parts)) < MAX_BODY_CHARS:
            html_parts.append(_decode_part(part, MAX_BODY_CHARS))
    if plain_parts:
        body = "\n".join(plain_parts)
    elif html_parts:
        body = html_to_text("\n".join(html_parts))
    else:
        body = ""
    body = "\n".join(_collapse(line) for line in body.replace("\r\n", "\n").splitlines())
    return subject, body[:MAX_BODY_CHARS]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_file(url: str, dest: Path, *, timeout: int = 60) -> Path:
    """Download ``url`` to ``dest`` once, using a temporary file and rename."""
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response, tmp.open("wb") as handle:
        while True:
            chunk = response.read(64 * 1024)
            if not chunk:
                break
            handle.write(chunk)
    tmp.replace(dest)
    return dest


def _row(
    *,
    row_id: str,
    source: str,
    category: str,
    label: int,
    subject: str,
    body: str,
) -> dict[str, Any]:
    subject = _collapse(subject)[:MAX_SUBJECT_CHARS]
    body = body.strip()[:MAX_BODY_CHARS]
    text = f"{subject}\n\n{body}".strip() if subject else body
    return {
        "id": row_id,
        "source": source,
        "category": category,
        "label": label,
        "subject": subject,
        "text": text,
    }


def _iter_spamassassin_archive(path: Path, label: int, category: str) -> Iterator[dict[str, Any]]:
    try:
        archive = tarfile.open(path, "r:bz2")
    except Exception as exc:
        logger.warning("spamassassin_archive_failed path=%s error=%s", path.name, type(exc).__name__)
        return
    with archive:
        index = 0
        try:
            members = archive.getmembers()
        except Exception:
            return
        for member in members:
            if not member.isfile() or member.name.endswith("/cmds") or member.size > MAX_ATTACHMENT_BYTES:
                continue
            index += 1
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            raw = extracted.read()
            subject, body = extract_email_text(raw)
            if not body and not subject:
                continue
            stem = Path(member.name).name
            yield _row(
                row_id=f"sa-{path.stem}-{stem or index}",
                source="spamassassin",
                category=category,
                label=label,
                subject=subject,
                body=body,
            )


def load_spamassassin(raw_dir: Path) -> list[dict[str, Any]]:
    base = raw_dir / "spamassassin"
    rows: list[dict[str, Any]] = []
    for filename, label, category in SPAMASSASSIN_ARCHIVES:
        path = download_file(SPAMASSASSIN_BASE_URL + filename, base / filename)
        rows.extend(_iter_spamassassin_archive(path, label, category))
    return rows


def load_nazario(raw_dir: Path) -> list[dict[str, Any]]:
    import mailbox

    base = raw_dir / "nazario"
    rows: list[dict[str, Any]] = []
    for filename in NAZARIO_MBOXES:
        path = download_file(NAZARIO_BASE_URL + filename, base / filename)
        try:
            box = mailbox.mbox(str(path))
        except Exception as exc:
            logger.warning("nazario_mbox_failed path=%s error=%s", filename, type(exc).__name__)
            continue
        for index, message in enumerate(box):
            try:
                raw = message.as_bytes()
            except Exception:
                continue
            subject, body = extract_email_text(raw)
            if not body and not subject:
                continue
            rows.append(
                _row(
                    row_id=f"nazario-{filename}-{index}",
                    source="nazario",
                    category="phishing",
                    label=1,
                    subject=subject,
                    body=body,
                )
            )
    return rows


def load_enron(raw_dir: Path, *, limit: int = 3000, timeout: int = 90) -> list[dict[str, Any]]:
    """Stream Enron ham rows from the Hugging Face mirror, stopping at ``limit``."""
    cache = raw_dir / "enron" / "ham_stream.jsonl"
    if cache.is_file():
        cached = [
            json.loads(line)
            for line in cache.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if len(cached) >= limit:
            return cached[:limit]

    request = urllib.request.Request(ENRON_HF_URL, headers={"User-Agent": USER_AGENT})
    rows: list[dict[str, Any]] = []
    with urllib.request.urlopen(request, timeout=timeout) as response:
        for line in response:
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            try:
                label = int(item.get("label", -1))
            except (TypeError, ValueError):
                continue
            if label != 0:
                continue
            subject = str(item.get("subject") or "")[:MAX_SUBJECT_CHARS]
            body = str(item.get("message") or "")[:MAX_BODY_CHARS]
            if not body and not subject:
                continue
            message_id = str(item.get("message_id") or len(rows))
            rows.append(
                _row(
                    row_id=f"enron-{message_id}",
                    source="enron",
                    category="ham",
                    label=0,
                    subject=subject,
                    body=body,
                )
            )
            if len(rows) >= limit:
                break
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )
    return rows


def load_synthetic(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        rows.append(
            _row(
                row_id=str(item["id"]),
                source="synthetic",
                category=str(item.get("category", "synthetic")),
                label=int(item["label"]),
                subject=str(item.get("subject", "")),
                body=str(item.get("text", "")),
            )
        )
    return rows


__all__ = [
    "ENRON_HF_URL",
    "NAZARIO_MBOXES",
    "SOURCE_LICENSES",
    "SPAMASSASSIN_ARCHIVES",
    "download_file",
    "extract_email_text",
    "html_to_text",
    "load_enron",
    "load_nazario",
    "load_spamassassin",
    "load_synthetic",
    "sha256_file",
]
