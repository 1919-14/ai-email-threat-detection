"""Rule-based v0 image analyzer: signature/extension checks and payloads.

Static inspection only: magic bytes vs declared type/extension, data appended
after the end-of-image marker, embedded archive/executable signatures and
excessive pixel dimensions (decompression-bomb guard). Perceptual hashing and
brand-reference comparison arrive with the browser/visual phases.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import ClassVar

from app.analyzers.base import (
    Analyzer,
    FindingAccumulator,
    make_verdict,
)
from app.analyzers.context import EmailAttachment, EmailContext
from app.analyzers.registry import register_analyzer
from app.extraction.filetype import detect_file_type
from app.schemas.verdict import ModuleName, Verdict

MODEL_VERSION = "rules-v0"
MAX_PIXELS = 25_000_000
MAX_DIMENSION = 12_000
MAX_TRAILING_SCAN = 1_000_000

_IMAGE_EXTENSIONS: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
    ".webp": "image/webp",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".ico": "image/x-icon",
    ".svg": "image/svg+xml",
}

_EMBEDDED_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip archive"),
    (b"\x7fELF", "ELF executable"),
    (b"MZ\x90\x00", "Windows executable"),
    (b"MZ\x00\x00", "Windows executable"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf'\x1c", "7z archive"),
    (b"\x1f\x8b\x08", "gzip stream"),
)

_SVG_ACTIVE_RE = re.compile(
    rb"<\s*script\b|\bon[a-z]+\s*=|javascript:|<foreignObject\b",
    re.IGNORECASE,
)


def _is_image_attachment(attachment: EmailAttachment) -> bool:
    file_type = (attachment.file_type or "").lower()
    suffix = PurePosixPath(attachment.file_name or "").suffix.lower()
    return (
        file_type.startswith("image/") or suffix in _IMAGE_EXTENSIONS or attachment.is_inline_image
    )


def _trailing_payload(data: bytes, mime: str) -> bytes | None:
    """Return bytes after the image end marker, or None if nothing is appended."""
    trailing: bytes | None = None
    if mime == "image/png":
        marker = data.rfind(b"IEND")
        if marker != -1:
            end = marker + 8  # "IEND" + 4-byte CRC
            if end < len(data):
                trailing = data[end:]
    elif mime == "image/jpeg":
        marker = data.rfind(b"\xff\xd9")
        if marker != -1 and marker + 2 < len(data):
            trailing = data[marker + 2 :]
    elif mime == "image/gif":
        marker = data.rfind(b";")
        if marker != -1 and marker + 1 < len(data):
            trailing = data[marker + 1 :]
    elif mime == "image/bmp" and len(data) >= 6:
        declared_size = int.from_bytes(data[2:6], "little")
        if declared_size > 0 and len(data) > declared_size:
            trailing = data[declared_size:]
    if trailing is None:
        return None
    if not trailing.strip(b"\x00\t\r\n "):
        return None
    return trailing[:MAX_TRAILING_SCAN]


def _dimensions(data: bytes, mime: str) -> tuple[int, int] | None:
    if mime == "image/png" and len(data) >= 24:
        return (
            int.from_bytes(data[16:20], "big"),
            int.from_bytes(data[20:24], "big"),
        )
    if mime == "image/gif" and len(data) >= 10:
        return (
            int.from_bytes(data[6:8], "little"),
            int.from_bytes(data[8:10], "little"),
        )
    return None


def _embedded_payload_in(trailing: bytes) -> str | None:
    for signature, description in _EMBEDDED_SIGNATURES:
        if signature in trailing:
            return description
    return None


def _scan_embedded_payloads(data: bytes, start: int) -> str | None:
    """Look for archive/executable signatures inside image bytes."""
    haystack = data[start:] if start < len(data) else b""
    for signature, description in _EMBEDDED_SIGNATURES:
        if signature in haystack:
            return description
    return None


def _analyze_image(attachment: EmailAttachment, findings: FindingAccumulator) -> bool:
    """Inspect one image attachment. Return False when bytes are unreadable."""
    name = attachment.file_name or "unnamed"
    if attachment.data is None:
        findings.add(
            "image_unreadable_attachment",
            "high",
            0.0,
            f"{name}: attachment bytes are unavailable",
        )
        return False

    data = attachment.data
    declared = (attachment.file_type or "").lower() or None
    detected = detect_file_type(data, declared)
    suffix = PurePosixPath(name).suffix.lower()
    expected_from_ext = _IMAGE_EXTENSIONS.get(suffix)

    if declared and detected != declared:
        findings.add(
            "image_signature_mismatch",
            "high",
            0.55,
            f"{name}: declared {declared}, bytes are {detected}",
        )
    if expected_from_ext and detected != expected_from_ext:
        findings.add(
            "image_extension_mismatch",
            "high",
            0.4,
            f"{name}: extension {suffix} expects {expected_from_ext}, bytes are {detected}",
        )

    effective = detected if detected.startswith("image/") else expected_from_ext or detected
    if effective == "image/svg+xml":
        match = _SVG_ACTIVE_RE.search(data[:200_000])
        if match is not None:
            findings.add(
                "image_svg_active_content",
                "high",
                0.6,
                f"{name}: contains active content "
                f"({match.group(0).decode('latin-1', 'replace')[:40]})",
            )

    trailing = _trailing_payload(data, detected)
    if trailing is not None:
        embedded = _embedded_payload_in(trailing)
        suffix_note = f", starts with embedded {embedded}" if embedded else ""
        findings.add(
            "image_appended_data",
            "high",
            0.65,
            f"{name}: {len(trailing)} trailing byte(s) after end-of-image{suffix_note}",
        )

    # Skip the file header itself so the image's own magic bytes are not
    # mistaken for an embedded payload.
    header_len = min(16, len(data))
    embedded = _scan_embedded_payloads(data, header_len)
    if embedded is not None:
        findings.add(
            "image_embedded_payload",
            "high",
            0.6,
            f"{name}: embedded {embedded} signature inside image data",
        )

    dims = _dimensions(data, effective if effective == detected else "")
    if dims is not None:
        width, height = dims
        if width == 0 or height == 0:
            findings.add(
                "image_malformed_header",
                "medium",
                0.3,
                f"{name}: header reports {width}x{height}",
            )
        elif width > MAX_DIMENSION or height > MAX_DIMENSION or width * height > MAX_PIXELS:
            findings.add(
                "image_dimensions_excessive",
                "medium",
                0.45,
                f"{name}: {width}x{height} exceeds image limits",
            )
    return True


@register_analyzer
class ImageAnalyzer(Analyzer):
    """v0 image checks over inline and attached images."""

    module: ClassVar[ModuleName] = "image"
    model_version: ClassVar[str] = MODEL_VERSION

    def analyze(self, email: EmailContext) -> Verdict:
        images = [item for item in email.attachments if _is_image_attachment(item)]
        if not images:
            return make_verdict(self.module, [], model_version=MODEL_VERSION, skipped=True)
        findings = FindingAccumulator()
        all_readable = True
        for attachment in images:
            if not _analyze_image(attachment, findings):
                all_readable = False
        verdict = make_verdict(self.module, findings.findings(), model_version=MODEL_VERSION)
        if not all_readable:
            return verdict.model_copy(update={"status": "failed", "label": "incomplete"})
        return verdict
