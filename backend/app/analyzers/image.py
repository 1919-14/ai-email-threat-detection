"""Rule-based v0 image analyzer: signature/extension checks and payloads.

Static inspection only: magic bytes vs declared type/extension, data appended
after the end-of-image marker, embedded archive/executable signatures and
excessive pixel dimensions (decompression-bomb guard). Perceptual hashing and
brand-reference comparison arrive with the browser/visual phases.
"""

from __future__ import annotations

import io
import math
import re
import zlib
from pathlib import PurePosixPath
from typing import ClassVar

from PIL import Image, UnidentifiedImageError

from app.analyzers.base import (
    Analyzer,
    FindingAccumulator,
    make_verdict,
)
from app.analyzers.context import EmailAttachment, EmailContext
from app.analyzers.registry import register_analyzer
from app.extraction.filetype import detect_file_type
from app.schemas.verdict import ModuleName, Verdict

MODEL_VERSION = "image-static-v1"
MAX_PIXELS = 25_000_000
MAX_DIMENSION = 12_000
MAX_TRAILING_SCAN = 1_000_000
MAX_METADATA_BYTES = 100_000
MAX_PIXEL_ANALYSIS_EDGE = 4_000
MAX_PIXEL_ANALYSIS_PIXELS = 2_000_000
MAX_PIXEL_ANALYSIS_BYTES = 8_000_000
MAX_SCAN_BYTES = 8_000_000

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
    (b"%PDF-", "PDF document"),
)

_SVG_ACTIVE_RE = re.compile(
    rb"<\s*script\b|\bon[a-z]+\s*=|javascript:|<foreignObject\b",
    re.IGNORECASE,
)

_METADATA_ACTIVE_RE = re.compile(
    rb"<\s*script\b|<\s*iframe\b|\bon[a-z]+\s*=|javascript:|eval\s*\(|"
    rb"<\?php|\bPK\x03\x04|MZ\x90\x00|\x7fELF|%PDF-",
    re.IGNORECASE,
)
_LONG_ENCODED_RE = re.compile(rb"[A-Za-z0-9+/]{240,}={0,2}")
_PNG_TEXT_CHUNKS = frozenset({b"tEXt", b"iTXt", b"zTXt", b"eXIf"})
_MAX_METADATA_SCAN = 2_000_000


def _png_metadata(data: bytes) -> tuple[list[tuple[str, bytes]], bool]:
    """Return PNG text/EXIF metadata chunks and whether metadata is oversized."""
    chunks: list[tuple[str, bytes]] = []
    total = 0
    oversized = False
    offset = 8
    limit = min(len(data), _MAX_METADATA_SCAN)
    while offset + 8 <= limit:
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        start = offset + 8
        end = start + length
        if length > 16_000_000 or end + 4 > len(data):
            break
        if chunk_type in _PNG_TEXT_CHUNKS:
            raw = data[start:end]
            if chunk_type == b"zTXt":
                key, sep, compressed = raw.partition(b"\x00")
                if sep and len(compressed) > 1:
                    try:
                        decompressor = zlib.decompressobj()
                        raw = key + b"\x00" + decompressor.decompress(compressed[1:], 200_000)
                    except zlib.error:
                        raw = b""
            tokens = raw.split(b"\x00", 1)
            name = tokens[0].decode("latin-1", "replace")[:40] or chunk_type.decode("latin-1")
            body = tokens[1] if len(tokens) > 1 else raw
            chunks.append((f"png:{name}", body[:MAX_METADATA_BYTES]))
            total += len(body)
        offset = end + 4
        if offset > len(data):
            break
        if chunk_type == b"IEND":
            break
    if total > MAX_METADATA_BYTES:
        oversized = True
        chunks = [(name, body[:20_000]) for name, body in chunks[:20]]
    return chunks, oversized


def _jpeg_metadata(data: bytes) -> tuple[list[tuple[str, bytes]], bool]:
    """Collect JPEG APPn/COM metadata segments and flag oversized metadata."""
    chunks: list[tuple[str, bytes]] = []
    total = 0
    oversized = False
    offset = 2
    limit = min(len(data), _MAX_METADATA_SCAN)
    while offset + 4 <= limit and data[offset] == 0xFF:
        marker = data[offset + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            offset += 2
            continue
        if marker == 0xDA:
            break
        if offset + 4 > len(data):
            break
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if length < 2 or offset + 2 + length > len(data):
            break
        payload = data[offset + 4 : offset + 2 + length]
        if 0xE0 <= marker <= 0xEF or marker == 0xFE:
            name = "jpeg:com" if marker == 0xFE else f"jpeg:app{marker - 0xE0}"
            chunks.append((name, payload[:MAX_METADATA_BYTES]))
            total += len(payload)
        offset += 2 + length
    if total > MAX_METADATA_BYTES:
        oversized = True
        chunks = [(name, body[:20_000]) for name, body in chunks[:20]]
    return chunks, oversized


def _metadata_findings(name: str, data: bytes, detected: str, findings: FindingAccumulator) -> None:
    if detected == "image/png":
        chunks, oversized = _png_metadata(data)
    elif detected == "image/jpeg":
        chunks, oversized = _jpeg_metadata(data)
    else:
        chunks, oversized = [], False
    if oversized:
        findings.add(
            "image_metadata_oversized",
            "low",
            0.2,
            f"{name}: embedded image metadata exceeds {MAX_METADATA_BYTES} bytes",
        )
    for label, payload in chunks:
        match = _METADATA_ACTIVE_RE.search(payload)
        encoded = _LONG_ENCODED_RE.search(payload)
        if match is not None or encoded is not None:
            snippet = (
                match.group(0) if match is not None else encoded.group(0)[:40]  # type: ignore[union-attr]
            )
            findings.add(
                "image_metadata_payload",
                "high",
                0.55,
                f"{name}: suspicious metadata in {label} ({snippet[:60]!r})",
            )
            return


def _pixel_dimensions_jpeg(data: bytes) -> tuple[int, int] | None:
    offset = 2
    length_data = len(data)
    while offset + 4 <= length_data and data[offset] == 0xFF:
        marker = data[offset + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            offset += 2
            continue
        if marker == 0xDA:
            break
        segment_length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if segment_length < 2 or offset + 2 + segment_length > length_data:
            break
        if marker in {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}:
            if offset + 9 <= length_data:
                height = int.from_bytes(data[offset + 5 : offset + 7], "big")
                width = int.from_bytes(data[offset + 7 : offset + 9], "big")
                return width, height
            return None
        offset += 2 + segment_length
    return None


def _pixel_dimensions_webp(data: bytes) -> tuple[int, int] | None:
    if len(data) < 30 or not data.startswith(b"RIFF") or data[8:12] != b"WEBP":
        return None
    chunk = data[12:16]
    try:
        if chunk == b"VP8X":
            width = 1 + int.from_bytes(data[24:27], "little")
            height = 1 + int.from_bytes(data[27:30], "little")
            return width, height
        if chunk == b"VP8 " and len(data) >= 30:
            width = int.from_bytes(data[26:28], "little") & 0x3FFF
            height = int.from_bytes(data[28:30], "little") & 0x3FFF
            return width, height
        if chunk == b"VP8L" and len(data) >= 25:
            bits = int.from_bytes(data[21:25], "little")
            width = (bits & 0x3FFF) + 1
            height = ((bits >> 14) & 0x3FFF) + 1
            return width, height
    except IndexError:
        return None
    return None


def _entropy(values: bytes) -> float:
    if not values:
        return 0.0
    counts = [0] * 256
    for value in values:
        counts[value] += 1
    total = len(values)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def _lsb_chi_square(channels: list[bytes]) -> float:
    statistic = 0.0
    for values in channels:
        counts = [0] * 256
        for value in values:
            counts[value] += 1
        for even in range(0, 256, 2):
            pair = counts[even] + counts[even + 1]
            if pair == 0:
                continue
            expected = pair / 2.0
            statistic += (counts[even] - expected) ** 2 / expected
            statistic += (counts[even + 1] - expected) ** 2 / expected
    return statistic


def _pixel_findings(
    name: str,
    data: bytes,
    detected: str,
    dimensions: tuple[int, int] | None,
    findings: FindingAccumulator,
) -> None:
    """Weak LSB chi-square/entropy signal only for small decodable images."""
    if detected not in {"image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp"}:
        return
    if len(data) > MAX_PIXEL_ANALYSIS_BYTES:
        return
    if dimensions is not None:
        width, height = dimensions
        if (
            width <= 0
            or height <= 0
            or width > MAX_PIXEL_ANALYSIS_EDGE
            or height > MAX_PIXEL_ANALYSIS_EDGE
            or width * height > MAX_PIXEL_ANALYSIS_PIXELS
        ):
            return
    try:
        with Image.open(io.BytesIO(data)) as image:
            image.load()
            if image.width * image.height > MAX_PIXEL_ANALYSIS_PIXELS:
                return
            rgb = image.convert("RGB")
            raw = rgb.tobytes()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError):
        return
    if len(raw) < 3 * 4096:
        return
    channels = [raw[offset::3] for offset in range(3)]
    entropy = _entropy(raw)
    chi_square = _lsb_chi_square(channels)
    if entropy >= 6.9 and chi_square > 800.0:
        findings.add(
            "image_lsb_anomaly",
            "low",
            0.15,
            f"{name}: weak LSB/entropy anomaly (entropy={entropy:.3f}, chi2={chi_square:.1f})",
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
    if mime == "image/jpeg":
        return _pixel_dimensions_jpeg(data)
    if mime == "image/bmp" and len(data) >= 26:
        width = int.from_bytes(data[18:22], "little", signed=True)
        height = int.from_bytes(data[22:26], "little", signed=True)
        return abs(width), abs(height)
    if mime == "image/webp":
        return _pixel_dimensions_webp(data)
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
            0.6,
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

    _metadata_findings(name, data, detected, findings)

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
    _pixel_findings(name, data, detected, dims, findings)
    return True


@register_analyzer
class ImageAnalyzer(Analyzer):
    """v0 image checks over inline and attached images."""

    module: ClassVar[ModuleName] = "image"
    model_version: ClassVar[str] = MODEL_VERSION

    def analyze(self, email: EmailContext) -> Verdict:
        images = [item for item in email.attachments if _is_image_attachment(item)]
        remote_images = list(getattr(email, "remote_images", ()) or ())
        if not images and not remote_images:
            return make_verdict(self.module, [], model_version=MODEL_VERSION, skipped=True)
        findings = FindingAccumulator()
        all_readable = True
        for attachment in images:
            if not _analyze_image(attachment, findings):
                all_readable = False
        if remote_images:
            domains = sorted({item.domain for item in remote_images if item.domain})
            summary = ", ".join(domains[:4]) or "unknown domain"
            findings.add(
                "image_remote_reference",
                "info",
                0.05,
                f"{len(remote_images)} remote image(s) referenced in HTML from {summary}",
            )
            remote_tracking = [item for item in remote_images if item.is_tracking]
            if remote_tracking:
                findings.add(
                    "image_remote_tracking",
                    "low",
                    0.15,
                    f"{len(remote_tracking)} remote image(s) look like tracking pixels/beacons",
                )
        verdict = make_verdict(self.module, findings.findings(), model_version=MODEL_VERSION)
        if not all_readable:
            return verdict.model_copy(update={"status": "failed", "label": "incomplete"})
        return verdict
