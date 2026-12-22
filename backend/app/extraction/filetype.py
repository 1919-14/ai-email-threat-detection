"""Magic-byte file type detection and safe filename/extension helpers.

Declared MIME types and original filenames come from hostile mail, so the stored
attachment type is derived from the file bytes whenever a signature is known.
Filesystem paths are built from SHA-256 hex digests plus an extension from a
fixed whitelist; original names are never used as paths.
"""

from __future__ import annotations

import io
import re
import zipfile

MAX_DISPLAY_NAME = 255
MAX_DECLARED_TYPE = 127
_SAFE_DECLARED_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$")

# (offset, signature, mime type)
_SIGNATURES: tuple[tuple[int, bytes, str], ...] = (
    (0, b"%PDF-", "application/pdf"),
    (0, b"\x89PNG\r\n\x1a\n", "image/png"),
    (0, b"\xff\xd8\xff", "image/jpeg"),
    (0, b"GIF87a", "image/gif"),
    (0, b"GIF89a", "image/gif"),
    (0, b"BM", "image/bmp"),
    (0, b"II*\x00", "image/tiff"),
    (0, b"MM\x00*", "image/tiff"),
    (0, b"\x00\x00\x01\x00", "image/x-icon"),
    (0, b"PK\x03\x04", "application/zip"),
    (0, b"PK\x05\x06", "application/zip"),
    (0, b"PK\x07\x08", "application/zip"),
    (0, b"\x1f\x8b", "application/gzip"),
    (0, b"BZh", "application/x-bzip2"),
    (0, b"\xfd7zXZ\x00", "application/x-xz"),
    (0, b"7z\xbc\xaf'\x1c", "application/x-7z-compressed"),
    (0, b"Rar!\x1a\x07", "application/vnd.rar"),
    (0, b"MSCF", "application/vnd.ms-cab-compressed"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"),
    (0, b"\x7fELF", "application/x-executable"),
    (0, b"MZ", "application/x-dosexec"),
    (0, b"\xfe\xed\xfa\xce", "application/x-mach-binary"),
    (0, b"\xfe\xed\xfa\xcf", "application/x-mach-binary"),
    (0, b"\xce\xfa\xed\xfe", "application/x-mach-binary"),
    (0, b"\xcf\xfa\xed\xfe", "application/x-mach-binary"),
    (0, b"\xca\xfe\xba\xbe", "application/x-mach-binary"),
    (0, b"\x00asm", "application/wasm"),
    (0, b"SQLite format 3\x00", "application/x-sqlite3"),
    (0, b"{\\rtf", "application/rtf"),
    (0, b"ID3", "audio/mpeg"),
    (0, b"OggS", "audio/ogg"),
    (0, b"fLaC", "audio/flac"),
    (0, b"RIFF", "application/octet-stream"),  # refined below for WAV/WEBP/AVI
)

_OOXML_TYPES = (
    ("word/", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ("xl/", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ("ppt/", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
)

_EXTENSIONS: dict[str, str] = {
    "application/pdf": ".pdf",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/bmp": ".bmp",
    "image/tiff": ".tif",
    "image/x-icon": ".ico",
    "image/webp": ".webp",
    "image/svg+xml": ".svg",
    "application/zip": ".zip",
    "application/gzip": ".gz",
    "application/x-bzip2": ".bz2",
    "application/x-xz": ".xz",
    "application/x-7z-compressed": ".7z",
    "application/vnd.rar": ".rar",
    "application/vnd.ms-cab-compressed": ".cab",
    "application/x-ole-storage": ".ole",
    "application/msword": ".doc",
    "application/vnd.ms-excel": ".xls",
    "application/vnd.ms-powerpoint": ".ppt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/x-executable": ".elf",
    "application/x-dosexec": ".exe",
    "application/x-mach-binary": ".macho",
    "application/wasm": ".wasm",
    "application/x-sqlite3": ".sqlite",
    "application/rtf": ".rtf",
    "application/x-shockwave-flash": ".swf",
    "audio/mpeg": ".mp3",
    "audio/ogg": ".ogg",
    "audio/flac": ".flac",
    "audio/wav": ".wav",
    "video/mp4": ".mp4",
    "video/x-msvideo": ".avi",
    "text/plain": ".txt",
    "text/html": ".html",
    "text/csv": ".csv",
    "text/xml": ".xml",
    "application/xml": ".xml",
    "application/json": ".json",
    "application/javascript": ".js",
    "message/rfc822": ".eml",
    "application/octet-stream": ".bin",
}

_MAGIC_CHECKABLE_PREFIXES = ("image/", "audio/", "video/")
_MAGIC_CHECKABLE_TYPES = {
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-7z-compressed",
    "application/vnd.rar",
    "application/x-ole-storage",
    "application/x-executable",
    "application/x-dosexec",
    "application/x-mach-binary",
    "application/wasm",
    "application/x-sqlite3",
}
_TEXT_DECLARED_TYPES = {
    "text/plain",
    "text/html",
    "text/csv",
    "text/xml",
    "text/markdown",
    "application/xml",
    "application/json",
    "application/javascript",
    "application/rtf",
    "image/svg+xml",
    "message/rfc822",
}


def _looks_textual(data: bytes) -> bool:
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    if not sample:
        return True
    printable = sum(1 for byte in sample if byte >= 0x20 or byte in b"\r\n\t\f\b")
    return printable / len(sample) >= 0.85


def _office_type(data: bytes) -> str | None:
    if not data.startswith(b"PK"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return None
    for prefix, mime in _OOXML_TYPES:
        if any(name.startswith(prefix) for name in names):
            return mime
    return None


def _signature_mime(data: bytes) -> str | None:
    if data.startswith(b"MZ"):
        return "application/x-dosexec"
    if data.startswith(b"RIFF") and len(data) >= 12:
        form = data[8:12]
        if form == b"WEBP":
            return "image/webp"
        if form == b"WAVE":
            return "audio/wav"
        if form == b"AVI ":
            return "video/x-msvideo"
    if data[4:8] == b"ftyp":
        return "video/mp4"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return _office_type(data) or "application/zip"
    for offset, signature, mime in _SIGNATURES:
        if data.startswith(signature, offset):
            return mime
    if data.lstrip()[:4].lower() == b"<svg" or b"<svg" in data[:512].lower():
        return "image/svg+xml"
    return None


def _clean_declared(declared: str | None) -> str | None:
    if not declared:
        return None
    value = declared.split(";", 1)[0].strip().lower()
    if not value or len(value) > MAX_DECLARED_TYPE or not _SAFE_DECLARED_RE.match(value):
        return None
    return value


def detect_file_type(data: bytes, declared: str | None = None) -> str:
    """Return MIME type from magic bytes, falling back to a safe declared type.

    If the declared type claims a signature-checkable binary format but the
    bytes do not match any signature, ``application/octet-stream`` is stored so
    a disguised file is not mislabeled as its claimed type.
    """
    detected = _signature_mime(data)
    if detected and detected != "application/octet-stream":
        return detected
    claimed = _clean_declared(declared)
    if claimed is None:
        return "application/octet-stream"
    if claimed in _TEXT_DECLARED_TYPES and _looks_textual(data):
        return claimed
    if claimed in _MAGIC_CHECKABLE_TYPES or claimed.startswith(_MAGIC_CHECKABLE_PREFIXES):
        return "application/octet-stream"
    return claimed


def extension_for(mime_type: str) -> str:
    """Fixed, filesystem-safe extension for a detected MIME type (never user input)."""
    extension = _EXTENSIONS.get(mime_type.lower(), ".bin")
    if not re.fullmatch(r"\.[a-z0-9]{1,10}", extension):
        return ".bin"
    return extension


def safe_display_name(name: str | None) -> str | None:
    """Sanitized display-only filename: basename only, no path separators/controls."""
    if not name:
        return None
    value = str(name).replace("\\", "/").rsplit("/", 1)[-1]
    value = "".join(ch for ch in value if ch.isprintable() and ch not in "\x00")
    value = value.strip().rstrip(". ").strip()
    if value in ("", ".", ".."):
        return None
    return value[:MAX_DISPLAY_NAME] or None
