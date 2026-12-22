"""Bounded inspection of archive attachments (zip-bomb / nesting guards).

Archives are never extracted to disk. Metadata is checked first (entry count,
declared sizes, compression ratio) and entries are streamed in fixed-size
chunks against per-archive and total uncompressed budgets, so a lying header
or deeply nested archive is rejected with bounded memory and time.
"""

from __future__ import annotations

import gzip
import io
import zipfile
import zlib
from dataclasses import dataclass

_CHUNK_SIZE = 64 * 1024
_DETECT_BYTES = 8


class ArchiveLimitError(ValueError):
    """Raised when an archive exceeds a configured safety limit."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ArchiveLimits:
    max_depth: int = 3
    max_ratio: int = 100
    max_entries: int = 1000
    max_archive_bytes: int = 50 * 1024 * 1024
    max_total_bytes: int = 100 * 1024 * 1024


def archive_kind(data: bytes, name: str | None = None) -> str | None:
    """Return ``zip`` / ``gzip`` based on magic bytes (filename is only a hint)."""
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if name and name.lower().endswith(".zip") and zipfile.is_zipfile(io.BytesIO(data)):
        return "zip"
    return None


def _could_be_archive(head: bytes) -> bool:
    """True while ``head`` may still turn out to be an archive once more bytes arrive."""
    if archive_kind(head) is not None:
        return True
    return head.startswith(b"PK") and len(head) < 4


class ArchiveGuard:
    """Inspects archive attachments against shared budgets for one email."""

    def __init__(self, limits: ArchiveLimits | None = None) -> None:
        self.limits = limits or ArchiveLimits()
        self.total_uncompressed = 0

    def inspect(self, data: bytes, name: str | None = None, *, depth: int = 0) -> None:
        """Inspect ``data`` if it is a zip/gzip archive; raises ArchiveLimitError."""
        kind = archive_kind(data, name)
        if kind is None:
            return
        if depth >= self.limits.max_depth:
            raise ArchiveLimitError(
                "archive_depth_exceeded",
                f"archive nesting exceeds {self.limits.max_depth} levels",
            )
        if kind == "zip":
            self._inspect_zip(data, name, depth)
        else:
            self._inspect_gzip(data, name, depth)

    def _check_declared(self, size: int, compressed: int, label: str) -> None:
        limits = self.limits
        if size < 0 or compressed < 0:
            raise ArchiveLimitError("archive_invalid", f"{label}: invalid declared size")
        if size > limits.max_archive_bytes:
            raise ArchiveLimitError(
                "archive_uncompressed_size_exceeded",
                f"{label}: declared size {size} exceeds {limits.max_archive_bytes} bytes",
            )
        if size / max(compressed, 1) > limits.max_ratio:
            raise ArchiveLimitError(
                "archive_ratio_exceeded",
                f"{label}: compression ratio exceeds {limits.max_ratio}",
            )

    def _check_actual(
        self, actual: int, compressed: int, label: str, *, level_total: int = 0
    ) -> None:
        limits = self.limits
        if level_total > limits.max_archive_bytes:
            raise ArchiveLimitError(
                "archive_uncompressed_size_exceeded",
                f"{label}: uncompressed size exceeds {limits.max_archive_bytes} bytes",
            )
        if self.total_uncompressed > limits.max_total_bytes:
            raise ArchiveLimitError(
                "total_uncompressed_size_exceeded",
                f"{label}: total uncompressed size exceeds {limits.max_total_bytes} bytes",
            )
        if actual / max(compressed, 1) > limits.max_ratio:
            raise ArchiveLimitError(
                "archive_ratio_exceeded",
                f"{label}: compression ratio exceeds {limits.max_ratio}",
            )

    def _inspect_zip(self, data: bytes, name: str | None, depth: int) -> None:
        limits = self.limits
        label = name or "archive.zip"
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            raise ArchiveLimitError("archive_invalid", f"{label}: unreadable zip") from exc

        with archive:
            infos = archive.infolist()
            if len(infos) > limits.max_entries:
                raise ArchiveLimitError(
                    "archive_entry_count_exceeded",
                    f"{label}: {len(infos)} entries exceed {limits.max_entries}",
                )
            level_total = 0
            for info in infos:
                if info.is_dir():
                    continue
                entry_label = f"{label}:{info.filename}"
                self._check_declared(info.file_size, info.compress_size, entry_label)
                if level_total + info.file_size > limits.max_archive_bytes:
                    raise ArchiveLimitError(
                        "archive_uncompressed_size_exceeded",
                        f"{label}: uncompressed size exceeds {limits.max_archive_bytes} bytes",
                    )
                if self.total_uncompressed + info.file_size > limits.max_total_bytes:
                    raise ArchiveLimitError(
                        "total_uncompressed_size_exceeded",
                        f"{label}: total uncompressed size exceeds {limits.max_total_bytes} bytes",
                    )

                entry_head = bytearray()
                nested_chunks = bytearray()
                actual = 0
                maybe_archive = True
                try:
                    with archive.open(info) as handle:
                        while True:
                            chunk = handle.read(_CHUNK_SIZE)
                            if not chunk:
                                break
                            actual += len(chunk)
                            if maybe_archive and len(entry_head) < _DETECT_BYTES:
                                entry_head.extend(chunk[: _DETECT_BYTES - len(entry_head)])
                                if len(entry_head) >= 2 and not _could_be_archive(
                                    bytes(entry_head)
                                ):
                                    maybe_archive = False
                            if maybe_archive:
                                nested_chunks.extend(chunk)
                            level_total += len(chunk)
                            self.total_uncompressed += len(chunk)
                            self._check_actual(
                                actual, info.compress_size, entry_label, level_total=level_total
                            )
                except ArchiveLimitError:
                    raise
                except (
                    zipfile.BadZipFile,
                    RuntimeError,
                    zlib.error,
                    EOFError,
                    OSError,
                ) as exc:
                    raise ArchiveLimitError(
                        "archive_invalid", f"{entry_label}: cannot read entry"
                    ) from exc

                if maybe_archive and archive_kind(bytes(nested_chunks), info.filename):
                    self.inspect(bytes(nested_chunks), info.filename, depth=depth + 1)

    def _inspect_gzip(self, data: bytes, name: str | None, depth: int) -> None:
        label = name or "archive.gz"
        compressed = max(len(data), 1)
        level_total = 0
        actual = 0
        entry_head = bytearray()
        nested_chunks = bytearray()
        maybe_archive = True
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
                while True:
                    chunk = handle.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    actual += len(chunk)
                    level_total += len(chunk)
                    self.total_uncompressed += len(chunk)
                    if maybe_archive and len(entry_head) < _DETECT_BYTES:
                        entry_head.extend(chunk[: _DETECT_BYTES - len(entry_head)])
                        if len(entry_head) >= 2 and not _could_be_archive(bytes(entry_head)):
                            maybe_archive = False
                    if maybe_archive:
                        nested_chunks.extend(chunk)
                    self._check_actual(actual, compressed, label, level_total=level_total)
        except ArchiveLimitError:
            raise
        except (OSError, EOFError, zlib.error) as exc:
            raise ArchiveLimitError("archive_invalid", f"{label}: unreadable gzip") from exc

        if maybe_archive and archive_kind(bytes(nested_chunks), None):
            self.inspect(bytes(nested_chunks), None, depth=depth + 1)
