"""Content-addressed PNG screenshot storage for reference pages."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_STORED_IMAGE_BYTES = 5_000_000


class ReferenceStoreError(ValueError):
    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


class ReferenceImageStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def _ensure_root(self) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        return self.root.resolve()

    def save(self, image_bytes: bytes) -> str:
        """Persist PNG bytes under a content-addressed filename and return its path."""
        if not image_bytes or len(image_bytes) > MAX_STORED_IMAGE_BYTES:
            raise ReferenceStoreError("invalid_image", "Screenshot is empty or too large")
        if not image_bytes.startswith(PNG_MAGIC):
            raise ReferenceStoreError("invalid_image", "Reference screenshot must be a PNG")
        root = self._ensure_root()
        digest = hashlib.sha256(image_bytes).hexdigest()
        target = root / f"{digest}.png"
        if target.is_file() and target.stat().st_size == len(image_bytes):
            return str(target)
        fd, temp_name = tempfile.mkstemp(prefix=".ref-", suffix=".tmp", dir=str(root))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(image_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, target)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
        return str(target)

    def read(self, path: str | None) -> bytes | None:
        if not path:
            return None
        try:
            root = self.root.resolve()
            candidate = Path(path).resolve()
            if root not in candidate.parents and candidate != root:
                return None
            return candidate.read_bytes()
        except OSError:
            return None


def get_reference_store() -> ReferenceImageStore:
    from app.core.config import get_settings

    return ReferenceImageStore(get_settings().reference_store_dir)


__all__ = [
    "MAX_STORED_IMAGE_BYTES",
    "PNG_MAGIC",
    "ReferenceImageStore",
    "ReferenceStoreError",
    "get_reference_store",
]
