"""Content-addressed attachment storage on the ``mail_store`` volume.

Paths are ``<base>/attachments/<sha256[:2]>/<sha256><ext>`` where the hash is
validated as 64 lowercase hex digits and the extension comes from the fixed
MIME whitelist. Original (hostile) filenames never reach the filesystem.
"""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
from pathlib import Path

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")


class AttachmentStore:
    """Stores decoded attachment bytes and returns their deterministic path."""

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)

    def path_for(self, sha256: str, extension: str = ".bin") -> Path:
        if not _SHA_RE.match(sha256):
            raise ValueError("sha256 must be a lowercase SHA-256 hex digest")
        if not _EXT_RE.match(extension):
            raise ValueError("extension must be a safe dot-prefixed extension")
        return self.base_dir / "attachments" / sha256[:2] / f"{sha256}{extension}"

    def save(self, sha256: str, extension: str, data: bytes) -> Path:
        target = self.path_for(sha256, extension)
        if target.is_file():
            return target
        # Defense in depth: the path is generated, but still verify containment.
        base = self.base_dir.resolve()
        resolved_target = target.resolve()
        if not resolved_target.is_relative_to(base):
            raise ValueError("attachment path escapes storage directory")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            with contextlib.suppress(PermissionError):
                os.replace(tmp_name, target)
            if not target.is_file() and os.path.exists(tmp_name):
                os.replace(tmp_name, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
        return target
