"""Content-addressed raw MIME storage on the ``mail_store`` volume.

Paths are generated from validated integer account ids and SHA-256 hex digests
only, so user-supplied filenames never reach the filesystem.
"""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
from pathlib import Path

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class RawMailStore:
    """Stores raw RFC 822 messages under ``<base>/accounts/<id>/<hash[:2]>/<hash>.eml``."""

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)

    def path_for(self, account_id: int, message_hash: str) -> Path:
        if account_id <= 0:
            raise ValueError("account_id must be a positive integer")
        if not _HASH_RE.match(message_hash):
            raise ValueError("message_hash must be a lowercase SHA-256 hex digest")
        return (
            self.base_dir
            / "accounts"
            / str(int(account_id))
            / message_hash[:2]
            / f"{message_hash}.eml"
        )

    def save(self, account_id: int, message_hash: str, raw_bytes: bytes) -> Path:
        """Write raw MIME if not already present; returns the absolute-ish path."""
        target = self.path_for(account_id, message_hash)
        if target.is_file():
            return target

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            # On Windows os.replace fails if another process holds the target open;
            # two writers racing on content-addressed data write identical bytes.
            with contextlib.suppress(PermissionError):
                os.replace(tmp_name, target)
            if not target.is_file() and os.path.exists(tmp_name):
                os.replace(tmp_name, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
        return target
