"""Sandbox job protocol client (files via shared /data/jobs volume).

The worker only writes job JSON + attachment bytes to the shared volume and
reads result JSON; it never executes attachments on the host and never mounts
the Docker socket. The sandbox worker has no network.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from app.core.config import get_settings

MAX_SANDBOX_BYTES = 10_000_000
PROTOCOL_VERSION = 1


class SandboxError(RuntimeError):
    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        super().__init__(message or reason)


@dataclass(frozen=True)
class SandboxResult:
    job_id: str
    status: str
    analysis: dict[str, Any] = field(default_factory=dict)
    findings: tuple[dict[str, Any], ...] = ()
    detail: str | None = None
    duration_ms: int | None = None
    worker: str = "sandbox"


class SandboxClient:
    def __init__(
        self,
        jobs_dir: str | Path | None = None,
        *,
        timeout: float | None = None,
        poll_interval: float = 0.05,
        clock: Any = time.monotonic,
        sleep: Any = time.sleep,
    ) -> None:
        settings = get_settings()
        self.jobs_dir = Path(jobs_dir if jobs_dir is not None else settings.sandbox_jobs_dir)
        self.timeout = timeout if timeout is not None else settings.sandbox_timeout_seconds
        self.poll_interval = max(0.001, poll_interval)
        self._clock = clock
        self._sleep = sleep

    @property
    def inbox(self) -> Path:
        return self.jobs_dir / "inbox"

    @property
    def results(self) -> Path:
        return self.jobs_dir / "results"

    def _atomic_write_json(self, path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".job-", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            with contextlib.suppress(OSError):
                os.chmod(path, 0o644)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    def submit_job(
        self,
        filename: str,
        data: bytes,
        *,
        kind: str = "document",
        job_id: str | None = None,
    ) -> str:
        if not data:
            raise SandboxError("empty_attachment")
        if len(data) > MAX_SANDBOX_BYTES:
            raise SandboxError("attachment_too_large")
        identifier = job_id or uuid.uuid4().hex
        if not identifier.isalnum() or len(identifier) > 64:
            raise SandboxError("invalid_job_id")
        self.inbox.mkdir(parents=True, exist_ok=True)
        self.results.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.inbox, 0o777)
            os.chmod(self.results, 0o777)
        payload_name = f"{identifier}.bin"
        payload_path = self.inbox / payload_name
        payload_path.write_bytes(data)
        with contextlib.suppress(OSError):
            os.chmod(payload_path, 0o644)
        job = {
            "protocol_version": PROTOCOL_VERSION,
            "job_id": identifier,
            "kind": kind,
            "filename": filename,
            "payload_file": payload_name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "created_at": time.time(),
        }
        self._atomic_write_json(self.inbox / f"{identifier}.json", job)
        return identifier

    def wait_for_result(self, job_id: str, *, timeout: float | None = None) -> SandboxResult:
        limit = self.timeout if timeout is None else timeout
        deadline = self._clock() + limit
        result_path = self.results / f"{job_id}.json"
        while True:
            if result_path.is_file():
                try:
                    payload = json.loads(result_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise SandboxError("invalid_result") from exc
                if not isinstance(payload, dict) or payload.get("job_id") != job_id:
                    raise SandboxError("invalid_result")
                findings = payload.get("findings")
                raw_analysis = payload.get("analysis")
                analysis: dict[str, Any] = raw_analysis if isinstance(raw_analysis, dict) else {}
                return SandboxResult(
                    job_id=job_id,
                    status=str(payload.get("status", "error")),
                    analysis=analysis,
                    findings=tuple(item for item in (findings or []) if isinstance(item, dict)),
                    detail=payload.get("detail"),
                    duration_ms=payload.get("duration_ms"),
                    worker=str(payload.get("worker", "sandbox")),
                )
            if self._clock() >= deadline:
                raise SandboxError("timeout")
            self._sleep(self.poll_interval)

    def analyze(
        self,
        filename: str,
        data: bytes,
        *,
        kind: str = "document",
        timeout: float | None = None,
    ) -> SandboxResult:
        job_id = self.submit_job(filename, data, kind=kind)
        return self.wait_for_result(job_id, timeout=timeout)

    def cleanup(self, job_id: str) -> None:
        for path in (
            self.inbox / f"{job_id}.json",
            self.inbox / f"{job_id}.bin",
            self.results / f"{job_id}.json",
        ):
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)


class SandboxAnalyzer(Protocol):
    def analyze(
        self,
        filename: str,
        data: bytes,
        *,
        kind: str = "document",
        timeout: float | None = None,
    ) -> SandboxResult: ...


_DEFAULT_SANDBOX_CLIENT: SandboxClient | None = None
_DEFAULT_SANDBOX_LOCK = threading.Lock()


def get_default_sandbox_client() -> SandboxClient:
    """Process-wide sandbox client; only used when ``SANDBOX_ENABLED`` is true."""
    global _DEFAULT_SANDBOX_CLIENT
    if _DEFAULT_SANDBOX_CLIENT is None:
        with _DEFAULT_SANDBOX_LOCK:
            if _DEFAULT_SANDBOX_CLIENT is None:
                _DEFAULT_SANDBOX_CLIENT = SandboxClient()
    return _DEFAULT_SANDBOX_CLIENT


def reset_default_sandbox_client() -> None:
    global _DEFAULT_SANDBOX_CLIENT
    with _DEFAULT_SANDBOX_LOCK:
        _DEFAULT_SANDBOX_CLIENT = None


__all__ = [
    "MAX_SANDBOX_BYTES",
    "PROTOCOL_VERSION",
    "SandboxAnalyzer",
    "SandboxClient",
    "SandboxError",
    "SandboxResult",
    "get_default_sandbox_client",
    "reset_default_sandbox_client",
]
