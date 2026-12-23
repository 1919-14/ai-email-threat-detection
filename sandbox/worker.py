"""No-network sandbox worker loop and bounded static document handlers.

The container runs with ``network_mode: none``, a read-only root filesystem, a
tmpfs at /tmp and the shared ``jobs`` volume at /data/jobs. Jobs arrive as JSON
files in /data/jobs/inbox and results are written to /data/jobs/results.

The handler only parses bytes (PDF markers/streams, zip/OOXML macro entries,
entropy) with the Python standard library. Nothing is executed, nothing is
downloaded, and every loop is bounded. The Docker socket is never mounted.

NOTE: containers share the host kernel. This is containment for a student
prototype, not a safe malware lab.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import math
import os
import re
import signal
import sys
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

JOBS_DIR = Path(os.environ.get("SANDBOX_JOBS_DIR", "/data/jobs"))
READY_FILE = Path("/tmp/sandbox_ready")
STALE_AFTER_SECONDS = 15.0
PROTOCOL_VERSION = 1
WORKER_NAME = "sandbox-python"

MAX_JOB_BYTES = 10_000_000
MAX_ENTROPY_SAMPLE = 1_000_000
MAX_ZIP_ENTRIES = 1000
MAX_STREAMS = 50
MAX_STREAM_COMPRESSED = 500_000
MAX_STREAM_DECOMPRESSED = 1_000_000
JOB_TIME_LIMIT_SECONDS = 5
MAX_FINDINGS = 20
MAX_DETAIL_CHARS = 300

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_JS_RE = re.compile(rb"/js(?![a-z0-9])")
_PDF_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("javascript", b"/javascript"),
    ("open_action", b"/openaction"),
    ("additional_actions", b"/aa"),
    ("launch_action", b"/launch"),
    ("embedded_file", b"/embeddedfile"),
    ("rich_media", b"/richmedia"),
    ("xfa_form", b"/xfa"),
)

_FINDING_TABLE: dict[str, tuple[str, str, float]] = {
    "javascript": ("sandbox_pdf_javascript", "high", 0.55),
    "open_action": ("sandbox_pdf_open_action", "medium", 0.3),
    "additional_actions": ("sandbox_pdf_additional_actions", "medium", 0.25),
    "launch_action": ("sandbox_pdf_launch_action", "high", 0.7),
    "embedded_file": ("sandbox_pdf_embedded_file", "high", 0.45),
    "rich_media": ("sandbox_pdf_rich_media", "medium", 0.35),
    "xfa_form": ("sandbox_pdf_xfa_form", "low", 0.25),
}


class JobTimeout(TimeoutError):
    """Raised when a single job exceeds the wall-clock limit."""


def _apply_limits() -> None:
    """Best-effort per-process resource limits inside the container.

    Wall-clock per job is enforced with ``setitimer`` on POSIX; the compose
    service additionally sets ``mem_limit``, ``cpus`` and ``pids_limit``.
    """
    try:
        import resource  # type: ignore[import-not-found]
    except ImportError:
        return
    with contextlib.suppress(ValueError, OSError):
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        limit = 16 * 1024 * 1024
        if hard == resource.RLIM_INFINITY or hard > limit:
            resource.setrlimit(resource.RLIMIT_FSIZE, (min(limit, hard), hard))


@contextlib.contextmanager
def _job_deadline(seconds: int) -> Any:
    has_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    if not has_alarm:
        yield
        return

    def _raise(_signum: int, _frame: object) -> None:
        raise JobTimeout("job_time_limit_exceeded")

    previous = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, float(seconds))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, previous)


def _touch_ready() -> None:
    READY_FILE.write_text(str(time.time()), encoding="utf-8")


def health() -> int:
    try:
        age = time.time() - float(READY_FILE.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 1
    return 0 if age <= STALE_AFTER_SECONDS else 1


def _byte_entropy(data: bytes) -> float:
    sample = data[:MAX_ENTROPY_SAMPLE]
    if not sample:
        return 0.0
    counts = [0] * 256
    for byte in sample:
        counts[byte] += 1
    length = len(sample)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def _pdf_flags(data: bytes) -> dict[str, bool]:
    lowered = data.lower()
    flags = {name: marker in lowered for name, marker in _PDF_MARKERS}
    if not flags["javascript"] and _JS_RE.search(lowered) is not None:
        flags["javascript"] = True
    # Inspect bounded zlib streams so compressed JavaScript objects are seen.
    position = 0
    inspected = 0
    while inspected < MAX_STREAMS:
        start = lowered.find(b"stream", position)
        if start == -1:
            break
        body_start = start + len(b"stream")
        if lowered[body_start : body_start + 2] == b"\r\n":
            body_start += 2
        elif lowered[body_start : body_start + 1] in (b"\n", b"\r"):
            body_start += 1
        end = lowered.find(b"endstream", body_start)
        if end == -1:
            break
        position = end + len(b"endstream")
        chunk = data[body_start:end]
        if not chunk or len(chunk) > MAX_STREAM_COMPRESSED:
            continue
        inspected += 1
        try:
            decompressor = zlib.decompressobj()
            decoded = decompressor.decompress(chunk, MAX_STREAM_DECOMPRESSED)
        except zlib.error:
            continue
        if not decoded:
            continue
        decoded_lower = decoded.lower()
        for name, marker in _PDF_MARKERS:
            if marker in decoded_lower:
                flags[name] = True
        if _JS_RE.search(decoded_lower) is not None:
            flags["javascript"] = True
    return flags


def _zip_analysis(data: bytes) -> dict[str, Any] | None:
    try:
        if not zipfile.is_zipfile(io.BytesIO(data)):
            return None
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()[:MAX_ZIP_ENTRIES]
            names = [info.filename for info in infos]
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return None
    macro_entries = []
    for name in names:
        normalized = name.replace("\\", "/")
        base = normalized.rsplit("/", 1)[-1].lower()
        if base in {"vbaproject.bin", "vbadata.xml"} or normalized.lower().endswith(".vba"):
            macro_entries.append(normalized[:120])
    return {"entries": len(names), "macro_entries": macro_entries[:10]}


def _analyze_document_bytes(filename: str, data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    safe_name = (filename or "unnamed")[:120]
    findings: list[dict[str, Any]] = []
    analysis: dict[str, Any] = {
        "filename": safe_name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "entropy": round(_byte_entropy(data), 4),
    }

    is_pdf = data.startswith(b"%PDF-") or safe_name.lower().endswith(".pdf")
    if is_pdf:
        flags = _pdf_flags(data)
        analysis["pdf"] = flags
        for flag, fired in flags.items():
            if not fired:
                continue
            code, severity, weight = _FINDING_TABLE[flag]
            findings.append(
                {
                    "code": code,
                    "severity": severity,
                    "weight": weight,
                    "detail": f"{safe_name}: sandbox static scan detected {flag.replace('_', ' ')}",
                }
            )

    zip_info = _zip_analysis(data)
    if zip_info is not None:
        analysis["zip"] = zip_info
        if zip_info["macro_entries"]:
            findings.append(
                {
                    "code": "sandbox_office_macro_project",
                    "severity": "high",
                    "weight": 0.75,
                    "detail": (
                        f"{safe_name}: VBA macro project entry "
                        f"({zip_info['macro_entries'][0]})"
                    ),
                }
            )

    if len(data) >= 1024 and float(analysis["entropy"]) >= 7.5:
        findings.append(
            {
                "code": "sandbox_high_entropy",
                "severity": "low",
                "weight": 0.1,
                "detail": f"{safe_name}: high byte entropy ({analysis['entropy']:.2f})",
            }
        )

    return analysis, findings[:MAX_FINDINGS]


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".result-", suffix=".tmp", dir=str(path.parent))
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


def _error_result(job_id: str, status: str, detail: str, started: float) -> dict[str, Any]:
    return {
        "protocol_version": PROTOCOL_VERSION,
        "job_id": job_id,
        "status": status,
        "analysis": {},
        "findings": [],
        "detail": detail[:MAX_DETAIL_CHARS],
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "worker": WORKER_NAME,
    }


def _read_job(job_path: Path) -> tuple[dict[str, Any], Path | None, str, float]:
    started = time.perf_counter()
    fallback_id = job_path.stem if _SAFE_ID_RE.fullmatch(job_path.stem) else "invalid"
    try:
        raw = job_path.read_text(encoding="utf-8")
        if len(raw) > 64_000:
            return {}, None, fallback_id, started
        job = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return {}, None, fallback_id, started
    if not isinstance(job, dict):
        return {}, None, fallback_id, started
    job_id = str(job.get("job_id") or fallback_id)
    if not _SAFE_ID_RE.fullmatch(job_id):
        return job, None, fallback_id, started
    payload_name = job.get("payload_file")
    if not isinstance(payload_name, str) or not payload_name:
        return job, None, job_id, started
    # Only a bare filename inside the inbox directory is ever opened.
    if Path(payload_name).name != payload_name or payload_name in {".", ".."}:
        return job, None, job_id, started
    return job, job_path.parent / payload_name, job_id, started


def process_job(
    path: Path,
    results_dir: Path,
    *,
    handler: Callable[[str, bytes], tuple[dict[str, Any], list[dict[str, Any]]]] | None = None,
) -> dict[str, Any]:
    """Process one job JSON file, write an atomic result and consume the job."""
    job, payload_path, job_id, started = _read_job(path)
    result_path = results_dir / f"{job_id}.json"
    result: dict[str, Any]
    payload_path_to_remove: Path | None = payload_path
    try:
        if not job:
            result = _error_result(job_id, "error", "invalid_job_json", started)
        elif job.get("protocol_version") != PROTOCOL_VERSION:
            result = _error_result(job_id, "error", "unsupported_protocol_version", started)
        elif job.get("kind", "document") != "document":
            result = _error_result(job_id, "unsupported", "unsupported_job_kind", started)
        elif payload_path is None:
            result = _error_result(job_id, "error", "invalid_payload_path", started)
        elif not payload_path.is_file():
            result = _error_result(job_id, "error", "payload_missing", started)
        else:
            size = payload_path.stat().st_size
            if size <= 0:
                result = _error_result(job_id, "error", "empty_payload", started)
            elif size > MAX_JOB_BYTES:
                result = _error_result(job_id, "error", "payload_too_large", started)
            else:
                data = payload_path.read_bytes()
                if len(data) > MAX_JOB_BYTES:
                    result = _error_result(job_id, "error", "payload_too_large", started)
                else:
                    filename = str(job.get("filename") or payload_path.name)
                    analyze = handler or _analyze_document_bytes
                    with _job_deadline(JOB_TIME_LIMIT_SECONDS):
                        analysis, findings = analyze(filename, data)
                    result = {
                        "protocol_version": PROTOCOL_VERSION,
                        "job_id": job_id,
                        "status": "ok",
                        "analysis": analysis,
                        "findings": findings[:MAX_FINDINGS],
                        "detail": None,
                        "duration_ms": int((time.perf_counter() - started) * 1000),
                        "worker": WORKER_NAME,
                    }
    except JobTimeout:
        result = _error_result(job_id, "timeout", "job_time_limit_exceeded", started)
    except Exception as exc:
        result = _error_result(job_id, "error", f"handler_error:{type(exc).__name__}", started)
    finally:
        _atomic_write_json(result_path, result)
        path.unlink(missing_ok=True)
        if payload_path_to_remove is not None:
            with contextlib.suppress(OSError):
                payload_path_to_remove.unlink(missing_ok=True)
    return result


def _process_job(path: Path, results_dir: Path) -> None:
    process_job(path, results_dir)


def run(*, once: bool = False) -> int:
    inbox = JOBS_DIR / "inbox"
    results = JOBS_DIR / "results"
    inbox.mkdir(parents=True, exist_ok=True)
    results.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(inbox, 0o777)
        os.chmod(results, 0o777)
    _apply_limits()

    stopping = False

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    with contextlib.suppress(ValueError, OSError):
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    _touch_ready()
    try:
        while not stopping:
            _touch_ready()
            for job_path in sorted(inbox.glob("*.json")):
                process_job(job_path, results)
            if once:
                break
            time.sleep(0.5)
    finally:
        READY_FILE.unlink(missing_ok=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="No-network sandbox worker")
    parser.add_argument("--health", action="store_true", help="check local readiness and exit")
    parser.add_argument("--once", action="store_true", help="process pending jobs once and exit")
    args = parser.parse_args(argv)
    if args.health:
        return health()
    return run(once=args.once)


if __name__ == "__main__":
    sys.exit(main())
