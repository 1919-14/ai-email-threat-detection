"""No-network sandbox worker loop.

The container runs with `network_mode: none`, a read-only root filesystem, a
tmpfs at /tmp and the shared `jobs` volume at /data/jobs. Jobs arrive as JSON
files in /data/jobs/inbox and results are written to /data/jobs/results.

Phase 0 only wires the loop and a local health check. Phase 6 adds the actual
static document handlers. Nothing here runs on the host and the Docker socket
is never mounted.

NOTE: containers share the host kernel. This is containment for a student
prototype, not a safe malware lab.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

JOBS_DIR = Path(os.environ.get("SANDBOX_JOBS_DIR", "/data/jobs"))
READY_FILE = Path("/tmp/sandbox_ready")
STALE_AFTER_SECONDS = 15.0


def _touch_ready() -> None:
    READY_FILE.write_text(str(time.time()), encoding="utf-8")


def health() -> int:
    try:
        age = time.time() - float(READY_FILE.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 1
    return 0 if age <= STALE_AFTER_SECONDS else 1


def _process_job(path: Path, results_dir: Path) -> None:
    """Acknowledge a job; real handlers are registered in Phase 6."""
    try:
        job = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        job = {}
    job_id = str(job.get("job_id") or path.stem)
    result = {
        "job_id": job_id,
        "status": "unsupported",
        "detail": "Phase 0 sandbox skeleton has no handlers yet",
    }
    (results_dir / f"{job_id}.json").write_text(json.dumps(result), encoding="utf-8")
    path.unlink(missing_ok=True)


def run() -> int:
    inbox = JOBS_DIR / "inbox"
    results = JOBS_DIR / "results"
    inbox.mkdir(parents=True, exist_ok=True)
    results.mkdir(parents=True, exist_ok=True)

    stopping = False

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    _touch_ready()
    try:
        while not stopping:
            _touch_ready()
            for job_path in sorted(inbox.glob("*.json")):
                _process_job(job_path, results)
            time.sleep(1)
    finally:
        READY_FILE.unlink(missing_ok=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="No-network sandbox worker")
    parser.add_argument("--health", action="store_true", help="check local readiness and exit")
    args = parser.parse_args(argv)
    if args.health:
        return health()
    return run()


if __name__ == "__main__":
    sys.exit(main())
