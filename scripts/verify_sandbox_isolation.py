"""Runtime verification that the sandbox container has no network and runs jobs.

Builds the sandbox image, processes a test job through the shared jobs volume
with the same isolation flags as docker-compose.yml, and verifies that a socket
connection from inside the container fails. Requires a working Docker daemon.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SANDBOX_DIR = REPO_ROOT / "sandbox"
IMAGE_TAG = "aetd-sandbox-isolation-test"
CONTAINER_NAME = "aetd-sandbox-net-test"


def _run(cmd: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _require_docker() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise SystemExit("docker executable was not found")
    info = _run([docker, "info"], timeout=30)
    if info.returncode != 0:
        raise SystemExit(f"docker daemon is unavailable: {info.stderr.strip()[:300]}")
    return docker


def _pdf_with_compressed_js() -> bytes:
    compressed = zlib.compress(b"<< /JavaScript (app.alert('hidden')) >>")
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length "
        + str(len(compressed)).encode()
        + b" >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\n%%EOF\n"
    )


def _chmod_tree(path: Path) -> None:
    for root, dirs, files in os.walk(path):
        os.chmod(root, 0o777)
        for name in dirs:
            os.chmod(Path(root) / name, 0o777)
        for name in files:
            os.chmod(Path(root) / name, 0o666)


def main() -> int:
    docker = _require_docker()
    build = _run([docker, "build", "-t", IMAGE_TAG, str(SANDBOX_DIR)])
    if build.returncode != 0:
        print(build.stdout)
        print(build.stderr, file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="aetd-sandbox-") as temp:
        jobs_dir = Path(temp) / "jobs"
        inbox = jobs_dir / "inbox"
        results = jobs_dir / "results"
        inbox.mkdir(parents=True)
        results.mkdir(parents=True)
        job_id = "isolationtest1"
        (inbox / f"{job_id}.bin").write_bytes(_pdf_with_compressed_js())
        job = {
            "protocol_version": 1,
            "job_id": job_id,
            "kind": "document",
            "filename": "probe.pdf",
            "payload_file": f"{job_id}.bin",
        }
        (inbox / f"{job_id}.json").write_text(json.dumps(job), encoding="utf-8")
        _chmod_tree(jobs_dir)

        run = _run(
            [
                docker,
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:size=64m,noexec,nosuid,nodev",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "512m",
                "--pids-limit",
                "128",
                "--cpus",
                "1",
                "-v",
                f"{jobs_dir}:/data/jobs",
                IMAGE_TAG,
                "python",
                "worker.py",
                "--once",
            ],
            timeout=120,
        )
        if run.returncode != 0:
            print(run.stdout)
            print(run.stderr, file=sys.stderr)
            return 1
        result_path = results / f"{job_id}.json"
        if not result_path.is_file():
            print("sandbox did not write a result file", file=sys.stderr)
            return 1
        result = json.loads(result_path.read_text(encoding="utf-8"))
        codes = {item.get("code") for item in result.get("findings", [])}
        if result.get("status") != "ok" or "sandbox_pdf_javascript" not in codes:
            print(f"unexpected sandbox result: {result}", file=sys.stderr)
            return 1
        if (inbox / f"{job_id}.json").exists() or (inbox / f"{job_id}.bin").exists():
            print("sandbox did not consume the job inputs", file=sys.stderr)
            return 1
        print(f"sandbox job ok: {sorted(codes)}")

    # Verify the container cannot open a network connection.
    start = _run(
        [
            docker,
            "run",
            "-d",
            "--rm",
            "--name",
            CONTAINER_NAME,
            "--network",
            "none",
            "--entrypoint",
            "python",
            IMAGE_TAG,
            "-c",
            "import time; time.sleep(30)",
        ],
        timeout=60,
    )
    if start.returncode != 0:
        print(start.stderr, file=sys.stderr)
        return 1
    try:
        probe = _run(
            [
                docker,
                "exec",
                CONTAINER_NAME,
                "python",
                "-c",
                "import socket, sys; s = socket.socket(); s.settimeout(2); "
                "sys.exit(0 if s.connect_ex(('1.1.1.1', 53)) == 0 else 1)",
            ],
            timeout=30,
        )
        if probe.returncode == 0:
            print("sandbox container unexpectedly reached the network", file=sys.stderr)
            return 1
        print("sandbox network confirmed blocked")
    finally:
        _run([docker, "rm", "-f", CONTAINER_NAME], timeout=30)

    print("SANDBOX_ISOLATION_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
