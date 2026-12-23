from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from app.intel.sandbox import (
    MAX_SANDBOX_BYTES,
    PROTOCOL_VERSION,
    SandboxClient,
    SandboxError,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER_PATH = REPO_ROOT / "sandbox" / "worker.py"
COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"
SANDBOX_DOCKERFILE = REPO_ROOT / "sandbox" / "Dockerfile"


def _load_worker() -> ModuleType:
    spec = importlib.util.spec_from_file_location("aetd_sandbox_worker", WORKER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WORKER = _load_worker()


def _zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _compressed_js_pdf() -> bytes:
    compressed = zlib.compress(b"<< /JavaScript (app.alert('hidden')) >>")
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length "
        + str(len(compressed)).encode()
        + b" >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\n%%EOF\n"
    )


def _client(tmp_path: Path, **kwargs: Any) -> SandboxClient:
    return SandboxClient(tmp_path / "jobs", timeout=2.0, poll_interval=0.01, **kwargs)


def test_client_and_worker_process_pdf_job_end_to_end(tmp_path: Path) -> None:
    client = _client(tmp_path)
    data = _compressed_js_pdf()
    job_id = client.submit_job("invoice.pdf", data, kind="document")
    inbox_job = client.inbox / f"{job_id}.json"
    assert inbox_job.is_file()
    assert (client.inbox / f"{job_id}.bin").read_bytes() == data
    job = json.loads(inbox_job.read_text(encoding="utf-8"))
    assert job["protocol_version"] == PROTOCOL_VERSION
    assert job["sha256"] == job["sha256"].lower()
    assert len(job["sha256"]) == 64

    result = WORKER.process_job(inbox_job, client.results)
    assert result["status"] == "ok"
    assert result["job_id"] == job_id
    assert result["worker"] == "sandbox-python"
    assert result["analysis"]["pdf"]["javascript"] is True
    codes = {item["code"] for item in result["findings"]}
    assert "sandbox_pdf_javascript" in codes
    assert not inbox_job.exists()
    assert not (client.inbox / f"{job_id}.bin").exists()

    polled = client.wait_for_result(job_id)
    assert polled.status == "ok"
    assert polled.findings and polled.findings[0]["code"] == "sandbox_pdf_javascript"


def test_worker_detects_macro_entries_and_high_entropy(tmp_path: Path) -> None:
    client = _client(tmp_path)
    macro_doc = _zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/vbaProject.bin": b"macro-bytes",
        }
    )
    job_id = client.submit_job("offer.docx", macro_doc)
    WORKER.process_job(client.inbox / f"{job_id}.json", client.results)
    result = client.wait_for_result(job_id)
    assert result.status == "ok"
    assert "sandbox_office_macro_project" in {item["code"] for item in result.findings}
    assert result.analysis["zip"]["macro_entries"] == ["word/vbaProject.bin"]

    # Deterministic pseudo-random bytes (avoid relying on random module ordering).
    noisy = bytes((index * 73 + 19) % 256 for index in range(8192))
    noise_id = client.submit_job("payload.bin", noisy)
    WORKER.process_job(client.inbox / f"{noise_id}.json", client.results)
    noise = client.wait_for_result(noise_id)
    assert noise.status == "ok"
    assert "sandbox_high_entropy" in {item["code"] for item in noise.findings}


def test_worker_handles_clean_files_and_rejects_bad_jobs(tmp_path: Path) -> None:
    client = _client(tmp_path)
    clean_id = client.submit_job("notes.txt", b"hello team, meeting notes at 10am")
    WORKER.process_job(client.inbox / f"{clean_id}.json", client.results)
    clean = client.wait_for_result(clean_id)
    assert clean.status == "ok"
    assert clean.findings == ()

    # Unsupported kind.
    unsupported_id = client.submit_job("x.pdf", b"%PDF-1.4", kind="executable")
    WORKER.process_job(client.inbox / f"{unsupported_id}.json", client.results)
    assert client.wait_for_result(unsupported_id).status == "unsupported"

    # Missing payload.
    job_path = client.inbox / "missingpayload.json"
    job_path.write_text(
        json.dumps(
            {
                "protocol_version": PROTOCOL_VERSION,
                "job_id": "missingpayload",
                "payload_file": "missingpayload.bin",
                "kind": "document",
            }
        ),
        encoding="utf-8",
    )
    result = WORKER.process_job(job_path, client.results)
    assert result["status"] == "error"
    assert result["detail"] == "payload_missing"

    # Path traversal attempt in payload_file is rejected without reading outside inbox.
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    traversal = client.inbox / "traversal.json"
    traversal.write_text(
        json.dumps(
            {
                "protocol_version": PROTOCOL_VERSION,
                "job_id": "traversal",
                "payload_file": "../outside.txt",
                "kind": "document",
            }
        ),
        encoding="utf-8",
    )
    result = WORKER.process_job(traversal, client.results)
    assert result["status"] == "error"
    assert result["detail"] == "invalid_payload_path"
    assert outside.exists()

    # Corrupt job JSON still yields an error result.
    corrupt = client.inbox / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    result = WORKER.process_job(corrupt, client.results)
    assert result["status"] == "error"
    assert result["detail"] == "invalid_job_json"

    # Wrong protocol version.
    wrong_version = client.inbox / "oldproto.json"
    wrong_version.write_text(
        json.dumps({"protocol_version": 99, "job_id": "oldproto"}), encoding="utf-8"
    )
    assert WORKER.process_job(wrong_version, client.results)["detail"] == (
        "unsupported_protocol_version"
    )


def test_worker_catches_handler_timeout_and_exception(tmp_path: Path) -> None:
    client = _client(tmp_path)
    worker = WORKER

    def exploding(_filename: str, _data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        raise RuntimeError("boom")

    job_id = client.submit_job("boom.pdf", b"%PDF-1.4")
    result = worker.process_job(client.inbox / f"{job_id}.json", client.results, handler=exploding)
    assert result["status"] == "error"
    assert result["detail"] == "handler_error:RuntimeError"

    def slow(_filename: str, _data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        raise worker.JobTimeout("too slow")

    slow_id = client.submit_job("slow.pdf", b"%PDF-1.4")
    result = worker.process_job(client.inbox / f"{slow_id}.json", client.results, handler=slow)
    assert result["status"] == "timeout"
    assert result["detail"] == "job_time_limit_exceeded"


def test_sandbox_client_validation_and_timeout(tmp_path: Path) -> None:
    client = _client(tmp_path)
    with pytest.raises(SandboxError) as empty:
        client.submit_job("empty.bin", b"")
    assert empty.value.reason == "empty_attachment"

    with pytest.raises(SandboxError) as too_large:
        client.submit_job("big.bin", b"x" * (MAX_SANDBOX_BYTES + 1))
    assert too_large.value.reason == "attachment_too_large"

    with pytest.raises(SandboxError) as bad_id:
        client.submit_job("x.bin", b"data", job_id="../evil")
    assert bad_id.value.reason == "invalid_job_id"

    now = [0.0]
    slept: list[float] = []

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    waiting = SandboxClient(
        tmp_path / "jobs2",
        timeout=0.05,
        poll_interval=0.02,
        clock=lambda: now[0],
        sleep=fake_sleep,
    )
    job_id = waiting.submit_job("never.bin", b"data")
    with pytest.raises(SandboxError) as timeout:
        waiting.wait_for_result(job_id)
    assert timeout.value.reason == "timeout"
    assert sum(slept) >= 0.05

    # Invalid result JSON is rejected.
    waiting.results.mkdir(parents=True, exist_ok=True)
    (waiting.results / f"{job_id}.json").write_text("{broken", encoding="utf-8")
    with pytest.raises(SandboxError) as invalid:
        waiting.wait_for_result(job_id)
    assert invalid.value.reason == "invalid_result"

    # Mismatched job id is rejected.
    (waiting.results / f"{job_id}.json").write_text(
        json.dumps({"job_id": "different", "status": "ok"}), encoding="utf-8"
    )
    with pytest.raises(SandboxError) as mismatch:
        waiting.wait_for_result(job_id)
    assert mismatch.value.reason == "invalid_result"

    waiting.cleanup(job_id)
    assert not (waiting.results / f"{job_id}.json").exists()


def test_sandbox_client_analyze_round_trip_cleanup(tmp_path: Path) -> None:
    client = _client(tmp_path)
    job_id = client.submit_job("report.pdf", b"%PDF-1.4\n%%EOF\n")
    WORKER.process_job(client.inbox / f"{job_id}.json", client.results)
    result = client.wait_for_result(job_id)
    assert result.status == "ok"
    assert result.job_id == job_id
    client.cleanup(job_id)
    assert not (client.results / f"{job_id}.json").exists()


def _sandbox_compose_block(text: str) -> str:
    lines = text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.strip() == "sandbox:")
    block = [lines[start]]
    for line in lines[start + 1 :]:
        if line and not line.startswith("    "):
            break
        block.append(line)
    return "\n".join(block)


def test_compose_sandbox_isolation_configuration() -> None:
    compose = COMPOSE_PATH.read_text(encoding="utf-8")
    block = _sandbox_compose_block(compose)

    assert "network_mode: none" in block
    assert "networks:" not in block
    assert "read_only: true" in block
    assert "/tmp" in block and "tmpfs:" in block
    assert "cap_drop: [ALL]" in block
    assert 'security_opt: ["no-new-privileges:true"]' in block
    assert "mem_limit:" in block
    assert "pids_limit:" in block
    assert "cpus:" in block
    assert "ports:" not in block
    assert "docker.sock" not in compose
    assert "SANDBOX_ENABLED" in compose

    dockerfile = SANDBOX_DOCKERFILE.read_text(encoding="utf-8")
    assert "USER sandbox" in dockerfile
    assert "useradd --system" in dockerfile
    assert "/data/jobs" in dockerfile


def test_sandbox_worker_has_no_network_code() -> None:
    source = WORKER_PATH.read_text(encoding="utf-8")
    for forbidden in (
        "import socket",
        "import requests",
        "import urllib",
        "import http",
        "httpx",
        "subprocess",
        "docker.sock",
        "os.system",
        "eval(",
        "exec(",
    ):
        assert forbidden not in source


@pytest.mark.docker
def test_sandbox_container_runtime_isolation_optional() -> None:
    if os.environ.get("RUN_DOCKER_TESTS") != "1":
        pytest.skip("set RUN_DOCKER_TESTS=1 to run Docker sandbox isolation checks")
    script = REPO_ROOT / "scripts" / "verify_sandbox_isolation.py"
    completed = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
