from __future__ import annotations

import base64
import io
import logging
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any, ClassVar

import pytest
from app.analyzers.base import Analyzer
from app.analyzers.context import EmailContext
from app.core.config import get_settings
from app.db.models import AnalysisResult, Attachment, Email, MailAccount, ThreatReport
from app.ingest.service import ingest_raw_email
from app.ingest.storage import RawMailStore
from app.reports.pipeline import (
    analyze_module_with_session,
    finalize_report_with_session,
    prepare_analysis_with_session,
    run_analysis_pipeline,
)
from app.reports.service import build_summary, persist_report
from app.schemas.verdict import VERDICT_MODULES, Verdict
from app.scoring.risk import RiskScorer, risk_level_for
from app.workers import tasks
from sqlalchemy import func, select
from sqlalchemy.orm import Session

RISK_KEYS = {"email_id", "status", "report_id", "risk_score", "risk_level", "is_incomplete"}


def _b64(data: bytes) -> str:
    return base64.encodebytes(data).decode("ascii").replace("\n", "\r\n").strip()


def _phish_email() -> bytes:
    pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    return (
        "From: Attacker <attacker@evil.example>\r\n"
        "To: victim@example.test\r\n"
        "Subject: URGENT: account will be suspended\r\n"
        "Message-ID: <pipeline-1@evil.example>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix"\r\n'
        "\r\n"
        "--mix\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n'
        "\r\n"
        "<p>Your account will be suspended within 24 hours. Verify your account "
        "password immediately and pay the overdue invoice.</p>"
        '<a href="https://evil.example/login">https://www.paypal.com/signin</a>\r\n'
        "--mix\r\n"
        'Content-Type: application/pdf; name="invoice.pdf"\r\n'
        'Content-Disposition: attachment; filename="invoice.pdf"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{_b64(pdf)}\r\n"
        "--mix--\r\n"
    ).encode()


def _clean_email() -> bytes:
    return (
        b"From: teammate@example.test\r\n"
        b"To: victim@example.test\r\n"
        b"Subject: Meeting notes\r\n"
        b"Message-ID: <pipeline-clean@example.test>\r\n"
        b"\r\n"
        b"Hi team, please find the meeting notes attached. Thanks, Alice.\r\n"
    )


def _zip_bomb_email() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.txt", b"0" * (5 * 1024 * 1024))
    return (
        "From: attacker@evil.example\r\n"
        "Subject: Bomb\r\n"
        "Message-ID: <pipeline-bomb@evil.example>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix"\r\n'
        "\r\n"
        "--mix\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "See attached.\r\n"
        "--mix\r\n"
        'Content-Type: application/zip; name="bomb.zip"\r\n'
        'Content-Disposition: attachment; filename="bomb.zip"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{_b64(buffer.getvalue())}\r\n"
        "--mix--\r\n"
    ).encode()


class CrashingLinkAnalyzer(Analyzer):
    module: ClassVar[Any] = "link"

    def analyze(self, email: EmailContext) -> Verdict:
        raise RuntimeError("link analyzer exploded with sensitive-ish text")


@pytest.fixture
def mail_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    target = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(target))
    get_settings.cache_clear()
    yield target
    get_settings.cache_clear()


def _ingest(session: Session, raw: bytes) -> Email:
    account = MailAccount(provider="eml", address="pipeline@example.test", auth_type="none")
    session.add(account)
    session.flush()
    result = ingest_raw_email(
        session,
        account,
        raw,
        store=RawMailStore(get_settings().mail_store_dir),
    )
    return result.email


def _report_rows(session: Session) -> list[ThreatReport]:
    return list(session.scalars(select(ThreatReport)).all())


def _result_rows(session: Session, report_id: int) -> list[AnalysisResult]:
    return list(
        session.scalars(
            select(AnalysisResult)
            .where(AnalysisResult.report_id == report_id)
            .order_by(AnalysisResult.result_id)
        ).all()
    )


def test_run_analysis_pipeline_persists_report_and_is_idempotent(
    db_session: Session, mail_store: Path
) -> None:
    email_row = _ingest(db_session, _phish_email())
    assert email_row.status == "fetched"

    first = run_analysis_pipeline(db_session, email_row.email_id)

    assert set(first) == RISK_KEYS
    assert first["status"] == "done"
    assert isinstance(first["report_id"], int)
    assert first["is_incomplete"] is False
    assert first["risk_score"] > 0
    assert first["risk_level"] == risk_level_for(Decimal(str(first["risk_score"])))
    assert first["risk_score"] == pytest.approx(first["risk_score"], abs=0.01)

    db_session.refresh(email_row)
    assert email_row.status == "done"
    assert email_row.parse_error is None
    reports = _report_rows(db_session)
    assert len(reports) == 1
    report = reports[0]
    assert report.report_id == first["report_id"]
    assert report.risk_level == first["risk_level"]
    assert float(report.risk_score) == pytest.approx(first["risk_score"], abs=0.01)
    assert report.is_incomplete is False
    assert report.summary is not None
    assert "INCOMPLETE" not in report.summary
    assert "text=" in report.summary and "document=" in report.summary
    assert "password" not in report.summary.lower()

    rows = _result_rows(db_session, report.report_id)
    assert [row.module for row in rows] == list(VERDICT_MODULES)
    assert all(row.status in {"ok", "partial", "skipped"} for row in rows)
    assert all(row.score is not None and Decimal("0") <= row.score <= Decimal("1") for row in rows)
    assert all(
        row.model_version
        == {
            "text": "tfidf-logreg-v1",
            "link": "link-agent-v1",
            "image": "image-static-v1",
            "document": "document-static-v1",
        }[row.module]
        for row in rows
    )
    by_module = {row.module: row for row in rows}
    assert by_module["text"].status == "ok"
    assert by_module["text"].verdict in {"suspicious", "malicious"}
    text_evidence = by_module["text"].evidence
    assert isinstance(text_evidence, list)
    assert any(item["code"] == "text_model_score" for item in text_evidence)
    link_evidence = by_module["link"].evidence
    assert isinstance(link_evidence, list)
    link_codes = {item["code"] for item in link_evidence}
    assert "link_domain_mismatch" in link_codes
    assert by_module["document"].verdict == "clean"

    # Running again updates the same report and replaces the four result rows.
    email_row.body = "Completely clean follow-up text without links."
    db_session.flush()
    second = run_analysis_pipeline(db_session, email_row.email_id)

    assert second["report_id"] == first["report_id"]
    assert second["status"] == "done"
    assert second["is_incomplete"] is False
    assert second["risk_score"] < first["risk_score"]
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 1
    refreshed_rows = _result_rows(db_session, first["report_id"])
    assert [row.module for row in refreshed_rows] == list(VERDICT_MODULES)
    assert db_session.scalar(select(func.count()).select_from(AnalysisResult)) == 4
    refreshed_report = db_session.get(ThreatReport, first["report_id"])
    assert refreshed_report is not None
    assert float(refreshed_report.risk_score) == pytest.approx(second["risk_score"], abs=0.01)


def test_crashing_analyzer_yields_failed_result_and_incomplete_report(
    db_session: Session,
    mail_store: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    email_row = _ingest(db_session, _phish_email())

    with caplog.at_level(logging.ERROR, logger="app.analyzers.base"):
        result = run_analysis_pipeline(
            db_session,
            email_row.email_id,
            analyzers={"link": CrashingLinkAnalyzer()},
        )

    assert result["status"] == "done"
    assert result["is_incomplete"] is True
    assert result["report_id"] is not None
    report = db_session.get(ThreatReport, result["report_id"])
    assert report is not None
    assert report.is_incomplete is True
    assert report.summary is not None and "INCOMPLETE" in report.summary

    rows = _result_rows(db_session, report.report_id)
    assert [row.module for row in rows] == list(VERDICT_MODULES)
    by_module = {row.module: row for row in rows}
    crashed = by_module["link"]
    assert crashed.status == "failed"
    assert crashed.verdict == "incomplete"
    assert crashed.score == Decimal("0.0000")
    assert crashed.evidence == [
        {
            "code": "analyzer_error",
            "severity": "high",
            "detail": "Analyzer raised RuntimeError",
        }
    ]
    # The other three analyzers still produced normal results.
    assert by_module["text"].status == "ok"
    assert by_module["document"].status == "ok"
    assert by_module["image"].status == "skipped"

    assert any(record.getMessage() == "analyzer_failed" for record in caplog.records)
    assert "exploded" not in caplog.text


def test_finalize_handles_missing_and_invalid_module_payloads(
    db_session: Session, mail_store: Path
) -> None:
    email_row = _ingest(db_session, _clean_email())
    prepared = prepare_analysis_with_session(db_session, email_row.email_id)
    assert prepared["status"] == "analyzing"

    text_payload = analyze_module_with_session(db_session, email_row.email_id, "text")
    link_payload = analyze_module_with_session(db_session, email_row.email_id, "link")
    payloads = [
        text_payload,
        "not-a-verdict",
        {"module": "image", "status": "ok"},  # invalid shape
        link_payload,  # wrong module for the document slot
    ]

    result = finalize_report_with_session(db_session, email_row.email_id, payloads)

    assert result["status"] == "done"
    assert result["is_incomplete"] is True
    report = db_session.get(ThreatReport, result["report_id"])
    assert report is not None and report.is_incomplete is True
    rows = _result_rows(db_session, report.report_id)
    assert [row.module for row in rows] == list(VERDICT_MODULES)
    by_module = {row.module: row for row in rows}
    assert by_module["text"].status == "ok"
    assert by_module["link"].status == "skipped"  # clean email has no links
    assert by_module["image"].status == "failed"
    assert by_module["image"].evidence is not None
    assert by_module["image"].evidence[0]["code"] == "invalid_module_result"
    assert by_module["document"].status == "failed"
    assert by_module["document"].evidence is not None
    assert by_module["document"].evidence[0]["code"] == "missing_module_result"


def test_failed_parse_creates_incomplete_report_and_never_reports_safe(
    db_session: Session, mail_store: Path
) -> None:
    email_row = _ingest(db_session, _zip_bomb_email())

    result = run_analysis_pipeline(db_session, email_row.email_id)

    assert result["status"] == "failed"
    assert result["is_incomplete"] is True
    assert result["risk_score"] == 0.0
    assert result["risk_level"] == "low"
    db_session.refresh(email_row)
    assert email_row.status == "failed"
    report = db_session.get(ThreatReport, result["report_id"])
    assert report is not None and report.is_incomplete is True
    rows = _result_rows(db_session, report.report_id)
    assert [row.module for row in rows] == list(VERDICT_MODULES)
    for row in rows:
        assert row.status == "failed"
        assert row.verdict == "incomplete"
        assert row.evidence is not None
        assert row.evidence[0]["code"] == "email_parse_failed"
        assert "zip_bomb" in row.evidence[0]["detail"]
    assert db_session.scalar(select(func.count()).select_from(Attachment)) == 0
    assert "INCOMPLETE" in (report.summary or "")

    # Re-running on the already-failed email stays honest and updates the same report.
    again = run_analysis_pipeline(db_session, email_row.email_id)
    assert again["status"] == "failed"
    assert again["report_id"] == result["report_id"]
    assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 1
    assert db_session.scalar(select(func.count()).select_from(AnalysisResult)) == 4


def test_unreadable_attachment_marks_report_incomplete(
    db_session: Session, mail_store: Path
) -> None:
    email_row = _ingest(db_session, _phish_email())
    # Simulate an attachment whose stored file disappeared before analysis.
    first_report = run_analysis_pipeline(db_session, email_row.email_id)
    assert first_report["is_incomplete"] is False
    attachment = db_session.scalar(select(Attachment))
    assert attachment is not None and attachment.file_path is not None
    Path(attachment.file_path).unlink()

    second_report = run_analysis_pipeline(db_session, email_row.email_id)
    assert second_report["is_incomplete"] is True
    report = db_session.get(ThreatReport, second_report["report_id"])
    assert report is not None and report.is_incomplete is True
    rows = _result_rows(db_session, report.report_id)
    document_row = next(row for row in rows if row.module == "document")
    assert document_row.status == "failed"
    assert document_row.evidence is not None
    assert document_row.evidence[0]["code"] == "document_unreadable_attachment"


def test_prepare_and_module_edge_cases(db_session: Session, mail_store: Path) -> None:
    assert prepare_analysis_with_session(db_session, 999_999) == {
        "email_id": 999_999,
        "status": "not_found",
        "report_id": None,
        "risk_score": None,
        "risk_level": None,
        "is_incomplete": None,
    }
    assert finalize_report_with_session(db_session, 999_999, [])["status"] == "not_found"
    assert run_analysis_pipeline(db_session, 999_999)["status"] == "not_found"

    missing_payload = analyze_module_with_session(db_session, 999_999, "text")
    assert missing_payload["status"] == "failed"
    assert missing_payload["evidence"][0]["code"] == "email_not_found"

    with pytest.raises(ValueError, match="Unknown analyzer module"):
        analyze_module_with_session(db_session, 999_999, "audio")

    email_row = _ingest(db_session, _clean_email())

    unparsed_payload = analyze_module_with_session(db_session, email_row.email_id, "text")
    assert unparsed_payload["status"] == "failed"
    assert unparsed_payload["evidence"][0]["code"] == "email_not_parsed"

    # Analyzer instance for the wrong module is rejected loudly.
    class WrongModuleAnalyzer(Analyzer):
        module: ClassVar[Any] = "image"

        def analyze(self, email: EmailContext) -> Verdict:
            return Verdict(module="image", status="ok", label="clean", score=0.0)

    prepared = prepare_analysis_with_session(db_session, email_row.email_id)
    assert prepared["status"] == "analyzing"
    with pytest.raises(ValueError, match="Analyzer module mismatch"):
        analyze_module_with_session(
            db_session,
            email_row.email_id,
            "text",
            analyzer=WrongModuleAnalyzer(),
        )


def test_build_summary_and_persist_report_helpers(db_session: Session, mail_store: Path) -> None:
    def _verdict(module: str, *, status: str = "ok", score: float = 0.0) -> Verdict:
        return Verdict(
            module=module,  # type: ignore[arg-type]
            status=status,  # type: ignore[arg-type]
            label="test",
            score=score,
            model_version="test-v0",
        )

    def _all(**overrides: Verdict) -> dict[str, Verdict]:
        base = {module: _verdict(module) for module in VERDICT_MODULES}
        base.update(overrides)
        return base

    email_row = _ingest(db_session, _clean_email())
    verdicts = _all(
        text=_verdict("text", status="failed", score=0.0),
        link=_verdict("link", score=0.02),
    )
    score = RiskScorer().score(verdicts)
    summary = build_summary(verdicts, score)
    assert "[INCOMPLETE]" in summary
    assert "INCOMPLETE: text failed" in summary
    assert "text=test" in summary
    assert "link=test" in summary
    assert len(summary) <= 2000

    missing_verdicts = {"text": verdicts["text"]}
    missing_score = RiskScorer().score(missing_verdicts)
    missing_summary = build_summary(missing_verdicts, missing_score)
    assert "link=missing" in missing_summary
    assert "INCOMPLETE" in missing_summary

    report = persist_report(db_session, email_row, verdicts, score)
    payload = persist_report(db_session, email_row, verdicts, score)
    assert payload.report_id == report.report_id
    db_session.refresh(email_row)
    assert email_row.status == "fetched"  # persist_report itself does not change status


def test_analysis_canvas_and_task_options(monkeypatch: pytest.MonkeyPatch) -> None:
    canvas = tasks.build_analysis_canvas(42)
    header = canvas.tasks
    assert isinstance(header, tuple) and len(header) == 4
    assert [sig.task for sig in header] == ["app.workers.tasks.analyze_module"] * 4
    assert [sig.args for sig in header] == [(42, module) for module in VERDICT_MODULES]
    body = canvas.body
    assert body.task == "app.workers.tasks.finalize_report"
    assert body.args == (42,)

    settings = get_settings()
    assert tasks.analyze_module_task.name == "app.workers.tasks.analyze_module"
    assert tasks.analyze_module_task.max_retries == settings.analyzer_max_retries
    assert tasks.analyze_module_task.soft_time_limit == settings.analyzer_timeout_seconds
    assert tasks.analyze_module_task.time_limit == settings.analyzer_timeout_seconds + 5
    assert tasks.parse_email_task.name == "app.workers.tasks.parse_email"
    assert tasks.analyze_email_task.name == "app.workers.tasks.analyze_email"
    assert tasks.finalize_report_task.name == "app.workers.tasks.finalize_report"


def test_analyze_module_task_timeout_retry_and_exhausted_paths(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    task = tasks.analyze_module_task

    def _raise_soft(*args: Any, **kwargs: Any) -> Any:
        from celery.exceptions import SoftTimeLimitExceeded

        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(tasks, "analyze_module_with_session", _raise_soft)
    with caplog.at_level(logging.WARNING, logger="app.workers.tasks"):
        timeout_payload = task.run(7, "text")
    assert timeout_payload["module"] == "text"
    assert timeout_payload["status"] == "failed"
    assert timeout_payload["evidence"][0]["code"] == "analyzer_timeout"
    assert any(r.getMessage() == "analyzer_timeout" for r in caplog.records)

    def _raise_runtime(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("db blip")

    monkeypatch.setattr(tasks, "analyze_module_with_session", _raise_runtime)

    class RetryRequested(Exception):
        def __init__(self, exc: Exception, countdown: int) -> None:
            super().__init__("retry")
            self.exc = exc
            self.countdown = countdown

    def _fake_retry(*, exc: Exception, countdown: int) -> Any:
        raise RetryRequested(exc, countdown)

    monkeypatch.setattr(task, "retry", _fake_retry)
    task.push_request(retries=0)
    try:
        with pytest.raises(RetryRequested) as excinfo:
            task.run(7, "link")
        assert isinstance(excinfo.value.exc, RuntimeError)
        assert excinfo.value.countdown == 1
    finally:
        task.pop_request()

    task.push_request(retries=task.max_retries)
    try:
        with caplog.at_level(logging.ERROR, logger="app.workers.tasks"):
            exhausted = task.run(7, "link")
    finally:
        task.pop_request()
    assert exhausted["module"] == "link"
    assert exhausted["status"] == "failed"
    assert exhausted["evidence"][0]["code"] == "analyzer_error"
    assert "RuntimeError" in exhausted["evidence"][0]["detail"]
    assert any(r.getMessage() == "analyzer_task_failed" for r in caplog.records)


def test_analyze_email_task_fanout_and_finalize_and_parse_enqueue(
    db_session: Session, mail_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def scope() -> Iterator[Session]:
        yield db_session

    monkeypatch.setattr(tasks, "session_scope", scope)

    published: list[int] = []

    class FakeCanvas:
        def __init__(self, email_id: int) -> None:
            self.email_id = email_id

        def apply_async(self) -> None:
            published.append(self.email_id)

    monkeypatch.setattr(tasks, "build_analysis_canvas", FakeCanvas)

    email_row = _ingest(db_session, _phish_email())

    prepared = tasks.analyze_email_task(email_row.email_id)
    assert prepared["status"] == "analyzing"
    assert published == [email_row.email_id]
    db_session.refresh(email_row)
    assert email_row.status == "analyzing"

    payloads = [
        tasks.analyze_module_task.run(email_row.email_id, module) for module in VERDICT_MODULES
    ]
    assert all(payload["status"] != "failed" for payload in payloads)
    finalized = tasks.finalize_report_task(payloads, email_row.email_id)
    assert finalized["status"] == "done"
    assert finalized["is_incomplete"] is False
    db_session.refresh(email_row)
    assert email_row.status == "done"
    report = db_session.get(ThreatReport, finalized["report_id"])
    assert report is not None
    assert len(_result_rows(db_session, report.report_id)) == 4

    # A publish failure returns an error and never leaves the email stuck in analyzing.
    def _broken_canvas(email_id: int) -> Any:
        raise ConnectionError("broker down")

    monkeypatch.setattr(tasks, "build_analysis_canvas", _broken_canvas)
    failed_publish = tasks.analyze_email_task(email_row.email_id)
    assert failed_publish == {
        "email_id": email_row.email_id,
        "status": "error",
        "error": "ConnectionError",
    }
    db_session.refresh(email_row)
    assert email_row.status == "parsed"


def test_parse_email_task_enqueues_analysis_and_finalize_marks_failed_on_error(
    db_session: Session, mail_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def scope() -> Iterator[Session]:
        yield db_session

    monkeypatch.setattr(tasks, "session_scope", scope)
    calls: list[dict[str, Any]] = []

    class FakeEntryTask:
        def apply_async(self, **kwargs: Any) -> None:
            calls.append(kwargs)

    # enqueue_email_analysis publishes the entry task without retries.
    monkeypatch.setattr(tasks, "analyze_email_task", FakeEntryTask())

    email_row = _ingest(db_session, _clean_email())
    parsed = tasks.parse_email_task(email_row.email_id)
    assert parsed["status"] == "parsed"
    assert calls == [{"args": [email_row.email_id], "retry": False}]
    assert tasks.parse_email_task(999_999) == {"email_id": 999_999, "status": "not_found"}
    assert calls == [{"args": [email_row.email_id], "retry": False}]

    tasks.enqueue_email_analysis(11)
    assert calls == [
        {"args": [email_row.email_id], "retry": False},
        {"args": [11], "retry": False},
    ]

    # If finalize blows up, the email is marked failed rather than left analyzing.
    def _explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("finalize blew up")

    monkeypatch.setattr(tasks, "finalize_report_with_session", _explode)
    email_row.status = "analyzing"
    db_session.flush()
    failed = tasks.finalize_report_task([], email_row.email_id)
    assert failed == {
        "email_id": email_row.email_id,
        "status": "error",
        "error": "RuntimeError",
    }
    db_session.refresh(email_row)
    assert email_row.status == "failed"


def test_analyze_email_task_missing_and_parse_failed_emails(
    db_session: Session, mail_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def scope() -> Iterator[Session]:
        yield db_session

    monkeypatch.setattr(tasks, "session_scope", scope)

    missing = tasks.analyze_email_task(999_999)
    assert missing["status"] == "not_found"
    assert missing["email_id"] == 999_999

    bomb_row = _ingest(db_session, _zip_bomb_email())
    failed = tasks.analyze_email_task(bomb_row.email_id)
    assert failed["status"] == "failed"
    assert failed["is_incomplete"] is True
    assert failed["report_id"] is not None
    db_session.refresh(bomb_row)
    assert bomb_row.status == "failed"
    report = db_session.get(ThreatReport, failed["report_id"])
    assert report is not None and report.is_incomplete is True
    assert len(_result_rows(db_session, report.report_id)) == 4
