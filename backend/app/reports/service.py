"""Persist ThreatReport + four AnalysisResult rows (idempotent per email)."""

from __future__ import annotations

from collections.abc import Mapping
from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AnalysisResult, Email, ThreatReport
from app.schemas.verdict import VERDICT_MODULES, Verdict
from app.scoring.risk import ScoreResult

MAX_SUMMARY_CHARS = 2000


def build_summary(
    verdicts: Mapping[str, Verdict],
    score: ScoreResult,
) -> str:
    """Short deterministic summary: score, level, each module verdict, INCOMPLETE note."""
    parts = [
        f"Risk {score.risk_score} ({score.risk_level})"
        + (" [INCOMPLETE]" if score.is_incomplete else "")
        + "."
    ]
    module_bits: list[str] = []
    for module in VERDICT_MODULES:
        verdict = verdicts.get(module)
        if verdict is None:
            module_bits.append(f"{module}=missing")
        else:
            module_bits.append(f"{module}={verdict.label} ({verdict.score:.2f}, {verdict.status})")
    parts.append("Modules: " + ", ".join(module_bits) + ".")
    failed = [
        module
        for module in VERDICT_MODULES
        if verdicts.get(module) is None or verdicts[module].status == "failed"
    ]
    if failed:
        parts.append(
            "INCOMPLETE: " + ", ".join(failed) + " failed or missing; analysis is not safe."
        )
    if score.overrides_applied:
        parts.append("Overrides: " + ", ".join(score.overrides_applied) + ".")
    return " ".join(parts)[:MAX_SUMMARY_CHARS]


def _verdict_payload(verdict: Verdict) -> list[dict[str, str]]:
    return [
        {"code": item.code, "severity": item.severity, "detail": item.detail}
        for item in verdict.evidence
    ]


def _score_decimal(value: float) -> Decimal:
    capped = min(1.0, max(0.0, value))
    return Decimal(str(capped)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)


def persist_report(
    session: Session,
    email_row: Email,
    verdicts: Mapping[str, Verdict],
    score: ScoreResult,
    *,
    summary: str | None = None,
) -> ThreatReport:
    """Create or update the single report for ``email_row`` and its four results."""
    report = session.scalar(select(ThreatReport).where(ThreatReport.email_id == email_row.email_id))
    text = summary if summary is not None else build_summary(verdicts, score)
    if report is None:
        report = ThreatReport(
            email_id=email_row.email_id,
            risk_score=score.risk_score,
            risk_level=score.risk_level,
            is_incomplete=score.is_incomplete,
            summary=text,
        )
        session.add(report)
    else:
        report.risk_score = score.risk_score
        report.risk_level = score.risk_level
        report.is_incomplete = score.is_incomplete
        report.summary = text
    session.flush()

    existing = session.scalars(
        select(AnalysisResult).where(AnalysisResult.report_id == report.report_id)
    ).all()
    for row in existing:
        session.delete(row)
    session.flush()

    for module in VERDICT_MODULES:
        verdict = verdicts.get(module)
        if verdict is None:
            continue
        session.add(
            AnalysisResult(
                report_id=report.report_id,
                module=module,
                status=verdict.status,
                verdict=verdict.label[:40],
                score=_score_decimal(verdict.score),
                evidence=_verdict_payload(verdict),
                model_version=verdict.model_version[:80],
            )
        )
    session.flush()
    return report
