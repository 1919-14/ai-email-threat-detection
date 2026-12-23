"""Create feedback rows and export them as CSV/JSON (safe for spreadsheets)."""

from __future__ import annotations

import csv
import io
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Analyst, Email, Feedback, ThreatReport

CSV_COLUMNS = (
    "feedback_id",
    "report_id",
    "email_id",
    "label",
    "comment",
    "created_at",
    "risk_level",
    "risk_score",
    "is_incomplete",
    "analyst_id",
    "analyst_email",
)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class FeedbackExportRow:
    feedback_id: int
    report_id: int
    email_id: int
    label: str
    comment: str | None
    created_at: str
    risk_level: str
    risk_score: float
    is_incomplete: bool
    analyst_id: int
    analyst_email: str


def _iso(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.isoformat(timespec="seconds")


def create_feedback(
    session: Session,
    *,
    report_id: int,
    analyst_id: int,
    label: str,
    comment: str | None = None,
) -> Feedback | None:
    """Save one feedback row for an existing report; returns None if report is missing."""
    report = session.get(ThreatReport, report_id)
    if report is None:
        return None
    cleaned = comment.strip() if isinstance(comment, str) else None
    if cleaned == "":
        cleaned = None
    row = Feedback(
        report_id=report_id,
        analyst_id=analyst_id,
        label=label,
        comment=cleaned,
    )
    session.add(row)
    session.flush()
    return row


def list_feedback_rows(session: Session) -> list[FeedbackExportRow]:
    rows = session.execute(
        select(Feedback, ThreatReport, Email, Analyst)
        .join(ThreatReport, ThreatReport.report_id == Feedback.report_id)
        .join(Email, Email.email_id == ThreatReport.email_id)
        .join(Analyst, Analyst.analyst_id == Feedback.analyst_id)
        .order_by(Feedback.feedback_id.asc())
    ).all()
    result: list[FeedbackExportRow] = []
    for feedback, report, email_row, analyst in rows:
        try:
            score = float(report.risk_score)
        except (TypeError, ValueError):
            score = 0.0
        result.append(
            FeedbackExportRow(
                feedback_id=feedback.feedback_id,
                report_id=report.report_id,
                email_id=email_row.email_id,
                label=feedback.label,
                comment=feedback.comment,
                created_at=_iso(feedback.created_at),
                risk_level=report.risk_level,
                risk_score=score,
                is_incomplete=bool(report.is_incomplete),
                analyst_id=analyst.analyst_id,
                analyst_email=analyst.email,
            )
        )
    return result


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def feedback_to_csv(rows: list[FeedbackExportRow]) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        data = asdict(row)
        writer.writerow(
            [
                _csv_safe(data["feedback_id"]),
                _csv_safe(data["report_id"]),
                _csv_safe(data["email_id"]),
                _csv_safe(data["label"]),
                _csv_safe(data["comment"]),
                _csv_safe(data["created_at"]),
                _csv_safe(data["risk_level"]),
                _csv_safe(data["risk_score"]),
                _csv_safe(str(data["is_incomplete"]).lower()),
                _csv_safe(data["analyst_id"]),
                _csv_safe(data["analyst_email"]),
            ]
        )
    return buffer.getvalue()
