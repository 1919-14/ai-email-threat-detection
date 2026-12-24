"""Read-only threat report endpoints (analyst + admin)."""

from __future__ import annotations

from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import owned_scope_user_id, require_user
from app.db.base import get_db
from app.db.models import Analyst, Email, MailAccount, ThreatReport
from app.explanations.service import ExplanationService, get_explanation_service
from app.feedback.service import create_feedback
from app.reports.read import get_report_detail, list_reports
from app.schemas.feedback import FeedbackCreate, FeedbackOut
from app.schemas.report import ExplanationOut, ReportDetailOut, ReportListOut

router = APIRouter(prefix="/reports", tags=["reports"])

RiskLevel = Literal["low", "medium", "high", "critical"]


def _require_visible_report(db: Session, report_id: int, user: Analyst) -> None:
    statement = select(ThreatReport.report_id).where(ThreatReport.report_id == report_id)
    if user.role != "admin":
        statement = (
            statement.join(Email, Email.email_id == ThreatReport.email_id)
            .join(MailAccount, MailAccount.account_id == Email.account_id)
            .where(MailAccount.owner_user_id == user.analyst_id)
        )
    if db.scalar(statement) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")


@router.get("", response_model=ReportListOut)
def list_reports_endpoint(
    level: RiskLevel | None = Query(default=None, description="Filter by risk level"),
    date_from: date | None = Query(default=None, description="Inclusive earliest date"),
    date_to: date | None = Query(default=None, description="Inclusive latest date"),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    folder: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> ReportListOut:
    if date_from is not None and date_to is not None and date_to < date_from:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="date_to must not be before date_from",
        )
    items, total = list_reports(
        db,
        level=level,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
        owner_user_id=owned_scope_user_id(current_user),
        folder=folder,
        search=search,
    )
    return ReportListOut(items=items, total=total, limit=limit, offset=offset)


@router.get("/{report_id}", response_model=ReportDetailOut)
def get_report_endpoint(
    report_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> ReportDetailOut:
    detail = get_report_detail(db, report_id, owner_user_id=owned_scope_user_id(current_user))
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return detail


@router.post("/{report_id}/explain", response_model=ExplanationOut)
def explain_report_endpoint(
    report_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
    service: ExplanationService = Depends(get_explanation_service),
) -> ExplanationOut:
    _require_visible_report(db, report_id, current_user)
    result = service.explain(report_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return ExplanationOut(
        report_id=result.report_id,
        explanation_text=result.explanation_text,
        llm_model=result.llm_model,
        cached=result.cached,
        created_at=result.created_at,
    )


@router.post(
    "/{report_id}/feedback",
    response_model=FeedbackOut,
    status_code=status.HTTP_201_CREATED,
)
def create_feedback_endpoint(
    report_id: int,
    payload: FeedbackCreate,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> FeedbackOut:
    _require_visible_report(db, report_id, current_user)
    row = create_feedback(
        db,
        report_id=report_id,
        analyst_id=current_user.analyst_id,
        label=payload.label,
        comment=payload.comment,
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    db.commit()
    db.refresh(row)
    return FeedbackOut(
        feedback_id=row.feedback_id,
        report_id=row.report_id,
        analyst_id=row.analyst_id,
        label=row.label,
        comment=row.comment,
        created_at=row.created_at,
    )
