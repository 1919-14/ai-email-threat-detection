"""Feedback export endpoint (CSV/JSON)."""

from __future__ import annotations

from dataclasses import asdict
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.db.base import get_db
from app.db.models import Analyst
from app.feedback.service import feedback_to_csv, list_feedback_rows
from app.schemas.feedback import FeedbackExportOut, FeedbackExportRowOut

router = APIRouter(prefix="/feedback", tags=["feedback"])


@router.get("/export")
def export_feedback_endpoint(
    format: Literal["csv", "json"] = Query(default="csv"),
    _analyst: Analyst = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> Response:
    rows = list_feedback_rows(db)
    if format == "json":
        payload = FeedbackExportOut(
            items=[FeedbackExportRowOut(**asdict(row)) for row in rows],
            total=len(rows),
        )
        return JSONResponse(
            content=payload.model_dump(mode="json"),
            headers={"Content-Disposition": 'attachment; filename="feedback.json"'},
        )
    return Response(
        content=feedback_to_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="feedback.csv"'},
    )
