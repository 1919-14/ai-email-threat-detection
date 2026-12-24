"""Email upload endpoint (admin + analyst)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import owned_scope_user_id, require_user
from app.core.config import get_settings
from app.db.base import get_db
from app.db.models import Analyst, ThreatReport
from app.extraction.service import parse_and_extract_email
from app.ingest.service import get_or_create_upload_account, ingest_raw_email
from app.reports.read import get_email_detail, list_emails, recipient_suggestions
from app.schemas.email import EmailUploadOut
from app.schemas.report import EmailDetailOut, EmailListOut, RecipientSuggestionOut
from app.workers.tasks import enqueue_email_analysis

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/emails", tags=["emails"])

_READ_CHUNK_SIZE = 64 * 1024


@router.get("", response_model=EmailListOut)
def list_emails_endpoint(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    folder: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    unread: bool | None = Query(default=None),
    level: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    incomplete: bool | None = Query(default=None),
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> EmailListOut:
    items, total = list_emails(
        db,
        limit=limit,
        offset=offset,
        owner_user_id=owned_scope_user_id(current_user),
        folder=folder,
        search=search,
        unread=unread,
        level=level,
        incomplete=incomplete,
    )
    return EmailListOut(items=items, total=total, limit=limit, offset=offset)


@router.get("/recipient-suggestions", response_model=list[RecipientSuggestionOut])
def recipient_suggestions_endpoint(
    q: str = Query(default="", max_length=200),
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> list[RecipientSuggestionOut]:
    return recipient_suggestions(
        db,
        owner_user_id=owned_scope_user_id(current_user),
        query=q,
    )


@router.get("/{email_id}", response_model=EmailDetailOut)
def get_email_endpoint(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> EmailDetailOut:
    detail = get_email_detail(db, email_id, owner_user_id=owned_scope_user_id(current_user))
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")
    return detail


@router.post("/upload", response_model=EmailUploadOut, status_code=status.HTTP_201_CREATED)
async def upload_email(
    response: Response,
    file: UploadFile = File(...),
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> EmailUploadOut:
    """Accept a single ``.eml`` upload, enforcing the size limit while reading."""
    filename = (file.filename or "").strip()
    if not filename.lower().endswith(".eml"):
        await file.close()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Only .eml files are accepted",
        )

    max_bytes = get_settings().max_email_bytes
    buffer = bytearray()
    try:
        while True:
            chunk = await file.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            if len(buffer) + len(chunk) > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"Email exceeds the maximum size of {max_bytes} bytes",
                )
            buffer.extend(chunk)
    finally:
        await file.close()

    if not buffer:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Uploaded .eml file is empty",
        )

    account = get_or_create_upload_account(db, owner_user_id=current_user.analyst_id)
    result = ingest_raw_email(db, account, bytes(buffer))
    if result.email.status == "fetched":
        parse_and_extract_email(db, result.email)
    db.commit()
    db.refresh(result.email)

    if not result.created:
        response.status_code = status.HTTP_200_OK
    logger.info(
        "email_ingested",
        extra={
            "email_id": result.email.email_id,
            "account_id": account.account_id,
            "duplicate": not result.created,
            "uploaded_by": current_user.analyst_id,
        },
    )
    upload_response = EmailUploadOut(
        email_id=result.email.email_id,
        account_id=result.email.account_id,
        message_id=result.email.message_id,
        message_hash=result.email.message_hash,
        status=result.email.status,
        duplicate=not result.created,
        parse_error=result.email.parse_error,
    )

    # Queue analysis once per email (parsed emails and parse failures, which must
    # still receive an INCOMPLETE report). Duplicates that already have a report
    # are not re-analysed; a queue failure never fails the upload itself.
    existing_report = db.scalar(
        select(ThreatReport.report_id).where(ThreatReport.email_id == result.email.email_id)
    )
    if existing_report is None and result.email.status in ("parsed", "failed"):
        try:
            enqueue_email_analysis(result.email.email_id)
        except Exception as exc:
            logger.error(
                "analysis_enqueue_failed",
                extra={
                    "email_id": result.email.email_id,
                    "error_type": type(exc).__name__,
                },
            )

    return upload_response
