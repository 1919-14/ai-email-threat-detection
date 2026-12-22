"""Email upload endpoint (admin + analyst)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.core.config import get_settings
from app.db.base import get_db
from app.db.models import Analyst
from app.extraction.service import parse_and_extract_email
from app.ingest.service import get_or_create_upload_account, ingest_raw_email
from app.schemas.email import EmailUploadOut

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/emails", tags=["emails"])

_READ_CHUNK_SIZE = 64 * 1024


@router.post("/upload", response_model=EmailUploadOut, status_code=status.HTTP_201_CREATED)
async def upload_email(
    response: Response,
    file: UploadFile = File(...),
    current_user: Analyst = Depends(require_analyst),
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

    account = get_or_create_upload_account(db)
    result = ingest_raw_email(db, account, bytes(buffer))
    if result.email.status != "parsed":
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
    return EmailUploadOut(
        email_id=result.email.email_id,
        account_id=result.email.account_id,
        message_id=result.email.message_id,
        message_hash=result.email.message_hash,
        status=result.email.status,
        duplicate=not result.created,
        parse_error=result.email.parse_error,
    )
