"""Verified-safe image attachment content endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import owned_scope_user_id, require_user
from app.db.base import get_db
from app.db.models import Analyst, Attachment, Email, MailAccount
from app.reports.safe_images import (
    load_safe_image_bytes,
    safe_image_attachment_ids,
)

router = APIRouter(prefix="/attachments", tags=["attachments"])


@router.get("/{attachment_id}/content")
def get_attachment_content(
    attachment_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    statement = (
        select(Attachment)
        .join(Email, Email.email_id == Attachment.email_id)
        .join(MailAccount, MailAccount.account_id == Email.account_id)
        .where(Attachment.attachment_id == attachment_id)
    )
    owner_scope = owned_scope_user_id(current_user)
    if owner_scope is not None:
        statement = statement.where(MailAccount.owner_user_id == owner_scope)
    attachment = db.scalar(statement)
    if attachment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found")
    email_row = db.scalar(select(Email).where(Email.email_id == attachment.email_id))
    if email_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found")
    if attachment.attachment_id not in safe_image_attachment_ids(db, email_row):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Image is not verified safe to display",
        )
    try:
        data, media_type = load_safe_image_bytes(attachment)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Image is not verified safe to display",
        ) from exc
    extension = media_type.rsplit("/", 1)[-1]
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'inline; filename="safe-image-{attachment.attachment_id}.{extension}"'
            ),
            "Cache-Control": "private, max-age=300",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )
