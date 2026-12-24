"""Explicit-action compose/reply endpoints (no background auto-send)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import require_user
from app.db.base import get_db
from app.db.models import Analyst
from app.gmail.send import (
    AttachmentInput,
    ComposeInput,
    GmailSendError,
    GmailSendService,
    ReplyInput,
    decode_attachment_input,
)
from app.schemas.send import (
    AttachmentIn,
    ComposeRequest,
    ReplyRequest,
    SendResponse,
)

router = APIRouter(prefix="/emails", tags=["send"])


def _attachments(items: list[AttachmentIn]) -> tuple[AttachmentInput, ...]:
    return tuple(
        decode_attachment_input(
            filename=item.filename,
            content_type=item.content_type,
            data_base64=item.data_base64,
        )
        for item in items
    )


def _send_error(exc: GmailSendError) -> HTTPException:
    mapping = {
        "confirmation_required": (
            status.HTTP_400_BAD_REQUEST,
            "Explicit confirmation is required to send",
        ),
        "not_connected": (status.HTTP_409_CONFLICT, "Connect Gmail before sending"),
        "missing_scope": (
            status.HTTP_409_CONFLICT,
            "Gmail send permission is missing; reconnect Gmail with send access",
        ),
        "rate_limited": (status.HTTP_429_TOO_MANY_REQUESTS, "Too many sends; please wait"),
        "send_failed": (
            status.HTTP_502_BAD_GATEWAY,
            "Gmail could not send the message; nothing was sent",
        ),
        "email_not_found": (status.HTTP_404_NOT_FOUND, "Email not found"),
    }
    if exc.reason in mapping:
        code, detail = mapping[exc.reason]
        return HTTPException(status_code=code, detail=detail)
    return HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail="Invalid message content",
    )


@router.post("/compose", response_model=SendResponse)
def compose_email(
    payload: ComposeRequest,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> SendResponse:
    try:
        compose = ComposeInput(
            to=tuple(payload.to),
            cc=tuple(payload.cc),
            bcc=tuple(payload.bcc),
            subject=payload.subject,
            body=payload.body,
            attachments=_attachments(payload.attachments),
            account_id=payload.account_id,
        )
        result = GmailSendService(db).compose(current_user, compose, confirmed=payload.confirmed)
        db.commit()
    except GmailSendError as exc:
        db.commit()
        raise _send_error(exc) from exc
    return SendResponse(
        message_id=result.message_id,
        thread_id=result.thread_id,
        status=result.status,
        audit_id=result.audit_id,
    )


@router.post("/{email_id}/reply", response_model=SendResponse)
def reply_email(
    email_id: int,
    payload: ReplyRequest,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> SendResponse:
    try:
        result = GmailSendService(db).reply(
            current_user,
            email_id,
            ReplyInput(
                body=payload.body,
                attachments=_attachments(payload.attachments),
                to=payload.to,
                subject=payload.subject,
            ),
            confirmed=payload.confirmed,
        )
        db.commit()
    except GmailSendError as exc:
        db.commit()
        raise _send_error(exc) from exc
    return SendResponse(
        message_id=result.message_id,
        thread_id=result.thread_id,
        status=result.status,
        audit_id=result.audit_id,
    )
