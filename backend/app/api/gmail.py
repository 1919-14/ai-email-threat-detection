"""Gmail connection endpoints: status, connect, disconnect (Phase 9)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import require_user
from app.api.google_auth import google_http_error
from app.db.base import get_db
from app.db.models import Analyst
from app.gmail.deps import get_gmail_connection_service
from app.gmail.service import GmailConnectionService
from app.google.oauth import GoogleOAuthError
from app.schemas.google import (
    GmailConnectOut,
    GmailConnectRequest,
    GmailDisconnectRequest,
    GmailStatusOut,
)

router = APIRouter(prefix="/gmail", tags=["gmail"])


@router.get("/status", response_model=GmailStatusOut)
def gmail_status(
    current_user: Analyst = Depends(require_user),
    service: GmailConnectionService = Depends(get_gmail_connection_service),
) -> GmailStatusOut:
    try:
        return GmailStatusOut.model_validate(service.status(current_user))
    except GoogleOAuthError as exc:
        raise google_http_error(exc) from exc


@router.post("/connect", response_model=GmailConnectOut)
def gmail_connect(
    payload: GmailConnectRequest | None = None,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
    service: GmailConnectionService = Depends(get_gmail_connection_service),
) -> GmailConnectOut:
    try:
        url = service.start_connect(current_user, payload.next if payload else None)
        db.commit()
    except GoogleOAuthError as exc:
        db.rollback()
        raise google_http_error(exc) from exc
    return GmailConnectOut(authorize_url=url)


@router.post("/disconnect", response_model=GmailStatusOut)
def gmail_disconnect(
    payload: GmailDisconnectRequest | None = None,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
    service: GmailConnectionService = Depends(get_gmail_connection_service),
) -> GmailStatusOut:
    account_id = payload.account_id if payload else None
    try:
        result = service.disconnect(current_user, account_id)
        if result is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Gmail account not found",
            )
        db.commit()
        return GmailStatusOut.model_validate(result)
    except GoogleOAuthError as exc:
        db.rollback()
        raise google_http_error(exc) from exc
