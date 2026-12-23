"""Gmail connection endpoints: status, connect, disconnect (Phase 9)."""

from __future__ import annotations

import base64
import binascii
import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_user
from app.api.google_auth import google_http_error
from app.db.base import get_db
from app.db.models import Analyst, GmailPushEvent, MailAccount
from app.gmail.deps import get_gmail_connection_service
from app.gmail.pubsub import PubSubVerifier, get_pubsub_verifier
from app.gmail.service import GmailConnectionService
from app.google.oauth import GoogleOAuthError
from app.schemas.google import (
    GmailConnectOut,
    GmailConnectRequest,
    GmailDisconnectRequest,
    GmailStatusOut,
)
from app.workers.tasks import enqueue_gmail_incremental_sync, enqueue_gmail_sync

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/gmail", tags=["gmail"])


def _decode_pubsub_data(encoded: str) -> dict[str, Any] | None:
    if not isinstance(encoded, str) or not encoded or len(encoded) > 100_000:
        return None
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        if "-" in padded or "_" in padded:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None
    if len(raw) > 65_536:
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


@router.post("/pubsub")
async def gmail_pubsub(
    request: Request,
    secret: str | None = Query(default=None, max_length=512),
    x_pubsub_secret: str | None = Header(default=None, alias="X-Pubsub-Secret"),
    authorization: str | None = Header(default=None),
    verifier: PubSubVerifier = Depends(get_pubsub_verifier),
    db: Session = Depends(get_db),
) -> JSONResponse:
    supplied_secret = x_pubsub_secret or secret
    if not verifier.verify(supplied_secret, authorization):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Pub/Sub authentication",
        )
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Pub/Sub envelope"
        ) from exc
    if not isinstance(body, dict) or not isinstance(body.get("message"), dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Pub/Sub envelope"
        )
    message = body["message"]
    message_id = message.get("messageId")
    data = _decode_pubsub_data(message.get("data"))
    if (
        not isinstance(message_id, str)
        or not message_id.strip()
        or len(message_id) > 255
        or data is None
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Pub/Sub payload"
        )
    email_address = data.get("emailAddress")
    history_raw = data.get("historyId")
    if (
        not isinstance(email_address, str)
        or not email_address.strip()
        or history_raw is None
        or not str(history_raw).isdigit()
        or len(str(history_raw)) > 64
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Pub/Sub notification"
        )
    history_id = str(history_raw)
    account = db.scalar(
        select(MailAccount)
        .where(
            func.lower(MailAccount.address) == email_address.strip().lower(),
            MailAccount.provider == "gmail",
            MailAccount.status != "disconnected",
        )
        .order_by(MailAccount.account_id)
    )
    if account is None:
        return JSONResponse(
            status_code=200, content={"status": "ignored", "reason": "unknown_account"}
        )
    if db.get(GmailPushEvent, message_id) is not None:
        return JSONResponse(status_code=200, content={"status": "ignored", "reason": "duplicate"})
    db.add(
        GmailPushEvent(
            message_id=message_id,
            account_id=account.account_id,
            history_id=history_id,
        )
    )
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return JSONResponse(status_code=200, content={"status": "ignored", "reason": "duplicate"})
    try:
        enqueue_gmail_incremental_sync(account.account_id, history_id)
    except Exception as exc:
        db.rollback()
        logger.error(
            "gmail_pubsub_enqueue_failed",
            extra={"account_id": account.account_id, "error_type": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gmail sync queue is unavailable",
        ) from exc
    db.commit()
    logger.info(
        "gmail_pubsub_queued",
        extra={"account_id": account.account_id, "history_id": history_id},
    )
    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "status": "queued",
            "account_id": account.account_id,
            "history_id": history_id,
        },
    )


@router.post("/accounts/{account_id}/sync", status_code=status.HTTP_202_ACCEPTED)
def gmail_sync_now(
    account_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    statement = select(MailAccount).where(
        MailAccount.account_id == account_id,
        MailAccount.provider == "gmail",
        MailAccount.refresh_token_encrypted.is_not(None),
    )
    if current_user.role != "admin":
        statement = statement.where(MailAccount.owner_user_id == current_user.analyst_id)
    account = db.scalar(statement)
    if account is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Gmail account not found")
    try:
        enqueue_gmail_sync(account.account_id, None)
    except Exception as exc:
        logger.error(
            "gmail_sync_enqueue_failed",
            extra={"account_id": account.account_id, "error_type": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mailbox sync queue is unavailable",
        ) from exc
    return {"account_id": account.account_id, "status": "queued"}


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
