"""Admin-only mailbox account management.

Secrets are encrypted at rest with Fernet; responses only expose ``has_secret``.
``POST /accounts/{id}/sync`` queues a read-only sync task via Celery.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.crypto import SecretConfigError, encrypt_secret
from app.db.base import get_db
from app.db.models import Analyst, MailAccount
from app.schemas.account import AccountCreate, AccountOut, AccountSyncOut
from app.workers.tasks import enqueue_account_sync

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/accounts", tags=["accounts"])


def _to_out(account: MailAccount) -> AccountOut:
    return AccountOut(
        account_id=account.account_id,
        provider=account.provider,
        address=account.address,
        auth_type=account.auth_type,
        last_sync=account.last_sync,
        status=account.status,
        has_secret=bool(account.secret_encrypted),
    )


@router.get("", response_model=list[AccountOut])
def list_accounts(
    admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[AccountOut]:
    accounts = db.scalars(select(MailAccount).order_by(MailAccount.account_id)).all()
    return [_to_out(account) for account in accounts]


@router.post("", response_model=AccountOut, status_code=status.HTTP_201_CREATED)
def create_account(
    payload: AccountCreate,
    admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AccountOut:
    existing = db.scalar(select(MailAccount).where(MailAccount.address == payload.address))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this address already exists",
        )

    if payload.provider == "gmail":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Gmail accounts must be connected with Google OAuth; "
                "sign in and use Connect Gmail instead"
            ),
        )

    encrypted: str | None = None
    if payload.secret:
        try:
            encrypted = encrypt_secret(payload.secret)
        except SecretConfigError as exc:
            logger.error("account_secret_unavailable", extra={"reason": "fernet_not_configured"})
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Secret encryption is not configured",
            ) from exc

    account = MailAccount(
        provider=payload.provider,
        address=payload.address,
        auth_type=payload.auth_type,
        secret_encrypted=encrypted,
    )
    db.add(account)
    db.commit()
    db.refresh(account)

    logger.info(
        "account_created",
        extra={
            "account_id": account.account_id,
            "provider": account.provider,
            "has_secret": encrypted is not None,
            "created_by": admin.analyst_id,
        },
    )
    return _to_out(account)


@router.post(
    "/{account_id}/sync",
    response_model=AccountSyncOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def trigger_sync(
    account_id: int,
    admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AccountSyncOut:
    account = db.get(MailAccount, account_id)
    if account is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    try:
        enqueue_account_sync(account.account_id)
    except Exception as exc:
        logger.error(
            "account_sync_enqueue_failed",
            extra={"account_id": account.account_id, "error_type": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mailbox sync queue is unavailable",
        ) from exc
    logger.info(
        "account_sync_queued",
        extra={"account_id": account.account_id, "queued_by": admin.analyst_id},
    )
    return AccountSyncOut(account_id=account.account_id, status="queued")
