"""Authentication endpoints: JSON login and current-user lookup."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.security import (
    AuthConfigError,
    create_access_token,
    hash_password,
    verify_password,
)
from app.db.base import get_db
from app.db.models import Analyst
from app.schemas.auth import LoginRequest, TokenResponse, UserOut

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

# Verified for unknown users so a missing account takes similar time to a wrong password.
_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing-equalization")


def _invalid_credentials() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    email = str(payload.email).strip().lower()
    user = db.scalar(select(Analyst).where(func.lower(Analyst.email) == email))
    if user is None:
        verify_password(payload.password, _DUMMY_PASSWORD_HASH)
        logger.info("login_failed", extra={"reason": "unknown_user"})
        raise _invalid_credentials()

    if not verify_password(payload.password, user.password_hash):
        logger.info("login_failed", extra={"reason": "bad_password"})
        raise _invalid_credentials()

    try:
        token = create_access_token(user.analyst_id, user.role)
    except AuthConfigError as exc:
        logger.error("login_unavailable", extra={"reason": "jwt_not_configured"})
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        ) from exc

    logger.info("login_succeeded", extra={"analyst_id": user.analyst_id, "role": user.role})
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(current_user: Analyst = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(current_user)
