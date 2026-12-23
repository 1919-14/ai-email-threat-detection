"""Google OAuth 2.0 sign-in endpoints (authorization code + PKCE + state)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.db.base import get_db
from app.gmail.deps import get_gmail_connection_service
from app.gmail.service import GmailConnectionService
from app.google.oauth import GoogleOAuthError
from app.schemas.auth import TokenResponse, UserOut
from app.schemas.google import GoogleExchangeRequest

router = APIRouter(prefix="/auth/google", tags=["auth"])


def google_http_error(exc: GoogleOAuthError) -> HTTPException:
    if exc.reason in {"not_configured", "oauth_scopes_missing"}:
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Google sign-in is not configured",
        )
    if exc.reason in {
        "timeout",
        "connection_failed",
        "rate_limited",
        "token_exchange_failed",
        "userinfo_failed",
        "invalid_response",
        "revoke_failed",
        "crypto_unavailable",
    }:
        return HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Google sign-in failed; please try again",
        )
    if exc.reason == "auth_not_configured":
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        )
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Invalid or expired Google sign-in request",
    )


@router.get("/start")
def google_start(
    next: str = Query(default="/inbox", max_length=512),
    db: Session = Depends(get_db),
    service: GmailConnectionService = Depends(get_gmail_connection_service),
) -> RedirectResponse:
    try:
        url = service.start_login(next)
    except GoogleOAuthError as exc:
        raise google_http_error(exc) from exc
    db.commit()
    return RedirectResponse(url, status_code=status.HTTP_302_FOUND)


@router.get("/callback")
def google_callback(
    code: str | None = Query(default=None, max_length=2048),
    state: str | None = Query(default=None, max_length=256),
    error: str | None = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    service: GmailConnectionService = Depends(get_gmail_connection_service),
) -> RedirectResponse:
    try:
        outcome = service.handle_callback(code=code, state=state, error=error)
        db.commit()
    except GoogleOAuthError as exc:
        db.rollback()
        raise google_http_error(exc) from exc
    return RedirectResponse(outcome.redirect_url, status_code=status.HTTP_302_FOUND)


@router.post("/exchange", response_model=TokenResponse)
def google_exchange(
    payload: GoogleExchangeRequest,
    db: Session = Depends(get_db),
    service: GmailConnectionService = Depends(get_gmail_connection_service),
) -> TokenResponse:
    try:
        token, user = service.exchange_login_code(payload.code)
        db.commit()
    except GoogleOAuthError as exc:
        db.rollback()
        raise google_http_error(exc) from exc
    return TokenResponse(
        access_token=token,
        user=UserOut.model_validate(user),
    )
