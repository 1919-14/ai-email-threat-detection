"""Shared FastAPI dependencies: bearer auth and role-based access control."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.security import AuthConfigError, InvalidTokenError, TokenPayload, decode_access_token
from app.db.base import get_db
from app.db.models import Analyst

bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_token_payload(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> TokenPayload:
    """Validate the Authorization: Bearer header and return decoded claims."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    try:
        return decode_access_token(credentials.credentials)
    except InvalidTokenError as exc:
        raise _unauthorized(str(exc)) from exc
    except AuthConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        ) from exc


def get_current_user(
    payload: TokenPayload = Depends(get_token_payload),
    db: Session = Depends(get_db),
) -> Analyst:
    """Load the authenticated analyst from the database (role is DB-authoritative)."""
    user = db.get(Analyst, payload.analyst_id)
    if user is None:
        raise _unauthorized("User no longer exists")
    return user


def require_roles(*roles: str) -> Callable[..., Analyst]:
    """Dependency factory: allow only authenticated users whose DB role is listed."""
    allowed = frozenset(roles)

    def dependency(current_user: Analyst = Depends(get_current_user)) -> Analyst:
        if current_user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return current_user

    return dependency


require_admin = require_roles("admin")
require_user = require_roles("admin", "user")


def is_admin(user: Analyst) -> bool:
    return user.role == "admin"


def owned_scope_user_id(user: Analyst) -> int | None:
    """None for admins (global/SOC scope), otherwise the user's own id."""
    return None if is_admin(user) else user.analyst_id
