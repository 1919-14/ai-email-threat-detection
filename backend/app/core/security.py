"""Password hashing (Argon2id) and JWT access tokens (HS256).

Secrets come from settings (``JWT_SECRET``); plaintext passwords and raw tokens
are never logged.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

JWT_ALGORITHM = "HS256"
VALID_ROLES = frozenset({"admin", "analyst"})

# Argon2id with explicit parameters (documented for the report).
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


class AuthConfigError(RuntimeError):
    """Raised when required auth configuration (e.g. JWT_SECRET) is missing."""


class InvalidTokenError(Exception):
    """Raised when a bearer token is malformed, tampered with or has bad claims."""


class ExpiredTokenError(InvalidTokenError):
    """Raised when a bearer token has expired."""


@dataclass(frozen=True)
class TokenPayload:
    analyst_id: int
    role: str
    issued_at: datetime
    expires_at: datetime


def hash_password(password: str) -> str:
    """Hash a password with Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Return True only when ``password`` matches ``password_hash``."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _jwt_secret() -> str:
    secret = get_settings().jwt_secret
    if not secret:
        raise AuthConfigError("JWT_SECRET is not configured")
    return secret


def create_access_token(
    subject: str | int,
    role: str,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed HS256 access token with iat/exp/sub/role claims."""
    if role not in VALID_ROLES:
        raise ValueError(f"Unknown role: {role!r}")
    secret = _jwt_secret()
    now = datetime.now(UTC)
    if expires_delta is None:
        expires_delta = timedelta(minutes=get_settings().jwt_expire_minutes)
    expires_at = now + expires_delta
    payload = {
        "sub": str(subject),
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> TokenPayload:
    """Validate a bearer token and return its typed payload."""
    secret = _jwt_secret()
    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["exp", "iat", "sub", "role"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise ExpiredTokenError("Access token has expired") from exc
    except jwt.PyJWTError as exc:
        raise InvalidTokenError("Invalid access token") from exc

    try:
        analyst_id = int(payload["sub"])
        issued_at = datetime.fromtimestamp(int(payload["iat"]), tz=UTC)
        expires_at = datetime.fromtimestamp(int(payload["exp"]), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise InvalidTokenError("Invalid access token claims") from exc

    role = payload.get("role")
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise InvalidTokenError("Invalid access token role")

    return TokenPayload(
        analyst_id=analyst_id,
        role=role,
        issued_at=issued_at,
        expires_at=expires_at,
    )
