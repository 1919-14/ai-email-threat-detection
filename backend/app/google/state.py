"""Server-side single-use OAuth state + PKCE helpers backed by ``oauth_state``."""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.crypto import SecretCryptoError, decrypt_secret, encrypt_secret
from app.db.models import OAuthState
from app.google.oauth import GoogleOAuthError

DEFAULT_NEXT_PATH = "/inbox"
MAX_NEXT_PATH = 512
EXCHANGE_CODE_TTL_SECONDS = 120


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sanitize_next_path(value: str | None, default: str = DEFAULT_NEXT_PATH) -> str:
    """Allow only local relative paths (prevents open redirects)."""
    if not isinstance(value, str):
        return default
    cleaned = value.strip()
    if not cleaned or len(cleaned) > MAX_NEXT_PATH:
        return default
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        return default
    if "\\" in cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return default
    if "://" in cleaned:
        return default
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return default
    if parsed.scheme or parsed.netloc:
        return default
    return cleaned


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class StateStart:
    state_raw: str
    code_challenge: str
    next_path: str


def create_oauth_state(
    session: Session,
    *,
    purpose: str,
    user_id: int | None = None,
    next_path: str | None = None,
    settings: Settings | None = None,
) -> StateStart:
    config = settings or get_settings()
    now = utcnow()
    # Opportunistically clear expired rows so the table stays small.
    session.execute(delete(OAuthState).where(OAuthState.expires_at < now))
    verifier = secrets.token_urlsafe(64)
    state_raw = secrets.token_urlsafe(32)
    safe_next = sanitize_next_path(next_path)
    ttl = max(60, int(config.oauth_state_ttl_seconds))
    try:
        encrypted = encrypt_secret(verifier)
    except SecretCryptoError as exc:
        raise GoogleOAuthError("crypto_unavailable") from exc
    row = OAuthState(
        state_hash=_hash(state_raw),
        provider="google",
        purpose=purpose,
        user_id=user_id,
        code_verifier_encrypted=encrypted,
        next_path=safe_next,
        expires_at=now + timedelta(seconds=ttl),
    )
    session.add(row)
    session.flush()
    return StateStart(
        state_raw=state_raw,
        code_challenge=_pkce_challenge(verifier),
        next_path=safe_next,
    )


def consume_oauth_state(
    session: Session,
    state_raw: str | None,
    *,
    allowed_purposes: tuple[str, ...],
    settings: Settings | None = None,
) -> OAuthState:
    """Validate and consume a single-use state row; rejects unknown/expired/wrong-purpose."""
    _ = settings
    if not state_raw or len(state_raw) > 256:
        raise GoogleOAuthError("invalid_state")
    row = session.scalar(
        select(OAuthState).where(OAuthState.state_hash == _hash(state_raw)).with_for_update()
    )
    if row is None:
        raise GoogleOAuthError("invalid_state")
    now = utcnow()
    if row.expires_at < now:
        session.delete(row)
        session.flush()
        raise GoogleOAuthError("expired_state")
    if row.provider != "google" or row.purpose not in allowed_purposes:
        session.delete(row)
        session.flush()
        raise GoogleOAuthError("invalid_state")
    # Delete before returning so the same state can never be replayed.
    user_id = row.user_id
    purpose = row.purpose
    next_path = row.next_path or DEFAULT_NEXT_PATH
    encrypted_verifier = row.code_verifier_encrypted
    session.delete(row)
    session.flush()
    session.commit()
    consumed = OAuthState(
        state_hash=row.state_hash,
        provider="google",
        purpose=purpose,
        user_id=user_id,
        code_verifier_encrypted=encrypted_verifier,
        next_path=next_path,
        expires_at=now,
    )
    return consumed


def decrypt_state_verifier(row: OAuthState) -> str:
    if not row.code_verifier_encrypted:
        raise GoogleOAuthError("invalid_state")
    try:
        return decrypt_secret(row.code_verifier_encrypted)
    except SecretCryptoError as exc:
        raise GoogleOAuthError("invalid_state") from exc


def create_exchange_code(
    session: Session,
    *,
    user_id: int,
    next_path: str = DEFAULT_NEXT_PATH,
    settings: Settings | None = None,
) -> str:
    """Create a short-lived single-use code for the SPA to exchange for a JWT."""
    config = settings or get_settings()
    now = utcnow()
    code = secrets.token_urlsafe(32)
    ttl = EXCHANGE_CODE_TTL_SECONDS
    _ = config
    row = OAuthState(
        state_hash=_hash(code),
        provider="google",
        purpose="exchange",
        user_id=user_id,
        code_verifier_encrypted=None,
        next_path=sanitize_next_path(next_path),
        expires_at=now + timedelta(seconds=ttl),
    )
    session.add(row)
    session.flush()
    return code
