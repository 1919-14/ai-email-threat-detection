"""Encrypted Gmail OAuth token storage helpers (Fernet via core.crypto)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.core.crypto import SecretCryptoError, decrypt_secret, encrypt_secret
from app.db.models import MailAccount
from app.google.oauth import GoogleOAuthError, GoogleToken


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def scopes_to_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [scope for scope in value.split() if scope]


def scopes_to_str(scopes: list[str] | str | None) -> str:
    if scopes is None:
        return ""
    if isinstance(scopes, str):
        return " ".join(scopes.split())
    return " ".join(scope.strip() for scope in scopes if scope.strip())


def store_tokens(
    account: MailAccount,
    token: GoogleToken,
    *,
    now: datetime | None = None,
) -> None:
    current = now or utcnow()
    try:
        account.access_token_encrypted = encrypt_secret(token.access_token)
        if token.refresh_token:
            account.refresh_token_encrypted = encrypt_secret(token.refresh_token)
    except SecretCryptoError as exc:
        raise GoogleOAuthError("crypto_unavailable") from exc
    if token.scope:
        account.granted_scopes = scopes_to_str(token.scope)
    expires_in = token.expires_in if token.expires_in > 0 else 3600
    account.token_expires_at = current + timedelta(seconds=expires_in)


def clear_tokens(account: MailAccount) -> None:
    account.access_token_encrypted = None
    account.refresh_token_encrypted = None
    account.granted_scopes = None
    account.token_expires_at = None
    account.watch_expires_at = None
    account.history_cursor = None
    account.status = "disconnected"
    account.sync_status = "idle"
    account.last_error = None


def decrypt_access_token(account: MailAccount) -> str | None:
    if not account.access_token_encrypted:
        return None
    try:
        return decrypt_secret(account.access_token_encrypted)
    except SecretCryptoError as exc:
        raise GoogleOAuthError("token_decrypt_failed") from exc


def decrypt_refresh_token(account: MailAccount) -> str | None:
    if not account.refresh_token_encrypted:
        return None
    try:
        return decrypt_secret(account.refresh_token_encrypted)
    except SecretCryptoError as exc:
        raise GoogleOAuthError("token_decrypt_failed") from exc


def token_is_expired(
    account: MailAccount,
    *,
    margin_seconds: int = 60,
    now: datetime | None = None,
) -> bool:
    if account.token_expires_at is None:
        return True
    current = now or utcnow()
    return account.token_expires_at <= current + timedelta(seconds=margin_seconds)


def has_required_scopes(account: MailAccount, required: list[str] | tuple[str, ...]) -> bool:
    granted = set(scopes_to_list(account.granted_scopes))
    return set(required).issubset(granted)


def has_scope(account: MailAccount, scope: str) -> bool:
    return scope in set(scopes_to_list(account.granted_scopes))
