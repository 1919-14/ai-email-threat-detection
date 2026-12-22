"""Build the right read-only connector for a stored mailbox account."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from app.core.config import Settings, get_settings
from app.core.crypto import SecretCryptoError, decrypt_secret
from app.db.models import MailAccount
from app.ingest.connectors import EmlFolderConnector, MailConnector
from app.ingest.gmail_connector import GmailConnector
from app.ingest.imap_connector import ImapConnector


class ConnectorConfigError(ValueError):
    """Raised when an account cannot be turned into a connector safely."""


def _secret_for(account: MailAccount) -> str:
    if not account.secret_encrypted:
        raise ConnectorConfigError("Account has no stored secret")
    try:
        return decrypt_secret(account.secret_encrypted)
    except SecretCryptoError as exc:
        raise ConnectorConfigError("Stored account secret cannot be decrypted") from exc


def build_connector(
    account: MailAccount,
    *,
    settings: Settings | None = None,
    imap_factory: Callable[..., Any] | None = None,
) -> MailConnector:
    """Create a connector from an account row (secret decrypted only in memory)."""
    active = settings or get_settings()
    provider = (account.provider or "").lower()
    if provider == "eml":
        if not account.address:
            raise ConnectorConfigError("EML account has no folder path")
        return EmlFolderConnector(account.address)
    if provider == "imap":
        if not active.imap_host:
            raise ConnectorConfigError("IMAP_HOST is not configured")
        secret = _secret_for(account)
        return ImapConnector(
            active.imap_host,
            account.address,
            secret,
            port=active.imap_port,
            imap_factory=imap_factory,
        )
    if provider == "gmail":
        if not active.gmail_client_id or not active.gmail_client_secret:
            raise ConnectorConfigError("Gmail OAuth client credentials are not configured")
        secret = _secret_for(account)
        return GmailConnector(
            secret,
            client_id=active.gmail_client_id,
            client_secret=active.gmail_client_secret,
        )
    raise ConnectorConfigError(f"Unsupported account provider: {account.provider!r}")
