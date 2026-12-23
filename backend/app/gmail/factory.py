"""Build an injectable Gmail API client backed by the account token vault."""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import MailAccount
from app.gmail.client import GmailApiClient
from app.gmail.service import GmailConnectionService
from app.gmail.vault import decrypt_access_token, token_is_expired
from app.google.oauth import GoogleOAuthClient


def build_gmail_api_client(
    session: Session,
    account: MailAccount,
    *,
    settings: Settings | None = None,
    oauth_client: GoogleOAuthClient | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Any = None,
) -> GmailApiClient:
    config = settings or get_settings()
    connection = GmailConnectionService(session, oauth_client=oauth_client, settings=config)

    def token_provider(force_refresh: bool) -> str:
        if not force_refresh and not token_is_expired(account):
            access = decrypt_access_token(account)
            if access:
                return access
        return connection.refresh_access_token(account)

    kwargs: dict[str, Any] = {
        "settings": config,
        "transport": transport,
    }
    if sleep is not None:
        kwargs["sleep"] = sleep
    return GmailApiClient(token_provider, **kwargs)
