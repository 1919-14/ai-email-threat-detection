"""Google sign-in callback handling, Gmail account connection and token vault service."""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import quote, urlencode

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.models import Analyst, Email, MailAccount, MailboxActionAudit
from app.gmail.vault import (
    clear_tokens,
    decrypt_access_token,
    decrypt_refresh_token,
    scopes_to_list,
    scopes_to_str,
    store_tokens,
    token_is_expired,
)
from app.google.oauth import (
    REQUIRED_GOOGLE_SCOPES,
    GoogleOAuthClient,
    GoogleOAuthError,
    GoogleToken,
    GoogleUser,
    HttpGoogleOAuthClient,
)
from app.google.state import (
    consume_oauth_state,
    create_exchange_code,
    create_oauth_state,
    decrypt_state_verifier,
    sanitize_next_path,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CallbackOutcome:
    kind: str
    redirect_url: str
    user_id: int
    account_id: int | None = None


class GmailConnectionService:
    def __init__(
        self,
        session: Session,
        *,
        oauth_client: GoogleOAuthClient | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._session = session
        self._settings = settings or get_settings()
        self._oauth = oauth_client or HttpGoogleOAuthClient(self._settings)

    # --- configuration / scopes -------------------------------------------------
    def configured(self) -> bool:
        return bool(
            self._settings.google_client_id
            and self._settings.google_client_secret
            and self._settings.google_redirect_uri
        )

    def scopes(self) -> list[str]:
        configured = scopes_to_list(self._settings.google_oauth_scopes)
        if not configured:
            configured = list(REQUIRED_GOOGLE_SCOPES)
        missing = [scope for scope in REQUIRED_GOOGLE_SCOPES if scope not in configured]
        if missing:
            raise GoogleOAuthError("oauth_scopes_missing")
        return configured

    def _require_configured(self) -> None:
        if not self.configured():
            raise GoogleOAuthError("not_configured")

    def _authorization_url(self, state_raw: str, code_challenge: str) -> str:
        params = {
            "client_id": self._settings.google_client_id,
            "redirect_uri": self._settings.google_redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.scopes()),
            "state": state_raw,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "true",
        }
        return f"{self._settings.google_auth_uri}?{urlencode(params)}"

    def _frontend_url(self, fragment: str) -> str:
        base = self._settings.frontend_base_url.rstrip("/")
        return f"{base}/#{fragment}"

    # --- sign-in and connect starts --------------------------------------------
    def start_login(self, next_path: str | None = None) -> str:
        self._require_configured()
        start = create_oauth_state(
            self._session,
            purpose="login",
            next_path=sanitize_next_path(next_path),
            settings=self._settings,
        )
        return self._authorization_url(start.state_raw, start.code_challenge)

    def start_connect(self, user: Analyst, next_path: str | None = None) -> str:
        self._require_configured()
        start = create_oauth_state(
            self._session,
            purpose="connect",
            user_id=user.analyst_id,
            next_path=sanitize_next_path(next_path),
            settings=self._settings,
        )
        return self._authorization_url(start.state_raw, start.code_challenge)

    # --- Google user/account upserts -------------------------------------------
    def _is_admin_email(self, email: str) -> bool:
        admin_email = self._settings.admin_email.strip().lower()
        return bool(admin_email) and email.strip().lower() == admin_email

    def _upsert_google_user(self, info: GoogleUser) -> Analyst:
        email = info.email.strip().lower()
        by_sub = self._session.scalar(select(Analyst).where(Analyst.google_sub == info.sub))
        if by_sub is not None:
            if self._is_admin_email(by_sub.email) and by_sub.role != "admin":
                by_sub.role = "admin"
                self._session.flush()
            return by_sub
        by_email = self._session.scalar(select(Analyst).where(func.lower(Analyst.email) == email))
        if by_email is not None:
            if by_email.google_sub and by_email.google_sub != info.sub:
                raise GoogleOAuthError("account_conflict")
            if self._is_admin_email(email):
                by_email.role = "admin"
            by_email.google_sub = info.sub
            self._session.flush()
            return by_email
        user = Analyst(
            name=(info.name or email.split("@", 1)[0] or "Google User")[:120],
            email=email,
            role="admin" if self._is_admin_email(email) else "user",
            password_hash=hash_password(secrets.token_urlsafe(32)),
            google_sub=info.sub,
        )
        self._session.add(user)
        self._session.flush()
        return user

    def _audit(
        self,
        *,
        user_id: int | None,
        account_id: int | None,
        action: str,
        result: str = "ok",
        detail: str | None = None,
    ) -> None:
        self._session.add(
            MailboxActionAudit(
                user_id=user_id,
                account_id=account_id,
                action=action,
                result=result,
                detail=detail[:500] if detail else None,
            )
        )

    def _upsert_gmail_account(
        self, user: Analyst, info: GoogleUser, token: GoogleToken
    ) -> MailAccount:
        email = info.email.strip().lower()
        account = self._session.scalar(
            select(MailAccount).where(MailAccount.gmail_account_id == info.sub)
        )
        if account is not None and account.owner_user_id not in (None, user.analyst_id):
            raise GoogleOAuthError("account_conflict")
        if account is None:
            account = self._session.scalar(
                select(MailAccount).where(
                    MailAccount.provider == "gmail",
                    MailAccount.address == email,
                    MailAccount.owner_user_id == user.analyst_id,
                )
            )
        if account is None:
            conflict = self._session.scalar(
                select(MailAccount).where(
                    MailAccount.address == email,
                    MailAccount.owner_user_id != user.analyst_id,
                )
            )
            if conflict is not None:
                raise GoogleOAuthError("account_conflict")
            account = MailAccount(
                provider="gmail",
                address=email,
                auth_type="oauth",
                owner_user_id=user.analyst_id,
                status="active",
                sync_status="idle",
            )
            self._session.add(account)
        account.provider = "gmail"
        account.auth_type = "oauth"
        account.owner_user_id = user.analyst_id
        account.gmail_account_id = info.sub
        account.status = "active"
        if not token.refresh_token and not account.refresh_token_encrypted:
            raise GoogleOAuthError("refresh_token_missing")
        store_tokens(account, token)
        if not account.granted_scopes:
            account.granted_scopes = scopes_to_str(self.scopes())
        account.last_error = None
        self._session.flush()
        return account

    # --- callback and exchange --------------------------------------------------
    def handle_callback(
        self,
        *,
        code: str | None,
        state: str | None,
        error: str | None = None,
    ) -> CallbackOutcome:
        self._require_configured()
        if error:
            raise GoogleOAuthError("access_denied")
        if not code or not state:
            raise GoogleOAuthError("invalid_request")
        row = consume_oauth_state(
            self._session,
            state,
            allowed_purposes=("login", "connect"),
            settings=self._settings,
        )
        verifier = decrypt_state_verifier(row)
        token = self._oauth.exchange_code(code, verifier)
        if not token.access_token:
            raise GoogleOAuthError("invalid_response")
        info = self._oauth.userinfo(token.access_token)
        if not info.email_verified:
            raise GoogleOAuthError("email_not_verified")
        next_path = sanitize_next_path(row.next_path)
        if row.purpose == "login":
            user = self._upsert_google_user(info)
            connected_account_id: int | None = None
            try:
                connected = self._upsert_gmail_account(user, info, token)
                connected_account_id = connected.account_id
                self._audit(
                    user_id=user.analyst_id,
                    account_id=connected.account_id,
                    action="gmail_connect",
                    detail="gmail connected during google sign-in",
                )
                self._session.flush()
            except GoogleOAuthError as exc:
                # Sign-in still succeeds; the onboarding button can reconnect Gmail.
                logger.info(
                    "google_login_gmail_connect_skipped",
                    extra={"reason": exc.reason},
                )
            exchange_code = create_exchange_code(
                self._session,
                user_id=user.analyst_id,
                next_path=next_path,
                settings=self._settings,
            )
            redirect = self._frontend_url(
                f"/oauth?code={quote(exchange_code)}&next={quote(next_path)}"
            )
            return CallbackOutcome(
                kind="login",
                redirect_url=redirect,
                user_id=user.analyst_id,
                account_id=connected_account_id,
            )

        # purpose == connect
        if row.user_id is None:
            raise GoogleOAuthError("invalid_state")
        connect_user = self._session.get(Analyst, row.user_id)
        if connect_user is None:
            raise GoogleOAuthError("invalid_state")
        if connect_user.google_sub and connect_user.google_sub != info.sub:
            raise GoogleOAuthError("account_conflict")
        if connect_user.google_sub is None:
            connect_user.google_sub = info.sub
            self._session.flush()
        account = self._upsert_gmail_account(connect_user, info, token)
        self._audit(
            user_id=connect_user.analyst_id,
            account_id=account.account_id,
            action="gmail_connect",
            detail="gmail account connected",
        )
        self._session.flush()
        redirect = self._frontend_url("/inbox?gmail=connected")
        return CallbackOutcome(
            kind="connect",
            redirect_url=redirect,
            user_id=connect_user.analyst_id,
            account_id=account.account_id,
        )

    def exchange_login_code(self, code: str) -> tuple[str, Analyst]:
        row = consume_oauth_state(
            self._session,
            code,
            allowed_purposes=("exchange",),
            settings=self._settings,
        )
        if row.user_id is None:
            raise GoogleOAuthError("invalid_state")
        user = self._session.get(Analyst, row.user_id)
        if user is None:
            raise GoogleOAuthError("invalid_state")
        try:
            token = create_access_token(user.analyst_id, user.role)
        except Exception as exc:
            raise GoogleOAuthError("auth_not_configured") from exc
        return token, user

    # --- status, disconnect and token refresh ----------------------------------
    def _owned_gmail_accounts(
        self, user: Analyst, account_id: int | None = None
    ) -> list[MailAccount]:
        statement = (
            select(MailAccount)
            .where(
                MailAccount.owner_user_id == user.analyst_id,
                MailAccount.provider == "gmail",
            )
            .order_by(MailAccount.account_id)
        )
        if account_id is not None:
            statement = statement.where(MailAccount.account_id == account_id)
        return list(self._session.scalars(statement).all())

    def _account_status(self, account: MailAccount) -> dict[str, object]:
        return {
            "account_id": account.account_id,
            "address": account.address,
            "gmail_account_id": account.gmail_account_id,
            "granted_scopes": scopes_to_list(account.granted_scopes),
            "status": account.status,
            "sync_status": account.sync_status,
            "sync_total": account.sync_total,
            "sync_processed": account.sync_processed,
            "sync_started_at": account.sync_started_at,
            "sync_phase": account.sync_phase,
            "analysis_total": account.analysis_total,
            "analysis_processed": account.analysis_processed,
            "token_expires_at": account.token_expires_at,
            "watch_expires_at": account.watch_expires_at,
            "last_sync": account.last_sync,
            "last_error": account.last_error,
        }

    def _pending_analysis_count(self, user: Analyst) -> int:
        statement = (
            select(func.count())
            .select_from(Email)
            .join(MailAccount, MailAccount.account_id == Email.account_id)
            .where(
                MailAccount.owner_user_id == user.analyst_id,
                Email.status.in_(("fetched", "parsed", "analyzing")),
            )
        )
        return int(self._session.scalar(statement) or 0)

    def status(self, user: Analyst) -> dict[str, object]:
        accounts = self._owned_gmail_accounts(user)
        connected = any(account.refresh_token_encrypted for account in accounts)
        return {
            "connected": connected,
            "required_scopes": self.scopes() if self.configured() else list(REQUIRED_GOOGLE_SCOPES),
            "accounts": [self._account_status(account) for account in accounts],
            "pending_analysis": self._pending_analysis_count(user),
        }

    def disconnect(self, user: Analyst, account_id: int | None = None) -> dict[str, object] | None:
        accounts = self._owned_gmail_accounts(user, account_id)
        if not accounts:
            return None
        revoked = "ok"
        for account in accounts:
            refresh = decrypt_refresh_token(account) if account.refresh_token_encrypted else None
            if refresh:
                try:
                    self._oauth.revoke(refresh)
                except GoogleOAuthError as exc:
                    revoked = f"revoke_failed:{exc.reason}"
            clear_tokens(account)
            self._audit(
                user_id=user.analyst_id,
                account_id=account.account_id,
                action="gmail_disconnect",
                result="ok",
                detail=revoked,
            )
        self._session.flush()
        return self.status(user)

    def refresh_access_token(self, account: MailAccount) -> str:
        if not token_is_expired(account):
            access = decrypt_access_token(account)
            if access:
                return access
        refresh = decrypt_refresh_token(account)
        if not refresh:
            raise GoogleOAuthError("refresh_token_missing")
        token = self._oauth.refresh(refresh)
        store_tokens(account, token)
        account.last_error = None
        self._session.flush()
        return token.access_token


def utc_timestamp() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)
