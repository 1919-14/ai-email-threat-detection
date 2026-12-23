"""Google Cloud Pub/Sub push verification (OIDC JWT or shared-secret fallback)."""

from __future__ import annotations

import hmac
import logging
from typing import Protocol

import jwt

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")


class PubSubVerifier(Protocol):
    def verify(self, secret: str | None, authorization: str | None) -> bool: ...


class DefaultPubSubVerifier:
    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def _verify_shared_secret(self, supplied: str | None) -> bool:
        expected = self._settings.gmail_pubsub_shared_secret
        if not expected or not supplied:
            return False
        return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))

    def _verify_oidc(self, authorization: str | None) -> bool:
        audience = self._settings.gmail_pubsub_audience.strip()
        if not audience or not authorization:
            return False
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return False
        try:
            jwk_client = jwt.PyJWKClient(self._settings.google_jwks_uri)
            signing_key = jwk_client.get_signing_key_from_jwt(token.strip())
            claims = jwt.decode(
                token.strip(),
                signing_key.key,
                algorithms=["RS256"],
                audience=audience,
                issuer=list(GOOGLE_ISSUERS),
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except Exception as exc:
            logger.info("gmail_pubsub_oidc_rejected", extra={"error_type": type(exc).__name__})
            return False
        expected_email = self._settings.gmail_pubsub_service_account_email.strip().lower()
        if expected_email:
            email = claims.get("email")
            if not isinstance(email, str) or email.strip().lower() != expected_email:
                return False
        return True

    def verify(self, secret: str | None, authorization: str | None) -> bool:
        if self._settings.gmail_pubsub_shared_secret:
            return self._verify_shared_secret(secret)
        return self._verify_oidc(authorization)


def get_pubsub_verifier() -> PubSubVerifier:
    return DefaultPubSubVerifier()
