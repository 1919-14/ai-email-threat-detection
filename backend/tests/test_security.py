from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from app.core.config import get_settings
from app.core.security import (
    AuthConfigError,
    ExpiredTokenError,
    InvalidTokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_password_hash_is_argon2id_and_verifies() -> None:
    hashed = hash_password("correct horse battery staple")

    assert hashed.startswith("$argon2id$")
    assert verify_password("correct horse battery staple", hashed) is True
    assert verify_password("wrong password", hashed) is False
    assert hash_password("same password") != hash_password("same password")


def test_verify_password_rejects_malformed_hash() -> None:
    assert verify_password("anything", "not-a-password-hash") is False
    assert verify_password("anything", "") is False


def test_access_token_roundtrip() -> None:
    token = create_access_token(42, "user")

    payload = decode_access_token(token)

    assert payload.analyst_id == 42
    assert payload.role == "user"
    assert payload.expires_at > payload.issued_at
    assert isinstance(token, str)
    assert token.count(".") == 2


def test_expired_token_rejected() -> None:
    token = create_access_token(1, "admin", expires_delta=timedelta(seconds=-5))

    with pytest.raises(ExpiredTokenError):
        decode_access_token(token)


def test_tampered_or_garbage_token_rejected() -> None:
    token = create_access_token(1, "admin")
    replacement = "aa" if not token.endswith("aa") else "bb"
    tampered = token[:-2] + replacement

    with pytest.raises(InvalidTokenError):
        decode_access_token(tampered)
    with pytest.raises(InvalidTokenError):
        decode_access_token("not.a.token")
    with pytest.raises(InvalidTokenError):
        decode_access_token("")


def test_token_signed_with_other_secret_rejected() -> None:
    now = int(datetime.now(UTC).timestamp())
    forged = jwt.encode(
        {"sub": "1", "role": "admin", "iat": now, "exp": now + 600},
        "some-other-secret-that-is-long-enough-123456",
        algorithm="HS256",
    )

    with pytest.raises(InvalidTokenError):
        decode_access_token(forged)


def _encode(claims: dict[str, object]) -> str:
    secret = get_settings().jwt_secret
    return jwt.encode(claims, secret, algorithm="HS256")


def test_token_with_missing_or_bad_claims_rejected() -> None:
    now = int(datetime.now(UTC).timestamp())
    base = {"sub": "1", "role": "admin", "iat": now, "exp": now + 600}

    bad_tokens = [
        {key: value for key, value in base.items() if key != "exp"},
        {key: value for key, value in base.items() if key != "role"},
        {**base, "role": "superuser"},
        {**base, "sub": "not-a-number"},
        {**base, "exp": "tomorrow"},
    ]
    for claims in bad_tokens:
        with pytest.raises(InvalidTokenError):
            decode_access_token(_encode(claims))


def test_unknown_role_cannot_be_encoded() -> None:
    with pytest.raises(ValueError, match="Unknown role"):
        create_access_token(1, "superuser")
    with pytest.raises(ValueError, match="Unknown role"):
        create_access_token(1, "analyst")


def test_legacy_analyst_role_token_is_rejected() -> None:
    now = int(datetime.now(UTC).timestamp())
    token = _encode({"sub": "1", "role": "analyst", "iat": now, "exp": now + 600})
    with pytest.raises(InvalidTokenError):
        decode_access_token(token)


def test_missing_jwt_secret_raises_auth_config_error(monkeypatch: pytest.MonkeyPatch) -> None:
    token = create_access_token(1, "admin")
    monkeypatch.setenv("JWT_SECRET", "")
    get_settings.cache_clear()
    try:
        with pytest.raises(AuthConfigError):
            create_access_token(1, "admin")
        with pytest.raises(AuthConfigError):
            decode_access_token(token)
    finally:
        get_settings.cache_clear()
