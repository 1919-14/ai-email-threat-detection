from __future__ import annotations

import pytest
from app.core.config import get_settings
from app.core.crypto import (
    SecretConfigError,
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
)
from cryptography.fernet import Fernet


def test_encrypt_decrypt_roundtrip_and_random_iv() -> None:
    plaintext = "imap-password-with-ünicode-✓"

    first = encrypt_secret(plaintext)
    second = encrypt_secret(plaintext)

    assert first != second
    assert plaintext not in first
    assert decrypt_secret(first) == plaintext
    assert decrypt_secret(second) == plaintext
    assert decrypt_secret(encrypt_secret("")) == ""


def test_tampered_token_raises_decryption_error_without_leaking() -> None:
    plaintext = "do-not-leak-this-secret"
    token = encrypt_secret(plaintext)
    replacement = "A" if token[20] != "A" else "B"
    tampered = token[:20] + replacement + token[21:]

    with pytest.raises(SecretDecryptionError) as excinfo:
        decrypt_secret(tampered)

    message = str(excinfo.value)
    assert plaintext not in message
    assert token not in message
    assert "could not be decrypted" in message


def test_garbage_token_raises_decryption_error() -> None:
    with pytest.raises(SecretDecryptionError):
        decrypt_secret("not-a-fernet-token")
    with pytest.raises(SecretDecryptionError):
        decrypt_secret("")


def test_token_encrypted_with_another_key_cannot_be_decrypted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = encrypt_secret("secret-value")
    other_key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("FERNET_KEY", other_key)
    get_settings.cache_clear()
    try:
        with pytest.raises(SecretDecryptionError):
            decrypt_secret(token)
    finally:
        get_settings.cache_clear()


def test_missing_key_raises_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FERNET_KEY", "")
    get_settings.cache_clear()
    try:
        with pytest.raises(SecretConfigError, match="not configured"):
            encrypt_secret("secret")
        with pytest.raises(SecretConfigError, match="not configured"):
            decrypt_secret("token")
    finally:
        get_settings.cache_clear()


def test_invalid_key_raises_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FERNET_KEY", "definitely-not-a-valid-fernet-key")
    get_settings.cache_clear()
    try:
        with pytest.raises(SecretConfigError, match="not a valid Fernet key"):
            encrypt_secret("secret")
        with pytest.raises(SecretConfigError, match="not a valid Fernet key"):
            decrypt_secret("token")
    finally:
        get_settings.cache_clear()
