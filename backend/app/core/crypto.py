"""Symmetric encryption for mailbox secrets at rest (Fernet / AES-128-CBC + HMAC).

The key comes from ``FERNET_KEY``. Plaintext and ciphertext are never logged;
errors carry a clear reason without echoing secret material.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


class SecretCryptoError(RuntimeError):
    """Base error for secret encryption/decryption failures."""


class SecretConfigError(SecretCryptoError):
    """Raised when FERNET_KEY is missing or not a valid Fernet key."""


class SecretDecryptionError(SecretCryptoError):
    """Raised when a token is malformed, tampered with or encrypted with another key."""


def _fernet() -> Fernet:
    key = get_settings().fernet_key
    if not key:
        raise SecretConfigError("FERNET_KEY is not configured")
    try:
        return Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise SecretConfigError("FERNET_KEY is not a valid Fernet key") from exc


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a secret and return an ASCII-safe Fernet token."""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str) -> str:
    """Decrypt a Fernet token produced by :func:`encrypt_secret`."""
    fernet = _fernet()
    try:
        return fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError) as exc:
        raise SecretDecryptionError("Encrypted secret could not be decrypted") from exc
