"""Schemas for admin-only reference pages."""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from app.core.domains import normalize_allowed_domains


class ReferencePageCreate(BaseModel):
    brand: str = Field(min_length=1, max_length=120)
    login_url: str = Field(min_length=1, max_length=2048)
    allowed_domains: list[str] = Field(min_length=1, max_length=50)

    @field_validator("brand")
    @classmethod
    def _clean_brand(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if not cleaned:
            raise ValueError("brand must not be blank")
        return cleaned

    @field_validator("login_url")
    @classmethod
    def _validate_login_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("login_url must not be blank")
        try:
            parsed = urlsplit(cleaned)
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("login_url is malformed") from exc
        if (parsed.scheme or "").lower() not in {"http", "https"}:
            raise ValueError("login_url must use http or https")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("login_url must not contain credentials")
        if not parsed.hostname:
            raise ValueError("login_url must include a host")
        return cleaned

    @field_validator("allowed_domains")
    @classmethod
    def _validate_allowed_domains(cls, value: list[str]) -> list[str]:
        try:
            return normalize_allowed_domains(value)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc


class ReferencePageOut(BaseModel):
    page_id: int
    brand: str
    login_url: str
    allowed_domains: list[str]
    has_screenshot: bool
