"""LLM provider chain: DeepSeek via TokenRouter primary, Groq fallback.

Both providers are OpenAI-compatible chat-completions endpoints. The configured
``llm_provider`` selects the primary ordering; the other provider remains in the
chain as a fallback when the primary is unavailable (missing key, timeout,
rate limit or HTTP error). A short per-process cooldown prevents a long mailbox
sync from retrying a failed primary provider for every link/message.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from app.core.config import Settings

DEFAULT_LLM_PROVIDER = "deepseek"
PROVIDER_COOLDOWN_SECONDS = 60.0

_cooldown_lock = threading.Lock()
_provider_failed_until: dict[str, float] = {}


@dataclass(frozen=True)
class LLMProviderConfig:
    name: str
    api_key: str
    base_url: str
    model_explain: str
    model_agent: str
    reasoning_effort: str | None
    explain_timeout_seconds: float
    max_tokens_explain: int


def normalize_reasoning_effort(value: str | None) -> str | None:
    """Map config values to a provider ``reasoning_effort``; empty omits it."""
    normalized = (value or "").strip().lower()
    if not normalized or normalized in {"default", "provider", "auto"}:
        return None
    if normalized in {"off", "none", "disabled", "false", "0"}:
        return "none"
    return normalized


def provider_chain(settings: Settings) -> list[LLMProviderConfig]:
    """Return configured providers in primary-then-fallback order."""
    deepseek = LLMProviderConfig(
        name="deepseek",
        api_key=settings.deepseek_api_key.strip(),
        base_url=settings.deepseek_api_base_url.strip(),
        model_explain=settings.deepseek_model_explain.strip(),
        model_agent=settings.deepseek_model_agent.strip(),
        reasoning_effort=normalize_reasoning_effort(settings.deepseek_reasoning_effort),
        explain_timeout_seconds=float(settings.deepseek_explain_timeout_seconds),
        max_tokens_explain=int(settings.deepseek_explain_max_tokens),
    )
    groq = LLMProviderConfig(
        name="groq",
        api_key=settings.groq_api_key.strip(),
        base_url=settings.groq_api_base_url.strip(),
        model_explain=settings.groq_model_explain.strip(),
        model_agent=settings.groq_model_agent.strip(),
        reasoning_effort=None,
        explain_timeout_seconds=float(settings.groq_explain_timeout_seconds),
        max_tokens_explain=700,
    )
    primary = (settings.llm_provider or DEFAULT_LLM_PROVIDER).strip().lower()
    if primary == "groq":
        return [groq, deepseek]
    return [deepseek, groq]


def provider_in_cooldown(name: str, now: float | None = None) -> bool:
    current = time.monotonic() if now is None else now
    with _cooldown_lock:
        return current < _provider_failed_until.get(name, 0.0)


def mark_provider_failed(
    name: str,
    *,
    now: float | None = None,
    seconds: float = PROVIDER_COOLDOWN_SECONDS,
) -> None:
    current = time.monotonic() if now is None else now
    with _cooldown_lock:
        _provider_failed_until[name] = max(
            _provider_failed_until.get(name, 0.0), current + max(0.0, seconds)
        )


def clear_provider_cooldown(name: str | None = None) -> None:
    with _cooldown_lock:
        if name is None:
            _provider_failed_until.clear()
        else:
            _provider_failed_until.pop(name, None)
