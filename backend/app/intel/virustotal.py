"""VirusTotal v3 hash-only client with cache and local rate limiting.

Only GET ``/api/v3/files/{sha256}`` is supported; attachments are never
uploaded. Missing key, timeout, 429/5xx, unknown hash and local quota failures
degrade to typed results (never raise to the analyzer and never report an
unknown hash as clean).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from typing import Any, Protocol

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)

VT_API_BASE = "https://www.virustotal.com/api/v3"
DEFAULT_RATE_PER_MINUTE = 4
DEFAULT_RATE_PER_DAY = 500
DEFAULT_CACHE_TTL_SECONDS = 6 * 60 * 60
DEFAULT_UNKNOWN_CACHE_TTL_SECONDS = 30 * 60
DEFAULT_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class VtResult:
    sha256: str
    status: str  # analyzed | unknown | unavailable
    malicious_engines: int = 0
    suspicious_engines: int = 0
    harmless_engines: int = 0
    undetected_engines: int = 0
    reputation: int | None = None
    error: str | None = None
    cached: bool = False

    @property
    def is_malicious(self) -> bool:
        return self.status == "analyzed" and self.malicious_engines >= 3

    @property
    def is_unknown(self) -> bool:
        return self.status == "unknown"

    @property
    def is_unavailable(self) -> bool:
        return self.status == "unavailable"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> VtResult:
        return cls(
            sha256=str(payload.get("sha256", "")),
            status=str(payload.get("status", "unavailable")),
            malicious_engines=int(payload.get("malicious_engines", 0) or 0),
            suspicious_engines=int(payload.get("suspicious_engines", 0) or 0),
            harmless_engines=int(payload.get("harmless_engines", 0) or 0),
            undetected_engines=int(payload.get("undetected_engines", 0) or 0),
            reputation=(
                int(payload["reputation"])
                if isinstance(payload.get("reputation"), (int, float))
                else None
            ),
            error=payload.get("error"),
            cached=bool(payload.get("cached", False)),
        )


class VtCache(Protocol):
    def get(self, sha256: str) -> VtResult | None: ...

    def set(self, result: VtResult, ttl_seconds: int) -> None: ...


class MemoryVtCache:
    """Thread-safe TTL cache used as fallback / test cache."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._entries: dict[str, tuple[float, VtResult]] = {}
        self._lock = threading.Lock()

    def get(self, sha256: str) -> VtResult | None:
        with self._lock:
            entry = self._entries.get(sha256)
            if entry is None:
                return None
            expires_at, result = entry
            if self._clock() >= expires_at:
                self._entries.pop(sha256, None)
                return None
            return replace(result, cached=True)

    def set(self, result: VtResult, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        with self._lock:
            self._entries[result.sha256] = (self._clock() + ttl_seconds, result)


class RedisVtCache:
    """Redis JSON cache with graceful fallback when Redis is unavailable."""

    def __init__(
        self,
        redis_url: str,
        *,
        prefix: str = "vt:hash:",
        ttl: int = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        self._redis_url = redis_url
        self._prefix = prefix
        self._ttl = ttl
        self._client: Any = None
        self._failed = False

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if self._failed:
            return None
        try:
            import redis

            self._client = redis.Redis.from_url(
                self._redis_url,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
                decode_responses=True,
            )
            return self._client
        except Exception as exc:
            logger.info("vt_cache_redis_unavailable", extra={"error_type": type(exc).__name__})
            self._failed = True
            return None

    def get(self, sha256: str) -> VtResult | None:
        client = self._get_client()
        if client is None:
            return None
        try:
            raw = client.get(f"{self._prefix}{sha256}")
            if not raw:
                return None
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return None
            return replace(VtResult.from_dict(payload), cached=True)
        except Exception as exc:
            logger.info("vt_cache_redis_error", extra={"error_type": type(exc).__name__})
            return None

    def set(self, result: VtResult, ttl_seconds: int) -> None:
        client = self._get_client()
        if client is None or ttl_seconds <= 0:
            return
        try:
            client.setex(
                f"{self._prefix}{result.sha256}",
                ttl_seconds,
                json.dumps(result.to_dict()),
            )
        except Exception as exc:
            logger.info("vt_cache_redis_error", extra={"error_type": type(exc).__name__})


class SlidingWindowRateLimiter:
    """Per-minute and per-day sliding-window quota with an injectable clock."""

    def __init__(
        self,
        *,
        per_minute: int = DEFAULT_RATE_PER_MINUTE,
        per_day: int = DEFAULT_RATE_PER_DAY,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if per_minute < 1 or per_day < 1:
            raise ValueError("rate limits must be positive")
        self.per_minute = per_minute
        self.per_day = per_day
        self._clock = clock
        self._minute: deque[float] = deque()
        self._day: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> tuple[bool, str | None]:
        now = self._clock()
        with self._lock:
            while self._minute and now - self._minute[0] >= 60.0:
                self._minute.popleft()
            while self._day and now - self._day[0] >= 86400.0:
                self._day.popleft()
            if len(self._day) >= self.per_day:
                return False, "daily_limit"
            if len(self._minute) >= self.per_minute:
                return False, "minute_limit"
            self._minute.append(now)
            self._day.append(now)
            return True, None

    def release(self) -> None:
        """Return the most recent permit when an in-flight request failed locally."""
        with self._lock:
            if self._minute:
                self._minute.pop()
            if self._day:
                self._day.pop()


class VirusTotalLookup(Protocol):
    def lookup_hash(self, sha256: str) -> VtResult: ...


class VirusTotalClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        cache: VtCache | None = None,
        limiter: SlidingWindowRateLimiter | None = None,
        timeout: float | None = None,
        transport: httpx.BaseTransport | None = None,
        base_url: str = VT_API_BASE,
        clock: Callable[[], float] = time.time,
        cache_ttl_seconds: int | None = None,
        unknown_cache_ttl_seconds: int | None = None,
    ) -> None:
        settings = get_settings()
        self._api_key = api_key if api_key is not None else settings.virustotal_api_key
        self._cache: VtCache = cache or MemoryVtCache(clock=clock)
        self._limiter = limiter or SlidingWindowRateLimiter(
            per_minute=settings.virustotal_rate_per_minute,
            per_day=settings.virustotal_rate_per_day,
            clock=time.monotonic,
        )
        self._timeout = timeout if timeout is not None else settings.virustotal_timeout_seconds
        self._transport = transport
        self._base_url = base_url.rstrip("/")
        self._cache_ttl = (
            cache_ttl_seconds
            if cache_ttl_seconds is not None
            else settings.virustotal_cache_ttl_seconds
        )
        self._unknown_ttl = (
            unknown_cache_ttl_seconds
            if unknown_cache_ttl_seconds is not None
            else settings.virustotal_unknown_cache_ttl_seconds
        )

    def lookup_hash(self, sha256: str) -> VtResult:
        digest = (sha256 or "").strip().lower()
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError("sha256 must be 64 hex characters")
        if not self._api_key:
            return VtResult(sha256=digest, status="unavailable", error="api_key_missing")
        cached = self._cache.get(digest)
        if cached is not None:
            return cached

        allowed, limit_reason = self._limiter.acquire()
        if not allowed:
            return VtResult(
                sha256=digest,
                status="unavailable",
                error=f"rate_limited_{limit_reason}",
            )
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                response = client.get(
                    f"{self._base_url}/files/{digest}",
                    headers={"x-apikey": self._api_key, "Accept": "application/json"},
                )
        except httpx.TimeoutException:
            return VtResult(sha256=digest, status="unavailable", error="timeout")
        except httpx.HTTPError as exc:
            logger.info("virustotal_http_error", extra={"error_type": type(exc).__name__})
            return VtResult(sha256=digest, status="unavailable", error="connection_failed")

        if response.status_code == 404:
            result = VtResult(sha256=digest, status="unknown", error="not_found")
            self._cache.set(result, self._unknown_ttl)
            return result
        if response.status_code == 429:
            return VtResult(sha256=digest, status="unavailable", error="rate_limited")
        if response.status_code != 200:
            logger.info("virustotal_http_status", extra={"status_code": response.status_code})
            return VtResult(
                sha256=digest,
                status="unavailable",
                error=f"http_{response.status_code}",
            )
        try:
            data = response.json()
        except ValueError:
            return VtResult(sha256=digest, status="unavailable", error="invalid_response")
        result = _parse_vt_response(digest, data)
        if result.status == "analyzed":
            self._cache.set(result, self._cache_ttl)
        return result


def _parse_vt_response(digest: str, payload: Any) -> VtResult:
    if not isinstance(payload, dict):
        return VtResult(sha256=digest, status="unavailable", error="invalid_response")
    data = payload.get("data")
    if not isinstance(data, dict):
        return VtResult(sha256=digest, status="unavailable", error="invalid_response")
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        return VtResult(sha256=digest, status="unavailable", error="invalid_response")
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        return VtResult(sha256=digest, status="unavailable", error="invalid_response")

    def count(key: str) -> int:
        value = stats.get(key, 0)
        try:
            return max(0, int(value))
        except (TypeError, ValueError):
            return 0

    reputation_raw = attributes.get("reputation")
    reputation = int(reputation_raw) if isinstance(reputation_raw, (int, float)) else None
    return VtResult(
        sha256=digest,
        status="analyzed",
        malicious_engines=count("malicious"),
        suspicious_engines=count("suspicious"),
        harmless_engines=count("harmless"),
        undetected_engines=count("undetected"),
        reputation=reputation,
    )


_DEFAULT_CLIENT: VirusTotalClient | None = None
_DEFAULT_CLIENT_LOCK = threading.Lock()


def get_default_vt_client() -> VirusTotalClient:
    """Process-wide client sharing the Redis-backed cache (falls back to memory)."""
    global _DEFAULT_CLIENT
    if _DEFAULT_CLIENT is None:
        with _DEFAULT_CLIENT_LOCK:
            if _DEFAULT_CLIENT is None:
                settings = get_settings()
                redis_url = settings.redis_url
                cache: VtCache = (
                    RedisVtCache(
                        redis_url,
                        ttl=settings.virustotal_cache_ttl_seconds,
                    )
                    if redis_url
                    else MemoryVtCache()
                )
                _DEFAULT_CLIENT = VirusTotalClient(cache=cache)
    return _DEFAULT_CLIENT


def reset_default_vt_client() -> None:
    """Only for tests that need to rebuild the shared client after env changes."""
    global _DEFAULT_CLIENT
    with _DEFAULT_CLIENT_LOCK:
        _DEFAULT_CLIENT = None


__all__ = [
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_RATE_PER_DAY",
    "DEFAULT_RATE_PER_MINUTE",
    "MemoryVtCache",
    "RedisVtCache",
    "SlidingWindowRateLimiter",
    "VirusTotalClient",
    "VirusTotalLookup",
    "VtCache",
    "VtResult",
    "get_default_vt_client",
    "reset_default_vt_client",
]
