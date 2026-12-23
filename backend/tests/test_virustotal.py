from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest
from app.intel.virustotal import (
    MemoryVtCache,
    RedisVtCache,
    SlidingWindowRateLimiter,
    VirusTotalClient,
    VtResult,
)

EICAR_SHA256 = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267"
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64


def _payload(
    *,
    malicious: int = 0,
    suspicious: int = 0,
    harmless: int = 60,
    undetected: int = 10,
    reputation: int | None = 0,
) -> dict[str, object]:
    attributes: dict[str, object] = {
        "last_analysis_stats": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
        }
    }
    if reputation is not None:
        attributes["reputation"] = reputation
    return {"data": {"attributes": attributes}}


def _make_client(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    api_key: str | None = "test-vt-key",
    clock: Callable[[], float] | None = None,
    per_minute: int = 4,
    per_day: int = 500,
    cache_ttl: int = 3600,
    unknown_ttl: int = 1800,
) -> tuple[VirusTotalClient, list[httpx.Request]]:
    requests: list[httpx.Request] = []
    effective_clock: Callable[[], float] = clock or (lambda: 1_000_000.0)

    def wrapped(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    limiter = SlidingWindowRateLimiter(
        per_minute=per_minute, per_day=per_day, clock=effective_clock
    )
    client = VirusTotalClient(
        api_key=api_key,
        cache=MemoryVtCache(clock=effective_clock),
        limiter=limiter,
        transport=httpx.MockTransport(wrapped),
        clock=effective_clock,
        cache_ttl_seconds=cache_ttl,
        unknown_cache_ttl_seconds=unknown_ttl,
    )
    return client, requests


def test_missing_key_is_unavailable_and_never_requests() -> None:
    def fail(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("HTTP must not be called without an API key")

    client, requests = _make_client(fail, api_key="")
    result = client.lookup_hash(DIGEST_A)
    assert result.status == "unavailable"
    assert result.error == "api_key_missing"
    assert result.is_malicious is False
    assert requests == []


def test_invalid_sha256_is_rejected() -> None:
    client, _ = _make_client(lambda _request: httpx.Response(200, json={}))
    with pytest.raises(ValueError):
        client.lookup_hash("not-a-sha")
    with pytest.raises(ValueError):
        client.lookup_hash("g" * 64)


def test_success_parses_stats_and_caches_result() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == f"/api/v3/files/{DIGEST_A}"
        assert request.headers["x-apikey"] == "test-vt-key"
        return httpx.Response(200, json=_payload(malicious=3, suspicious=1, reputation=-25))

    client, requests = _make_client(handler)
    first = client.lookup_hash(DIGEST_A.upper())
    assert first.status == "analyzed"
    assert first.malicious_engines == 3
    assert first.suspicious_engines == 1
    assert first.harmless_engines == 60
    assert first.undetected_engines == 10
    assert first.reputation == -25
    assert first.cached is False
    assert first.is_malicious is True

    second = client.lookup_hash(DIGEST_A)
    assert second.cached is True
    assert second.malicious_engines == 3
    assert len(requests) == 1


def test_two_malicious_engines_are_below_override_threshold() -> None:
    client, _ = _make_client(lambda _request: httpx.Response(200, json=_payload(malicious=2)))
    result = client.lookup_hash(DIGEST_A)
    assert result.status == "analyzed"
    assert result.is_malicious is False


def test_cache_ttl_expiry_refetches_unknown_and_analyzed() -> None:
    now = [10_000.0]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(DIGEST_B):
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        return httpx.Response(200, json=_payload(malicious=4))

    client, requests = _make_client(handler, clock=lambda: now[0], cache_ttl=100, unknown_ttl=30)
    assert client.lookup_hash(DIGEST_A).cached is False
    assert client.lookup_hash(DIGEST_A).cached is True
    assert len(requests) == 1
    now[0] += 101.0
    assert client.lookup_hash(DIGEST_A).cached is False
    assert len(requests) == 2

    assert client.lookup_hash(DIGEST_B).status == "unknown"
    assert client.lookup_hash(DIGEST_B).cached is True
    assert len(requests) == 3
    now[0] += 31.0
    result = client.lookup_hash(DIGEST_B)
    assert result.status == "unknown"
    assert result.cached is False
    assert len(requests) == 4


def test_per_minute_limit_blocks_extra_requests_until_window_advances() -> None:
    now = [500.0]

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_payload())

    client, requests = _make_client(handler, clock=lambda: now[0], per_minute=2, per_day=10)
    assert client.lookup_hash(DIGEST_A).status == "analyzed"
    assert client.lookup_hash(DIGEST_B).status == "analyzed"

    blocked = client.lookup_hash(DIGEST_C)
    assert blocked.status == "unavailable"
    assert blocked.error == "rate_limited_minute_limit"
    assert len(requests) == 2

    now[0] += 60.0
    assert client.lookup_hash(DIGEST_C).status == "analyzed"
    assert len(requests) == 3


def test_daily_limit_blocks_even_after_minute_window() -> None:
    now = [1_000.0]

    client, requests = _make_client(
        lambda _request: httpx.Response(200, json=_payload()),
        clock=lambda: now[0],
        per_minute=10,
        per_day=2,
    )
    assert client.lookup_hash(DIGEST_A).status == "analyzed"
    now[0] += 61.0
    assert client.lookup_hash(DIGEST_B).status == "analyzed"
    now[0] += 61.0
    blocked = client.lookup_hash(DIGEST_C)
    assert blocked.status == "unavailable"
    assert blocked.error == "rate_limited_daily_limit"
    assert len(requests) == 2

    now[0] += 86_400.0
    assert client.lookup_hash(DIGEST_C).status == "analyzed"
    assert len(requests) == 3


@pytest.mark.parametrize(
    ("status_code", "expected_error"),
    [
        (429, "rate_limited"),
        (500, "http_500"),
        (503, "http_503"),
    ],
)
def test_http_errors_degrade_gracefully(status_code: int, expected_error: str) -> None:
    client, _ = _make_client(lambda _request: httpx.Response(status_code))
    result = client.lookup_hash(DIGEST_A)
    assert result.status == "unavailable"
    assert result.error == expected_error
    assert result.is_malicious is False


def test_unknown_hash_is_cached_and_not_clean() -> None:
    client, requests = _make_client(
        lambda _request: httpx.Response(404, json={"error": {"code": "NotFoundError"}})
    )
    result = client.lookup_hash(DIGEST_A)
    assert result.status == "unknown"
    assert result.error == "not_found"
    assert result.is_unknown is True
    assert result.is_malicious is False
    assert client.lookup_hash(DIGEST_A).cached is True
    assert len(requests) == 1


def test_timeout_and_connection_failure_degrade_gracefully() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    timeout_client, _ = _make_client(timeout)
    timed_out = timeout_client.lookup_hash(DIGEST_A)
    assert timed_out.status == "unavailable"
    assert timed_out.error == "timeout"

    def connect_error(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    connect_client, _ = _make_client(connect_error)
    failed = connect_client.lookup_hash(DIGEST_A)
    assert failed.status == "unavailable"
    assert failed.error == "connection_failed"


def test_invalid_json_and_missing_stats_are_graceful() -> None:
    bad_json, _ = _make_client(lambda _request: httpx.Response(200, content=b"not-json"))
    assert bad_json.lookup_hash(DIGEST_A).error == "invalid_response"

    missing_stats, _ = _make_client(
        lambda _request: httpx.Response(
            200, content=json.dumps({"data": {"attributes": {}}}).encode()
        )
    )
    assert missing_stats.lookup_hash(DIGEST_A).error == "invalid_response"


def test_rate_limiter_release_returns_permit() -> None:
    now = [0.0]
    limiter = SlidingWindowRateLimiter(per_minute=1, per_day=2, clock=lambda: now[0])
    assert limiter.acquire() == (True, None)
    assert limiter.acquire() == (False, "minute_limit")
    limiter.release()
    assert limiter.acquire() == (True, None)
    now[0] += 60.0
    assert limiter.acquire() == (True, None)
    assert limiter.acquire() == (False, "daily_limit")


def test_redis_cache_falls_back_when_redis_client_creation_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import redis

    def broken(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("redis unavailable")

    monkeypatch.setattr(redis.Redis, "from_url", broken)
    cache = RedisVtCache("redis://redis.invalid:6379/0")
    assert cache.get(DIGEST_A) is None
    cache.set(VtResult(sha256=DIGEST_A, status="analyzed"), ttl_seconds=60)
    assert cache.get(DIGEST_A) is None


def test_vt_result_round_trip() -> None:
    result = VtResult(
        sha256=DIGEST_A,
        status="analyzed",
        malicious_engines=5,
        suspicious_engines=1,
        harmless_engines=50,
        undetected_engines=4,
        reputation=-10,
    )
    restored = VtResult.from_dict(result.to_dict())
    assert restored == result


@pytest.mark.live
def test_live_virustotal_hash_lookup_optional() -> None:
    from app.core.config import get_settings

    settings = get_settings()
    if not settings.virustotal_api_key:
        pytest.skip("VIRUSTOTAL_API_KEY is not configured")
    client = VirusTotalClient()
    result = client.lookup_hash(EICAR_SHA256)
    assert result.status in {"analyzed", "unknown", "unavailable"}
    assert result.error != "api_key_missing"
