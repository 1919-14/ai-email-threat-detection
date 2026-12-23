from __future__ import annotations

import gzip
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from app.analyzers.ssrf import (
    FetchError,
    RawResponse,
    SafeFetcher,
    SSRFError,
    ValidatedTarget,
    _decode_chunked,
    _decode_content,
    is_blocked_ip,
    is_public_ip,
    parse_legacy_ipv4,
    validate_target,
)

PUBLIC_IP = "93.184.216.34"
PUBLIC_IP_2 = "93.184.216.35"


class FakeResolver:
    def __init__(self, mapping: Mapping[str, Any]) -> None:
        self.mapping = mapping
        self.calls: list[tuple[str, int]] = []

    def resolve(self, host: str, port: int) -> list[str]:
        self.calls.append((host, port))
        value = self.mapping.get(host)
        if value is None:
            raise OSError("nxdomain")
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return list(value(host, port))
        return list(value)


class FakeTransport:
    def __init__(self, responses: Any) -> None:
        self.responses = responses if isinstance(responses, list) else [responses]
        self.targets: list[ValidatedTarget] = []
        self.calls: list[dict[str, Any]] = []

    def request(
        self,
        target: ValidatedTarget,
        *,
        timeout: float,
        max_bytes: int,
        headers: Mapping[str, str],
    ) -> RawResponse:
        self.targets.append(target)
        self.calls.append({"timeout": timeout, "max_bytes": max_bytes, "headers": dict(headers)})
        if not self.responses:
            raise AssertionError("unexpected extra transport request")
        response = (
            self.responses.pop(0)
            if len(self.responses) > 1 or not callable(self.responses[0])
            else self.responses[0](target)
        )
        if isinstance(response, Exception):
            raise response
        return response


def _fetch(url: str, transport: FakeTransport, resolver: FakeResolver | None = None, **kwargs: Any):
    fetcher = SafeFetcher(
        resolver=resolver or FakeResolver({"example.org": [PUBLIC_IP]}),
        transport=transport,
        **kwargs,
    )
    return fetcher.fetch(url)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "data:text/html,<h1>hi</h1>",
        "gopher://127.0.0.1:70/_test",
        "ftp://example.org/file",
        "javascript:alert(1)",
        "dict://example.org:2628/",
        "//example.org/no-scheme",
    ],
)
def test_non_http_schemes_are_rejected(url: str) -> None:
    with pytest.raises(SSRFError) as excinfo:
        validate_target(url, resolver=FakeResolver({"example.org": [PUBLIC_IP]}))
    assert excinfo.value.reason == "unsupported_scheme"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://10.1.2.3/",
        "http://172.16.5.4/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://255.255.255.255/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[2001:db8::1]/",
    ],
)
def test_direct_private_loopback_metadata_and_mapped_ips_are_blocked(url: str) -> None:
    resolver = FakeResolver({})
    with pytest.raises(SSRFError) as excinfo:
        validate_target(url, resolver=resolver)
    assert excinfo.value.reason == "blocked_ip"
    assert resolver.calls == []


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("017700000001", "127.0.0.1"),
        ("3232235521", "192.168.0.1"),
        ("167772161", "10.0.0.1"),
    ],
)
def test_legacy_numeric_ip_forms_parse_and_are_blocked(literal: str, expected: str) -> None:
    assert parse_legacy_ipv4(literal) == expected
    with pytest.raises(SSRFError) as excinfo:
        validate_target(f"http://{literal}/", resolver=FakeResolver({}))
    assert excinfo.value.reason == "blocked_ip"


@pytest.mark.parametrize(
    "url", ["http://999.999.999.999/", "http://1.2.3.4.5/", "http://0177.0.0.999/"]
)
def test_malformed_numeric_hosts_are_rejected(url: str) -> None:
    with pytest.raises(SSRFError) as excinfo:
        validate_target(url, resolver=FakeResolver({}))
    assert excinfo.value.reason == "invalid_host"


def test_public_ip_literal_is_pinned_without_dns() -> None:
    resolver = FakeResolver({})
    target = validate_target(f"https://{PUBLIC_IP}/path?x=1", resolver=resolver)
    assert target.ip == PUBLIC_IP
    assert target.host == PUBLIC_IP
    assert target.port == 443
    assert target.url == f"https://{PUBLIC_IP}/path?x=1"
    assert resolver.calls == []
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("2001:4860:4860::8888") is True
    assert is_blocked_ip("169.254.169.254") is True
    assert is_blocked_ip("8.8.8.8") is False


def test_public_ipv6_literal_is_allowed() -> None:
    target = validate_target("https://[2606:4700:4700::1111]/")
    assert target.ip == "2606:4700:4700::1111"
    assert target.host == "2606:4700:4700::1111"
    assert target.port == 443


def test_resolver_results_are_all_checked_and_pinned_ip_is_used() -> None:
    resolver = FakeResolver({"mixed.example": [PUBLIC_IP, "10.0.0.5"]})
    with pytest.raises(SSRFError) as excinfo:
        validate_target("http://mixed.example/", resolver=resolver)
    assert excinfo.value.reason == "blocked_ip"

    good = FakeResolver({"evil.example": [PUBLIC_IP]})
    transport = FakeTransport(RawResponse(200, {"content-type": "text/html"}, b"ok"))
    result = _fetch("http://evil.example/start", transport, resolver=good)
    assert result.status_code == 200
    assert result.body == b"ok"
    assert transport.targets[0].ip == PUBLIC_IP
    assert transport.targets[0].host == "evil.example"
    assert good.calls == [("evil.example", 80)]


def test_localhost_and_dns_failures_are_rejected() -> None:
    with pytest.raises(SSRFError) as excinfo:
        validate_target(
            "http://localhost/",
            resolver=FakeResolver({"localhost": ["127.0.0.1"]}),
        )
    assert excinfo.value.reason == "blocked_ip"

    with pytest.raises(FetchError) as dns_exc:
        validate_target("http://missing.example/", resolver=FakeResolver({}))
    assert dns_exc.value.reason == "dns_failed"

    with pytest.raises(FetchError) as empty_exc:
        validate_target("http://empty.example/", resolver=FakeResolver({"empty.example": []}))
    assert empty_exc.value.reason == "dns_failed"


def test_redirect_to_private_ip_is_blocked_before_fetching() -> None:
    resolver = FakeResolver({"start.example": [PUBLIC_IP]})
    transport = FakeTransport(
        [
            RawResponse(302, {"location": "http://127.0.0.1/admin"}),
            RawResponse(200, {}, b"should not happen"),
        ]
    )
    fetcher = SafeFetcher(resolver=resolver, transport=transport)
    with pytest.raises(SSRFError) as excinfo:
        fetcher.fetch("http://start.example/")
    assert excinfo.value.reason == "blocked_ip"
    assert len(transport.targets) == 1


def test_redirect_chain_revalidates_every_hop_and_returns_final() -> None:
    resolver = FakeResolver({"start.example": [PUBLIC_IP], "final.example": [PUBLIC_IP_2]})
    transport = FakeTransport(
        [
            RawResponse(302, {"Location": "/next"}),
            RawResponse(301, {"location": "https://final.example/end"}),
            RawResponse(200, {"Content-Type": "text/html"}, b"<html>ok</html>"),
        ]
    )
    fetcher = SafeFetcher(resolver=resolver, transport=transport, timeout=2.5, max_bytes=1234)
    result = fetcher.fetch("http://start.example/start")
    assert result.status_code == 200
    assert result.body == b"<html>ok</html>"
    assert result.url == "https://final.example/end"
    assert result.history == (
        "http://start.example/start",
        "http://start.example/next",
    )
    assert [t.ip for t in transport.targets] == [PUBLIC_IP, PUBLIC_IP, PUBLIC_IP_2]
    assert [t.port for t in transport.targets] == [80, 80, 443]
    assert transport.calls[0]["timeout"] == 2.5
    assert transport.calls[0]["max_bytes"] == 1234


def test_too_many_redirects_is_rejected() -> None:
    transport = FakeTransport(
        [
            RawResponse(302, {"location": "/1"}),
            RawResponse(302, {"location": "/2"}),
            RawResponse(302, {"location": "/3"}),
        ]
    )
    fetcher = SafeFetcher(
        resolver=FakeResolver({"example.org": [PUBLIC_IP]}),
        transport=transport,
        max_redirects=2,
    )
    with pytest.raises(SSRFError) as excinfo:
        fetcher.fetch("http://example.org/start")
    assert excinfo.value.reason == "too_many_redirects"
    assert len(transport.targets) == 3


def test_dns_rebinding_between_initial_request_and_redirect_is_blocked() -> None:
    calls = 0

    def rebinding(host: str, port: int) -> list[str]:
        nonlocal calls
        calls += 1
        return [PUBLIC_IP] if calls == 1 else ["127.0.0.1"]

    resolver = FakeResolver({"rebind.example": rebinding})
    transport = FakeTransport(
        [RawResponse(307, {"location": "/again"}), RawResponse(200, {}, b"nope")]
    )
    fetcher = SafeFetcher(resolver=resolver, transport=transport)
    with pytest.raises(SSRFError) as excinfo:
        fetcher.fetch("http://rebind.example/")
    assert excinfo.value.reason == "blocked_ip"
    assert calls == 2
    assert len(transport.targets) == 1


def test_response_size_is_capped_and_marked_truncated() -> None:
    transport = FakeTransport([RawResponse(200, {}, b"x" * 500)])
    result = _fetch("http://example.org/", transport, max_bytes=100)
    assert len(result.body) == 100
    assert result.truncated is True


def test_transport_errors_map_to_typed_fetch_errors() -> None:
    cases = [
        (TimeoutError("slow"), "timeout"),
        (ConnectionRefusedError("refused"), "connect_failed"),
        (RuntimeError("weird"), "transport_error"),
    ]
    for error, expected_reason in cases:
        transport = FakeTransport([error])
        with pytest.raises(FetchError) as excinfo:
            _fetch("http://example.org/", transport)
        assert excinfo.value.reason == expected_reason


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://user:pass@example.org/", "userinfo_not_allowed"),
        ("http://example.org:99999/", "invalid_url"),
        ("http://example.org:0/", "invalid_url"),
        ("http://exa\nmple.org/", "invalid_url"),
        ("http://example.org\\@127.0.0.1/", "invalid_url"),
        ("http:///nohost", "invalid_url"),
        ("", "invalid_url"),
        ("http://" + "a" * 5000 + ".example/", "invalid_url"),
    ],
)
def test_malformed_or_obfuscated_urls_are_rejected(url: str, reason: str) -> None:
    with pytest.raises(SSRFError) as excinfo:
        validate_target(url, resolver=FakeResolver({"example.org": [PUBLIC_IP]}))
    assert excinfo.value.reason == reason


def test_chunked_and_compressed_body_helpers_cap_output() -> None:
    raw_chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    body, truncated = _decode_chunked(raw_chunked, 100)
    assert body == b"hello world"
    assert truncated is False

    capped, truncated = _decode_chunked(raw_chunked, 7)
    assert capped == b"hello w"
    assert truncated is True

    with pytest.raises(FetchError):
        _decode_chunked(b"zz\r\nbad\r\n", 100)

    compressed = gzip.compress(b"a" * 1000)
    decoded, truncated = _decode_content(compressed, "gzip", 5000)
    assert decoded == b"a" * 1000
    assert truncated is False
    small, truncated = _decode_content(compressed, "gzip", 100)
    assert len(small) == 100
    assert truncated is True


def test_fetcher_constructor_validates_limits() -> None:
    with pytest.raises(ValueError):
        SafeFetcher(timeout=0)
    with pytest.raises(ValueError):
        SafeFetcher(max_redirects=-1)
    with pytest.raises(ValueError):
        SafeFetcher(max_bytes=0)


def test_include_guard_uses_stdlib_only() -> None:
    source = (Path(__file__).resolve().parents[1] / "app" / "analyzers" / "ssrf.py").read_text(
        encoding="utf-8"
    )
    assert "import httpx" not in source
    assert "requests" not in source
