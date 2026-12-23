from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from app.analyzers.context import EmailContext, EmailLink
from app.analyzers.link import FAST_MODEL_VERSION, LinkAnalyzer
from app.analyzers.link_checks import (
    DnsPythonClient,
    DnsRecords,
    DomainInfo,
    HttpRdapClient,
    LinkFastChecks,
    SocketTlsInspector,
    TlsInfo,
    parse_certificate_der,
    registrable_domain,
)
from app.analyzers.ssrf import FetchError, FetchResult, SSRFError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


def _email(links: tuple[EmailLink, ...]) -> EmailContext:
    return EmailContext(
        email_id=1,
        subject="Link test",
        sender="sender@example.org",
        body="body",
        links=links,
    )


def _codes(verdict: Any) -> set[str]:
    return {item.code for item in verdict.evidence}


def _fetch_ok(
    url: str, body: bytes = b"<html>ok</html>", history: tuple[str, ...] = ()
) -> FetchResult:
    return FetchResult(
        url=url,
        status_code=200,
        headers={"content-type": "text/html"},
        body=body,
        history=history,
    )


class _FakeDns:
    def __init__(self, records: DnsRecords | Exception) -> None:
        self.records = records
        self.calls: list[str] = []

    def lookup(self, host: str) -> DnsRecords:
        self.calls.append(host)
        if isinstance(self.records, Exception):
            raise self.records
        return self.records


class _FakeRdap:
    def __init__(self, info: DomainInfo | Exception) -> None:
        self.info = info
        self.calls: list[str] = []

    def lookup_domain(self, domain: str) -> DomainInfo:
        self.calls.append(domain)
        if isinstance(self.info, Exception):
            raise self.info
        return self.info


class _FakeTls:
    def __init__(self, info: TlsInfo | Exception) -> None:
        self.info = info
        self.calls: list[str] = []

    def inspect(self, host: str, port: int = 443) -> TlsInfo:
        self.calls.append(host)
        if isinstance(self.info, Exception):
            raise self.info
        return self.info


class _FakeFetcher:
    def __init__(self, result: FetchResult | Exception) -> None:
        self.result = result
        self.calls: list[str] = []

    def fetch(self, url: str) -> FetchResult:
        self.calls.append(url)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_registrable_domain_handles_common_suffixes_and_ips() -> None:
    assert registrable_domain("www.paypal.com") == "paypal.com"
    assert registrable_domain("login.microsoftonline.com") == "microsoftonline.com"
    assert registrable_domain("news.bbc.co.uk") == "bbc.co.uk"
    assert registrable_domain("shop.example.com.au") == "example.com.au"
    assert registrable_domain("203.0.113.5") is None
    assert registrable_domain("[::1]") is None
    assert registrable_domain("") is None
    assert registrable_domain("localhost") == "localhost"


def test_lexical_analyzer_flags_unicode_idn_and_excessive_subdomains() -> None:
    links = (
        EmailLink("https://p\u0430ypal.com/login", "p\u0430ypal.com", None),
        EmailLink("https://a.b.c.d.example.com/login", "a.b.c.d.example.com", None),
    )
    verdict = LinkAnalyzer(use_agent=False).analyze(_email(links))
    assert verdict.status == "ok"
    assert verdict.model_version == "rules-v0"
    assert "link_punycode_host" in _codes(verdict)
    assert "link_excessive_subdomains" in _codes(verdict)


def test_fast_checks_report_pins_clients_and_collects_errors() -> None:
    dns = _FakeDns(DnsRecords(a=("93.184.216.34",), mx=("10 mx.example",), ns=("ns1.example",)))
    rdap = _FakeRdap(
        DomainInfo(
            domain="example.com",
            registered_at=NOW - timedelta(days=4),
            expires_at=NOW + timedelta(days=300),
            registrar="Registrar",
        )
    )
    tls = _FakeTls(
        TlsInfo(host="example.com", valid=True, issuer="CA", not_before=NOW - timedelta(days=30))
    )
    fetcher = _FakeFetcher(_fetch_ok("https://example.com/"))
    checks = LinkFastChecks(dns=dns, rdap=rdap, tls=tls, fetcher=fetcher)

    report = checks.inspect("https://example.com/")
    assert report.host == "example.com"
    assert report.registrable_domain == "example.com"
    assert report.dns == dns.records
    assert report.domain == rdap.info
    assert report.tls == tls.info
    assert report.fetch is not None and report.fetch.status_code == 200
    assert report.errors == ()
    assert dns.calls == ["example.com"]
    assert rdap.calls == ["example.com"]
    assert tls.calls == ["example.com"]
    assert fetcher.calls == ["https://example.com/"]


def test_fast_checks_failure_states_are_captured_not_raised() -> None:
    checks = LinkFastChecks(
        dns=_FakeDns(RuntimeError("dns boom")),
        rdap=_FakeRdap(RuntimeError("rdap boom")),
        tls=_FakeTls(RuntimeError("tls boom")),
        fetcher=_FakeFetcher(FetchError("connect_failed")),
    )
    report = checks.inspect("https://example.com/")
    assert report.dns is not None and report.dns.error == "dns_error"
    assert report.domain is not None and report.domain.error == "rdap_error"
    assert report.tls is not None and report.tls.error == "tls_error"
    assert report.fetch is None
    assert "fetch:connect_failed" in report.errors

    blocked = LinkFastChecks(
        dns=_FakeDns(DnsRecords()),
        rdap=_FakeRdap(DomainInfo(domain="example.com")),
        tls=_FakeTls(TlsInfo(host="example.com")),
        fetcher=_FakeFetcher(SSRFError("blocked_ip")),
    ).inspect("https://example.com/")
    assert "fetch:blocked_ip" in blocked.errors


def test_fast_checks_skip_dns_rdap_for_ip_hosts_and_skip_tls_for_http() -> None:
    dns = _FakeDns(DnsRecords())
    rdap = _FakeRdap(DomainInfo(domain="example.com"))
    tls = _FakeTls(TlsInfo(host="example.com", valid=True))
    fetcher = _FakeFetcher(_fetch_ok("http://203.0.113.5/"))
    checks = LinkFastChecks(dns=dns, rdap=rdap, tls=tls, fetcher=fetcher)
    report = checks.inspect("http://203.0.113.5/")
    assert report.dns is None
    assert report.domain is None
    assert report.tls is None
    assert report.fetch is not None
    assert dns.calls == [] and rdap.calls == [] and tls.calls == []


def test_link_analyzer_with_fast_checks_emits_evidence_and_version() -> None:
    dns = _FakeDns(DnsRecords(error="nxdomain"))
    rdap = _FakeRdap(
        DomainInfo(
            domain="fresh.example",
            registered_at=NOW - timedelta(days=2),
            expires_at=NOW + timedelta(days=365),
        )
    )
    tls = _FakeTls(
        TlsInfo(
            host="fresh.example",
            valid=False,
            error="certificate_verification_failed",
            not_before=NOW - timedelta(days=1),
            not_after=NOW + timedelta(days=30),
        )
    )
    fetcher = _FakeFetcher(
        FetchResult(
            url="https://other.example/landing",
            status_code=200,
            headers={},
            body=b"ok",
            history=("https://fresh.example/login",),
        )
    )
    analyzer = LinkAnalyzer(
        fast_checks=LinkFastChecks(dns=dns, rdap=rdap, tls=tls, fetcher=fetcher),
        use_agent=False,
        now=NOW,
    )
    verdict = analyzer.analyze(
        _email((EmailLink("https://fresh.example/login", "fresh.example", None),))
    )
    assert verdict.status == "ok"
    assert verdict.model_version == FAST_MODEL_VERSION
    assert verdict.score >= 0.9
    codes = _codes(verdict)
    assert {
        "link_dns_nxdomain",
        "link_domain_new",
        "link_tls_invalid",
        "link_redirect_cross_domain",
    } <= codes


def test_link_analyzer_fast_checks_cache_duplicate_urls_and_clean_stays_clean() -> None:
    dns = _FakeDns(
        DnsRecords(a=("93.184.216.34",), mx=("10 mx.example.com",), ns=("ns1.example.com",))
    )
    rdap = _FakeRdap(
        DomainInfo(
            domain="example.com",
            registered_at=NOW - timedelta(days=3000),
            expires_at=NOW + timedelta(days=365),
        )
    )
    tls = _FakeTls(
        TlsInfo(
            host="example.com",
            valid=True,
            not_before=NOW - timedelta(days=30),
            not_after=NOW + timedelta(days=200),
        )
    )
    fetcher = _FakeFetcher(_fetch_ok("https://example.com/"))
    analyzer = LinkAnalyzer(
        fast_checks=LinkFastChecks(dns=dns, rdap=rdap, tls=tls, fetcher=fetcher),
        now=NOW,
    )
    verdict = analyzer.analyze(
        _email(
            (
                EmailLink("https://example.com/", "example.com", None),
                EmailLink("https://example.com/", "example.com", None),
            )
        )
    )
    assert verdict.score == 0.0
    assert verdict.evidence == []
    assert len(dns.calls) == 1
    assert len(fetcher.calls) == 1


def test_link_analyzer_fetch_blocked_and_idn_helpers() -> None:
    analyzer = LinkAnalyzer(
        fast_checks=LinkFastChecks(
            dns=_FakeDns(DnsRecords(a=("93.184.216.34",), mx=("10 mx.example",))),
            rdap=_FakeRdap(
                DomainInfo(
                    domain="example.com",
                    registered_at=NOW - timedelta(days=900),
                    expires_at=NOW + timedelta(days=365),
                )
            ),
            tls=_FakeTls(
                TlsInfo(
                    host="example.com",
                    valid=True,
                    not_before=NOW - timedelta(days=20),
                    not_after=NOW + timedelta(days=200),
                )
            ),
            fetcher=_FakeFetcher(SSRFError("blocked_ip")),
        ),
        now=NOW,
    )
    verdict = analyzer.analyze(
        _email((EmailLink("https://example.com/private", "example.com", None),))
    )
    assert "link_fetch_blocked" in _codes(verdict)


def test_parse_certificate_der_and_tls_blocked_target() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now_naive = NOW.replace(tzinfo=None)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_naive - timedelta(days=10))
        .not_valid_after(now_naive + timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)

    info = parse_certificate_der(der, "example.com", valid=True, now=NOW)
    assert info.valid is True
    assert info.issuer == "example.com"
    assert info.not_before is not None and info.not_after is not None
    assert info.days_old(NOW) == 10
    assert info.error is None

    expired = parse_certificate_der(der, "example.com", valid=True, now=NOW + timedelta(days=200))
    assert expired.valid is False
    assert expired.error == "certificate_expired"

    broken = parse_certificate_der(b"not-a-certificate", "example.com", valid=True)
    assert broken.valid is False
    assert broken.error == "certificate_parse_error"

    class LocalResolver:
        def resolve(self, host: str, port: int) -> list[str]:
            return ["127.0.0.1"]

    blocked = SocketTlsInspector(resolver=LocalResolver()).inspect("localhost")
    assert blocked.valid is False
    assert blocked.error is not None and blocked.error.startswith("blocked_target")


class _FakeDnsAnswer:
    def __init__(
        self, text: str = "", *, preference: int = 10, strings: tuple[bytes, ...] = ()
    ) -> None:
        self.text = text
        self.preference = preference
        self.strings = strings
        self.exchange = text

    def __str__(self) -> str:
        return self.text


class _FakeDnsPythonResolver:
    def __init__(self, mapping: dict[str, Any]) -> None:
        self.mapping = mapping

    def resolve(self, host: str, rdtype: str) -> list[Any]:
        value = self.mapping.get(rdtype, [])
        if isinstance(value, Exception):
            raise value
        return value


def test_dns_python_client_parses_records_and_errors() -> None:
    import dns.exception
    import dns.resolver

    answers = {
        "A": [_FakeDnsAnswer("93.184.216.34")],
        "MX": [_FakeDnsAnswer("mx.example.com", preference=10)],
        "NS": [_FakeDnsAnswer("ns1.example.com")],
        "TXT": [_FakeDnsAnswer(strings=(b"v=spf1 ", b"-all"))],
    }
    client = DnsPythonClient(resolver_factory=lambda: _FakeDnsPythonResolver(answers))
    records = client.lookup("example.com")
    assert records.a == ("93.184.216.34",)
    assert records.mx == ("10 mx.example.com",)
    assert records.ns == ("ns1.example.com",)
    assert records.txt == ("v=spf1 -all",)
    assert records.error is None

    nx = DnsPythonClient(
        resolver_factory=lambda: _FakeDnsPythonResolver({"A": dns.resolver.NXDOMAIN()})
    )
    assert nx.lookup("missing.example").error == "nxdomain"

    timeout = DnsPythonClient(
        resolver_factory=lambda: _FakeDnsPythonResolver({"A": dns.exception.Timeout()})
    )
    assert timeout.lookup("slow.example").error == "timeout"


class _FakeRdapFetcher:
    def __init__(self, result: FetchResult | Exception) -> None:
        self.result = result
        self.urls: list[str] = []

    def fetch(self, url: str) -> FetchResult:
        self.urls.append(url)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_http_rdap_client_parses_and_handles_errors() -> None:
    payload = {
        "ldhName": "EXAMPLE.COM",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            }
        ],
    }
    fetcher = _FakeRdapFetcher(
        FetchResult(
            url="https://rdap.org/domain/example.com",
            status_code=200,
            headers={},
            body=json.dumps(payload).encode("utf-8"),
        )
    )
    info = HttpRdapClient(fetcher).lookup_domain("example.com")
    assert info.domain == "example.com"
    assert info.registrar == "Example Registrar"
    assert info.statuses == ("client transfer prohibited",)
    assert info.age_days(NOW) > 5000
    assert info.expires_in_days(NOW) > 0
    assert fetcher.urls == ["https://rdap.org/domain/example.com"]

    not_found = HttpRdapClient(
        _FakeRdapFetcher(FetchResult(url="", status_code=404, headers={}, body=b""))
    ).lookup_domain("missing.example")
    assert not_found.error == "http_404"

    invalid = HttpRdapClient(
        _FakeRdapFetcher(FetchResult(url="", status_code=200, headers={}, body=b"not json"))
    ).lookup_domain("invalid.example")
    assert invalid.error == "invalid_json"

    blocked = HttpRdapClient(_FakeRdapFetcher(SSRFError("blocked_ip"))).lookup_domain(
        "blocked.example"
    )
    assert blocked.error == "blocked_ip"

    failed = HttpRdapClient(_FakeRdapFetcher(FetchError("timeout"))).lookup_domain("slow.example")
    assert failed.error == "timeout"
