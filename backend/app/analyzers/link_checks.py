"""Deterministic link fast checks: DNS, RDAP, TLS, redirects and lexical helpers.

Every external dependency is behind a small protocol so tests and the local
fixture evaluator can inject fakes without real network access. The default
implementations use bounded timeouts and never raise: failures are returned as
typed ``error`` fields so the link module can stay complete and record honest
evidence instead of crashing the report.
"""

from __future__ import annotations

import contextlib
import json
import logging
import socket
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

from app.analyzers.ssrf import (
    FetchError,
    FetchResult,
    Resolver,
    SafeFetcher,
    SSRFError,
    SystemResolver,
    validate_target,
)

logger = logging.getLogger(__name__)

DEFAULT_DNS_TIMEOUT = 2.0
DEFAULT_RDAP_TIMEOUT = 5.0
DEFAULT_TLS_TIMEOUT = 3.0
MAX_DNS_TEXT_RECORDS = 20

# Minimal public-suffix handling for registrable-domain comparison. This is not
# a full PSL, but covers common multi-label suffixes without a network dependency.
_SECOND_LEVEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.in",
        "net.in",
        "org.in",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.mx",
        "com.sg",
        "com.hk",
        "co.za",
        "com.tr",
        "com.cn",
        "com.tw",
    }
)


@dataclass(frozen=True)
class DnsRecords:
    a: tuple[str, ...] = ()
    mx: tuple[str, ...] = ()
    ns: tuple[str, ...] = ()
    txt: tuple[str, ...] = ()
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "a": list(self.a),
            "mx": list(self.mx),
            "ns": list(self.ns),
            "txt": list(self.txt),
            "error": self.error,
        }


@dataclass(frozen=True)
class DomainInfo:
    domain: str
    registered_at: datetime | None = None
    expires_at: datetime | None = None
    registrar: str | None = None
    statuses: tuple[str, ...] = ()
    error: str | None = None

    def age_days(self, now: datetime | None = None) -> int | None:
        if self.registered_at is None:
            return None
        moment = _ensure_utc(now or datetime.now(UTC))
        delta = moment - _ensure_utc(self.registered_at)
        return delta.days

    def expires_in_days(self, now: datetime | None = None) -> int | None:
        if self.expires_at is None:
            return None
        moment = _ensure_utc(now or datetime.now(UTC))
        return (_ensure_utc(self.expires_at) - moment).days


@dataclass(frozen=True)
class TlsInfo:
    host: str
    valid: bool = False
    issuer: str | None = None
    subject: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    error: str | None = None

    def days_old(self, now: datetime | None = None) -> int | None:
        if self.not_before is None:
            return None
        moment = _ensure_utc(now or datetime.now(UTC))
        return (moment - _ensure_utc(self.not_before)).days


@dataclass(frozen=True)
class LinkCheckReport:
    url: str
    host: str
    registrable_domain: str | None = None
    dns: DnsRecords | None = None
    domain: DomainInfo | None = None
    tls: TlsInfo | None = None
    fetch: FetchResult | None = None
    errors: tuple[str, ...] = field(default_factory=tuple)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _safe_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return _ensure_utc(parsed)


class DnsClient(Protocol):
    def lookup(self, host: str) -> DnsRecords: ...


class RdapClient(Protocol):
    def lookup_domain(self, domain: str) -> DomainInfo: ...


class TlsInspector(Protocol):
    def inspect(self, host: str, port: int = 443) -> TlsInfo: ...


class PageFetcher(Protocol):
    def fetch(self, url: str) -> FetchResult: ...


def registrable_domain(host: str | None) -> str | None:
    """Best-effort eTLD+1 for comparing domains without an external PSL."""
    if not host:
        return None
    normalized = host.strip().lower().rstrip(".")
    if not normalized:
        return None
    try:
        import ipaddress

        ipaddress.ip_address(normalized.strip("[]"))
        return None
    except ValueError:
        pass
    labels = [label for label in normalized.split(".") if label]
    if len(labels) < 2:
        return normalized
    last_two = ".".join(labels[-2:])
    if last_two in _SECOND_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


class DnsPythonClient:
    """DNS A/MX/NS/TXT lookup using ``dnspython`` (lazy import)."""

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_DNS_TIMEOUT,
        resolver_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.timeout = timeout
        self._resolver_factory = resolver_factory

    def _resolver(self) -> Any:
        if self._resolver_factory is not None:
            return self._resolver_factory()
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout
        return resolver

    def lookup(self, host: str) -> DnsRecords:
        try:
            import dns.exception
            import dns.resolver
        except ImportError:
            return DnsRecords(error="dnspython_unavailable")
        try:
            resolver = self._resolver()
        except Exception as exc:  # resolver configuration problems
            logger.info("link_dns_resolver_error", extra={"error_type": type(exc).__name__})
            return DnsRecords(error="dns_error")

        def query(rdtype: str) -> tuple[list[str], str | None]:
            try:
                answers = resolver.resolve(host, rdtype)
            except dns.resolver.NXDOMAIN:
                return [], "nxdomain"
            except dns.resolver.NoAnswer:
                return [], None
            except dns.resolver.NoNameservers:
                return [], "no_nameservers"
            except dns.resolver.LifetimeTimeout:
                return [], "timeout"
            except dns.exception.Timeout:
                return [], "timeout"
            except Exception as exc:
                logger.info(
                    "link_dns_query_failed",
                    extra={"record": rdtype, "error_type": type(exc).__name__},
                )
                return [], "dns_error"
            values: list[str] = []
            for answer in answers:
                if rdtype == "MX":
                    exchange = str(getattr(answer, "exchange", answer)).rstrip(".")
                    preference = getattr(answer, "preference", 0)
                    values.append(f"{preference} {exchange}")
                elif rdtype == "TXT":
                    parts = getattr(answer, "strings", None)
                    if parts:
                        values.append("".join(part.decode("utf-8", "replace") for part in parts))
                    else:
                        values.append(str(answer))
                else:
                    values.append(str(answer).rstrip("."))
                if len(values) >= MAX_DNS_TEXT_RECORDS:
                    break
            return values, None

        a_records, error = query("A")
        if error in {"nxdomain", "timeout", "no_nameservers", "dns_error"}:
            return DnsRecords(error=error)
        mx_records, mx_error = query("MX")
        ns_records, ns_error = query("NS")
        txt_records, txt_error = query("TXT")
        secondary_errors = [
            e for e in (mx_error, ns_error, txt_error) if e in {"timeout", "dns_error"}
        ]
        combined_error = (
            "timeout"
            if "timeout" in secondary_errors
            else (secondary_errors[0] if secondary_errors else None)
        )
        return DnsRecords(
            a=tuple(a_records),
            mx=tuple(mx_records),
            ns=tuple(ns_records),
            txt=tuple(txt_records),
            error=combined_error,
        )


def _rdap_events(payload: Mapping[str, Any]) -> dict[str, datetime]:
    events: dict[str, datetime] = {}
    raw_events = payload.get("events")
    if not isinstance(raw_events, list):
        return events
    for event in raw_events:
        if not isinstance(event, Mapping):
            continue
        action = event.get("eventAction")
        date = _safe_datetime(event.get("eventDate"))
        if isinstance(action, str) and date is not None:
            events.setdefault(action.lower(), date)
    return events


def _rdap_registrar(payload: Mapping[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, Mapping):
            continue
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in [str(r).lower() for r in roles]:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    return str(item[3])
        name = entity.get("handle") or entity.get("name")
        if name:
            return str(name)
    return None


class HttpRdapClient:
    """Query RDAP bootstrap JSON using the SSRF-safe fetcher."""

    def __init__(
        self,
        fetcher: PageFetcher | None = None,
        *,
        base_url: str = "https://rdap.org/domain",
    ) -> None:
        self._fetcher = fetcher or SafeFetcher(timeout=DEFAULT_RDAP_TIMEOUT)
        self._base_url = base_url.rstrip("/")

    def lookup_domain(self, domain: str) -> DomainInfo:
        target = f"{self._base_url}/{quote(domain, safe='')}"
        try:
            result = self._fetcher.fetch(target)
        except (SSRFError, FetchError) as exc:
            reason = getattr(exc, "reason", "fetch_failed")
            return DomainInfo(domain=domain, error=str(reason))
        except Exception as exc:
            logger.info("link_rdap_fetch_error", extra={"error_type": type(exc).__name__})
            return DomainInfo(domain=domain, error="fetch_error")
        if result.status_code < 200 or result.status_code >= 300:
            return DomainInfo(domain=domain, error=f"http_{result.status_code}")
        if result.truncated:
            return DomainInfo(domain=domain, error="response_too_large")
        try:
            payload = json.loads(result.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return DomainInfo(domain=domain, error="invalid_json")
        if not isinstance(payload, Mapping):
            return DomainInfo(domain=domain, error="invalid_json")
        events = _rdap_events(payload)
        statuses_raw = payload.get("status")
        statuses = (
            tuple(str(item) for item in statuses_raw) if isinstance(statuses_raw, list) else ()
        )
        return DomainInfo(
            domain=str(payload.get("ldhName") or domain).lower(),
            registered_at=events.get("registration"),
            expires_at=events.get("expiration"),
            registrar=_rdap_registrar(payload),
            statuses=statuses,
        )


def _certificate_common_name(attribute: Any) -> str | None:
    try:
        from cryptography.x509.oid import NameOID

        values = attribute.get_attributes_for_oid(NameOID.COMMON_NAME)
        if values:
            return str(values[0].value)
    except Exception:
        pass
    try:
        return attribute.rfc4514_string() or None
    except Exception:
        return None


def parse_certificate_der(
    der: bytes,
    host: str,
    *,
    valid: bool,
    error: str | None = None,
    now: datetime | None = None,
) -> TlsInfo:
    """Parse a DER certificate into bounded validity/issuer metadata."""
    moment = _ensure_utc(now or datetime.now(UTC))
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        issuer = _certificate_common_name(cert.issuer)
        subject = _certificate_common_name(cert.subject)
    except Exception as exc:
        logger.info("link_tls_parse_error", extra={"error_type": type(exc).__name__})
        return TlsInfo(host=host, valid=False, error=error or "certificate_parse_error")
    expired = moment > not_after or moment < not_before
    return TlsInfo(
        host=host,
        valid=bool(valid and not expired),
        issuer=issuer,
        subject=subject,
        not_before=not_before,
        not_after=not_after,
        error=error or ("certificate_expired" if expired else None),
    )


class SocketTlsInspector:
    """Inspect the TLS certificate of a public host with a bounded timeout."""

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TLS_TIMEOUT,
        resolver: Resolver | None = None,
        ssl_context: ssl.SSLContext | None = None,
        insecure_ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.timeout = timeout
        self._resolver = resolver or SystemResolver()
        self._ssl_context = ssl_context
        self._insecure_ssl_context = insecure_ssl_context

    def _connect(self, host: str, port: int) -> tuple[ssl.SSLSocket, bool, str | None]:
        target = validate_target(f"https://{host}:{port}/", resolver=self._resolver)
        verified = True
        error: str | None = None
        sock: socket.socket | None = None
        try:
            context = self._ssl_context or ssl.create_default_context()
            sock = socket.create_connection((target.ip, target.port), timeout=self.timeout)
            try:
                wrapped = context.wrap_socket(sock, server_hostname=host)
                return wrapped, verified, error
            except ssl.SSLCertVerificationError:
                verified = False
                error = "certificate_verification_failed"
                with contextlib.suppress(OSError):
                    sock.close()
            insecure = self._insecure_ssl_context or ssl._create_unverified_context()
            sock = socket.create_connection((target.ip, target.port), timeout=self.timeout)
            wrapped = insecure.wrap_socket(sock, server_hostname=host)
            return wrapped, verified, error
        except Exception:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
            raise

    def inspect(self, host: str, port: int = 443) -> TlsInfo:
        try:
            wrapped, verified, verify_error = self._connect(host, port)
        except SSRFError as exc:
            return TlsInfo(host=host, valid=False, error=f"blocked_target:{exc.reason}")
        except TimeoutError:
            return TlsInfo(host=host, valid=False, error="timeout")
        except OSError as exc:
            logger.info("link_tls_connect_error", extra={"error_type": type(exc).__name__})
            return TlsInfo(host=host, valid=False, error="connect_failed")
        except Exception as exc:
            logger.info("link_tls_error", extra={"error_type": type(exc).__name__})
            return TlsInfo(host=host, valid=False, error="tls_error")
        try:
            der = wrapped.getpeercert(binary_form=True)
            if not der:
                return TlsInfo(host=host, valid=False, error=verify_error or "no_certificate")
            return parse_certificate_der(
                der,
                host,
                valid=verified,
                error=verify_error,
            )
        finally:
            with contextlib.suppress(OSError):
                wrapped.close()


class LinkFastChecks:
    """Collect DNS/RDAP/TLS/fetch results for one URL with injectable clients."""

    def __init__(
        self,
        *,
        dns: DnsClient | None = None,
        rdap: RdapClient | None = None,
        tls: TlsInspector | None = None,
        fetcher: PageFetcher | None = None,
    ) -> None:
        self._dns: DnsClient = dns or DnsPythonClient()
        self._rdap: RdapClient = rdap or HttpRdapClient()
        self._tls: TlsInspector = tls or SocketTlsInspector()
        self._fetcher: PageFetcher = fetcher or SafeFetcher()

    def inspect(self, url: str) -> LinkCheckReport:
        errors: list[str] = []
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").lower().rstrip(".")
            scheme = parsed.scheme.lower()
        except ValueError:
            return LinkCheckReport(url=url, host="", errors=("invalid_url",))
        if not host:
            return LinkCheckReport(url=url, host="", errors=("invalid_url",))
        domain = registrable_domain(host)

        dns_result: DnsRecords | None = None
        if domain is not None:
            try:
                dns_result = self._dns.lookup(host)
            except Exception as exc:
                logger.info("link_fast_dns_error", extra={"error_type": type(exc).__name__})
                dns_result = DnsRecords(error="dns_error")
                errors.append("dns_error")
            if dns_result.error:
                errors.append(f"dns:{dns_result.error}")

        rdap_result: DomainInfo | None = None
        if domain is not None:
            try:
                rdap_result = self._rdap.lookup_domain(domain)
            except Exception as exc:
                logger.info("link_fast_rdap_error", extra={"error_type": type(exc).__name__})
                rdap_result = DomainInfo(domain=domain, error="rdap_error")
                errors.append("rdap_error")
            if rdap_result.error:
                errors.append(f"rdap:{rdap_result.error}")

        tls_result: TlsInfo | None = None
        if scheme == "https":
            try:
                tls_result = self._tls.inspect(host)
            except Exception as exc:
                logger.info("link_fast_tls_error", extra={"error_type": type(exc).__name__})
                tls_result = TlsInfo(host=host, valid=False, error="tls_error")
                errors.append("tls_error")
            if tls_result.error:
                errors.append(f"tls:{tls_result.error}")

        fetch_result: FetchResult | None = None
        try:
            fetch_result = self._fetcher.fetch(url)
        except (SSRFError, FetchError) as exc:
            errors.append(f"fetch:{getattr(exc, 'reason', 'failed')}")
        except Exception as exc:
            logger.info("link_fast_fetch_error", extra={"error_type": type(exc).__name__})
            errors.append("fetch:error")

        return LinkCheckReport(
            url=url,
            host=host,
            registrable_domain=domain,
            dns=dns_result,
            domain=rdap_result,
            tls=tls_result,
            fetch=fetch_result,
            errors=tuple(errors),
        )


__all__ = [
    "DEFAULT_DNS_TIMEOUT",
    "DEFAULT_RDAP_TIMEOUT",
    "DEFAULT_TLS_TIMEOUT",
    "DnsClient",
    "DnsPythonClient",
    "DnsRecords",
    "DomainInfo",
    "HttpRdapClient",
    "LinkCheckReport",
    "LinkFastChecks",
    "PageFetcher",
    "RdapClient",
    "SocketTlsInspector",
    "TlsInfo",
    "TlsInspector",
    "parse_certificate_der",
    "registrable_domain",
]
