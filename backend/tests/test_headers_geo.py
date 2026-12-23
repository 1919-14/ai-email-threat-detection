from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from app.analyzers.context import EmailContext
from app.analyzers.text import TextAnalyzer
from app.core.config import get_settings
from app.db.models import Email, MailAccount, SenderGeo
from app.extraction.service import parse_and_extract_email
from app.ingest.service import ingest_raw_email
from app.ingest.storage import RawMailStore
from app.intel.geo import (
    GeoLocation,
    MaxMindGeoLocator,
    NullGeoLocator,
    ThreatIntelClient,
    get_geolocator,
)
from app.intel.headers import (
    analyze_headers,
    extract_header_values,
    is_public_ip,
    parse_auth_results,
)
from app.intel.service import enrich_sender_headers
from app.parsing.parser import EmailParser
from app.reports.pipeline import run_analysis_pipeline
from app.reports.read import get_email_detail, get_report_detail
from sqlalchemy import select
from sqlalchemy.orm import Session

FIXTURES = Path(__file__).parent / "fixtures" / "headers"
REPO_SAMPLES = Path(__file__).resolve().parents[2] / "samples"


def _raw_headers(name: str) -> str:
    raw = (FIXTURES / name).read_bytes()
    return EmailParser().parse(raw).raw_headers


def test_normal_fixture_extracts_sender_ip_and_all_auth_results() -> None:
    analysis = analyze_headers(_raw_headers("normal.eml"))

    assert analysis.status == "ok"
    assert analysis.reason is None
    assert analysis.sender_ip == "203.0.113.10"
    assert analysis.available is True
    assert analysis.auth.spf == "pass"
    assert analysis.auth.dkim == "pass"
    assert analysis.auth.dmarc == "pass"
    assert analysis.auth.present is True
    assert len(analysis.hops) == 2
    assert analysis.hops[0].from_host == "mail.sender.example"
    assert analysis.hops[0].by_host == "mx.example.org"
    assert analysis.anomalies == ()


def test_provider_hidden_fixture_reports_unavailable_not_provider_ip() -> None:
    analysis = analyze_headers(_raw_headers("provider_hidden.eml"))

    assert analysis.sender_ip is None
    assert analysis.status == "unavailable"
    assert analysis.reason == "provider_hidden"
    assert analysis.available is False
    assert len(analysis.hops) == 2
    assert analysis.hops[0].is_provider is True
    assert "209.85.220.41" not in {
        ip for hop in analysis.hops for ip in hop.ips if not hop.is_provider
    }
    assert analysis.auth.dmarc == "pass"


def test_forged_received_fixture_flags_anomalies_and_uses_top_trusted_ip() -> None:
    analysis = analyze_headers(_raw_headers("forged_received.eml"))

    # Top Received is added by the recipient MX; the lower forged hop is ignored.
    assert analysis.sender_ip == "198.51.100.24"
    assert analysis.sender_ip != "203.0.113.9"
    codes = {item.code for item in analysis.anomalies}
    assert "header_from_unknown" in codes
    assert "header_chain_mismatch" in codes
    assert analysis.auth.spf == "fail"
    assert analysis.auth.dkim == "none"
    assert analysis.auth.dmarc == "fail"


def test_sample_forged_headers_matches_fixture_behaviour() -> None:
    raw = (REPO_SAMPLES / "forged-headers.eml").read_bytes()
    analysis = analyze_headers(EmailParser().parse(raw).raw_headers)

    assert analysis.sender_ip == "198.51.100.24"
    assert analysis.auth.spf == "fail"
    assert analysis.auth.dmarc == "fail"
    assert {item.code for item in analysis.anomalies} >= {
        "header_from_unknown",
        "header_chain_mismatch",
    }


def test_multiple_hops_skips_provider_relay_and_picks_origin_server() -> None:
    analysis = analyze_headers(_raw_headers("multiple_hops.eml"))

    assert analysis.sender_ip == "203.0.113.5"
    assert len(analysis.hops) == 3
    assert analysis.hops[0].is_provider is True
    assert analysis.hops[1].is_provider is False
    assert analysis.anomalies == ()


def test_ipv6_fixture_and_bare_ipv6_are_supported() -> None:
    analysis = analyze_headers(_raw_headers("ipv6.eml"))
    assert analysis.sender_ip == "2001:db8::25"
    assert analysis.hops[0].ips == ("2001:db8::25",)

    bare = (
        "Received: from mail.example (2001:4860:4860::8888) by mx.example.org "
        "with ESMTPS id X; Mon, 21 Dec 2026 11:00:09 +0000\n"
    )
    assert analyze_headers(bare).sender_ip == "2001:4860:4860::8888"

    mapped = "Received: from mail.example ([IPv6:2001:db8:0:0:0:0:0:1]) by mx.example.org\n"
    assert analyze_headers(mapped).sender_ip == "2001:db8::1"


def test_private_only_and_missing_received_headers_are_unavailable() -> None:
    private = analyze_headers(_raw_headers("private_only.eml"))
    assert private.sender_ip is None
    assert private.status == "unavailable"
    assert private.reason == "no_public_ip"
    assert len(private.hops) == 2

    missing = analyze_headers(_raw_headers("no_received.eml"))
    assert missing.sender_ip is None
    assert missing.reason == "no_received_headers"
    assert missing.hops == ()

    assert analyze_headers("").reason == "no_received_headers"


def test_missing_authentication_results_returns_all_none() -> None:
    analysis = analyze_headers(_raw_headers("missing_auth.eml"))

    assert analysis.sender_ip == "203.0.113.77"
    assert analysis.auth.spf is None
    assert analysis.auth.dkim is None
    assert analysis.auth.dmarc is None
    assert analysis.auth.present is False


def test_auth_results_parser_handles_folding_multiple_headers_and_case() -> None:
    headers = (
        "Authentication-Results: mx.example.org;\n"
        " SPF=SoftFail smtp.mailfrom=example.org;\n"
        " DKIM=none;\n"
        " DMARC=fail header.from=example.org\n"
        "Authentication-Results: mx2.example.org; spf=pass; dkim=pass; dmarc=pass\n"
    )
    auth = parse_auth_results(headers)
    assert auth.spf == "softfail"
    assert auth.dkim == "none"
    assert auth.dmarc == "fail"

    # First header didn't have dkim above? It did; verify fallback to later header works.
    partial = "Authentication-Results: mx.example.org; spf=pass\n"
    assert parse_auth_results(partial).dkim is None


def test_extract_header_values_unfolds_and_preserves_order() -> None:
    raw = (
        "From: a@example.org\n"
        "Received: from one.example\n"
        "  by mx.example.org;\n"
        "  Mon, 21 Dec 2026 09:00:00 +0000\n"
        "received: from two.example by mx.example.org\n"
        "Subject: hi\n"
    )
    values = extract_header_values(raw, "RECEIVED")
    assert values == [
        "from one.example by mx.example.org; Mon, 21 Dec 2026 09:00:00 +0000",
        "from two.example by mx.example.org",
    ]


def test_is_public_ip_filters_non_routable_ranges() -> None:
    for private in (
        "10.0.0.1",
        "172.16.4.2",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
    ):
        assert is_public_ip(private) is False, private
    for public in ("203.0.113.10", "8.8.8.8", "2001:db8::25"):
        assert is_public_ip(public) is True, public
    assert is_public_ip("not-an-ip") is False


def test_null_geolocator_and_missing_database_degrade_to_unavailable(tmp_path: Path) -> None:
    assert NullGeoLocator().locate("203.0.113.10") is None
    client = ThreatIntelClient(NullGeoLocator())
    assert client.geolocate("203.0.113.10") is None
    assert client.geolocate(None) is None
    assert client.geolocate("") is None

    missing = tmp_path / "missing.mmdb"
    locator = MaxMindGeoLocator(missing)
    assert locator.locate("203.0.113.10") is None


def test_maxmind_locator_returns_location_and_tolerates_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "GeoLite2-City.mmdb"
    db_file.write_bytes(b"placeholder")

    class FakeReader:
        def city(self, ip: str) -> Any:
            if ip == "203.0.113.99":
                raise ValueError("address not found")
            if ip == "203.0.113.98":
                return SimpleNamespace(country=SimpleNamespace(name=None, iso_code="ZZ"))
            return SimpleNamespace(
                country=SimpleNamespace(name="Testland", iso_code="TL"),
                city=SimpleNamespace(name="Testville"),
                location=SimpleNamespace(latitude=12.3456789, longitude=98.7654321),
            )

    locator = MaxMindGeoLocator(db_file, reader_factory=lambda _path: FakeReader())
    found = locator.locate("203.0.113.10")
    assert found == GeoLocation(
        ip="203.0.113.10",
        country="Testland",
        city="Testville",
        latitude=12.3456789,
        longitude=98.7654321,
    )
    fallback = locator.locate("203.0.113.98")
    assert fallback is not None and fallback.country == "ZZ"
    assert locator.locate("203.0.113.99") is None

    monkeypatch.setattr(
        "app.intel.geo.get_settings",
        lambda: SimpleNamespace(geoip_db_path=str(tmp_path / "absent.mmdb")),
    )
    assert isinstance(get_geolocator(), NullGeoLocator)


def test_threat_intel_client_swallows_locator_exceptions() -> None:
    class BrokenLocator:
        def locate(self, ip: str) -> GeoLocation | None:
            raise RuntimeError("boom")

    client = ThreatIntelClient(BrokenLocator())
    assert client.geolocate("203.0.113.10") is None


def test_text_analyzer_emits_auth_and_forged_header_evidence() -> None:
    raw = (FIXTURES / "forged_received.eml").read_bytes()
    parsed = EmailParser().parse(raw)
    verdict = TextAnalyzer().analyze(
        EmailContext(
            email_id=1,
            subject=parsed.subject or "",
            sender=parsed.sender,
            body=parsed.text_body,
            raw_headers=parsed.raw_headers,
        )
    )
    assert verdict.status == "ok"
    by_code = {item.code: item for item in verdict.evidence}
    assert {
        "header_auth_spf",
        "header_auth_dkim",
        "header_auth_dmarc",
        "header_from_unknown",
        "header_chain_mismatch",
    } <= set(by_code)
    assert by_code["header_auth_spf"].severity == "high"
    assert by_code["header_auth_spf"].detail == "spf=fail"
    assert by_code["header_auth_dkim"].severity == "medium"
    assert by_code["header_auth_dkim"].detail == "dkim=none"
    assert by_code["header_auth_dmarc"].detail == "dmarc=fail"
    assert "hop 2" in by_code["header_chain_mismatch"].detail


class _FakeLocator:
    def __init__(self, location: GeoLocation | None) -> None:
        self.location = location

    def locate(self, ip: str) -> GeoLocation | None:
        if self.location is None or self.location.ip != ip:
            return None
        return self.location


def test_enrich_sender_headers_persists_upserts_and_clears_geo(db_session: Session) -> None:
    account = MailAccount(provider="eml", address="geo@example.com", auth_type="none")
    db_session.add(account)
    db_session.flush()
    row = Email(
        account_id=account.account_id,
        message_id="<geo-1@example.org>",
        message_hash="b" * 64,
    )
    db_session.add(row)
    db_session.flush()

    normal_headers = _raw_headers("normal.eml")
    row.raw_headers = normal_headers
    location = GeoLocation(
        ip="203.0.113.10",
        country="Testland",
        city="Testville",
        latitude=12.3456789,
        longitude=98.7654321,
    )
    analysis = enrich_sender_headers(
        db_session, row, normal_headers, geolocator=_FakeLocator(location)
    )
    assert analysis.sender_ip == "203.0.113.10"
    assert row.sender_ip == "203.0.113.10"
    geo_row = db_session.scalar(select(SenderGeo).where(SenderGeo.email_id == row.email_id))
    assert geo_row is not None
    assert geo_row.sender_ip == "203.0.113.10"
    assert geo_row.country == "Testland"
    assert geo_row.city == "Testville"
    assert str(geo_row.latitude) == "12.345679"
    assert str(geo_row.longitude) == "98.765432"

    detail = get_email_detail(db_session, row.email_id)
    assert detail is not None
    assert detail.sender_ip == "203.0.113.10"
    assert detail.sender_geo is not None
    assert detail.sender_geo.label == "sending server location"
    assert detail.sender_geo.country == "Testland"
    assert detail.auth_results is not None and detail.auth_results.dmarc == "pass"

    # Re-running with a new location updates the single geo row.
    updated = GeoLocation(ip="203.0.113.10", country="Otherland", city=None)
    enrich_sender_headers(db_session, row, normal_headers, geolocator=_FakeLocator(updated))
    geo_rows = db_session.scalars(select(SenderGeo).where(SenderGeo.email_id == row.email_id)).all()
    assert len(geo_rows) == 1
    assert geo_rows[0].country == "Otherland"
    assert geo_rows[0].latitude is None
    assert geo_rows[0].longitude is None

    # Provider-hidden headers remove the geo row and sender IP honestly.
    hidden_headers = _raw_headers("provider_hidden.eml")
    row.raw_headers = hidden_headers
    hidden = enrich_sender_headers(
        db_session, row, hidden_headers, geolocator=_FakeLocator(location)
    )
    assert hidden.sender_ip is None
    assert row.sender_ip is None
    assert db_session.scalar(select(SenderGeo).where(SenderGeo.email_id == row.email_id)) is None
    detail = get_email_detail(db_session, row.email_id)
    assert detail is not None
    assert detail.sender_geo is None
    assert detail.sender_ip is None


def test_parse_and_extract_runs_header_enrichment(
    db_session: Session, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store_dir = tmp_path / "mail_store"
    monkeypatch.setenv("MAIL_STORE_DIR", str(store_dir))
    monkeypatch.setenv("GEOIP_DB_PATH", str(tmp_path / "absent.mmdb"))
    get_settings.cache_clear()
    try:
        account = MailAccount(provider="eml", address="parse-geo@example.com", auth_type="none")
        db_session.add(account)
        db_session.flush()
        raw = (FIXTURES / "normal.eml").read_bytes()
        row = ingest_raw_email(
            db_session, account, raw, store=RawMailStore(get_settings().mail_store_dir)
        ).email

        outcome = parse_and_extract_email(db_session, row)

        assert outcome.status == "parsed"
        assert row.sender_ip == "203.0.113.10"
        geo_row = db_session.scalar(select(SenderGeo).where(SenderGeo.email_id == row.email_id))
        assert geo_row is not None
        assert geo_row.sender_ip == "203.0.113.10"
        assert geo_row.country is None  # no GeoLite2 database configured
        detail = get_email_detail(db_session, row.email_id)
        assert detail is not None and detail.sender_geo is not None
        assert detail.sender_geo.city is None
        result = run_analysis_pipeline(db_session, row.email_id)
        assert result["report_id"] is not None
        report = get_report_detail(db_session, int(result["report_id"]))
        assert report is not None
        assert report.email.sender_geo is not None
        assert report.email.sender_geo.sender_ip == "203.0.113.10"
        assert report.email.sender_geo.label == "sending server location"
        assert report.email.auth_results is not None
        assert report.email.auth_results.spf == "pass"
    finally:
        get_settings.cache_clear()
