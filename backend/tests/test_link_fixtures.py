from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from ml.eval.evaluate_links import evaluate_links, render_markdown, write_reports
from ml.fixtures.links.fixtures import LABELS_PATH, load_link_fixtures
from ml.fixtures.links.server import PAGES_DIR, FixtureServer

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


def test_labelled_fixture_set_has_at_least_fifty_unique_balanced_urls() -> None:
    fixtures = load_link_fixtures()
    assert len(fixtures) >= 50
    assert len({fixture.id for fixture in fixtures}) == len(fixtures)
    assert len({fixture.url for fixture in fixtures}) == len(fixtures)
    positives = sum(fixture.label for fixture in fixtures)
    negatives = len(fixtures) - positives
    assert positives >= 20 and negatives >= 20
    categories = {fixture.category for fixture in fixtures}
    assert {
        "legit",
        "brand_lookalike",
        "punycode_idn",
        "ip_host",
        "shortener_redirect",
        "fresh_domain",
        "suspicious_tld_subdomains",
    } <= categories
    for fixture in fixtures:
        assert (PAGES_DIR / fixture.page).is_file(), fixture.page


def test_fixture_server_serves_clean_and_clone_pages_on_loopback_only() -> None:
    with FixtureServer() as server:
        assert server.base_url.startswith("http://127.0.0.1:")
        status, body, headers = server.fetch_page("clean_paypal.html", host="www.paypal.com")
        assert status == 200
        assert b"Log in to your account" in body
        assert headers["x-fixture-host"] == "www.paypal.com"
        assert headers["content-type"].startswith("text/html")
        assert headers["x-fixture-page"] == "clean_paypal.html"

        clone_status, clone_body, _ = server.fetch_page(
            "clone_paypal.html", host="paypal-secure-login.example"
        )
        assert clone_status == 200
        assert b"Verify Account" in clone_body
        assert b'type="password"' in clone_body
        assert any(host == "paypal-secure-login.example" for host, _ in server.requests)

        missing_status, _, _ = server.fetch_page("missing.html")
        assert missing_status == 404


def test_fixture_server_rejects_path_traversal() -> None:
    with FixtureServer() as server:
        status, _, _ = server.fetch_page("../labels.jsonl")
        assert status == 404


def test_fixture_metrics_meet_a7_target_and_brand_clone_detected() -> None:
    fixtures = load_link_fixtures(LABELS_PATH)
    report = evaluate_links(fixtures, threshold=0.5, now=NOW)
    assert report["fixture_count"] == len(fixtures) >= 50
    assert report["metrics"]["recall"] >= 0.85
    assert report["metrics"]["precision"] >= 0.85
    assert report["target"]["met"] is True
    assert report["confusion_matrix"]["tp"] >= 25
    assert report["confusion_matrix"]["tn"] >= 25
    assert report["brand_clone"]["fixtures"] >= 5
    assert report["brand_clone"]["detected_all"] is True
    malicious = [item for item in report["fixtures"] if item["label"] == 1]
    clean = [item for item in report["fixtures"] if item["label"] == 0]
    assert all(not item["predicted"] for item in clean)
    assert any(item["verdict"] == "malicious" for item in malicious)
    assert all(item["model_version"] == "link-agent-v1" for item in report["fixtures"])
    # Source analysis catches the aged clone-only domains that fast checks alone missed.
    clone_only = [item for item in malicious if item["category"] == "clone_page_only"]
    assert clone_only and all(item["predicted"] for item in clone_only)
    assert all("link_source_external_form_action" in item["evidence_codes"] for item in clone_only)


def test_link_metrics_markdown_and_writer(tmp_path: Path) -> None:
    report = evaluate_links(load_link_fixtures(), threshold=0.5, now=NOW)
    write_reports(report, tmp_path)
    json_report = json.loads((tmp_path / "link_metrics.json").read_text(encoding="utf-8"))
    assert json_report["fixture_count"] == report["fixture_count"]
    markdown = render_markdown(report)
    assert "# Link analyzer fixture metrics" in markdown
    assert "A7 target check" in markdown
    assert "MET" in markdown
    assert "By category" in markdown
    assert (tmp_path / "link_metrics.md").read_text(encoding="utf-8") == markdown


def test_evaluate_links_validates_inputs() -> None:
    with pytest.raises(ValueError):
        evaluate_links([])
    with pytest.raises(ValueError):
        evaluate_links(load_link_fixtures(), threshold=1.5)
