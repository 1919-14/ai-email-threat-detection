from __future__ import annotations

from app.extraction.links import extract_links, has_domain_mismatch, normalize_url


def test_extracts_anchor_hrefs_with_text_and_plain_text_urls_deduped() -> None:
    html = (
        '<p>See <a href="https://Acme.Example/login?x=1#frag">Acme login</a> '
        'and <a href="https://acme.example/login?x=1">dupe</a></p>'
        "<p>Bare http://198.51.100.7/a?b=1.</p>"
    )
    text = (
        "Visit https://plain.example/path). Also www.bare.example/x, "
        "and duplicates https://acme.example/login?x=1#other."
    )

    result = extract_links(html, text, max_links=50)

    urls = [item.url for item in result.links]
    assert "https://acme.example/login?x=1" in urls
    assert "http://198.51.100.7/a?b=1" in urls
    assert "https://plain.example/path" in urls
    assert "http://www.bare.example/x" in urls
    assert len(urls) == len(set(urls))
    assert result.total_found == len(urls)
    assert result.truncated is False

    first = next(item for item in result.links if item.url == "https://acme.example/login?x=1")
    assert first.anchor_text == "Acme login"
    assert first.domain == "acme.example"
    assert first.is_domain_mismatch is False

    plain = next(item for item in result.links if item.url == "https://plain.example/path")
    assert plain.anchor_text is None
    assert plain.domain == "plain.example"


def test_idn_hosts_are_normalised_to_punycode() -> None:
    result = extract_links('<a href="https://münchen.example/Anmeldung">hier</a>', None)

    assert len(result.links) == 1
    link = result.links[0]
    assert link.url == "https://xn--mnchen-3ya.example/Anmeldung"
    assert link.domain == "xn--mnchen-3ya.example"
    assert link.anchor_text == "hier"

    normalized = normalize_url("https://MÜNCHEN.example/Anmeldung")
    assert normalized == ("https://xn--mnchen-3ya.example/Anmeldung", "xn--mnchen-3ya.example")


def test_html_entities_in_href_and_visible_text_domains() -> None:
    result = extract_links(
        '<a href="https://example.com/a?x=1&amp;y=2">go</a>'
        '<a href="https://billing.example.net/pay">https://www.paypal.com/signin</a>',
        None,
    )

    by_url = {item.url: item for item in result.links}
    assert "https://example.com/a?x=1&y=2" in by_url
    assert by_url["https://example.com/a?x=1&y=2"].anchor_text == "go"
    mismatched = by_url["https://billing.example.net/pay"]
    assert mismatched.anchor_text == "https://www.paypal.com/signin"
    assert mismatched.is_domain_mismatch is True


def test_anchor_domain_mismatch_rules() -> None:
    assert has_domain_mismatch("https://www.paypal.com/signin", "paypal.com") is False
    assert has_domain_mismatch("paypal.com", "www.paypal.com") is False
    assert has_domain_mismatch("login.paypal.com", "paypal.com") is False
    assert has_domain_mismatch("paypal.com", "paypal.com.evil.example") is True
    assert has_domain_mismatch("https://paypal.com@evil.example/login", "evil.example") is True
    assert has_domain_mismatch("Click here to verify", "evil.example") is False
    assert has_domain_mismatch(None, "evil.example") is False
    assert has_domain_mismatch("support@acme.example", "acme.example") is False


def test_punycode_anchor_mismatch_is_flagged() -> None:
    result = extract_links('<a href="https://evil.example/login">xn--pypal-4ve.com</a>', None)
    assert len(result.links) == 1
    assert result.links[0].domain == "evil.example"
    assert result.links[0].is_domain_mismatch is True


def test_non_http_schemes_relative_and_fragment_links_are_ignored() -> None:
    html = (
        '<a href="mailto:a@b.com">m</a>'
        '<a href="javascript:alert(1)">j</a>'
        '<a href="data:text/html,x">d</a>'
        '<a href="ftp://files.example/x">f</a>'
        '<a href="#top">t</a>'
        '<a href="/relative/path">r</a>'
        '<a href="//protocol-relative.example/x">p</a>'
        '<a href="   ">blank</a>'
    )
    result = extract_links(html, "javascript:alert(1) data:text/html,x ftp://x")

    assert result.links == []
    assert result.total_found == 0


def test_url_length_and_invalid_port_rejected() -> None:
    assert normalize_url("https://example.com:99999/x") is None
    assert normalize_url("https://example.com:abc/x") is None
    assert normalize_url("https://" + "a" * 9000 + ".example/") is None
    assert normalize_url("https://example.com") == ("https://example.com/", "example.com")


def test_max_links_truncates_and_reports_total() -> None:
    html = "".join(f'<a href="https://e{i}.example/p">link {i}</a>' for i in range(60))

    result = extract_links(html, None, max_links=50)

    assert len(result.links) == 50
    assert result.total_found == 60
    assert result.truncated is True
    assert result.links[0].url == "https://e0.example/p"
    assert result.links[-1].url == "https://e49.example/p"
