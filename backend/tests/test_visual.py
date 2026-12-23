from __future__ import annotations

import io
from pathlib import Path

import pytest
from app.analyzers.visual import (
    VISUAL_BRAND_CLONE_CODE,
    ReferenceImage,
    VisualError,
    VisualMatcher,
    cosine_similarity,
    hamming_distance,
    load_default_embedding_provider,
    perceptual_hash,
)
from PIL import Image, ImageDraw


def _png(draw_fn, size: tuple[int, int] = (640, 480)) -> bytes:
    image = Image.new("RGB", size, "white")
    draw = ImageDraw.Draw(image)
    draw_fn(draw, size)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _reference_layout(draw: ImageDraw.ImageDraw, size: tuple[int, int]) -> None:
    draw.rectangle([0, 0, size[0], 90], fill="#1a4fa0")
    draw.rectangle([40, 140, 300, 170], fill="#222222")
    draw.rectangle([40, 210, 520, 240], fill="#555555")
    draw.rectangle([40, 280, 400, 310], fill="#777777")
    draw.rectangle([40, 360, 220, 420], fill="#1a4fa0")


def _clone_layout(draw: ImageDraw.ImageDraw, size: tuple[int, int]) -> None:
    _reference_layout(draw, size)
    draw.rectangle([40, 440, 440, 450], fill="#888888")


def _clean_layout(draw: ImageDraw.ImageDraw, size: tuple[int, int]) -> None:
    draw.rectangle([0, 0, size[0], size[1]], fill="#f0fff0")
    draw.ellipse([100, 80, 540, 400], fill="#2e7d32")
    draw.rectangle([0, 430, 640, 480], fill="#111111")


REFERENCE_PNG = _png(_reference_layout)
CLONE_PNG = _png(_clone_layout)
CLEAN_PNG = _png(_clean_layout)


def test_perceptual_hash_is_deterministic_and_64_bits() -> None:
    first = perceptual_hash(REFERENCE_PNG)
    second = perceptual_hash(REFERENCE_PNG)
    assert first == second
    assert len(first) == 16
    assert int(first, 16) >= 0
    assert hamming_distance(first, first) == 0
    clone_hash = perceptual_hash(CLONE_PNG)
    clean_hash = perceptual_hash(CLEAN_PNG)
    assert 0 <= hamming_distance(first, clone_hash) <= 10
    assert hamming_distance(first, clean_hash) > 20
    with pytest.raises(VisualError):
        perceptual_hash(b"")
    with pytest.raises(VisualError):
        perceptual_hash(b"not an image")
    with pytest.raises(VisualError):
        hamming_distance("zzzz", first)


def test_visual_matcher_flags_clone_on_wrong_domain_as_high_signal() -> None:
    reference = ReferenceImage(
        page_id=7,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=REFERENCE_PNG,
    )
    matcher = VisualMatcher(phash_max_distance=10)
    match = matcher.match(CLONE_PNG, "https://paypal-secure-login.example/verify", [reference])
    assert match is not None
    assert match.matched is True
    assert match.high_signal is True
    assert match.brand == "PayPal"
    assert match.page_id == 7
    assert match.domain_allowed is False
    assert match.evidence_code == VISUAL_BRAND_CLONE_CODE == "brand_clone_wrong_domain"
    assert match.phash_distance is not None and match.phash_distance <= 10
    assert match.phash_similarity >= 0.8
    assert "host=paypal-secure-login.example" in match.detail()
    assert "allowed_domain=False" in match.detail()


def test_visual_matcher_does_not_high_signal_on_allowed_domains() -> None:
    reference = ReferenceImage(
        page_id=1,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=REFERENCE_PNG,
    )
    matcher = VisualMatcher()
    for allowed_url in (
        "https://www.paypal.com/signin",
        "https://login.paypal.com/signin",
        "https://paypal.com/",
    ):
        match = matcher.match(CLONE_PNG, allowed_url, [reference])
        assert match is not None
        assert match.matched is True
        assert match.domain_allowed is True
        assert match.high_signal is False

    for wrong_url in (
        "https://paypal.com.evil.example/signin",
        "https://secure-paypal.example/",
        "https://paypa1.com/signin",
    ):
        match = matcher.match(CLONE_PNG, wrong_url, [reference])
        assert match is not None
        assert match.high_signal is True
        assert match.domain_allowed is False


def test_visual_matcher_ignores_clean_page_and_bad_inputs(tmp_path: Path) -> None:
    reference = ReferenceImage(
        page_id=1,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=REFERENCE_PNG,
    )
    matcher = VisualMatcher()
    assert matcher.match(CLEAN_PNG, "https://paypal-secure-login.example/", [reference]) is None
    assert matcher.match(REFERENCE_PNG, "https://paypal.com/", []) is None
    assert matcher.match(b"bad image", "https://paypal.com/", [reference]) is None
    assert matcher.match(REFERENCE_PNG, "", [reference]) is None

    path = tmp_path / "ref.png"
    path.write_bytes(REFERENCE_PNG)
    from_path = ReferenceImage(
        page_id=2,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=None,
        screenshot_path=str(path),
    )
    match = matcher.match(CLONE_PNG, "https://paypal-secure-login.example/", [from_path])
    assert match is not None and match.page_id == 2 and match.high_signal is True

    missing = ReferenceImage(
        page_id=3,
        brand="Missing",
        allowed_domains=("paypal.com",),
        screenshot_path=str(tmp_path / "nope.png"),
    )
    assert matcher.match(CLONE_PNG, "https://paypal.com/", [missing]) is None


def test_visual_matcher_embedding_provider_can_match_when_phash_differs() -> None:
    class FakeEmbeddings:
        def embed(self, image_bytes: bytes) -> list[float]:
            if image_bytes == CLEAN_PNG:
                return [0.0, 1.0, 0.0]
            return [1.0, 0.0, 0.0]

    reference = ReferenceImage(
        page_id=9,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=REFERENCE_PNG,
    )
    matcher = VisualMatcher(phash_max_distance=0, embedding_provider=FakeEmbeddings())
    match = matcher.match(CLONE_PNG, "https://paypal-secure-login.example/", [reference])
    assert match is not None
    assert match.phash_distance is not None and match.phash_distance > 0
    assert match.embedding_similarity == pytest.approx(1.0)
    assert match.high_signal is True

    assert matcher.match(CLEAN_PNG, "https://paypal.com/", [reference]) is None


def test_visual_matcher_prefers_high_signal_match_among_references() -> None:
    allowed_ref = ReferenceImage(
        page_id=1,
        brand="Other",
        allowed_domains=("paypal-secure-login.example",),
        screenshot=REFERENCE_PNG,
    )
    wrong_domain_ref = ReferenceImage(
        page_id=2,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=REFERENCE_PNG,
    )
    match = VisualMatcher().match(
        CLONE_PNG,
        "https://paypal-secure-login.example/",
        [allowed_ref, wrong_domain_ref],
    )
    assert match is not None
    assert match.high_signal is True
    assert match.brand == "PayPal"
    assert match.page_id == 2


def test_visual_helpers_validate_inputs_and_optional_embeddings_default_off() -> None:
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == pytest.approx(1.0)
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == pytest.approx(0.0)
    assert cosine_similarity([], []) == 0.0
    assert cosine_similarity([0.0, 0.0], [1.0, 0.0]) == 0.0
    with pytest.raises(ValueError):
        VisualMatcher(phash_max_distance=100)
    assert load_default_embedding_provider(enabled=False) is None


def test_visual_high_signal_evidence_triggers_brand_clone_risk_floor() -> None:
    from app.analyzers.context import EmailContext
    from app.analyzers.link import LinkAnalyzer
    from app.schemas.verdict import EvidenceItem, Verdict
    from app.scoring.risk import RiskScorer

    reference = ReferenceImage(
        page_id=7,
        brand="PayPal",
        allowed_domains=("paypal.com",),
        screenshot=REFERENCE_PNG,
    )
    match = VisualMatcher().match(
        CLONE_PNG, "https://paypal-secure-login.example/verify", [reference]
    )
    assert match is not None and match.high_signal
    context = EmailContext(
        email_id=1,
        subject="",
        sender=None,
        body="",
        links=(),
    )
    link_verdict = LinkAnalyzer().analyze(context)
    visual_link = Verdict(
        module="link",
        status="ok",
        label="malicious",
        score=0.4,
        model_version="link-fast-v1",
        evidence=[
            EvidenceItem(
                code=match.evidence_code,
                severity="high",
                detail=match.detail(),
            )
        ],
    )
    other_modules = {
        "text": Verdict(module="text", status="skipped", label="not_applicable", score=0.0),
        "image": Verdict(module="image", status="skipped", label="not_applicable", score=0.0),
        "document": Verdict(module="document", status="skipped", label="not_applicable", score=0.0),
    }
    result = RiskScorer().score({"link": visual_link, **other_modules})
    assert result.risk_score >= 85
    assert "brand_clone_wrong_domain" in result.overrides_applied
    assert link_verdict.status == "skipped"
