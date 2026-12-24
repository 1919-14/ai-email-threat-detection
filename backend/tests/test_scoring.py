from __future__ import annotations

from decimal import Decimal

import pytest
from app.core.config import DEFAULT_RISK_WEIGHTS
from app.schemas.verdict import EvidenceItem, Verdict
from app.scoring.risk import (
    RiskOverrides,
    RiskScorer,
    extract_overrides,
    risk_level_for,
)


def _verdict(
    module: str,
    *,
    status: str = "ok",
    score: float = 0.0,
    evidence: list[EvidenceItem] | None = None,
) -> Verdict:
    return Verdict(
        module=module,  # type: ignore[arg-type]
        status=status,  # type: ignore[arg-type]
        label="test",
        score=score,
        evidence=evidence or [],
        model_version="test-v0",
    )


def _all(**overrides: Verdict) -> dict[str, Verdict]:
    base = {
        "text": _verdict("text", score=0.0),
        "link": _verdict("link", score=0.0),
        "image": _verdict("image", score=0.0),
        "document": _verdict("document", score=0.0),
    }
    base.update(overrides)
    return base


def test_default_weights_and_formula() -> None:
    scorer = RiskScorer()
    assert scorer.weights == DEFAULT_RISK_WEIGHTS

    result = scorer.score(
        _all(
            text=_verdict("text", score=0.5),
            link=_verdict("link", score=0.4),
            image=_verdict("image", score=0.0),
            document=_verdict("document", score=0.2),
        )
    )

    # 100 * (1 - (1 - .6*.5)(1 - .9*.4)(1 - .5*0)(1 - .95*.2))
    expected = 100 * (1 - (1 - 0.3) * (1 - 0.36) * 1.0 * (1 - 0.19))
    assert float(result.risk_score) == pytest.approx(round(expected, 2), abs=0.01)
    assert result.risk_score == Decimal("63.71")
    assert result.risk_level == "high"
    assert result.is_incomplete is False
    assert result.overrides_applied == ()
    by_module = {item.module: item for item in result.contributions}
    assert by_module["text"].weighted_score == pytest.approx(0.3)
    assert by_module["link"].weighted_score == pytest.approx(0.36)
    assert by_module["image"].included is True
    assert by_module["document"].weighted_score == pytest.approx(0.19)
    assert all(item.included for item in result.contributions)


def test_weights_are_clamped_and_missing_weights_default_to_zero() -> None:
    scorer = RiskScorer({"text": 2.0, "link": -1.0})
    assert scorer.weights == {"text": 1.0, "link": 0.0, "image": 0.0, "document": 0.0}

    result = scorer.score(
        _all(
            text=_verdict("text", score=0.5),
            link=_verdict("link", score=1.0),
            image=_verdict("image", score=1.0),
            document=_verdict("document", score=1.0),
        )
    )
    assert result.risk_score == Decimal("50.00")
    assert result.risk_level == "medium"


def test_scores_are_clamped_to_zero_hundred() -> None:
    scorer = RiskScorer()
    high = scorer.score(
        _all(
            text=_verdict("text", score=5.0),
            link=_verdict("link", score=5.0),
            image=_verdict("image", score=5.0),
            document=_verdict("document", score=5.0),
        )
    )
    # With the default weights the product never reaches zero exactly.
    assert high.risk_score == Decimal("99.90")
    assert high.risk_level == "critical"

    full_weight = RiskScorer({"text": 1.0, "link": 1.0, "image": 1.0, "document": 1.0})
    saturated = full_weight.score(
        _all(text=_verdict("text", score=5.0), link=_verdict("link", score=1.0))
    )
    assert saturated.risk_score == Decimal("100.00")
    assert saturated.risk_level == "critical"

    # Bypass validation on purpose to prove the scorer itself sanitises bad numbers.
    low = scorer.score(
        _all(
            text=_verdict("text", score=-2.0),
            link=_verdict("link").model_copy(update={"score": float("nan")}),
        )
    )
    assert low.risk_score == Decimal("0.00")
    assert low.risk_level == "low"


@pytest.mark.parametrize(
    ("score", "expected_level"),
    [
        (Decimal("0.00"), "low"),
        (Decimal("29.99"), "low"),
        (Decimal("30.00"), "medium"),
        (Decimal("59.99"), "medium"),
        (Decimal("60.00"), "high"),
        (Decimal("79.99"), "high"),
        (Decimal("80.00"), "critical"),
        (Decimal("100.00"), "critical"),
    ],
)
def test_risk_level_boundaries(score: Decimal, expected_level: str) -> None:
    assert risk_level_for(score) == expected_level


def test_score_rounding_crossing_a_level_boundary() -> None:
    scorer = RiskScorer({"text": 1.0})
    result = scorer.score(_all(text=_verdict("text", score=0.29996)))
    assert result.risk_score == Decimal("30.00")
    assert result.risk_level == "medium"

    below = scorer.score(_all(text=_verdict("text", score=0.29994)))
    assert below.risk_score == Decimal("29.99")
    assert below.risk_level == "low"


def test_failed_skipped_partial_and_missing_modules() -> None:
    scorer = RiskScorer()

    with_failed = scorer.score(
        _all(
            text=_verdict("text", score=0.5),
            link=_verdict("link", status="failed", score=0.9),
            image=_verdict("image", status="skipped", score=1.0),
            document=_verdict("document", status="partial", score=0.2),
        )
    )
    # Failed and skipped modules are excluded from the product.
    expected = 100 * (1 - (1 - 0.6 * 0.5) * (1 - 0.95 * 0.2))
    assert float(with_failed.risk_score) == pytest.approx(round(expected, 2), abs=0.01)
    assert with_failed.is_incomplete is True
    assert with_failed.risk_level == "medium"
    by_module = {item.module: item for item in with_failed.contributions}
    assert by_module["link"].included is False
    assert by_module["image"].included is False
    assert by_module["document"].included is True

    without_failed = scorer.score(
        _all(
            text=_verdict("text", score=0.5),
            link=_verdict("link", status="skipped", score=0.0),
            image=_verdict("image", status="skipped", score=0.0),
            document=_verdict("document", status="partial", score=0.2),
        )
    )
    assert without_failed.is_incomplete is False

    incomplete = _all()
    del incomplete["document"]
    missing = scorer.score(incomplete)
    assert missing.is_incomplete is True
    by_module = {item.module: item for item in missing.contributions}
    assert by_module["document"].status == "missing"
    assert by_module["document"].included is False


def test_virustotal_override_explicit_and_from_evidence() -> None:
    scorer = RiskScorer()

    below = scorer.score(_all(), overrides=RiskOverrides(virustotal_engines=2))
    assert below.risk_score == Decimal("0.00")
    assert below.overrides_applied == ()

    explicit = scorer.score(_all(), overrides=RiskOverrides(virustotal_engines=3))
    assert explicit.risk_score == Decimal("90.00")
    assert explicit.risk_level == "critical"
    assert explicit.overrides_applied == ("virustotal_malicious",)

    from_evidence = scorer.score(
        _all(
            document=_verdict(
                "document",
                score=0.05,
                evidence=[
                    EvidenceItem(
                        code="virustotal_malicious",
                        severity="high",
                        detail="engines=4; 4/70 engines flagged the hash",
                    )
                ],
            )
        )
    )
    assert from_evidence.risk_score == Decimal("90.00")
    assert from_evidence.overrides_applied == ("virustotal_malicious",)

    severity_only = scorer.score(
        _all(
            document=_verdict(
                "document",
                evidence=[
                    EvidenceItem(code="virustotal_malicious", severity="critical", detail="flagged")
                ],
            )
        )
    )
    assert severity_only.risk_score == Decimal("90.00")

    low_engines_evidence = scorer.score(
        _all(
            document=_verdict(
                "document",
                evidence=[
                    EvidenceItem(
                        code="virustotal_malicious",
                        severity="high",
                        detail="engines=2; below threshold",
                    )
                ],
            )
        )
    )
    assert low_engines_evidence.risk_score == Decimal("0.00")
    assert low_engines_evidence.overrides_applied == ()


def test_brand_clone_override_from_evidence_and_explicit() -> None:
    scorer = RiskScorer()
    computed_only = scorer.score(_all(link=_verdict("link", score=0.6)))
    assert computed_only.risk_score == Decimal("54.00")
    assert computed_only.overrides_applied == ()

    lookalike = scorer.score(
        _all(
            link=_verdict(
                "link",
                score=0.6,
                evidence=[
                    EvidenceItem(
                        code="link_brand_lookalike",
                        severity="high",
                        detail="https://paypa1.com/login (resembles paypal.com)",
                    )
                ],
            )
        )
    )
    assert lookalike.risk_score == Decimal("85.00")
    assert lookalike.risk_level == "critical"
    assert lookalike.overrides_applied == ("brand_clone_wrong_domain",)

    explicit = scorer.score(_all(), overrides=RiskOverrides(brand_clone_wrong_domain=True))
    assert explicit.risk_score == Decimal("85.00")

    evidence_code = scorer.score(
        _all(
            image=_verdict(
                "image",
                evidence=[
                    EvidenceItem(
                        code="brand_clone_wrong_domain", severity="high", detail="visual match"
                    )
                ],
            )
        )
    )
    assert evidence_code.risk_score == Decimal("85.00")

    # An already higher computed score is never lowered by an override.
    already_critical = scorer.score(
        _all(
            text=_verdict("text", score=1.0),
            link=_verdict("link", score=1.0),
            image=_verdict("image", score=1.0),
            document=_verdict("document", score=1.0),
        ),
        overrides=RiskOverrides(virustotal_engines=10, brand_clone_wrong_domain=True),
    )
    assert already_critical.risk_score == Decimal("99.90")
    assert already_critical.overrides_applied == (
        "virustotal_malicious",
        "brand_clone_wrong_domain",
    )


def test_override_thresholds_and_floors_are_configurable() -> None:
    scorer = RiskScorer(
        vt_min_engines=5,
        vt_floor=95.0,
        brand_clone_floor=88.0,
    )
    assert scorer.score(
        _all(), overrides=RiskOverrides(virustotal_engines=4)
    ).risk_score == Decimal("0.00")
    assert scorer.score(
        _all(), overrides=RiskOverrides(virustotal_engines=5)
    ).risk_score == Decimal("95.00")
    assert scorer.score(
        _all(), overrides=RiskOverrides(brand_clone_wrong_domain=True)
    ).risk_score == Decimal("88.00")

    floors_are_clamped = RiskScorer(vt_floor=250.0, brand_clone_floor=-10.0)
    assert floors_are_clamped.vt_floor == Decimal("100.00")
    assert floors_are_clamped.brand_clone_floor == Decimal("0.00")


def test_high_confidence_credential_phishing_override() -> None:
    scorer = RiskScorer()
    evidence = [
        EvidenceItem(code="text_credential_request", severity="high", detail="asks password"),
        EvidenceItem(code="text_urgency_language", severity="medium", detail="immediate action"),
        EvidenceItem(code="text_model_score", severity="info", detail="p=0.9998"),
    ]
    result = scorer.score(
        _all(text=_verdict("text", score=0.99, evidence=evidence)),
    )
    assert result.risk_score == Decimal("65.00")
    assert result.risk_level == "high"
    assert result.overrides_applied == ("credential_phishing_text",)

    # Credential wording without reinforcing urgency/threat/financial wording stays
    # in the normal weighted score (no automatic high-confidence override).
    weak = scorer.score(
        _all(
            text=_verdict(
                "text",
                score=0.99,
                evidence=[EvidenceItem(code="text_credential_request", severity="high", detail="")],
            )
        )
    )
    assert weak.risk_score == Decimal("59.40")
    assert weak.overrides_applied == ()

    # A lower-confidence model score also does not fire the floor.
    low_score = scorer.score(
        _all(text=_verdict("text", score=0.5, evidence=evidence)),
    )
    assert low_score.overrides_applied == ()


def test_high_confidence_malicious_attachment_override() -> None:
    scorer = RiskScorer()
    result = scorer.score(
        _all(
            image=_verdict(
                "image",
                score=0.6,
                evidence=[
                    EvidenceItem(
                        code="image_svg_active_content",
                        severity="high",
                        detail="banner.svg: contains active content",
                    )
                ],
            )
        )
    )
    assert result.risk_score == Decimal("65.00")
    assert result.risk_level == "high"
    assert result.overrides_applied == ("malicious_attachment_indicator",)

    # A content-type/extension mismatch alone is suspicious but not a definitive
    # malicious indicator, so it remains in the normal weighted band.
    mismatch = scorer.score(
        _all(
            image=_verdict(
                "image",
                score=0.6,
                evidence=[
                    EvidenceItem(
                        code="image_extension_mismatch",
                        severity="high",
                        detail="photo.jpg: bytes are image/png",
                    )
                ],
            )
        )
    )
    assert mismatch.risk_score == Decimal("30.00")
    assert mismatch.overrides_applied == ()
    assert mismatch.risk_level == "medium"

    floor = RiskScorer(high_confidence_floor=70.0)
    assert floor.score(
        _all(), overrides=RiskOverrides(malicious_attachment_indicator=True)
    ).risk_score == Decimal("70.00")


def test_extract_overrides_merges_explicit_and_evidence_taking_the_max() -> None:
    verdicts = _all(
        document=_verdict(
            "document",
            evidence=[
                EvidenceItem(code="virustotal_malicious", severity="high", detail="engines=6"),
            ],
        ),
        link=_verdict(
            "link",
            evidence=[
                EvidenceItem(
                    code="link_brand_lookalike",
                    severity="high",
                    detail="https://paypa1.com/",
                )
            ],
        ),
    )
    merged = extract_overrides(verdicts, RiskOverrides(virustotal_engines=3))
    assert merged.virustotal_engines == 6
    assert merged.brand_clone_wrong_domain is True
