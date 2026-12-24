"""Deterministic risk scoring from analyzer verdicts.

Formula (docs/04_modules.md): for modules whose status is ``ok`` or ``partial``

    risk = 100 * (1 - PRODUCT(1 - w_i * s_i))

Weights come from settings (``RISK_WEIGHT_*``, defaults text 0.6, link 0.9,
image 0.5, document 0.95). Levels: 0-29 low, 30-59 medium, 60-79 high,
80-100 critical. Any module with status ``failed`` (or missing entirely) marks
the report INCOMPLETE; ``skipped`` modules are simply not part of the product.

Overrides raise the score to a floor when a high-signal detector fires:
VirusTotal with at least 3 malicious engines -> >= 90; a brand clone observed
on a domain that is not the brand's -> >= 85; a high-confidence credential
phishing text signal or a definitive malicious attachment indicator -> >= 65.
They can be passed explicitly or derived from evidence items (codes
``virustotal_malicious`` with ``engines=<n>`` in the detail,
``link_brand_lookalike`` / ``brand_clone_wrong_domain``, text credential
request plus urgency/threat/financial wording with a high text score, or
definitive attachment codes such as ``image_embedded_payload``,
``image_svg_active_content``, ``document_executable``, ``document_eicar_signature``,
``office_macro_project``, ``pdf_javascript``, ``pdf_launch_action`` or
``document_yara_match``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

from app.core.config import get_settings
from app.schemas.verdict import VERDICT_MODULES, Verdict

BRAND_CLONE_EVIDENCE_CODES = frozenset({"link_brand_lookalike", "brand_clone_wrong_domain"})
VIRUSTOTAL_EVIDENCE_CODE = "virustotal_malicious"
DEFAULT_VT_MIN_ENGINES = 3
DEFAULT_VT_FLOOR = 90.0
DEFAULT_BRAND_CLONE_FLOOR = 85.0
DEFAULT_HIGH_CONFIDENCE_FLOOR = 65.0
HIGH_CONFIDENCE_TEXT_SCORE = 0.9
CREDENTIAL_TEXT_CODES = frozenset({"text_credential_request"})
PHISHING_REINFORCEMENT_CODES = frozenset(
    {"text_urgency_language", "text_threat_language", "text_financial_lure"}
)
MALICIOUS_ATTACHMENT_CODES = frozenset(
    {
        "image_embedded_payload",
        "image_svg_active_content",
        "document_executable",
        "document_eicar_signature",
        "office_macro_project",
        "pdf_javascript",
        "pdf_launch_action",
        "document_yara_match",
    }
)

LEVEL_LOW_MAX = Decimal("30")
LEVEL_MEDIUM_MAX = Decimal("60")
LEVEL_HIGH_MAX = Decimal("80")

_ENGINES_RE = re.compile(r"\bengines\s*[=:]\s*(\d+)", re.IGNORECASE)


def _clamp_unit(value: float) -> float:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    if numeric != numeric or numeric in (float("inf"), float("-inf")):
        return 0.0
    return min(1.0, max(0.0, numeric))


def _quantize_money(value: Decimal) -> Decimal:
    return value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def risk_level_for(score: Decimal) -> str:
    """Map a 0..100 risk score to low/medium/high/critical."""
    if score >= LEVEL_HIGH_MAX:
        return "critical"
    if score >= LEVEL_MEDIUM_MAX:
        return "high"
    if score >= LEVEL_LOW_MAX:
        return "medium"
    return "low"


@dataclass(frozen=True)
class RiskOverrides:
    virustotal_engines: int | None = None
    brand_clone_wrong_domain: bool = False
    credential_phishing_text: bool = False
    malicious_attachment_indicator: bool = False


@dataclass(frozen=True)
class ModuleContribution:
    module: str
    status: str
    score: float
    weight: float
    weighted_score: float
    included: bool


@dataclass(frozen=True)
class ScoreResult:
    risk_score: Decimal
    risk_level: str
    is_incomplete: bool
    overrides_applied: tuple[str, ...]
    contributions: tuple[ModuleContribution, ...]


def extract_overrides(
    verdicts: Mapping[str, Verdict],
    explicit: RiskOverrides | None = None,
) -> RiskOverrides:
    """Merge explicit override signals with ones recorded in verdict evidence."""
    engines = explicit.virustotal_engines if explicit is not None else None
    brand = bool(explicit.brand_clone_wrong_domain) if explicit is not None else False
    credential_phishing = bool(explicit.credential_phishing_text) if explicit is not None else False
    malicious_attachment = (
        bool(explicit.malicious_attachment_indicator) if explicit is not None else False
    )
    for verdict in verdicts.values():
        codes = {item.code for item in verdict.evidence}
        if (
            verdict.module == "text"
            and verdict.status in ("ok", "partial")
            and float(verdict.score) >= HIGH_CONFIDENCE_TEXT_SCORE
            and CREDENTIAL_TEXT_CODES & codes
            and PHISHING_REINFORCEMENT_CODES & codes
        ):
            credential_phishing = True
        if verdict.status in ("ok", "partial") and MALICIOUS_ATTACHMENT_CODES & codes:
            malicious_attachment = True
        for item in verdict.evidence:
            if item.code in BRAND_CLONE_EVIDENCE_CODES:
                brand = True
            if item.code != VIRUSTOTAL_EVIDENCE_CODE:
                continue
            match = _ENGINES_RE.search(item.detail)
            if match is not None:
                detected = int(match.group(1))
            elif item.severity in ("high", "critical"):
                detected = DEFAULT_VT_MIN_ENGINES
            else:
                continue
            engines = max(engines or 0, detected)
    return RiskOverrides(
        virustotal_engines=engines,
        brand_clone_wrong_domain=brand,
        credential_phishing_text=credential_phishing,
        malicious_attachment_indicator=malicious_attachment,
    )


class RiskScorer:
    """Compute the risk score, level and completeness flag from four verdicts."""

    def __init__(
        self,
        weights: Mapping[str, float] | None = None,
        *,
        vt_min_engines: int | None = None,
        vt_floor: float | None = None,
        brand_clone_floor: float | None = None,
        high_confidence_floor: float | None = None,
    ) -> None:
        settings = get_settings()
        source = weights if weights is not None else settings.risk_weights
        self.weights: dict[str, float] = {
            module: _clamp_unit(source.get(module, 0.0)) for module in VERDICT_MODULES
        }
        self.vt_min_engines = (
            vt_min_engines if vt_min_engines is not None else settings.risk_vt_min_engines
        )
        raw_vt_floor = vt_floor if vt_floor is not None else settings.risk_vt_floor
        raw_brand_floor = (
            brand_clone_floor if brand_clone_floor is not None else settings.risk_brand_clone_floor
        )
        self.vt_floor = _quantize_money(Decimal(str(min(100.0, max(0.0, raw_vt_floor)))))
        self.brand_clone_floor = _quantize_money(
            Decimal(str(min(100.0, max(0.0, raw_brand_floor))))
        )
        raw_high_confidence_floor = (
            high_confidence_floor
            if high_confidence_floor is not None
            else settings.risk_high_confidence_floor
        )
        self.high_confidence_floor = _quantize_money(
            Decimal(str(min(100.0, max(0.0, raw_high_confidence_floor))))
        )

    def score(
        self,
        verdicts: Mapping[str, Verdict],
        overrides: RiskOverrides | None = None,
    ) -> ScoreResult:
        product = 1.0
        contributions: list[ModuleContribution] = []
        is_incomplete = False

        for module in VERDICT_MODULES:
            weight = self.weights[module]
            verdict = verdicts.get(module)
            if verdict is None:
                is_incomplete = True
                contributions.append(
                    ModuleContribution(
                        module=module,
                        status="missing",
                        score=0.0,
                        weight=weight,
                        weighted_score=0.0,
                        included=False,
                    )
                )
                continue
            status = verdict.status
            score = _clamp_unit(verdict.score)
            included = status in ("ok", "partial")
            if status == "failed":
                is_incomplete = True
            weighted = weight * score if included else 0.0
            if included:
                product *= 1.0 - weighted
            contributions.append(
                ModuleContribution(
                    module=module,
                    status=status,
                    score=score,
                    weight=weight,
                    weighted_score=weighted,
                    included=included,
                )
            )

        raw = Decimal(str(100.0 * (1.0 - product)))
        risk = max(Decimal("0"), min(Decimal("100"), raw))

        signals = extract_overrides(verdicts, overrides)
        applied: list[str] = []
        if (
            signals.virustotal_engines is not None
            and signals.virustotal_engines >= self.vt_min_engines
        ):
            risk = max(risk, self.vt_floor)
            applied.append("virustotal_malicious")
        if signals.brand_clone_wrong_domain:
            risk = max(risk, self.brand_clone_floor)
            applied.append("brand_clone_wrong_domain")
        if signals.credential_phishing_text:
            risk = max(risk, self.high_confidence_floor)
            applied.append("credential_phishing_text")
        if signals.malicious_attachment_indicator:
            risk = max(risk, self.high_confidence_floor)
            applied.append("malicious_attachment_indicator")

        risk = _quantize_money(max(Decimal("0"), min(Decimal("100"), risk)))
        return ScoreResult(
            risk_score=risk,
            risk_level=risk_level_for(risk),
            is_incomplete=is_incomplete,
            overrides_applied=tuple(applied),
            contributions=tuple(contributions),
        )
