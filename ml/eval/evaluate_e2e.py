"""Evaluate the complete offline analysis path on a labelled mixed EML set.

Runs every synthetic fixture through the real parser, extraction/context
builder, all four analyzers (text, link, image, document) and the risk scorer
with live network/keys disabled. Writes ``ml/reports/e2e_eval.{json,md}``.

    backend/.venv/Scripts/python.exe -m ml.eval.evaluate_e2e
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ml.fixtures.mixed.fixtures import LABELS_PATH, MixedFixture, load_mixed_fixtures

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

DEFAULT_REPORTS_DIR = REPO_ROOT / "ml" / "reports"
TARGET_MIN_FIXTURES = 50
RISK_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

OFFLINE_FLAGS = {
    "GROQ_API_KEY": "",
    "VIRUSTOTAL_API_KEY": "",
    "LINK_FAST_CHECKS_LIVE": "false",
    "LIVE_LINK_RENDERING": "false",
    "TEXT_MODEL_BACKEND": "baseline",
    "SANDBOX_ENABLED": "false",
}


def _force_offline_env() -> None:
    for key, value in OFFLINE_FLAGS.items():
        os.environ[key] = value


def _binary_report(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    tp = sum(1 for truth, pred in zip(y_true, y_pred, strict=True) if truth == 1 and pred == 1)
    tn = sum(1 for truth, pred in zip(y_true, y_pred, strict=True) if truth == 0 and pred == 0)
    fp = sum(1 for truth, pred in zip(y_true, y_pred, strict=True) if truth == 0 and pred == 1)
    fn = sum(1 for truth, pred in zip(y_true, y_pred, strict=True) if truth == 1 and pred == 0)
    support = len(y_true)
    negatives = fp + tn
    positives = tp + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / positives if positives else 0.0
    specificity = tn / negatives if negatives else 0.0
    fpr = fp / negatives if negatives else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "support": support,
        "positives": positives,
        "negatives": negatives,
        "accuracy": round((tp + tn) / support if support else 0.0, 6),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "specificity": round(specificity, 6),
        "false_positive_rate": round(fpr, 6),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def evaluate_mixed_set(fixtures: list[MixedFixture] | None = None) -> dict[str, Any]:
    """Run the offline end-to-end pipeline over ``fixtures`` and return a report."""
    _force_offline_env()
    from app.analyzers import create_analyzers
    from app.analyzers.text_model import reset_text_model_cache
    from app.core.config import get_settings
    from app.parsing.parser import EmailParser
    from app.reports.benchmark import build_context
    from app.scoring.risk import RiskScorer

    get_settings.cache_clear()
    reset_text_model_cache()
    items = fixtures if fixtures is not None else load_mixed_fixtures()
    if not items:
        raise ValueError("no mixed-set fixtures to evaluate")

    parser = EmailParser()
    analyzers = create_analyzers()
    scorer = RiskScorer()
    rows: list[dict[str, Any]] = []
    text_versions: set[str] = set()
    started_all = time.perf_counter()

    try:
        for fixture in items:
            started = time.perf_counter()
            parse_started = time.perf_counter()
            try:
                parsed = parser.parse(fixture.raw)
            except Exception as exc:  # a parse failure must surface as INCOMPLETE
                rows.append(
                    {
                        "id": fixture.id,
                        "category": fixture.category,
                        "label": fixture.label,
                        "expected": fixture.expected,
                        "expected_risk": fixture.expected_risk,
                        "risk_score": 0.0,
                        "risk_level": "incomplete",
                        "is_incomplete": True,
                        "predicted_flagged": True,
                        "predicted_high_risk": False,
                        "meets_expected_risk": False,
                        "parse_error": type(exc).__name__,
                        "module_statuses": {},
                        "module_scores": {},
                        "evidence_codes": [],
                        "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
                    }
                )
                continue
            parse_ms = (time.perf_counter() - parse_started) * 1000.0
            context = build_context(parsed)
            verdicts = {}
            module_ms: dict[str, float] = {}
            for module, analyzer in analyzers.items():
                module_started = time.perf_counter()
                verdicts[module] = analyzer.run(context)
                module_ms[module] = round((time.perf_counter() - module_started) * 1000.0, 2)
            score = scorer.score(verdicts)
            if "text" in verdicts:
                text_versions.add(str(verdicts["text"].model_version))
            risk_level = str(score.risk_level)
            rank = RISK_RANK.get(risk_level, 0)
            is_incomplete = bool(score.is_incomplete)
            predicted_flagged = is_incomplete or rank >= 1
            predicted_high_risk = (not is_incomplete) and rank >= 2
            expected_rank = RISK_RANK.get(fixture.expected_risk, 0)
            if fixture.label == 0:
                meets_expected = (not is_incomplete) and risk_level == "low"
            else:
                meets_expected = (not is_incomplete) and rank >= expected_rank
            codes = sorted(
                {
                    item.code
                    for verdict in verdicts.values()
                    for item in verdict.evidence
                    if item.code
                }
            )
            rows.append(
                {
                    "id": fixture.id,
                    "category": fixture.category,
                    "label": fixture.label,
                    "expected": fixture.expected,
                    "expected_risk": fixture.expected_risk,
                    "rationale": fixture.rationale,
                    "risk_score": float(score.risk_score),
                    "risk_level": risk_level,
                    "is_incomplete": is_incomplete,
                    "predicted_flagged": predicted_flagged,
                    "predicted_high_risk": predicted_high_risk,
                    "meets_expected_risk": meets_expected,
                    "parse_ms": round(parse_ms, 2),
                    "module_ms": module_ms,
                    "module_statuses": {
                        module: verdict.status for module, verdict in verdicts.items()
                    },
                    "module_scores": {
                        module: round(float(verdict.score), 4)
                        for module, verdict in verdicts.items()
                    },
                    "evidence_codes": codes,
                    "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }
            )
        total_ms = (time.perf_counter() - started_all) * 1000.0
    finally:
        get_settings.cache_clear()
        reset_text_model_cache()

    y_true = [row["label"] for row in rows]
    y_flagged = [1 if row["predicted_flagged"] else 0 for row in rows]
    y_high = [1 if row["predicted_high_risk"] else 0 for row in rows]
    flagged_metrics = _binary_report(y_true, y_flagged)
    high_risk_metrics = _binary_report(y_true, y_high)

    by_category: dict[str, dict[str, Any]] = {}
    for category in sorted({row["category"] for row in rows}):
        subset = [row for row in rows if row["category"] == category]
        truth = [row["label"] for row in subset]
        flagged = [1 if row["predicted_flagged"] else 0 for row in subset]
        stats = _binary_report(truth, flagged)
        stats.update(
            {
                "total": len(subset),
                "expected_risk_met": sum(1 for row in subset if row["meets_expected_risk"]),
                "high_or_critical": sum(
                    1
                    for row in subset
                    if not row["is_incomplete"] and RISK_RANK.get(row["risk_level"], 0) >= 2
                ),
                "incomplete": sum(1 for row in subset if row["is_incomplete"]),
                "average_risk_score": round(
                    sum(row["risk_score"] for row in subset) / len(subset), 2
                ),
            }
        )
        by_category[category] = stats

    failures = []
    for row in rows:
        if row["label"] == 1 and not row["predicted_flagged"]:
            failures.append(
                {
                    "id": row["id"],
                    "type": "false_negative",
                    "category": row["category"],
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "evidence_codes": row["evidence_codes"],
                }
            )
        elif row["label"] == 0 and row["predicted_flagged"]:
            failures.append(
                {
                    "id": row["id"],
                    "type": "false_positive",
                    "category": row["category"],
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "evidence_codes": row["evidence_codes"],
                }
            )
    severity_shortfalls = [
        {
            "id": row["id"],
            "category": row["category"],
            "expected_risk": row["expected_risk"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "evidence_codes": row["evidence_codes"],
        }
        for row in rows
        if row["label"] == 1 and row["predicted_flagged"] and not row["meets_expected_risk"]
    ]

    module_status_counts: dict[str, dict[str, int]] = {}
    for module in ("text", "link", "image", "document"):
        counts: dict[str, int] = {}
        for row in rows:
            status = str(row["module_statuses"].get(module, "missing"))
            counts[status] = counts.get(status, 0) + 1
        module_status_counts[module] = counts

    expected_met = sum(1 for row in rows if row["meets_expected_risk"])
    durations = [row["duration_ms"] for row in rows]
    report: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "evaluation": (
            "offline end-to-end mixed set (parse -> context -> 4 analyzers -> risk scorer)"
        ),
        "text_model_backend": "baseline",
        "text_model_versions": sorted(text_versions),
        "fixture_count": len(rows),
        "dataset": {
            "benign": sum(1 for row in rows if row["label"] == 0),
            "threat": sum(1 for row in rows if row["label"] == 1),
            "categories": {category: stats["total"] for category, stats in by_category.items()},
        },
        "prediction_rule": {
            "flagged": "risk_level in {medium, high, critical}, or report is INCOMPLETE",
            "high_risk": "risk_level in {high, critical} and report is not INCOMPLETE",
        },
        "flagged_metrics": flagged_metrics,
        "high_risk_metrics": high_risk_metrics,
        "severity_expectation": {
            "met": expected_met,
            "total": len(rows),
            "rate": round(expected_met / len(rows), 6),
        },
        "incomplete_count": sum(1 for row in rows if row["is_incomplete"]),
        "parse_failure_count": sum(1 for row in rows if row.get("parse_error")),
        "module_status_counts": module_status_counts,
        "latency": {
            "total_ms": round(total_ms, 2),
            "mean_ms": round(sum(durations) / len(durations), 2),
            "max_ms": round(max(durations), 2),
            "a15_within_30s_all": all(value <= 30_000.0 for value in durations),
        },
        "by_category": by_category,
        "binary_failures": failures,
        "severity_shortfalls": severity_shortfalls,
        "fixtures": rows,
        "notes": [
            (
                "Synthetic, deterministic fixtures only; no real mailboxes, brand pages, "
                "network or API keys."
            ),
            (
                "Offline path: Groq, VirusTotal, live DNS/RDAP/TLS/redirect checks, "
                "browser rendering and sandbox are disabled."
            ),
            (
                "The text model is the committed TF-IDF baseline (tfidf-logreg-v1); "
                "optional Laya is evaluated separately in laya_metrics.md."
            ),
            (
                "Flagged metrics use medium+ risk (or INCOMPLETE) as positive because "
                "low risk is the only clean/verified band."
            ),
            (
                "High-risk metrics show how many threats reach the high/critical quarantine "
                "band; severity shortfalls are reported, not hidden."
            ),
        ],
    }
    return report


def render_markdown(report: dict[str, Any]) -> str:
    flagged = report["flagged_metrics"]
    high = report["high_risk_metrics"]
    flagged_cm = flagged["confusion_matrix"]
    high_cm = high["confusion_matrix"]
    lines = [
        "# End-to-end mixed-set evaluation",
        "",
        f"Generated: {report['generated_at']}",
        "",
        f"Fixtures: {report['fixture_count']} "
        f"({report['dataset']['benign']} benign / {report['dataset']['threat']} threat) - "
        "synthetic deterministic EML through the real offline pipeline.",
        "",
        "Pipeline: EmailParser -> link/attachment extraction -> four analyzers "
        "(text, link, image, document) -> RiskScorer. Groq, VirusTotal, live link checks, "
        "browser rendering and sandbox are disabled.",
        "",
        "## Overall metrics",
        "",
        "Prediction rule: flagged = risk_level medium/high/critical or INCOMPLETE; "
        "low = clean/verified. Positive class = threat.",
        "",
        "| Rule | Accuracy | Precision | Recall | F1 | FPR | TN | FP | FN | TP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        (
            f"| Flagged (medium+) | {flagged['accuracy']:.4f} | {flagged['precision']:.4f} | "
            f"{flagged['recall']:.4f} | {flagged['f1']:.4f} | "
            f"{flagged['false_positive_rate']:.4f} | {flagged_cm['tn']} | "
            f"{flagged_cm['fp']} | {flagged_cm['fn']} | {flagged_cm['tp']} |"
        ),
        (
            f"| High-risk (quarantine band) | {high['accuracy']:.4f} | {high['precision']:.4f} | "
            f"{high['recall']:.4f} | {high['f1']:.4f} | "
            f"{high['false_positive_rate']:.4f} | {high_cm['tn']} | "
            f"{high_cm['fp']} | {high_cm['fn']} | {high_cm['tp']} |"
        ),
        "",
        f"- Severity expectations met: {report['severity_expectation']['met']}/"
        f"{report['severity_expectation']['total']} "
        f"({report['severity_expectation']['rate']:.4f}).",
        f"- INCOMPLETE reports: {report['incomplete_count']}; "
        f"parse failures: {report['parse_failure_count']}.",
        f"- Latency: mean {report['latency']['mean_ms']:.1f} ms, max "
        f"{report['latency']['max_ms']:.1f} ms, total {report['latency']['total_ms']:.1f} ms; "
        f"all <= 30 s: {report['latency']['a15_within_30s_all']}.",
        "",
        "## By category",
        "",
        "| Category | Total | Expected risk met | Flagged | High/critical | Incomplete | "
        "Avg risk | TP | FP | FN | TN |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for category, stats in report["by_category"].items():
        cm = stats["confusion_matrix"]
        lines.append(
            f"| {category} | {stats['total']} | {stats['expected_risk_met']} | "
            f"{stats['positives']} | {stats['high_or_critical']} | {stats['incomplete']} | "
            f"{stats['average_risk_score']:.1f} | {cm['tp']} | {cm['fp']} | {cm['fn']} | "
            f"{cm['tn']} |"
        )
    lines += ["", "## Binary failures", ""]
    if report["binary_failures"]:
        lines += [
            "| Fixture | Type | Category | Risk | Level | Evidence codes |",
            "|---|---|---|---:|---|---|",
        ]
        for failure in report["binary_failures"]:
            lines.append(
                f"| {failure['id']} | {failure['type']} | {failure['category']} | "
                f"{failure['risk_score']:.1f} | {failure['risk_level']} | "
                f"{', '.join(failure['evidence_codes'][:8])} |"
            )
    else:
        lines.append("None: no false positives or false negatives on the mixed set.")
    lines += ["", "## Severity shortfalls (flagged but below the fixture's expected band)", ""]
    if report["severity_shortfalls"]:
        lines += [
            "| Fixture | Category | Expected | Risk | Level | Evidence codes |",
            "|---|---|---|---:|---|---|",
        ]
        for item in report["severity_shortfalls"]:
            lines.append(
                f"| {item['id']} | {item['category']} | {item['expected_risk']} | "
                f"{item['risk_score']:.1f} | {item['risk_level']} | "
                f"{', '.join(item['evidence_codes'][:8])} |"
            )
    else:
        lines.append("None: every flagged threat reached its expected minimum risk band.")
    lines += ["", "## Module status counts", ""]
    lines += ["| Module | Status counts |", "|---|---|"]
    for module, counts in report["module_status_counts"].items():
        detail = ", ".join(f"{name}={count}" for name, count in sorted(counts.items()))
        lines.append(f"| {module} | {detail} |")
    lines += ["", "## Notes and limitations", ""]
    lines.extend(f"- {note}" for note in report["notes"])
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "e2e_eval.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (reports_dir / "e2e_eval.md").write_text(render_markdown(report), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", type=Path, default=LABELS_PATH)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--min-fixtures", type=int, default=TARGET_MIN_FIXTURES)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    fixtures = load_mixed_fixtures(args.labels)
    if len(fixtures) < args.min_fixtures:
        raise SystemExit(
            f"need at least {args.min_fixtures} labelled fixtures, found {len(fixtures)}"
        )
    report = evaluate_mixed_set(fixtures)
    write_reports(report, args.reports_dir)
    summary = {
        "fixture_count": report["fixture_count"],
        "flagged_metrics": report["flagged_metrics"],
        "high_risk_metrics": report["high_risk_metrics"],
        "severity_expectation": report["severity_expectation"],
        "incomplete_count": report["incomplete_count"],
        "binary_failures": len(report["binary_failures"]),
        "severity_shortfalls": len(report["severity_shortfalls"]),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
