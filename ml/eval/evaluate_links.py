"""Evaluate the LinkAnalyzer fast checks on the labelled local link fixtures.

The labelled URLs live in ``ml/fixtures/links/labels.jsonl``; clean and clone
HTML pages are served by the loopback-only test fixture server, while DNS,
RDAP and TLS responses come from injectable fixture clients. No real network
or real brand pages are involved. Writes ``ml/reports/link_metrics.{json,md}``.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.analyzers.context import EmailContext, EmailLink  # noqa: E402
from app.analyzers.link import LinkAnalyzer  # noqa: E402

from ml.fixtures.links.fixtures import (  # noqa: E402
    LABELS_PATH,
    LinkFixture,
    build_fixture_checks,
    load_link_fixtures,
)
from ml.fixtures.links.server import FixtureServer  # noqa: E402

DEFAULT_REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
TARGET_MIN_RECALL = 0.85
TARGET_MIN_PRECISION = 0.85
TARGET_MIN_FIXTURES = 50


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 6) if denominator else 0.0


def evaluate_links(
    fixtures: list[LinkFixture],
    *,
    threshold: float = 0.5,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run LinkAnalyzer with fixture clients and compute A7 metrics."""
    if not fixtures:
        raise ValueError("no link fixtures to evaluate")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be between 0 and 1")
    moment = now or datetime.now(UTC)
    results: list[dict[str, Any]] = []
    category_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"support": 0, "predicted_positive": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0}
    )
    with FixtureServer() as server:
        checks = build_fixture_checks(server, fixtures, now=moment)
        analyzer = LinkAnalyzer(fast_checks=checks, now=moment)
        for index, fixture in enumerate(fixtures, start=1):
            context = EmailContext(
                email_id=index,
                subject="",
                sender=None,
                body="",
                links=(EmailLink(fixture.url, fixture.host, None, False),),
            )
            verdict = analyzer.analyze(context)
            score = float(verdict.score)
            predicted = score >= threshold
            actual = bool(fixture.label)
            if predicted and actual:
                outcome = "tp"
            elif predicted and not actual:
                outcome = "fp"
            elif actual and not predicted:
                outcome = "fn"
            else:
                outcome = "tn"
            category = category_stats[fixture.category]
            category["support"] += 1
            category["predicted_positive"] += int(predicted)
            category[outcome] += 1
            results.append(
                {
                    "id": fixture.id,
                    "url": fixture.url,
                    "category": fixture.category,
                    "label": int(actual),
                    "predicted": predicted,
                    "score": round(score, 6),
                    "verdict": verdict.label,
                    "model_version": verdict.model_version,
                    "evidence_codes": [item.code for item in verdict.evidence],
                }
            )

    tp = sum(1 for item in results if item["label"] == 1 and item["predicted"])
    fp = sum(1 for item in results if item["label"] == 0 and item["predicted"])
    fn = sum(1 for item in results if item["label"] == 1 and not item["predicted"])
    tn = sum(1 for item in results if item["label"] == 0 and not item["predicted"])
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * tp, 2 * tp + fp + fn)
    brand_clone_fixtures = [item for item in results if item["category"] == "brand_lookalike"]
    brand_clone_detected = sum(
        1 for item in brand_clone_fixtures if item["label"] == 1 and item["predicted"]
    )
    total = len(results)
    target_met = bool(
        total >= TARGET_MIN_FIXTURES
        and recall >= TARGET_MIN_RECALL
        and precision >= TARGET_MIN_PRECISION
    )
    return {
        "schema_version": 1,
        "evaluated_at": moment.isoformat(timespec="seconds"),
        "threshold": threshold,
        "fixture_count": total,
        "label_counts": {"positive": tp + fn, "negative": tn + fp},
        "metrics": {
            "accuracy": _ratio(tp + tn, total),
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "specificity": _ratio(tn, tn + fp),
            "false_positive_rate": _ratio(fp, fp + tn),
        },
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "brand_clone": {
            "fixtures": len(brand_clone_fixtures),
            "detected": brand_clone_detected,
            "detected_all": brand_clone_detected == len(brand_clone_fixtures),
        },
        "target": {
            "min_fixtures": TARGET_MIN_FIXTURES,
            "min_recall": TARGET_MIN_RECALL,
            "min_precision": TARGET_MIN_PRECISION,
            "met": target_met,
        },
        "categories": {key: dict(value) for key, value in sorted(category_stats.items())},
        "fixtures": results,
        "notes": [
            "Synthetic labelled local URLs evaluated with fake DNS/RDAP/TLS metadata and HTML "
            "pages served by a loopback-only test fixture server; no real network or brand pages "
            "are contacted.",
            "Predicted positive means LinkAnalyzer score >= threshold; threshold is fixed at 0.5 "
            "for this baseline report.",
            "Brand-clone fixtures are look-alike domains / clone-page URLs; visual matching and "
            "page-source analysis are extended in later Phase 5 tasks.",
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    metrics = report["metrics"]
    cm = report["confusion_matrix"]
    target = report["target"]
    lines = [
        "# Link analyzer fixture metrics (A7 baseline)",
        "",
        f"Evaluated: {report['evaluated_at']}",
        (
            f"Fixtures: {report['fixture_count']} labelled local URLs "
            f"({report['label_counts']['positive']} malicious / "
            f"{report['label_counts']['negative']} clean); threshold `{report['threshold']:.2f}`."
        ),
        "",
        "## Held-out local fixture metrics",
        "",
        "| Accuracy | Precision | Recall | F1 | Specificity | FPR | TN | FP | FN | TP |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        (
            f"| {metrics['accuracy']:.4f} | {metrics['precision']:.4f} | "
            f"{metrics['recall']:.4f} | {metrics['f1']:.4f} | "
            f"{metrics['specificity']:.4f} | {metrics['false_positive_rate']:.4f} | "
            f"{cm['tn']} | {cm['fp']} | {cm['fn']} | {cm['tp']} |"
        ),
        "",
        "## A7 target check",
        "",
        (
            f"- Target: recall >= {target['min_recall']} and precision >= "
            f"{target['min_precision']} on >= {target['min_fixtures']} labelled local fixtures."
        ),
        (
            f"- Result: **{'MET' if target['met'] else 'NOT MET'}** "
            f"(recall {metrics['recall']:.4f}, precision {metrics['precision']:.4f})."
        ),
        (
            f"- Brand-clone fixtures detected: {report['brand_clone']['detected']}/"
            f"{report['brand_clone']['fixtures']}."
        ),
        "",
        "## By category",
        "",
        "| Category | Support | Predicted positive | TP | FP | FN | TN |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, stats in report["categories"].items():
        lines.append(
            f"| {name} | {stats['support']} | {stats['predicted_positive']} | "
            f"{stats['tp']} | {stats['fp']} | {stats['fn']} | {stats['tn']} |"
        )
    lines += ["", "## Notes", ""]
    lines.extend(f"- {note}" for note in report["notes"])
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "link_metrics.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (reports_dir / "link_metrics.md").write_text(render_markdown(report), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", type=Path, default=LABELS_PATH)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--min-fixtures", type=int, default=TARGET_MIN_FIXTURES)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    fixtures = load_link_fixtures(args.labels)
    if len(fixtures) < args.min_fixtures:
        raise SystemExit(
            f"need at least {args.min_fixtures} labelled fixtures, found {len(fixtures)}"
        )
    report = evaluate_links(fixtures, threshold=args.threshold)
    write_reports(report, args.reports_dir)
    summary = {
        "fixture_count": report["fixture_count"],
        "threshold": report["threshold"],
        "metrics": report["metrics"],
        "confusion_matrix": report["confusion_matrix"],
        "brand_clone": report["brand_clone"],
        "target_met": report["target"]["met"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
