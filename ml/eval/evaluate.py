"""Evaluate a text baseline artifact on held-out splits and write metric reports.

The evaluator refuses any split that shares a ``dedupe_hash`` with the training
split, so metrics are never computed on rows the model saw during training.
Run from the repository root:

    python -m ml.eval.evaluate --splits val test
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib

from ml.data.build_dataset import compute_dedupe_hash
from ml.eval.metrics import binary_metrics
from ml.train.train_baseline import (
    DEFAULT_ARTIFACT_PATH,
    DEFAULT_REPORTS_DIR,
    display_path,
    predict_proba_malicious,
)

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
TARGET_F1 = 0.95
TARGET_MAX_FPR = 0.03


class DatasetLeakError(ValueError):
    """Raised when an evaluation split contains rows from the training split."""


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def split_hashes(rows: list[dict[str, Any]]) -> set[str]:
    hashes: set[str] = set()
    for row in rows:
        digest = row.get("dedupe_hash") or compute_dedupe_hash(str(row.get("text", "")))
        hashes.add(str(digest))
    return hashes


def assert_no_train_overlap(
    eval_rows: list[dict[str, Any]],
    train_rows: list[dict[str, Any]],
    *,
    eval_name: str = "eval",
) -> None:
    overlap = split_hashes(eval_rows) & split_hashes(train_rows)
    if overlap:
        raise DatasetLeakError(
            f"{eval_name} split shares {len(overlap)} row(s) with the training split; refusing to evaluate"
        )


def load_artifact(path: Path) -> dict[str, Any]:
    payload = joblib.load(path)
    if not isinstance(payload, dict) or "pipeline" not in payload:
        raise ValueError("artifact is missing the trained pipeline")
    if not hasattr(payload["pipeline"], "predict_proba"):
        raise ValueError("artifact pipeline does not expose predict_proba")
    return payload


def evaluate_split(
    artifact: dict[str, Any],
    eval_rows: list[dict[str, Any]],
    train_rows: list[dict[str, Any]],
    *,
    eval_name: str = "eval",
) -> dict[str, Any]:
    assert_no_train_overlap(eval_rows, train_rows, eval_name=eval_name)
    if not eval_rows:
        raise ValueError(f"{eval_name} split is empty")
    texts = [str(row["text"]) for row in eval_rows]
    labels = [int(row["label"]) for row in eval_rows]
    probabilities = predict_proba_malicious(artifact["pipeline"], texts)
    threshold = float(artifact.get("threshold", 0.5))
    metrics = binary_metrics(labels, probabilities, threshold)
    metrics["at_0_5"] = binary_metrics(labels, probabilities, 0.5)
    return metrics


def _markdown_table(results: dict[str, dict[str, Any]], threshold: float) -> str:
    lines = [
        "| Split | Rows | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, entry in results.items():
        cm = entry["confusion_matrix"]
        auc = "n/a" if entry["roc_auc"] is None else f"{entry['roc_auc']:.4f}"
        lines.append(
            f"| {name} | {entry['support']} | {entry['accuracy']:.4f} | {entry['precision']:.4f} | "
            f"{entry['recall']:.4f} | {entry['f1']:.4f} | {entry['false_positive_rate']:.4f} | {auc} | "
            f"{cm['tn']} | {cm['fp']} | {cm['fn']} | {cm['tp']} |"
        )
    lines += ["", f"Threshold used: `{threshold:.4f}` (selected on the validation split)."]
    return "\n".join(lines)


def build_report(
    *,
    artifact_path: Path,
    data_dir: Path = DEFAULT_DATA_DIR,
    splits: tuple[str, ...] = ("val", "test"),
) -> dict[str, Any]:
    artifact = load_artifact(artifact_path)
    train_rows = load_jsonl(data_dir / "train.jsonl")
    results: dict[str, dict[str, Any]] = {}
    for split in splits:
        if split == "train":
            raise ValueError("the training split can never be used for evaluation")
        rows = load_jsonl(data_dir / f"{split}.jsonl")
        results[split] = evaluate_split(artifact, rows, train_rows, eval_name=split)
    threshold = float(artifact.get("threshold", 0.5))
    test_metrics = results.get("test")
    target_check = None
    if test_metrics is not None:
        target_check = {
            "target_f1": TARGET_F1,
            "target_max_fpr": TARGET_MAX_FPR,
            "f1_met": test_metrics["f1"] >= TARGET_F1,
            "fpr_met": test_metrics["false_positive_rate"] <= TARGET_MAX_FPR,
        }
    artifact_sha = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    return {
        "schema_version": 1,
        "model_version": str(artifact.get("model_version", "unknown")),
        "artifact_path": display_path(artifact_path),
        "artifact_sha256": artifact_sha,
        "artifact_bytes": artifact_path.stat().st_size,
        "threshold": threshold,
        "evaluated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "train_rows_checked_for_overlap": len(train_rows),
        "splits": results,
        "target_check_on_test": target_check,
        "notes": [
            "Rows are deduplicated across the whole dataset before splitting.",
            "The training split is never evaluated; overlap with train raises DatasetLeakError.",
            "The threshold was chosen on the validation split; the test split is reported untouched for an honest held-out estimate.",
        ],
    }


def write_reports(report: dict[str, Any], reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "baseline_metrics.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    lines = [
        "# Text baseline metrics (TF-IDF + calibrated LogisticRegression)",
        "",
        f"Model version: `{report['model_version']}`",
        f"Artifact: `{report['artifact_path']}` ({report['artifact_bytes']} bytes, sha256 `{report['artifact_sha256']}`)",
        f"Evaluated: {report['evaluated_at']}",
        f"Training rows checked for leakage: {report['train_rows_checked_for_overlap']}",
        "",
        _markdown_table(report["splits"], report["threshold"]),
        "",
        "## Notes",
        "",
    ]
    lines.extend(f"- {note}" for note in report["notes"])
    check = report.get("target_check_on_test")
    if check:
        lines += [
            "",
            "## A5 target check (test split)",
            "",
            f"- F1 >= {check['target_f1']}: {'MET' if check['f1_met'] else 'NOT MET'}",
            f"- FPR <= {check['target_max_fpr']}: {'MET' if check['fpr_met'] else 'NOT MET'}",
            "",
        ]
    (reports_dir / "baseline_metrics.md").write_text("\n".join(lines), encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT_PATH)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--splits", nargs="+", default=["val", "test"])
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = build_report(
        artifact_path=args.artifact,
        data_dir=args.data_dir,
        splits=tuple(args.splits),
    )
    write_reports(report, args.reports_dir)
    summary = {
        name: {
            "f1": entry["f1"],
            "fpr": entry["false_positive_rate"],
            "accuracy": entry["accuracy"],
        }
        for name, entry in report["splits"].items()
    }
    print(json.dumps({"model_version": report["model_version"], "splits": summary}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
