"""Evaluate Laya checkpoints on the P4.1 held-out splits with the runtime adapter.

The evaluator loads ``backend/app/analyzers/text_model.py`` directly (it only
uses the standard library at import time) so the probability used here is
exactly what ``TextAnalyzer`` would produce: chunk subject+body by
``--chunk-chars``, query the five typed questions, aggregate chunk
probabilities by max, and take ``max(is_spam, is_phishing)`` as P(malicious).

The operating threshold is selected on the validation split with the same
grid and validation FPR ceiling as the TF-IDF baseline (see
``ml/train/train_baseline.py``); the test split is evaluated untouched.

Run from the repository root (needs ``laya`` + torch; CI only exercises the
pure report/threshold helpers):

    python -m ml.eval.evaluate_laya \\
        --variant stock=convaiinnovations/laya \\
        --variant finetuned=/kaggle/working/laya-email-finetuned \\
        --variant-version finetuned=laya-email-ft-v1
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.util
import json
import math
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

from ml.eval.evaluate import TARGET_F1, TARGET_MAX_FPR
from ml.eval.metrics import binary_metrics
from ml.train.train_baseline import (
    TARGET_MAX_FPR as THRESHOLD_MAX_FPR,
    select_threshold,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
DEFAULT_REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
DEFAULT_BASELINE_METRICS = DEFAULT_REPORTS_DIR / "baseline_metrics.json"
RUNTIME_MODULE_PATH = REPO_ROOT / "backend" / "app" / "analyzers" / "text_model.py"


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def load_runtime_text_model_module(path: Path = RUNTIME_MODULE_PATH) -> ModuleType:
    """Import the stdlib-only runtime adapter without importing the backend package."""
    spec = importlib.util.spec_from_file_location("aetd_text_model_runtime", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import runtime text model module: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def parse_variant(spec: str) -> tuple[str, str]:
    label, separator, checkpoint = spec.partition("=")
    label = label.strip()
    checkpoint = checkpoint.strip()
    if not separator or not label or not checkpoint:
        raise ValueError(f"variant must be LABEL=CHECKPOINT, got {spec!r}")
    return label, checkpoint


def labels_of(rows: list[dict[str, Any]]) -> list[int]:
    labels: list[int] = []
    for row in rows:
        value = int(row["label"])
        if value not in (0, 1):
            raise ValueError(f"row label must be 0 or 1, got {value!r}")
        labels.append(value)
    return labels


def validate_probabilities(probabilities: list[float]) -> list[float]:
    values: list[float] = []
    for probability in probabilities:
        value = float(probability)
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise ValueError(f"probability outside 0..1: {probability!r}")
        values.append(value)
    return values


def summarize_variant(
    *,
    label: str,
    checkpoint: str,
    model_version: str,
    val_rows: list[dict[str, Any]],
    test_rows: list[dict[str, Any]],
    val_probabilities: list[float],
    test_probabilities: list[float],
    max_fpr: float = THRESHOLD_MAX_FPR,
) -> dict[str, Any]:
    """Select a threshold on validation and report held-out test metrics."""
    val_probs = validate_probabilities(val_probabilities)
    test_probs = validate_probabilities(test_probabilities)
    val_labels = labels_of(val_rows)
    test_labels = labels_of(test_rows)
    if len(val_labels) != len(val_probs):
        raise ValueError("validation predictions do not match validation rows")
    if len(test_labels) != len(test_probs):
        raise ValueError("test predictions do not match test rows")
    if not val_labels or not test_labels:
        raise ValueError("validation and test splits must not be empty")

    threshold, val_f1, val_fpr = select_threshold(val_labels, val_probs, max_fpr=max_fpr)
    val_metrics = binary_metrics(val_labels, val_probs, threshold)
    val_metrics["at_0_5"] = binary_metrics(val_labels, val_probs, 0.5)
    test_metrics = binary_metrics(test_labels, test_probs, threshold)
    test_metrics["at_0_5"] = binary_metrics(test_labels, test_probs, 0.5)
    return {
        "label": label,
        "checkpoint": checkpoint,
        "model_version": model_version,
        "threshold": threshold,
        "selection_on_val": {"f1": round(val_f1, 6), "false_positive_rate": round(val_fpr, 6)},
        "splits": {"val": val_metrics, "test": test_metrics},
        "target_check_on_test": {
            "target_f1": TARGET_F1,
            "target_max_fpr": TARGET_MAX_FPR,
            "f1_met": test_metrics["f1"] >= TARGET_F1,
            "fpr_met": test_metrics["false_positive_rate"] <= TARGET_MAX_FPR,
        },
    }


def checkpoint_info(checkpoint: str) -> dict[str, Any]:
    """Metadata for a local checkpoint directory (empty for a Hub id)."""
    path = Path(checkpoint)
    if not path.is_dir():
        return {"local_dir": False}
    info: dict[str, Any] = {"local_dir": True}
    config_path = path / "rl_agent_config.json"
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            config = {}
        info["fine_tuned"] = bool(config.get("fine_tuned", False))
        info["max_len"] = config.get("max_len")
        info["head_max_len"] = config.get("head_max_len")
    questions_path = path / "questions.json"
    if questions_path.is_file():
        try:
            info["questions"] = list(
                json.loads(questions_path.read_text(encoding="utf-8")).keys()
            )
        except (OSError, json.JSONDecodeError, AttributeError):
            info["questions"] = None
    weights_path = path / "model.safetensors"
    if weights_path.is_file():
        digest = hashlib.sha256()
        with weights_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        info["model_safetensors_bytes"] = weights_path.stat().st_size
        info["model_safetensors_sha256"] = digest.hexdigest()
    return info


def training_report_summary(checkpoint: str) -> dict[str, Any] | None:
    """Read Laya's ``train_report.json`` from a local fine-tuned checkpoint."""
    path = Path(checkpoint) / "train_report.json"
    if not path.is_file():
        return None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(report, dict):
        return None
    keys = (
        "eval_source",
        "eval_mode",
        "is_held_out",
        "eval_items",
        "note",
        "before",
        "after",
        "comparison",
        "training",
    )
    return {key: report.get(key) for key in keys if key in report}


def runtime_info() -> dict[str, Any]:
    info: dict[str, Any] = {"python": sys.version.split()[0]}
    try:
        import laya

        info["laya"] = str(getattr(laya, "__version__", "unknown"))
    except Exception:
        info["laya"] = None
    try:
        import torch

        info["torch"] = str(torch.__version__)
        info["cuda_available"] = bool(torch.cuda.is_available())
        if torch.cuda.is_available():
            info["device_name"] = str(torch.cuda.get_device_name(0))
    except Exception:
        info["torch"] = None
    try:
        import transformers

        info["transformers"] = str(transformers.__version__)
    except Exception:
        info["transformers"] = None
    return info


def evaluate_variant(
    *,
    label: str,
    checkpoint: str,
    version: str | None,
    val_rows: list[dict[str, Any]],
    test_rows: list[dict[str, Any]],
    chunk_chars: int,
    max_fpr: float,
    predictions_dir: Path | None = None,
    module: ModuleType | None = None,
) -> dict[str, Any]:
    """Score validation and test splits with the real runtime Laya adapter."""
    runtime = module or load_runtime_text_model_module()
    model = runtime.LayaTextModel(
        checkpoint,
        chunk_chars=chunk_chars,
        threshold=0.5,
        model_version=version or None,
    )
    model_version = str(model.model_version)
    try:
        val_probs = [
            float(runtime.predict_text(model, str(row["text"])).p_malicious)
            for row in val_rows
        ]
        test_probs = [
            float(runtime.predict_text(model, str(row["text"])).p_malicious)
            for row in test_rows
        ]
        summary = summarize_variant(
            label=label,
            checkpoint=checkpoint,
            model_version=model_version,
            val_rows=val_rows,
            test_rows=test_rows,
            val_probabilities=val_probs,
            test_probabilities=test_probs,
            max_fpr=max_fpr,
        )
        summary["checkpoint_info"] = checkpoint_info(checkpoint)
        summary["training_report"] = training_report_summary(checkpoint)
        if predictions_dir is not None:
            predictions_dir.mkdir(parents=True, exist_ok=True)
            for split, rows, probs in (
                ("val", val_rows, val_probs),
                ("test", test_rows, test_probs),
            ):
                path = predictions_dir / f"{label}_{split}.jsonl"
                with path.open("w", encoding="utf-8", newline="\n") as handle:
                    for row, probability in zip(rows, probs, strict=True):
                        item = {
                            "id": row.get("id"),
                            "label": int(row["label"]),
                            "p_malicious": probability,
                        }
                        handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        return summary
    finally:
        del model
        gc.collect()
        try:
            import torch

            if torch.cuda.is_available():
                torch.cuda.empty_cache()
        except Exception:
            pass


def _metrics_row(name: str, threshold: float, metrics: dict[str, Any]) -> str:
    cm = metrics["confusion_matrix"]
    auc = "n/a" if metrics["roc_auc"] is None else f"{metrics['roc_auc']:.4f}"
    return (
        f"| {name} | `{threshold:.4f}` | {metrics['accuracy']:.4f} | {metrics['precision']:.4f} | "
        f"{metrics['recall']:.4f} | {metrics['f1']:.4f} | "
        f"{metrics['false_positive_rate']:.4f} | {auc} | "
        f"{cm['tn']} | {cm['fp']} | {cm['fn']} | {cm['tp']} |"
    )


def _comparison_table(report: dict[str, Any], split: str) -> list[str]:
    lines = [
        "| Model | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    baseline = report.get("baseline")
    if baseline:
        entry = baseline.get("splits", {}).get(split)
        if entry:
            lines.append(
                _metrics_row(
                    f"TF-IDF baseline (`{baseline.get('model_version', 'baseline')}`)",
                    float(baseline.get("threshold", 0.5)),
                    entry,
                )
            )
    for variant in report["variants"].values():
        entry = variant["splits"].get(split)
        if entry:
            lines.append(
                _metrics_row(
                    f"Laya {variant['label']} (`{variant['model_version']}`)",
                    float(variant["threshold"]),
                    entry,
                )
            )
    return lines


def _training_table(training: dict[str, Any]) -> list[str]:
    before = training.get("before") or {}
    after = training.get("after") or {}
    if not before or not after:
        return []
    lines = [
        "| Metric | Before fine-tune | After fine-tune | Delta |",
        "|---|---:|---:|---:|",
    ]
    for label, key in (
        ("Accuracy", "accuracy"),
        ("Loss", "loss"),
        ("ECE", "ece"),
        ("Brier (multi-class)", "brier"),
        ("Brier (top-1)", "brier_top1"),
        ("Mean confidence", "mean_confidence"),
    ):
        old = before.get(key)
        new = after.get(key)
        if old is None or new is None:
            continue
        lines.append(f"| {label} | {old:.4f} | {new:.4f} | {new - old:+.4f} |")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    runtime = report.get("runtime", {})
    device = runtime.get("device_name") or ("cuda" if runtime.get("cuda_available") else "cpu")
    lines = [
        "# Laya text model metrics (stock and fine-tuned)",
        "",
        f"Evaluated: {report['evaluated_at']}",
        (
            "Runtime: "
            f"laya `{runtime.get('laya')}`, torch `{runtime.get('torch')}`, "
            f"transformers `{runtime.get('transformers')}`, device `{device}`"
        ),
        (
            f"Inference: runtime adapter `LayaTextModel`, chunk size `{report['chunk_chars']}` "
            "characters (max aggregation across chunks), "
            "P(malicious) = max(P(is_spam), P(is_phishing))."
        ),
        (
            "Threshold: selected on the validation split (grid 0.05-0.95 step 0.01, "
            f"validation FPR <= {report['threshold_selection']['max_fpr']}); "
            "the test split is untouched during selection."
        ),
        "",
        "## Held-out test split",
        "",
        *_comparison_table(report, "test"),
        "",
        "## Validation split",
        "",
        *_comparison_table(report, "val"),
        "",
        "## A5 target check (test split)",
        "",
        f"- Target: F1 >= {report['target']['f1']} and FPR <= {report['target']['max_fpr']}.",
    ]
    baseline = report.get("baseline") or {}
    baseline_check = baseline.get("target_check_on_test")
    if baseline_check:
        lines.append(
            f"- TF-IDF baseline: F1 {baseline_check['f1_met'] and 'MET' or 'NOT MET'}, "
            f"FPR {baseline_check['fpr_met'] and 'MET' or 'NOT MET'}."
        )
    for variant in report["variants"].values():
        check = variant["target_check_on_test"]
        test_metrics = variant["splits"]["test"]
        lines.append(
            f"- Laya {variant['label']}: F1 {check['f1_met'] and 'MET' or 'NOT MET'} "
            f"({test_metrics['f1']:.4f}), FPR {check['fpr_met'] and 'MET' or 'NOT MET'} "
            f"({test_metrics['false_positive_rate']:.4f})."
        )
    for variant in report["variants"].values():
        training = variant.get("training_report")
        table = _training_table(training) if isinstance(training, dict) else []
        if not table:
            continue
        lines += [
            "",
            f"## Fine-tune calibration evidence - Laya {variant['label']}",
            "",
            f"Evaluated on {training.get('eval_source')} ({training.get('eval_items')} items, "
            f"mode `{training.get('eval_mode')}`):",
            "",
            *table,
            "",
            f"Note: {training.get('note')}",
        ]
    lines += ["", "## Notes", ""]
    lines.extend(f"- {note}" for note in report["notes"])
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "laya_metrics.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (reports_dir / "laya_metrics.md").write_text(render_markdown(report), encoding="utf-8")


def build_report(
    *,
    variants: list[tuple[str, str]],
    variant_versions: dict[str, str],
    data_dir: Path = DEFAULT_DATA_DIR,
    baseline_metrics_path: Path = DEFAULT_BASELINE_METRICS,
    chunk_chars: int = 1000,
    max_fpr: float = THRESHOLD_MAX_FPR,
    predictions_dir: Path | None = None,
    skip_stock: bool = False,
) -> dict[str, Any]:
    val_rows = load_jsonl(data_dir / "val.jsonl")
    test_rows = load_jsonl(data_dir / "test.jsonl")
    selected = [(label, path) for label, path in variants if not (skip_stock and label == "stock")]
    if not selected:
        raise ValueError("no Laya variants to evaluate")
    module = load_runtime_text_model_module()
    results: dict[str, Any] = {}
    for label, checkpoint in selected:
        summary = evaluate_variant(
            label=label,
            checkpoint=checkpoint,
            version=variant_versions.get(label),
            val_rows=val_rows,
            test_rows=test_rows,
            chunk_chars=chunk_chars,
            max_fpr=max_fpr,
            predictions_dir=predictions_dir,
            module=module,
        )
        results[label] = summary

    baseline = None
    if baseline_metrics_path.is_file():
        baseline = json.loads(baseline_metrics_path.read_text(encoding="utf-8"))
    notes = [
        "Splits are the P4.1 deduplicated, stratified 70/15/15 dataset. When the public "
        "corpora are rebuilt under a different Python version, cleaning can differ slightly; "
        "re-score the baseline on the same rebuilt splits for an exact comparison.",
        "Fine-tuning supervises is_spam, is_phishing and category (ham/spam/phishing); "
        "urgency and credential_request stay zero-shot answers and are emitted as "
        "evidence, not included in these binary metrics.",
        "Laya inference uses the runtime adapter: chunks of at most chunk_chars with max "
        "aggregation; Laya reports context truncation in usage and the adapter splits "
        "further so no chunk is silently scored truncated (or fails to INCOMPLETE).",
        "The fine-tuned checkpoint is ~0.85 GB and lives outside git (Kaggle output / "
        "models volume); it is loaded via TEXT_MODEL_BACKEND=laya and TEXT_MODEL_PATH.",
    ]
    return {
        "schema_version": 1,
        "evaluated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "runtime": runtime_info(),
        "chunk_chars": chunk_chars,
        "threshold_selection": {
            "split": "val",
            "max_fpr": max_fpr,
            "grid": "0.05..0.95 step 0.01",
        },
        "target": {"f1": TARGET_F1, "max_fpr": TARGET_MAX_FPR},
        "variants": results,
        "baseline": baseline,
        "notes": notes,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--variant",
        action="append",
        default=[],
        metavar="LABEL=CHECKPOINT",
        help="Laya variant to evaluate (repeatable); default stock=convaiinnovations/laya",
    )
    parser.add_argument(
        "--variant-version",
        action="append",
        default=[],
        metavar="LABEL=VERSION",
        help="Override model_version for a variant (e.g. finetuned=laya-email-ft-v1)",
    )
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--baseline-metrics", type=Path, default=DEFAULT_BASELINE_METRICS)
    parser.add_argument("--chunk-chars", type=int, default=1000)
    parser.add_argument("--max-fpr", type=float, default=THRESHOLD_MAX_FPR)
    parser.add_argument("--predictions-dir", type=Path, default=None)
    parser.add_argument(
        "--skip-stock",
        action="store_true",
        help="Do not evaluate a variant labelled 'stock'",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    variants = (
        [parse_variant(spec) for spec in args.variant]
        if args.variant
        else [("stock", "convaiinnovations/laya")]
    )
    variant_versions: dict[str, str] = {}
    for spec in args.variant_version:
        label, separator, version = spec.partition("=")
        if not separator or not label.strip() or not version.strip():
            raise ValueError(f"--variant-version must be LABEL=VERSION, got {spec!r}")
        variant_versions[label.strip()] = version.strip()
    report = build_report(
        variants=variants,
        variant_versions=variant_versions,
        data_dir=args.data_dir,
        baseline_metrics_path=args.baseline_metrics,
        chunk_chars=args.chunk_chars,
        max_fpr=args.max_fpr,
        predictions_dir=args.predictions_dir,
        skip_stock=args.skip_stock,
    )
    write_reports(report, args.reports_dir)
    summary = {
        label: {
            "model_version": variant["model_version"],
            "threshold": variant["threshold"],
            "test": {
                "f1": variant["splits"]["test"]["f1"],
                "fpr": variant["splits"]["test"]["false_positive_rate"],
                "accuracy": variant["splits"]["test"]["accuracy"],
            },
        }
        for label, variant in report["variants"].items()
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
