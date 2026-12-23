"""Train the TF-IDF + calibrated LogisticRegression text baseline.

The model predicts ``P(malicious)`` for combined subject + plain-text body.
Training uses only the train split; a decision threshold is selected on the
validation split; the final held-out numbers come from ``ml.eval.evaluate`` on
the test split. Run from the repository root:

    python -m ml.train.train_baseline
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import joblib
import numpy as np
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.pipeline import FeatureUnion, Pipeline

from ml.eval.metrics import binary_metrics

logger = logging.getLogger(__name__)

MODEL_VERSION = "tfidf-logreg-v1"
MAX_INPUT_CHARS = 8_000
DEFAULT_DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
DEFAULT_ARTIFACT_PATH = (
    Path(__file__).resolve().parents[2] / "backend" / "app" / "analyzers" / "artifacts" / "text_baseline.joblib"
)
DEFAULT_REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
# Validation false-positive ceiling used when selecting the operating threshold;
# A5 allows up to 3% on the held-out test split, but staying under 1% on
# validation keeps benign short mail from tripping the classifier.
TARGET_MAX_FPR = 0.01
DEFAULT_SEED = 42
REPO_ROOT = Path(__file__).resolve().parents[2]


def display_path(path: Path) -> str:
    """Prefer a repository-relative POSIX path in committed reports."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()

FEATURE_CONFIG: dict[str, Any] = {
    "word": {
        "analyzer": "word",
        "ngram_range": (1, 2),
        "min_df": 2,
        "max_features": 40_000,
        "sublinear_tf": True,
        "strip_accents": "unicode",
        "lowercase": True,
    },
    "char": {
        "analyzer": "char_wb",
        "ngram_range": (3, 5),
        "min_df": 3,
        "max_features": 40_000,
        "sublinear_tf": True,
        "lowercase": True,
    },
}
CLASSIFIER_CONFIG: dict[str, Any] = {
    "type": "LogisticRegression",
    "C": 4.0,
    "max_iter": 2_000,
    "class_weight": "balanced",
    "solver": "liblinear",
    "calibration": {"method": "sigmoid", "cv": 3},
}
THRESHOLD_GRID: tuple[float, ...] = tuple(round(0.05 + 0.01 * i, 2) for i in range(91))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def prepare_input(text: str, *, max_chars: int = MAX_INPUT_CHARS) -> str:
    return text.strip()[:max_chars]


def build_features() -> FeatureUnion:
    return FeatureUnion(
        transformer_list=[
            ("word", TfidfVectorizer(**FEATURE_CONFIG["word"])),
            ("char", TfidfVectorizer(**FEATURE_CONFIG["char"])),
        ]
    )


def build_estimator() -> CalibratedClassifierCV:
    base = Pipeline(
        steps=[
            ("features", build_features()),
            (
                "classifier",
                LogisticRegression(
                    C=CLASSIFIER_CONFIG["C"],
                    max_iter=CLASSIFIER_CONFIG["max_iter"],
                    class_weight=CLASSIFIER_CONFIG["class_weight"],
                    solver=CLASSIFIER_CONFIG["solver"],
                    random_state=DEFAULT_SEED,
                ),
            ),
        ]
    )
    return CalibratedClassifierCV(
        estimator=base,
        method=CLASSIFIER_CONFIG["calibration"]["method"],
        cv=CLASSIFIER_CONFIG["calibration"]["cv"],
    )


def predict_proba_malicious(estimator: Any, texts: list[str]) -> list[float]:
    prepared = [prepare_input(text) for text in texts]
    probabilities = estimator.predict_proba(prepared)
    classes = list(estimator.classes_)
    if 1 not in classes:
        raise ValueError("estimator did not learn a malicious class")
    column = classes.index(1)
    return [float(row[column]) for row in probabilities]


def select_threshold(
    y_true: list[int], y_prob: list[float], *, max_fpr: float = TARGET_MAX_FPR
) -> tuple[float, float, float]:
    """Pick the threshold maximising F1 on validation rows subject to FPR <= max_fpr.

    Falls back to the unconstrained best F1 threshold when no candidate meets
    the FPR limit. Returns ``(threshold, f1, fpr)``.
    """
    best: tuple[float, float, float] | None = None
    fallback: tuple[float, float, float] | None = None
    for threshold in THRESHOLD_GRID:
        predictions = [1 if probability >= threshold else 0 for probability in y_prob]
        f1 = float(f1_score(y_true, predictions, zero_division=0))
        negatives = [index for index, label in enumerate(y_true) if label == 0]
        false_positives = sum(1 for index in negatives if predictions[index] == 1)
        fpr = false_positives / len(negatives) if negatives else 0.0
        candidate = (threshold, f1, fpr)
        if fallback is None or f1 > fallback[1] + 1e-9 or (
            abs(f1 - fallback[1]) <= 1e-9 and threshold > fallback[0]
        ):
            fallback = candidate
        if fpr <= max_fpr and (
            best is None
            or f1 > best[1] + 1e-9
            or (abs(f1 - best[1]) <= 1e-9 and threshold > best[0])
        ):
            best = candidate
    chosen = best or fallback
    assert chosen is not None
    return chosen


def train_baseline(
    train_rows: list[dict[str, Any]],
    val_rows: list[dict[str, Any]],
    *,
    max_fpr: float = TARGET_MAX_FPR,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fit on train rows, choose a threshold on validation rows, return (artifact, training report)."""
    if not train_rows or not val_rows:
        raise ValueError("train and validation splits must both be non-empty")
    train_texts = [str(row["text"]) for row in train_rows]
    train_labels = [int(row["label"]) for row in train_rows]
    val_texts = [str(row["text"]) for row in val_rows]
    val_labels = [int(row["label"]) for row in val_rows]
    if len(set(train_labels)) != 2:
        raise ValueError("training split must contain both ham and malicious rows")

    estimator = build_estimator()
    logger.info("training_baseline train_rows=%d", len(train_rows))
    estimator.fit([prepare_input(text) for text in train_texts], np.asarray(train_labels, dtype=int))

    val_prob = predict_proba_malicious(estimator, val_texts)
    threshold, selected_f1, selected_fpr = select_threshold(val_labels, val_prob, max_fpr=max_fpr)
    val_at_threshold = binary_metrics(val_labels, val_prob, threshold)
    val_at_half = binary_metrics(val_labels, val_prob, 0.5)
    logger.info(
        "threshold_selected threshold=%.2f val_f1=%.4f val_fpr=%.4f",
        threshold,
        selected_f1,
        selected_fpr,
    )

    trained_at = datetime.now(UTC).isoformat(timespec="seconds")
    artifact: dict[str, Any] = {
        "artifact_version": 1,
        "model_version": MODEL_VERSION,
        "pipeline": estimator,
        "threshold": float(threshold),
        "max_input_chars": MAX_INPUT_CHARS,
        "positive_label": 1,
        "trained_at": trained_at,
        "train_size": len(train_rows),
        "val_size": len(val_rows),
        "feature_config": FEATURE_CONFIG,
        "classifier_config": CLASSIFIER_CONFIG,
        "val_metrics": val_at_threshold,
        "val_metrics_at_0_5": val_at_half,
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
    }
    training_report: dict[str, Any] = {
        "model_version": MODEL_VERSION,
        "trained_at": trained_at,
        "seed": DEFAULT_SEED,
        "train_size": len(train_rows),
        "val_size": len(val_rows),
        "threshold_selected_on_val": float(threshold),
        "threshold_selection": {
            "objective": "maximise F1 on validation split subject to FPR <= max_fpr",
            "max_fpr": max_fpr,
            "grid": [THRESHOLD_GRID[0], THRESHOLD_GRID[-1], 0.01],
        },
        "feature_config": FEATURE_CONFIG,
        "classifier_config": CLASSIFIER_CONFIG,
        "val_metrics_at_selected_threshold": val_at_threshold,
        "val_metrics_at_0_5": val_at_half,
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
    }
    return artifact, training_report


def save_artifact(artifact: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Keep only the serialisable model payload; callers never persist classes directly.
    payload = dict(artifact)
    joblib.dump(payload, path, compress=3)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT_PATH)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--max-fpr", type=float, default=TARGET_MAX_FPR)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = parse_args(argv)
    train_rows = load_jsonl(args.data_dir / "train.jsonl")
    val_rows = load_jsonl(args.data_dir / "val.jsonl")
    artifact, report = train_baseline(train_rows, val_rows, max_fpr=args.max_fpr)
    save_artifact(artifact, args.artifact)
    report["artifact"] = {
        "path": display_path(args.artifact),
        "bytes": args.artifact.stat().st_size,
    }
    args.reports_dir.mkdir(parents=True, exist_ok=True)
    (args.reports_dir / "baseline_training.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "artifact_bytes": args.artifact.stat().st_size,
                "threshold": report["threshold_selected_on_val"],
                "val_f1": report["val_metrics_at_selected_threshold"]["f1"],
                "val_fpr": report["val_metrics_at_selected_threshold"]["false_positive_rate"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
