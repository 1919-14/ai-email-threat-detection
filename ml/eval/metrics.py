"""Binary classification metrics shared by training and evaluation."""

from __future__ import annotations

from typing import Any

from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score


def binary_metrics(y_true: list[int], y_prob: list[float], threshold: float) -> dict[str, Any]:
    """Compute accuracy, precision, recall, F1, FPR and confusion matrix at ``threshold``."""
    if len(y_true) != len(y_prob):
        raise ValueError("y_true and y_prob must have the same length")
    if not y_true:
        raise ValueError("cannot compute metrics on an empty split")
    y_pred = [1 if probability >= threshold else 0 for probability in y_prob]
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel())
    negatives = fp + tn
    positives = tp + fn
    accuracy = (tp + tn) / len(y_true)
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    fpr = fp / negatives if negatives else 0.0
    tpr = tp / positives if positives else 0.0
    roc_auc: float | None
    if len(set(y_true)) == 2:
        roc_auc = float(roc_auc_score(y_true, y_prob))
    else:
        roc_auc = None
    return {
        "threshold": round(float(threshold), 6),
        "support": len(y_true),
        "positives": positives,
        "negatives": negatives,
        "accuracy": round(float(accuracy), 6),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "false_positive_rate": round(float(fpr), 6),
        "true_positive_rate": round(float(tpr), 6),
        "true_negative_rate": round(float(1.0 - fpr), 6),
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }
