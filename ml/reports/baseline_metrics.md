# Text baseline metrics (TF-IDF + calibrated LogisticRegression)

Model version: `tfidf-logreg-v1`
Artifact: `backend/app/analyzers/artifacts/text_baseline.joblib` (4266021 bytes, sha256 `85d149fd604ca1141bf0ff2df63b785157f579ddbb5874aa48590c1df3ac2e6d`)
Evaluated: 2026-12-23T01:42:54+00:00
Training rows checked for leakage: 6600

| Split | Rows | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| val | 1414 | 0.9887 | 0.9844 | 0.9844 | 0.9844 | 0.0089 | 0.9994 | 892 | 8 | 8 | 506 |
| test | 1415 | 0.9887 | 0.9883 | 0.9806 | 0.9844 | 0.0067 | 0.9992 | 894 | 6 | 10 | 505 |

Threshold used: `0.3600` (selected on the validation split).

## Notes

- Rows are deduplicated across the whole dataset before splitting.
- The training split is never evaluated; overlap with train raises DatasetLeakError.
- The threshold was chosen on the validation split; the test split is reported untouched for an honest held-out estimate.

## A5 target check (test split)

- F1 >= 0.95: MET
- FPR <= 0.03: MET
