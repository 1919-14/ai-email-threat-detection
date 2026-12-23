# Laya text model metrics (stock and fine-tuned)

Evaluated: 2026-12-23T04:57:56+00:00
Runtime: laya `0.6.0`, torch `2.11.0+cu130`, transformers `5.20.2`, device `Tesla T4`
Inference: runtime adapter `LayaTextModel`, chunk size `1000` characters (max aggregation across chunks), P(malicious) = max(P(is_spam), P(is_phishing)).
Threshold: selected on the validation split (grid 0.05-0.95 step 0.01, validation FPR <= 0.01); the test split is untouched during selection.

## Held-out test split

| Model | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF baseline (`tfidf-logreg-v1`) | `0.3600` | 0.9887 | 0.9883 | 0.9806 | 0.9844 | 0.0067 | 0.9992 | 894 | 6 | 10 | 505 |
| Laya stock (`laya-0.6.0`) | `0.7200` | 0.9307 | 0.8925 | 0.9202 | 0.9061 | 0.0633 | 0.9769 | 843 | 57 | 41 | 473 |
| Laya finetuned (`laya-email-ft-v1`) | `0.8800` | 0.9767 | 0.9652 | 0.9708 | 0.9680 | 0.0200 | 0.9985 | 882 | 18 | 15 | 499 |

## Validation split

| Model | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF baseline (`tfidf-logreg-v1`) | `0.3600` | 0.9887 | 0.9844 | 0.9844 | 0.9844 | 0.0089 | 0.9994 | 892 | 8 | 8 | 506 |
| Laya stock (`laya-0.6.0`) | `0.7200` | 0.9405 | 0.9084 | 0.9297 | 0.9189 | 0.0533 | 0.9845 | 852 | 48 | 36 | 476 |
| Laya finetuned (`laya-email-ft-v1`) | `0.8800` | 0.9858 | 0.9881 | 0.9727 | 0.9803 | 0.0067 | 0.9985 | 894 | 6 | 14 | 498 |

## A5 target check (test split)

- Target: F1 >= 0.95 and FPR <= 0.03.
- TF-IDF baseline: F1 MET, FPR MET.
- Laya stock: F1 NOT MET (0.9061), FPR NOT MET (0.0633).
- Laya finetuned: F1 MET (0.9680), FPR MET (0.0200).

## Fine-tune calibration evidence - Laya finetuned

Evaluated on ml/data/processed/laya/val.jsonl (4236 items, mode `overlapping_eval`):

| Metric | Before fine-tune | After fine-tune | Delta |
|---|---:|---:|---:|
| Accuracy | 0.8000 | 0.9877 | +0.1877 |
| Loss | 0.9920 | 0.0904 | -0.9016 |
| ECE | 0.0784 | 0.0110 | -0.0674 |
| Brier (multi-class) | 0.3182 | 0.0227 | -0.2955 |
| Brier (top-1) | 0.1561 | 0.0113 | -0.1448 |
| Mean confidence | 0.8684 | 0.9977 | +0.1293 |

Note: Evaluation set contains rows that overlap training data (6/4236 items); metrics do not reflect strictly independent held-out evaluation.

## Notes

- Splits were rebuilt in the Kaggle Python 3.13.16 kernel from the same public corpora: 6,591/1,412/1,414 rows (split sha256 `b639707a...`/`438c90c6...`/`85e22523...`), 12 Nazario rows fewer than the committed P4.1 manifest built on Python 3.12 (6,600/1,414/1,415 rows). All Laya numbers above are on these 9,417-row kernel-rebuilt splits. The TF-IDF baseline row is the committed P4.1 baseline evaluated on the 9,429-row local splits; re-scoring the same committed baseline artifact on the kernel-rebuilt splits gives val F1 0.9883 / FPR 0.0089 and test F1 0.9932 / FPR 0.0067 (test confusion matrix TN=894, FP=6, FN=1, TP=513).
- Fine-tuning supervises is_spam, is_phishing and category (ham/spam/phishing); urgency and credential_request stay zero-shot answers and are emitted as evidence, not included in these binary metrics.
- Laya inference uses the runtime adapter: chunks of at most chunk_chars with max aggregation; Laya reports context truncation in usage and the adapter splits further so no chunk is silently scored truncated (or fails to INCOMPLETE).
- The fine-tuned checkpoint is ~0.85 GB and lives outside git (Kaggle output / models volume); it is loaded via TEXT_MODEL_BACKEND=laya and TEXT_MODEL_PATH.
