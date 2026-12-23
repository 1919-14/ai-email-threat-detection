# Model card: text threat classifier (TF-IDF baseline, `tfidf-logreg-v1`)

Status: **Phase 4.1 baseline** — the reference sparse-text classifier. Laya (Issue #22)
implements the same `TextModel` interface and is compared against these numbers in
`ml/reports/laya_metrics.md` once integrated.

## Intended use

Decide whether the combined subject + plain-text body of an email looks like spam or
phishing. The score is one input to the risk engine (text weight 0.6); it does not
classify links, attachments or headers and must never be shown as a complete verdict on
its own. A missing or broken model fails the text module so the report is marked
INCOMPLETE, never clean.

## Model

| Property | Value |
|---|---|
| Model version | `tfidf-logreg-v1` |
| Features | TF-IDF word 1–2 grams (max 40k, min_df 2) + char_wb 3–5 grams (max 40k, min_df 3), sublinear TF |
| Classifier | LogisticRegression (C=4.0, liblinear, class_weight=balanced) wrapped in sigmoid-calibrated CV (3 folds) |
| Output | calibrated `P(malicious)` in [0, 1]; label is `malicious` when `p >= threshold` |
| Input limit | first 8,000 characters of stripped combined text |
| Operating threshold | `0.36` — selected on the validation split to maximise F1 subject to FPR <= 1% |
| Artifact | `backend/app/analyzers/artifacts/text_baseline.joblib` (4.27 MB, sha256 `85d149fd604ca1141bf0ff2df63b785157f579ddbb5874aa48590c1df3ac2e6d`) |
| Determinism | seed 42; scikit-learn 1.9.1, numpy 2.4.6 |

Training is reproducible from the repository root:

```bash
python -m ml.data.build_dataset   # downloads corpora into gitignored ml/data/raw, writes splits/manifest
python -m ml.train.train_baseline # writes the joblib artifact + ml/reports/baseline_training.json
python -m ml.eval.evaluate        # writes ml/reports/baseline_metrics.{json,md}
```

## Training data

Built 2026-12-23 from three public corpora plus an offline synthetic fallback
(see `ml/reports/dataset_manifest.md` for per-source counts and full licence text):

| Source | Licence | Rows loaded | Rows kept after cap |
|---|---|---:|---:|
| Apache SpamAssassin public mail corpus (ham + spam archives) | Apache-2.0 / public corpus | 7,441 | 5,287 |
| Nazario phishing corpus (`phishing0`–`phishing2.mbox`) | CC-BY-4.0 | 2,268 | 1,631 |
| Enron ham rows (SetFit/enron_spam mirror, first 3,000 streamed) | research corpus, no single OSI licence | 3,000 | 2,511 |
| Synthetic fallback (`ml/data/synthetic/synthetic.jsonl`) | original project content | not needed | 0 |

- Raw rows: 12,709 -> 11 too short, 2,192 exact duplicates, 0 label conflicts -> 10,506 kept.
- Majority class capped deterministically at 6,000 -> 9,429 rows.
- Stratified 70/15/15 split (seed 42): train 6,600 (4,200 ham / 2,400 malicious),
  val 1,414 (900 / 514), test 1,415 (900 / 515). Deduplication happens before splitting;
  the evaluator refuses any split that shares a `dedupe_hash` with train.

## Held-out metrics

Threshold 0.36 (chosen on validation only; test untouched during selection):

| Split | Rows | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| val | 1,414 | 0.9887 | 0.9844 | 0.9844 | 0.9844 | 0.0089 | 0.9994 | 892 | 8 | 8 | 506 |
| test | 1,415 | 0.9887 | 0.9883 | 0.9806 | 0.9844 | 0.0067 | 0.9992 | 894 | 6 | 10 | 505 |

A5 target check on the held-out test split: **F1 >= 0.95 MET** (0.9844),
**FPR <= 0.03 MET** (0.67%).

## Limitations

- English-only corpora; non-English mail is scored by out-of-vocabulary fallback and has
  not been measured.
- The corpora are historical (SpamAssassin 2002–2005, Nazario 2005-era, Enron 1999–2002);
  modern business mail and modern phishing wording are under-represented. The Enron rows
  are real historical employee mail and are treated as research-only, downloaded to a
  gitignored cache and never committed.
- It scores text only: a benign-looking body with a malicious link or attachment will get
  a low text score, which is why the risk engine combines four modules and floors strong
  link/VT evidence.
- Short bodies are noisy (in a small synthetic smoke test a two-line "Lunch tomorrow?"
  message scored 0.48 and would be flagged at a lower threshold); the 1% validation FPR
  ceiling was chosen to limit this on realistic mail.
- Test metrics can be optimistic for deployment because the three corpora and the
  post-2010 mail mix differ; they are reported as-is on a deduplicated held-out split.
- Fine-tuning Laya is deferred to Issue #22; this baseline stays as the comparison point.
