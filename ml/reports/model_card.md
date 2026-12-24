# Model card: text threat classifiers (TF-IDF baseline and Laya)

Status: **Phase 4.2 complete; Phase 8.3 calibration and mixed-set audit complete (2026-12-24)** - the
packaged default is still the offline TF-IDF baseline (`tfidf-logreg-v1`). Laya (`laya==0.6.0`,
stock and fine-tuned `laya-email-ft-v1`) implements the same `TextModel` interface behind
`TEXT_MODEL_BACKEND=laya`; its held-out metrics are reported below and in
`ml/reports/laya_metrics.md` / `laya_metrics.json`.

## Intended use

Decide whether the combined subject + plain-text body of an email looks like spam or phishing. The
score is one input to the risk engine (text weight 0.6); it does not classify links, attachments or
headers and must never be shown as a complete verdict on its own. A missing or broken model fails the
text module so the report is marked INCOMPLETE, never clean.

## Models

### TF-IDF baseline (default, committed)

| Property | Value |
|---|---|
| Model version | `tfidf-logreg-v1` |
| Features | TF-IDF word 1-2 grams (max 40k, min_df 2) + char_wb 3-5 grams (max 40k, min_df 3), sublinear TF |
| Classifier | LogisticRegression (C=4.0, liblinear, class_weight=balanced) wrapped in sigmoid-calibrated CV (3 folds) |
| Output | calibrated `P(malicious)` in [0, 1]; label is `malicious` when `p >= threshold` |
| Input limit | first 8,000 characters of stripped combined text |
| Operating threshold | `0.36` - selected on the validation split to maximise F1 subject to FPR <= 1% |
| Artifact | `backend/app/analyzers/artifacts/text_baseline.joblib` (4.27 MB, sha256 `85d149fd604ca1141bf0ff2df63b785157f579ddbb5874aa48590c1df3ac2e6d`) |
| Determinism | seed 42; scikit-learn 1.9.1, numpy 2.4.6 |

### Laya stock and fine-tuned (optional runtime)

| Property | Value |
|---|---|
| Runtime | `laya==0.6.0` (Apache-2.0, `convaiinnovations/laya`; optional `backend/requirements-laya.txt`) |
| Base checkpoint | `convaiinnovations/laya` (encoder `answerdotai/ModernBERT-large`, ~0.85 GB) |
| Fine-tuned version | `laya-email-ft-v1` |
| Typed questions | `is_spam` (noul), `is_phishing` (noul), `category` (choice ham/spam/phishing), `urgency` (3-level score), `credential_request` (noul) |
| Supervised questions | `is_spam`, `is_phishing`, `category`; `urgency` and `credential_request` remain zero-shot evidence |
| Score mapping | `P(malicious) = max(P(is_spam), P(is_phishing))`; chunks <= 1,000 chars, max aggregation; adaptive split if Laya reports truncation |
| Operating thresholds | stock `0.72`, fine-tuned `0.88` (both selected on validation only to maximise F1 subject to FPR <= 1%) |
| Fine-tune config | 2 epochs, micro-batch 8 x grad-accum 8, `soft-ce`, `calib_max=400`, `calib_frac=0.1`, seed 0 (Laya defaults), unfrozen encoder |
| Runtime environment | Kaggle Tesla T4, Python 3.13.16, torch 2.11.0+cu130, transformers 5.20.2, laya 0.6.0 |
| Fine-tuned checkpoint | `models/laya-email-finetuned/` (gitignored, ~0.85 GB); `model.safetensors` sha256 `fc3ef52deb528a2760b3ac37ac395683a3d84f69d380d540d1ad734d66760c56`; not committed to git (GitHub 100 MB limit). Published publicly on Kaggle Models: <https://www.kaggle.com/models/vssksainarayana/laya-email-threat-classifier/PyTorch/laya-email-ft-v1> (Apache-2.0, variation `laya-email-ft-v1`, version 1, files under `laya-email-finetuned/`, archive sha256 `a095ea09fbee3bfcb651caa465b72019caf25be4fd497554c804b61b10fd07c7`); demo notebook: <https://www.kaggle.com/code/vssksainarayana/aetd-laya-email-threat-classifier-demo> |
| Reproducibility | Kaggle T4 batch kernel clone commit `210c74a4e07cb58518bc9f1fa674881cfc3e3cd1`; training summary `ml/reports/laya_training.json`; evaluation report `ml/reports/laya_metrics.{json,md}` |

The runtime adapter validates typed-answer shapes/ranges, rejects abstentions, chunks long mail and
fails with INCOMPLETE (`text_model_unavailable` or `text_model_inference_error`) when the runtime or
checkpoint is missing or inference fails. The default backend remains the bundled baseline because
the Laya checkpoint is large and PyTorch/Laya are opt-in dependencies; deploy Laya by installing
`backend/requirements-laya.txt`, mounting `models/laya-email-finetuned/` and setting
`TEXT_MODEL_BACKEND=laya`, `TEXT_MODEL_PATH=/models/laya-email-finetuned`, `TEXT_MODEL_THRESHOLD=0.88`
(and `TEXT_MODEL_VERSION=laya-email-ft-v1` if not read from the checkpoint config).

Training is reproducible from the repository root:

```bash
python -m ml.data.build_dataset   # downloads corpora into gitignored ml/data/raw, writes splits/manifest
python -m ml.train.train_baseline # writes the joblib artifact + ml/reports/baseline_training.json
python -m ml.eval.evaluate        # writes ml/reports/baseline_metrics.{json,md}
python -m ml.train.finetune_laya --convert-only   # public splits -> Laya JSONL
# on a GPU runtime (see ml/README.md for the Kaggle batch kernel):
python -m ml.train.finetune_laya --output-dir /kaggle/working/laya-email-finetuned --model-version laya-email-ft-v1
python -m ml.eval.evaluate_laya --variant stock=convaiinnovations/laya \
  --variant finetuned=/kaggle/working/laya-email-finetuned --variant-version finetuned=laya-email-ft-v1
```

## Training data

Built 2026-12-23 from three public corpora plus an offline synthetic fallback (see
`ml/reports/dataset_manifest.md` for per-source counts and full licence text):

| Source | Licence | Rows loaded | Rows kept after cap |
|---|---|---:|---:|
| Apache SpamAssassin public mail corpus (ham + spam archives) | Apache-2.0 / public corpus | 7,441 | 5,287 |
| Nazario phishing corpus (`phishing0`-`phishing2.mbox`) | CC-BY-4.0 | 2,268 | 1,631 |
| Enron ham rows (SetFit/enron_spam mirror, first 3,000 streamed) | research corpus, no single OSI licence | 3,000 | 2,511 |
| Synthetic fallback (`ml/data/synthetic/synthetic.jsonl`) | original project content | not needed | 0 |

- Local Python 3.12 build: raw rows 12,709 -> 11 too short, 2,192 exact duplicates, 0 label conflicts
  -> 10,506 kept -> majority class capped at 6,000 -> **9,429 rows**. Stratified 70/15/15 split (seed
  42): train 6,600 (4,200 ham / 2,400 malicious), val 1,414 (900 / 514), test 1,415 (900 / 515).
- Kaggle Python 3.13.16 rebuild from the same public sources: 7,441 SpamAssassin, 2,268 Nazario,
  3,000 Enron loaded; 12 fewer Nazario rows survive cleaning -> **9,417 rows** (train 6,591, val
  1,412, test 1,414; split sha256 `b639707a...`, `438c90c6...`, `85e22523...`). The stdlib `email`
  cleaning differs slightly between Python 3.12 and 3.13, so the committed baseline splits and the
  kernel-rebuilt Laya splits are not byte-identical. Laya metrics below are on the 9,417-row kernel
  rebuild; re-scoring the committed baseline artifact on those same rebuilt splits gives val F1 0.9883
  / FPR 0.0089 and test F1 0.9932 / FPR 0.0067 (TN=894, FP=6, FN=1, TP=513).
- Deduplication happens before splitting; the evaluator refuses any split that shares a `dedupe_hash`
  with train. Raw and processed datasets stay gitignored.

## Held-out metrics

Thresholds were chosen on validation only; test was untouched during selection.

| Model | Test rows | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF baseline (`tfidf-logreg-v1`, local P4.1 splits) | 1,415 | 0.36 | 0.9887 | 0.9883 | 0.9806 | 0.9844 | 0.0067 | 0.9992 | 894 | 6 | 10 | 505 |
| TF-IDF baseline re-scored on kernel-rebuilt splits | 1,414 | 0.36 | 0.9951 | 0.9884 | 0.9981 | 0.9932 | 0.0067 | 0.9996 | 894 | 6 | 1 | 513 |
| Laya stock (`laya-0.6.0`) | 1,414 | 0.72 | 0.9307 | 0.8925 | 0.9202 | 0.9061 | 0.0633 | 0.9769 | 843 | 57 | 41 | 473 |
| Laya fine-tuned (`laya-email-ft-v1`) | 1,414 | 0.88 | 0.9767 | 0.9652 | 0.9708 | 0.9680 | 0.0200 | 0.9985 | 882 | 18 | 15 | 499 |

Validation split (1,414 local baseline rows / 1,412 kernel-rebuilt rows):

| Model | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF baseline (`tfidf-logreg-v1`, local) | 0.36 | 0.9887 | 0.9844 | 0.9844 | 0.9844 | 0.0089 | 0.9994 |
| TF-IDF baseline (kernel-rebuilt splits) | 0.36 | 0.9915 | 0.9845 | 0.9922 | 0.9883 | 0.0089 | 0.9996 |
| Laya stock (`laya-0.6.0`) | 0.72 | 0.9405 | 0.9084 | 0.9297 | 0.9189 | 0.0533 | 0.9845 |
| Laya fine-tuned (`laya-email-ft-v1`) | 0.88 | 0.9858 | 0.9881 | 0.9727 | 0.9803 | 0.0067 | 0.9985 |

A5 target check (F1 >= 0.95 and FPR <= 0.03 on the held-out test split):

- **TF-IDF baseline: MET** - F1 0.9844 (local splits) / 0.9932 (rebuilt splits), FPR 0.0067.
- **Laya stock: NOT MET** - F1 0.9061 (< 0.95) and FPR 0.0633 (> 0.03); stock over-flags benign mail
  even after validation-only threshold tuning.
- **Laya fine-tuned: MET** - F1 0.9680 (>= 0.95) and FPR 0.0200 (<= 0.03), a large improvement over
  stock (+0.062 F1, FPR cut from 6.33% to 2.00%). It is still below the committed TF-IDF baseline
  (0.9932 F1 on the same rebuilt splits), so the baseline remains the default and fine-tuned Laya is
  available behind the optional backend.

Fine-tune calibration evidence (`ml/reports/laya_training.json`, Laya `train_report.json` on
`val.jsonl`, 4,236 question items = 1,412 rows x 3 supervised questions). Note: 6/4,236 items overlap
training/calibration rows (`eval_mode=overlapping_eval`), so these are calibration diagnostics, not an
independent held-out estimate:

| Metric | Before fine-tune | After fine-tune | Delta |
|---|---:|---:|---:|
| Accuracy | 0.8000 | 0.9877 | +0.1877 |
| Loss | 0.9920 | 0.0904 | -0.9016 |
| ECE | 0.0784 | 0.0110 | -0.0674 |
| Brier (multi-class) | 0.3182 | 0.0227 | -0.2955 |
| Brier (top-1) | 0.1561 | 0.0113 | -0.1448 |
| Mean confidence | 0.8684 | 0.9977 | +0.1293 |

The `choice` calibration temperature hit the 0.5 lower clamp (`choice:11+=0.1006 -> 0.5`), so choice
probabilities are reported uncalibrated; the independent validation/test binary metrics above use the
validation-selected operating threshold. `laya_training.json` summary shows two epoch mean losses
(0.0643, 0.0027); `rl_agent_config.json` records 7,313 updates over 1.96 h. Kaggle GPU quota after
the batch kernel finished: 2.30 h used / 27.70 h remaining of the 30 h allowance (the T4 batch kernel
auto-stopped at script exit; no session left running).

## End-to-end mixed-set evaluation and calibration (Phase 8.3)

`python -m ml.eval.evaluate_e2e` runs 57 deterministic synthetic EML fixtures
(`ml/fixtures/mixed/fixtures.py` + `labels.jsonl`: 24 benign / 33 threat across benign, spam,
phishing, malicious_attachment and html_xss) through the real offline pipeline
(`EmailParser` → extraction/`build_context` → four analyzers → `RiskScorer`), with Groq, VirusTotal,
live link checks, browser rendering and sandbox disabled. Reports are written to
`ml/reports/e2e_eval.json` / `e2e_eval.md`.

Final metrics (2026-12-24):

| Rule | Accuracy | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Flagged (medium+ / INCOMPLETE) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 24 | 0 | 0 | 33 |
| High-risk (high/critical band) | 0.7895 | 1.0000 | 0.6364 | 0.7778 | 0.0000 | 24 | 0 | 12 | 21 |

- Severity expectations met: 57/57 (1.0000); INCOMPLETE 0; parse failures 0; latency mean 143.7 ms,
  max 7313.3 ms (cold model load), all ≤ 30 s.
- By category: benign 24/24 expected risk met (avg 9.4); spam 9/9 flagged (avg 59.4); phishing
  11/11 high/critical (avg 82.0); malicious_attachment 11/11 flagged / 9 high-risk (avg 71.4);
  html_xss 2/2 flagged (avg 62.5).

Calibration changes made during the audit (regression-tested in `backend/tests/test_analyzers.py`,
`test_ml_pipeline.py`, `test_scoring.py`):

1. **Benign transactional acknowledgement cap** in `TextAnalyzer`
   (`BENIGN_TRANSACTIONAL_SCORE_CAP = 0.25`, evidence `text_transactional_acknowledgement`): ordinary
   receipts/shipping/itinerary acknowledgements are capped only when no risk, credential or
   account-action wording is present, preventing medium scores on benign transactional mail without
   hiding real threats.
2. **Image extension mismatch weight** raised `0.4 → 0.6` (`image_extension_mismatch`): a suspicious
   indicator, but not definitive alone (fixture expectations for a JPEG extension mismatch and a PDF
   with embedded file remain `medium`).
3. **High-confidence risk floors** (`Settings.risk_high_confidence_floor = 65.0`, `RiskScorer`
   overrides `credential_phishing_text` and `malicious_attachment_indicator`):
   - credential phishing text override requires text module `ok/partial`, score ≥ 0.9, evidence
     `text_credential_request` and at least one of urgency/threat/financial-lure evidence;
   - malicious attachment override requires `ok/partial` and evidence such as
     `image_embedded_payload`, `image_svg_active_content`, `document_executable`,
     `document_eicar_signature`, `office_macro_project`, `pdf_javascript`, `pdf_launch_action` or
     `document_yara_match`.
   These floors raise high-confidence threats into the `high` band without inflating ambiguous
   low-signal findings.

## Limitations

- English-only corpora; non-English mail is scored by out-of-vocabulary fallback and has not been
  measured.
- The corpora are historical (SpamAssassin 2002-2005, Nazario 2005-era, Enron 1999-2002); modern
  business mail and modern phishing wording are under-represented. Enron rows are research-only,
  downloaded to a gitignored cache and never committed.
- It scores text only: a benign-looking body with a malicious link or attachment will get a low text
  score, which is why the risk engine combines four modules and floors strong link/VT evidence.
- Short bodies are noisy; the 1% validation FPR ceiling limits false positives on realistic mail.
- The Python 3.12 vs 3.13 row-cleaning difference (9,429 vs 9,417 rows) means split hashes are not
  cross-version-identical; always re-score the baseline on the same rebuilt splits before comparing.
- Laya stock does not meet A5 (FPR 6.33%); the fine-tuned checkpoint is ~0.85 GB and cannot be
  committed, so default Docker/CI stays on the bundled TF-IDF baseline. Laya availability depends on
  mounting the checkpoint and installing `backend/requirements-laya.txt`; if missing or broken the
  text module returns INCOMPLETE, never safe.
- Laya `urgency` and `credential_request` answers are zero-shot (not fine-tuned) and are emitted as
  zero-weight evidence only. Legacy keyword rules also remain zero-weight supporting evidence.
- 6 of 4,236 fine-tune calibration/eval items overlap training rows; the reported val/test binary
  metrics use the held-out splits (1,412 / 1,414 rows) with no train overlap.
- Headers can be forged and sender geolocation estimates the sending server, not the person; this card
  covers the text classifier only.
