# Text model pipeline (`ml/`)

Offline dataset building, training and evaluation for the email text classifier.
The backend loads the resulting artifact through `app.analyzers.text_model`.

## Layout

- `data/sources.py` — loaders and licence manifest for the public corpora
  (SpamAssassin, Nazario, Enron mirror) and the synthetic fallback; text
  extraction from raw MIME with HTML-only fallback.
- `data/make_synthetic.py` / `data/synthetic/synthetic.jsonl` — committed
  offline fallback samples (original content, reserved example domains).
- `data/build_dataset.py` — normalise, drop short rows, dedupe by SHA-256,
  drop conflicting labels, cap per class, stratified 70/15/15 split, manifest.
- `train/train_baseline.py` - TF-IDF (word + char) + calibrated LogisticRegression;
  writes `backend/app/analyzers/artifacts/text_baseline.joblib`.
- `train/finetune_laya.py` - converts the processed splits to Laya typed-question
  JSONL (`{state, questions, gold}`) and fine-tunes Laya (lazy `laya` import).
- `eval/metrics.py`, `eval/evaluate.py` - held-out metrics, train-overlap leak
  guard, reports.
- `eval/evaluate_laya.py` - evaluates stock and fine-tuned Laya checkpoints with
  the exact runtime adapter (chunking + max aggregation), selects the threshold
  on validation only and writes `laya_metrics.{json,md}`.
- `reports/` - committed outputs: `dataset_manifest.{json,md}`,
  `baseline_training.json`, `baseline_metrics.{json,md}`, `laya_metrics.{json,md}`,
  `model_card.md`.

Raw downloads (`data/raw/`) and processed splits (`data/processed/`) are
gitignored; never commit raw corpus emails.

## Rebuild

From the repository root (needs `scikit-learn`, `joblib`, `numpy` — they are in
`backend/requirements.txt` and installed in `backend/.venv`):

```powershell
backend\.venv\Scripts\python.exe -m ml.data.build_dataset   # ~1-2 min with network
backend\.venv\Scripts\python.exe -m ml.train.train_baseline # ~3.5 min
backend\.venv\Scripts\python.exe -m ml.eval.evaluate
```

Offline fallback (synthetic rows only):

```powershell
backend\.venv\Scripts\python.exe -m ml.data.build_dataset --synthetic-only
```

`--data-dir`, `--artifact` and `--reports-dir` override the default paths so
experiments can be run without touching committed files.

## Laya backend (optional)

Laya is the typed-question encoder model behind
[`nandhakishorm/laya`](https://github.com/nandhakishorm/laya) (`laya==0.6.0`).
The default backend and Docker/CI images stay on the bundled TF-IDF baseline;
Laya + PyTorch are opt-in (`backend/requirements-laya.txt`, ~0.85 GB checkpoint
fetched on first load or kept in the gitignored `models/` directory).

Verified runtime facts (2026-12-23, `laya==0.6.0`, stock `convaiinnovations/laya`):

- `laya.Agent("convaiinnovations/laya").predict(state, questions)` returns typed
  answers: `noul` (`noul` = P(true)), `choice` (`choice` + `probabilities`) and
  `score` (`score` as expected level index + `legend`). `usage.truncated` /
  `state_tokens_dropped` flag context truncation; `answer["abstention"] ==
  "abstained"` is rejected by the adapter as a malformed/incomplete answer.
- The stock model (CPU ~10-13 s per short prediction) already produces sensible
  answers on the demo samples, but `urgency`/`credential_request` are zero-shot
  evidence only; fine-tuning supervises `is_spam`, `is_phishing` and `category`.

Convert the P4.1 splits (no `laya` needed):

```powershell
backend\.venv\Scripts\python.exe -m ml.train.finetune_laya --convert-only
```

`train.jsonl` rows contain `{state, questions, gold}`; `questions` is kept
identical to the runtime `LAYA_QUESTIONS` schema (a unit test asserts parity).
Fine-tune and evaluate (needs a CUDA GPU; run a batch job on Kaggle so the
checkpoint stays under `/kaggle/working` and is downloaded with
`kaggle kernels output` instead of being committed):

```powershell
python -m ml.train.finetune_laya --output-dir /kaggle/working/laya-email-finetuned `
  --epochs 2 --micro-batch 8 --grad-accum 8 --loss soft-ce
python -m ml.eval.evaluate_laya `
  --variant stock=convaiinnovations/laya `
  --variant finetuned=/kaggle/working/laya-email-finetuned `
  --variant-version finetuned=laya-email-ft-v1
```

The Kaggle kernel rebuilds the public dataset in-kernel with
`python -m ml.data.build_dataset` and refuses to continue if the processed
split SHA-256 hashes differ from `ml/reports/dataset_manifest.json`; no local
mail or `.env` file is uploaded. Place outputs in `ml/reports/` (metrics) and a
gitignored `models/laya-email-finetuned/` directory (checkpoint). To run the
API with it:

```bash
pip install -r backend/requirements-laya.txt
TEXT_MODEL_BACKEND=laya TEXT_MODEL_PATH=/models/laya-email-finetuned \
  TEXT_MODEL_THRESHOLD=<selected on val> TEXT_MODEL_VERSION=laya-email-ft-v1
```

`TEXT_MODEL_PATH` may also be `convaiinnovations/laya` for the stock model. If
the Laya package or checkpoint is missing, or an answer is malformed/truncated
and cannot be split, `TextAnalyzer` returns `failed`/INCOMPLETE with
`text_model_unavailable` or `text_model_inference_error`; it never reports the
email as clean.
