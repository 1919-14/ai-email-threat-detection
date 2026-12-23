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
- `train/train_baseline.py` — TF-IDF (word + char) + calibrated LogisticRegression;
  writes `backend/app/analyzers/artifacts/text_baseline.joblib`.
- `eval/metrics.py`, `eval/evaluate.py` — held-out metrics, train-overlap leak
  guard, reports.
- `reports/` — committed outputs: `dataset_manifest.{json,md}`,
  `baseline_training.json`, `baseline_metrics.{json,md}`, `model_card.md`.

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
