# End-to-end mixed-set evaluation

Generated: 2026-12-24T16:00:47+00:00

Fixtures: 57 (24 benign / 33 threat) - synthetic deterministic EML through the real offline pipeline.

Pipeline: EmailParser -> link/attachment extraction -> four analyzers (text, link, image, document) -> RiskScorer. Groq, VirusTotal, live link checks, browser rendering and sandbox are disabled.

## Overall metrics

Prediction rule: flagged = risk_level medium/high/critical or INCOMPLETE; low = clean/verified. Positive class = threat.

| Rule | Accuracy | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Flagged (medium+) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 24 | 0 | 0 | 33 |
| High-risk (quarantine band) | 0.7895 | 1.0000 | 0.6364 | 0.7778 | 0.0000 | 24 | 0 | 12 | 21 |

- Severity expectations met: 57/57 (1.0000).
- INCOMPLETE reports: 0; parse failures: 0.
- Latency: mean 50.5 ms, max 2158.6 ms, total 2881.2 ms; all <= 30 s: True.

## By category

| Category | Total | Expected risk met | Flagged | High/critical | Incomplete | Avg risk | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| benign | 24 | 24 | 0 | 0 | 0 | 9.4 | 0 | 0 | 0 | 24 |
| html_xss | 2 | 2 | 2 | 1 | 0 | 62.5 | 2 | 0 | 0 | 0 |
| malicious_attachment | 11 | 11 | 11 | 9 | 0 | 71.4 | 11 | 0 | 0 | 0 |
| phishing | 11 | 11 | 11 | 11 | 0 | 82.0 | 11 | 0 | 0 | 0 |
| spam | 9 | 9 | 9 | 0 | 0 | 59.4 | 9 | 0 | 0 | 0 |

## Binary failures

None: no false positives or false negatives on the mixed set.

## Severity shortfalls (flagged but below the fixture's expected band)

None: every flagged threat reached its expected minimum risk band.

## Module status counts

| Module | Status counts |
|---|---|
| text | ok=57 |
| link | ok=23, skipped=34 |
| image | ok=5, skipped=52 |
| document | ok=13, skipped=44 |

## Notes and limitations

- Synthetic, deterministic fixtures only; no real mailboxes, brand pages, network or API keys.
- Offline path: Groq, VirusTotal, live DNS/RDAP/TLS/redirect checks, browser rendering and sandbox are disabled.
- The text model is the committed TF-IDF baseline (tfidf-logreg-v1); optional Laya is evaluated separately in laya_metrics.md.
- Flagged metrics use medium+ risk (or INCOMPLETE) as positive because low risk is the only clean/verified band.
- High-risk metrics show how many threats reach the high/critical quarantine band; severity shortfalls are reported, not hidden.
