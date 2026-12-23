# Link analyzer fixture metrics (A7 baseline)

Evaluated: 2026-12-23T13:55:38+00:00
Fixtures: 64 labelled local URLs (32 malicious / 32 clean); threshold `0.50`.

## Held-out local fixture metrics

| Accuracy | Precision | Recall | F1 | Specificity | FPR | TN | FP | FN | TP |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 32 | 0 | 0 | 32 |

## A7 target check

- Target: recall >= 0.85 and precision >= 0.85 on >= 50 labelled local fixtures.
- Result: **MET** (recall 1.0000, precision 1.0000).
- Brand-clone fixtures detected: 10/10.

## By category

| Category | Support | Predicted positive | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|
| brand_lookalike | 10 | 10 | 10 | 0 | 0 | 0 |
| clone_page_only | 2 | 2 | 2 | 0 | 0 | 0 |
| fresh_domain | 4 | 4 | 4 | 0 | 0 | 0 |
| ip_host | 5 | 5 | 5 | 0 | 0 | 0 |
| legit | 30 | 0 | 0 | 0 | 0 | 30 |
| legit_http | 1 | 0 | 0 | 0 | 0 | 1 |
| legit_shortener | 1 | 0 | 0 | 0 | 0 | 1 |
| punycode_idn | 4 | 4 | 4 | 0 | 0 | 0 |
| shortener_redirect | 4 | 4 | 4 | 0 | 0 | 0 |
| suspicious_tld_subdomains | 3 | 3 | 3 | 0 | 0 | 0 |

## Notes

- Synthetic labelled local URLs evaluated with fake DNS/RDAP/TLS metadata and HTML pages served by a loopback-only test fixture server; no real network or brand pages are contacted.
- Predicted positive means LinkAnalyzer score >= threshold; threshold is fixed at 0.5 for this baseline report.
- Brand-clone fixtures are look-alike domains / clone-page URLs; visual matching and page-source analysis are extended in later Phase 5 tasks.
