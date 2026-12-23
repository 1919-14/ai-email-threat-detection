# Dataset manifest

Generated: 2026-12-23T01:29:26+00:00
Split seed: `42`
Splits: 70% train / 15% val / 15% test (stratified per label)
Synthetic fallback used: `False`

## Sources and licences

| Source | Dataset | Licence | Redistribution |
|---|---|---|---|
| spamassassin | [Apache SpamAssassin public mail corpus](https://spamassassin.apache.org/old/publiccorpus/) | Apache License 2.0 (Apache Software Foundation); corpus described as available for public use | Raw emails are downloaded to a gitignored cache and not committed; attribution: Apache SpamAssassin public corpus. |
| enron | [Enron Spam Dataset (Metsis, Androutsopoulos & Paliouras, 2006)](https://huggingface.co/datasets/SetFit/enron_spam) | Public research corpus derived from the CMU Enron Email Dataset; no single OSI licence is declared upstream - treated as research use only | Only the processed mirror's ham rows are streamed into a gitignored cache; raw emails are not committed. Contains real (historical) employee email text; handled as sensitive research data. |
| nazario | [Nazario phishing corpus (Jose Nazario)](https://monkey.org/~jose/phishing/) | CC-BY-4.0 (Attribution 4.0 International) per LICENSE.txt/README.txt in the corpus | Raw mbox files are downloaded to a gitignored cache and not committed; attribution: Jose Nazario phishing corpus. |
| synthetic | [AETD synthetic fallback samples](ml/data/synthetic/synthetic.jsonl) | Original content generated for this project (same licence as the repository); reserved example domains only | Committed in-repo as the offline fallback dataset. |

## Rows

| Source | Raw rows | Kept rows |
|---|---:|---:|
| enron | 3000 | 2511 |
| nazario | 2268 | 1631 |
| spamassassin | 7441 | 5287 |

| Split | Ham (0) | Malicious (1) | Total | SHA-256 |
|---|---:|---:|---:|---|
| train | 4200 | 2400 | 6600 | `5a0a5210fe5f63f3288050c78590373049b1381f27c3023557fd9758f3955d94` |
| val | 900 | 514 | 1414 | `9ad73790ea5db081747ed33d8e423b9fdecadf836bea58ba4ae9a6dc92517c14` |
| test | 900 | 515 | 1415 | `1e7cd2cd34365011697bf5f1603b4283e2cc64c22d2823efc9fa5edcf0b6fa4a` |

## Preprocessing

- Text = subject + plain-text body (HTML stripped when no text/plain part exists), capped at 12,000 body chars.
- Whitespace collapsed; rows shorter than 20 characters dropped.
- Deduplicated by SHA-256 of lowercased, whitespace-normalised text; rows with conflicting labels dropped.
- Majority class capped at 6000 rows; Enron ham streamed up to 3000 rows.
