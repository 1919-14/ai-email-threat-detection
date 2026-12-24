# Limitations (honest list)

This file complements `docs/07_security.md`, `docs/12_google_integration.md` §7 and
`ml/reports/model_card.md`. It states what is verified, what is simulated and what is out of scope.

## Verification and live services

- **Live Google OAuth/Gmail/PubSub is not exercised in CI or in the committed test evidence.**
  The full consumer flow is covered by the local Google simulator (`e2e/mock_google.py`,
  `docker-compose.e2e.yml`) and unit/integration tests that mock HTTP at the boundary. Real Google
  sign-in, Gmail sync, labels, send and Pub/Sub require the owner's GCP project, OAuth consent
  screen, client secret and Pub/Sub topic configured in `.env` (see
  `docs/12_google_integration.md`).
- **VirusTotal** lookup is hash-only and degrades gracefully when the key is missing. A local live
  check was performed during final audit (EICAR SHA-256 returned `status=analyzed` with 66 malicious
  engines); the key itself is never committed or logged. "Unknown hash" is never clean.
- **Groq** explainer/link agent are optional and on-demand; offline tests use mocks or the
  deterministic template/fixed-tool fallback. Rate limits depend on the Groq plan.
- **GeoLite2** uses the bundled LFS database; without `git lfs pull` geolocation shows unavailable
  while reports still complete. Gmail often hides the sender IP; location is the sending server,
  not the person, and headers can be forged.

## Measurement limits

- Text corpora are English-only and historical (SpamAssassin 2002–2005, Nazario 2005-era, Enron
  1999–2002); modern wording is under-represented. The default offline TF-IDF baseline meets A5;
  stock Laya does not; fine-tuned Laya is a ~0.85 GB optional checkpoint on Kaggle Models.
- The 57-fixture mixed-set evaluation (`ml/reports/e2e_eval.*`) is synthetic and deterministic; it
  exercises the real offline parser → analyzers → scorer path with Groq, VirusTotal, live DNS/RDAP/
  TLS/redirects, browser rendering and sandbox disabled. It shows strong performance on these
  fixtures and must not be read as a guarantee on real mailboxes.
- The 64-URL link fixture set is deliberately small and local; brand visual matching needs a
  reference page/screenshot. Live rendering is off by default because visiting a phishing URL can
  alert the attacker.
- Image/document detection is static: attachments are never executed, and container isolation is
  strong process containment for a student prototype, **not** a safe malware lab (containers share
  the host kernel). No VM/hardware boundary is claimed.

## Product policy boundaries

- **No permanent delete/trash, no background or automatic sending.** Gmail scopes are limited to
  identity + `gmail.modify`, `gmail.labels`, `gmail.send` used only for explicit user-permitted
  actions (AI labels, routing, mark spam, confirmed compose/reply).
- **Read state is local app state** (`email.is_read/read_at`); Gmail UNREAD labels are not modified
  automatically. Sent-folder copies are local records; the authoritative Gmail Sent folder remains
  Google's.
- **HTML is never rendered raw**; bodies are sanitised plain text and links are non-clickable
  spans. This is safer but less visually rich than Gmail for HTML newsletters.
- **Appearance preferences** live in browser `localStorage` (`aetd.preferences`), not server-side.
- **Real mailbox privacy:** a public deployment would handle personal email content — keep `.env`,
  volumes, backups and OAuth credentials private; only minimised structured evidence is sent to
  Groq, and only hashes to VirusTotal.
- **Single-owner admin model:** `admin` is the owner/SOC role only; all customers are `user`.
  There is no multi-analyst SOC team workflow.

## Runtime environment

- Docker is the supported full deployment (including isolated `browser` and `sandbox`). Without
  Docker those two checks report unavailable/INCOMPLETE (never safe); the rest of the flow works
  with host MySQL 8/Redis 7/Python/Node.
- Local tests must not inherit owner `.env` secrets if they would trigger live Groq/VirusTotal/network
  calls; CI and the offline evaluator force offline env values.
