# Context

## What
A platform that connects to a mailbox (Gmail API or IMAP), parses each email into text/headers, links,
images and documents, analyses each with a dedicated module, traces the sender IP's location, and gives
a security analyst one explainable risk score and a saved forensic report.

## Why
- Rule and blacklist filters miss new phishing wording, look-alike login pages and new domains.
- Threats hide in image data, document JavaScript and pages that reveal intent only when loaded.
- Analysts often get a verdict without reasons; tracing origin is manual.

## Objectives
1. Automated ingest and parsing (Gmail API / IMAP).
2. Spam/phishing text detection with fine-tuned Laya; sender IP + geolocation from headers.
3. Phishing links: screenshot vs genuine login page, source-code review, DNS checks.
4. Hidden threats: image bytes/metadata/payloads; document bytecode, VirusTotal hash, JS, sandbox.
5. One risk score and a stored report for every email.
6. On-demand LLM explanation (saved), and analyst feedback.

## Users
- Email administrator: configures mail access/settings, monitors system status.
- Security analyst: reviews reports, clicks Explain, submits feedback.

## Target final state
`docker compose up` starts the whole system. An admin connects a mailbox; new mail is fetched,
parsed, analysed by four modules in parallel, scored and shown in a React dashboard with evidence,
sender geolocation, an Explain button (Groq) and a feedback form. It runs a repeatable demo from
sample .eml files even with no mailbox connected, and has tests, measured model metrics and docs.

## Out of scope for now (future scope)
Mail-client add-ins, more providers, campaign linking, OCR/multilingual phishing, automatic
quarantine or response, automated retraining from feedback.

## Expectations of a minor project
Runs on: quad-core CPU, 8 GB RAM (16 recommended), 50 GB disk, optional 6 GB NVIDIA GPU,
Windows 10/11 or Linux with Docker. Every design choice should be explainable in a viva.

Note: this pack was built from the team's slides and diagrams. Items marked "proposed" in other docs
(thresholds, weights, API shapes, metrics) are engineering additions and may be tuned with evidence.
