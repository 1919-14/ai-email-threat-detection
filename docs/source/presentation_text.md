## Slide 1

Indore Institute of Science & Technology

Department of Artificial Intelligence & Machine Learning

A Minor Project Presentation
on

AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform

Guided by:
Ms. Payal Sachdeva

Presented by:

V S S K Sai Narayana (0818CL241216)
Sujeet Sahni (0818CL241201)
Sujeet Jaiswal (0818CL241200)

## Slide 2

Outline

Proposed Area and Topic
Introduction and Problem Statement
Objectives
Proposed Methodology
System Design Diagrams
Technical Details
Expected Outcome and Future Scope
References

## Slide 3

Proposed Area and Topic

Area: Cybersecurity and Applied Artificial Intelligence, with a focus on email security and digital forensics.
Topic: AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform.
Why this area: Email is still the most common doorway for phishing, malware and social engineering, and attackers keep finding new places to hide: in the wording, in look-alike login pages, in image data and inside attachments.
Our approach: Instead of trusting one filter, we examine every part of an email with a dedicated analysis module, trace where it came from, and give the user a single, explainable risk verdict inside a consumer Gmail-style workspace plus an admin-only SOC view.

## Slide 4

Introduction

What we are building: a consumer Gmail-style email security workspace (FastAPI, Celery, MySQL, Redis, React) where users sign in with Google OAuth, sync Gmail safely (labels only, never delete or trash), upload .eml files and read mail in plain text, with an admin-only SOC dashboard.
How it works: each email is parsed once and checked by four independent analyzers - text (shipped TF-IDF baseline or optional fine-tuned Laya plus header auth/geo), links (SSRF-safe DNS/RDAP/TLS, sandboxed Chromium render, brand screenshot match, optional bounded Groq agent), images (signatures, hidden payloads, metadata, SVG) and documents (PDF/Office/YARA/EICAR, hash-only VirusTotal, no-network sandbox).
What the user gets: one explainable risk score and saved forensic report, automatic routing to AI-Verified, AI-Quarantine, Spam, Special Queue or Inbox, sender geolocation, and an optional cached plain-language explanation only when they click Explain.
Why it matters: layered analysis catches threats that keyword filters and blacklists miss, while the consumer app stays familiar - unread/read state, filters, pull-to-refresh, reply/compose with explicit confirmation and trusted senders.

## Slide 5

Problem Statement and Motivation

The problem
Rule-based and blacklist filters struggle with new phishing wording, look-alike login pages and freshly registered domains.
Threats hide in unexpected places: payloads inside image data, malicious JavaScript inside documents, and links that only show their intent once the page loads.
Verdicts often arrive without reasons, tracing where an email really came from is slow manual work, and security tools rarely fit into everyday inbox habits.

Our motivation
Give everyday Gmail users one safe place where every part of an email is examined and scored automatically.
Make results explainable and honest: a failed module produces an INCOMPLETE report and is never treated as safe.
Keep forensic evidence (sender IP, location, file hashes, sandbox results, audit trail) together with each report.

## Slide 6

Objectives

Build an automated pipeline that ingests email via Google OAuth + Gmail API, .eml upload or read-only legacy IMAP, and parses it into text, links, images and documents.
Classify spam and phishing text with the shipped TF-IDF baseline or optional fine-tuned Laya, and add SPF/DKIM/DMARC plus sender geolocation evidence.
Identify phishing links with SSRF-safe DNS/RDAP/TLS checks, sandboxed page rendering, visual matching against genuine login pages and an optional bounded Groq agent.
Uncover hidden threats in images (signature/extension mismatch, trailing or embedded payloads, metadata, SVG) and documents (PDF/Office/YARA/EICAR, hash-only VirusTotal, isolated no-network sandbox).
Combine all four verdicts into one calibrated risk score (with VT, brand-clone and high-confidence overrides) and a saved ThreatReport; any failed module forces INCOMPLETE.
Deliver a consumer inbox/reader with auto-routing, unread/read state, search, pull-to-refresh, Trusted senders and compose/reply, plus admin-only SOC controls, explain-on-click and feedback.

## Slide 7

Proposed Methodology

Proposed algorithm: eight stages
1. Ingest: Google OAuth/Gmail sync (full or incremental), Pub/Sub push or .eml upload; store raw MIME.
2. Parse: EmailParser builds EmailContext with plain text (HTML stripped), links, attachments, auth headers, sender IP and geolocation.
3. Text: TF-IDF baseline or optional fine-tuned Laya plus header-auth/geo rules; transactional and password-protected-PDF caps avoid false positives.
4. Link: SSRF-safe fast checks, sandboxed Chromium render, brand visual matching and an optional bounded Groq agent.

Stages 5 to 8
5. Image: magic/extension checks, embedded or trailing payload signatures, metadata, SVG active content and zip-bomb guards.
6. Document: PDF/Office/YARA/EICAR static checks, hash-only VirusTotal lookup and a no-network sandbox.
7. Risk scoring: weighted product 100 x (1 - PRODUCT(1 - w_i s_i)) with overrides for VT >=3 engines, brand clone wrong domain and high-confidence indicators.
8. Report + route: save ThreatReport and four analysis results, auto-route to AI-* folders/labels with audit; explanation only on user click.

## Slide 8

Proposed Methodology: System Flowchart (1 of 2)

Flow of the whole project
Every email enters through Google OAuth/Gmail sync, Pub/Sub push, .eml upload or a mock-google simulator for offline tests.
After the per-user trusted-sender allowlist check, parsing fans out into four independent branches: text, link, image and documents.
Text branch: header auth (SPF/DKIM/DMARC), sender IP/geolocation and the text model (offline TF-IDF baseline or optional fine-tuned Laya).
Link branch: SSRF-safe checks and a sandboxed Chromium render matched against reference login pages, plus an optional bounded Groq agent.
Image and document branches run signature, hidden-payload, metadata, YARA, VirusTotal hash and no-network sandbox checks.

## Slide 9

Proposed Methodology: System Flowchart (2 of 2)

Merging the branches
Each analyzer returns one verdict with evidence and status; any failed module forces an INCOMPLETE report, never safe.
RiskScorer combines verdicts with weights and high-confidence overrides (VT >=3 engines >=90, brand clone >=85, credential phishing or malicious indicator >=65).
Auto-router sends low-risk mail to AI-Verified, high/critical phishing to AI-Quarantine, high/critical spam-style to Spam, trusted senders to Special Queue and medium mail stays in Inbox.
The reader shows content first with a collapsed Forensic Diagnosis; the Groq explanation runs only when clicked and is cached.

## Slide 10

Data Flow Diagram: Level 0 (Context)

Context of the system
The platform is one process exchanging data with four external groups: customer (user), owner/SOC admin, Google and optional intel/AI services.
Customer: signs in with Google, reads folders and reports, manages allowlist, composes/replies and can pull-to-refresh the inbox.
Owner/SOC admin: global dashboard, threat queue overrides, account/watch health and audit/allowlist oversight through admin-only APIs.
Google OAuth/Gmail/PubSub: PKCE authorization, Gmail sync/history, push notifications and explicit sends only; labels modify only, no delete/trash.
Optional Groq explains only on click from redacted evidence; GeoLite2/DNS/VirusTotal (hash-only) provide evidence; missing key or unknown != clean.

## Slide 11

Data Flow Diagram: Level 1 (1 of 2)

Inside the platform
Processes 1.0-3.0 handle OAuth/Gmail sync, parsing into EmailContext and the per-user trusted-sender allowlist check.
4.0-7.0 are four independent analyzers (text, link, image, document) with timeouts; a failed module yields an INCOMPLETE verdict.
8.0-10.0 score risk with weighted product and overrides, save the ThreatReport + four analysis results, then auto-route with Gmail diff-only modify and audit.
D1 stores emails/raw MIME, D2 reports/feedback, D3 audit/labels/OAuth state; 11.0 serves the consumer inbox/reader and admin-only SOC dashboard.

## Slide 12

Data Flow Diagram: Level 1 (2 of 2)

The stored report is scored and routed to folders (Spam, AI-Quarantine, AI-Verified, Special Queue, Inbox). The consumer inbox/reader shows content first with a collapsed Forensic Diagnosis; Explain runs only on click with redacted evidence and is cached; compose/reply requires explicit confirmation and saves a read Sent copy; every move, allowlist/OAuth/send action is recorded in mailbox_action_audit and visible in the admin-only SOC dashboard.

## Slide 13

Data Flow Diagram: Level 2 (1 of 3)

Detection processes (1)
4.0 Text analyzer: header + sender geo (SPF/DKIM/DMARC), lexical and context rules, TF-IDF baseline or optional Laya model, then merged verdict with INCOMPLETE on failure.
5.0 Link analyzer: extract/normalise URLs, SSRF-safe DNS/RDAP/TLS/redirect checks, sandboxed Chromium render, brand visual match and optional bounded Groq agent.
Every analyzer runs independently and returns one verdict; link failures or missing evidence never silently pass as clean.

## Slide 14

Data Flow Diagram: Level 2 (2 of 3)

Detection processes (2)
6.0 Image: magic/extension/signature checks, trailing or embedded payload signatures, metadata/pixel checks, SVG active content and merged verdict.
7.0 Document: static PDF/Office/YARA/EICAR checks, hash-only VirusTotal, no-network sandbox and merged verdict.
All module outputs still flow to 8.0 RiskScorer so level 2 stays balanced with level 1; suspicious-but-not-definitive indicators stay medium.

## Slide 15

Data Flow Diagram: Level 2 (3 of 3)

Scoring and reporting
8.0 RiskScorer applies the weighted product, VT/brand/high-confidence overrides and INCOMPLETE rule.
9.0 saves the ThreatReport and analysis results; 10.0 auto-routes with diff-only Gmail label changes and audit; 11.0-14.0 cover reader, explain/feedback, allowlist and explicit send.
15.0 stores mailbox_action_audit/gmail_label and 16.0 exposes the admin-only SOC dashboard plus OAuth/token vault status without secrets.

## Slide 16

Use Case Diagram (1 of 2)

Who does what
Two roles: user (own mailbox, folders, reports, allowlist only) and admin (owner/SOC-only global dashboard and admin APIs).
Users sign in with Google, sync Gmail or upload .eml, read mail with forensic diagnosis, move/quarantine/verify mail, compose/reply and manage trusted senders.
Users can pull-to-refresh (trackpad/touch), filter unread/read/risk/INCOMPLETE and choose themes or local read-state behaviour in Settings.
Google and optional AI/DNS services are supporting actors; strict tenant scoping returns 404 for other users' ids.

## Slide 17

Use Case Diagram (2 of 2)

Sign-in/sync uses Google OAuth PKCE + single-use state and a single-use SPA exchange code (JWT never in URL); analysis runs the trusted-sender bypass or four analyzers then scores/routes; the consumer inbox keeps content first with collapsed diagnosis, cached Explain on click, explicit compose/reply Sent copy and feedback only on AI spam/quarantine mail; admin/SOC APIs require role admin and expose global queue, health, audit and override filters.

## Slide 18

Class Diagram (1 of 2)

Design of the analysis engine
An abstract Analyzer defines analyze(email) and run(ctx); TextAnalyzer, LinkAnalyzer, ImageAnalyzer and DocumentAnalyzer extend it and are registered once.
EmailParser turns raw MIME into EmailContext (plain text, links, attachments, headers, geo); each analyzer returns a Verdict with evidence codes, severity, status and model version.
RiskScorer consumes the four verdicts with a weighted product and overrides; a timeout or failed module sets is_incomplete=true.
Supporting classes include GoogleOAuthService/OAuthState + token vault, GmailSyncService, VirusTotal/GeoLite2/DNS clients and the no-network SandboxAnalyzer.

## Slide 19

Class Diagram (2 of 2)

Scoring, reporting and people
Services: RiskScorer, ThreatReport/AnalysisResult, ExplanationService, FeedbackService and admin-only SocService.
Mailbox flows: GmailSyncService (full/incremental, 404/410 fallback), Label/RoutingService (diff-only modify, 503 on failure), GmailSendService (confirmed=true only) and AllowlistService (pre-inference bypass).
FastAPI routes enforce require_user/require_admin and owner scoping; Celery tasks handle sync/parse/analyze/route/watch renewal and never call send.
MySQL 8.4 + Alembic 0001-0008 persist 11 canonical tables plus allowed_sender, mailbox_action_audit, gmail_label, gmail_push_event and oauth_state; the React 19 SPA renders plain text only.

## Slide 20

Sequence Diagram (1 of 2)

Google sign-in and Gmail ingestion
Browser starts OAuth with PKCE S256 and single-use state; callback stores encrypted tokens and returns a single-use SPA exchange code.
SPA exchanges the code for a JWT, then full or incremental Gmail sync runs in Celery (watch renewal beat task; Pub/Sub push deduped by messageId).
Worker fetches raw MIME/history, parses into EmailContext, checks the user allowlist and runs the four analyzers.
Verdicts go to RiskScorer -> ThreatReport + route + audit; sync task status/errors are stored for honest UI feedback.

## Slide 21

Sequence Diagram (2 of 2)

Opening the reader shows content first with collapsed Forensic Diagnosis and updates local is_read (unread counts drop). Expanding diagnosis or clicking Explain sends only redacted structured evidence to Groq once, saves it and caches it thereafter. Quarantine/Spam/Verify/Move/Allow sender call diff-only Gmail label changes with audit and retryable 503 on failure; compose/reply requires explicit confirmation and saves a read Sent copy; admin SOC views are role-gated.

## Slide 22

Entity Relationship Diagram

How the data is stored
Sixteen tables across migrations 0001-0008: the 11 canonical tables (MAIL_ACCOUNT, EMAIL, SENDER_GEO, LINK, ATTACHMENT, THREAT_REPORT, ANALYSIS_RESULT, EXPLANATION, FEEDBACK, ANALYST, REFERENCE_PAGE) plus allowed_sender, mailbox_action_audit, gmail_label, gmail_push_event and oauth_state.
One email has one threat report; the report owns four analysis results, an optional cached explanation and feedback. ANALYST now means user with role admin|user and owns mail accounts, allowlist and audit rows.
Phase 9 additions cover Gmail sync/watch metadata, read/unread (is_read/read_at), recipients for Sent copies, OAuth PKCE state, label cache and audit trail; tokens are encrypted at rest.
SENDER_GEO keeps forensic location data; LINK can point to REFERENCE_PAGE for screenshot matching; strict per-user ownership is derived through mail_account.

## Slide 23

Activity Diagram (1 of 2)

From inbox to verdicts
The flow starts with Gmail sync/PubSub, .eml upload or read-only IMAP, checks the trusted-sender allowlist, then parses EmailContext.
The pipeline forks into four parallel analyzers: text (auth/geo + baseline/Laya), link (SSRF-safe checks + render + brand), image (signatures/payloads) and document (PDF/Office/YARA/VT/sandbox).
Each branch has bounded retry/timeout and returns a verdict; a failed module marks the report INCOMPLETE.
A join waits for all four verdicts, RiskScorer applies weights/overrides, and ThreatReport + four analysis results are persisted.

## Slide 24

Activity Diagram (2 of 2)

From verdicts to actions
Auto-router picks AI-Verified, AI-Quarantine, Spam, Inbox or Special Queue, then applies diff-only Gmail messages.modify + local folder + audit; failure returns retryable 503 with no state change.
Consumer inbox/reader offers pull-to-refresh + 5s auto-refresh, unread/read/risk/INCOMPLETE filters, collapsed Forensic Diagnosis, Explain on click and feedback only on AI spam/quarantine mail.
Compose/Reply requires explicit confirmation, supports editable To/Re and attachments, sends via Gmail, saves a read Sent copy and audits every attempt.
Settings stores appearance and mark-read-on-open locally; the admin SOC dashboard shows global queue, health, allowlist oversight and audit filters.

## Slide 25

Technical Details: Software

Languages, frameworks and tools
Python 3.12 with FastAPI, SQLAlchemy 2.1, Alembic and Pydantic for the backend; Celery 5.7 + Redis 7 for async sync and analysis; MySQL 8.4 for persistence.
React 19 + Vite 8 + TypeScript + Tailwind 3 + Lucide + Leaflet; hand-drawn sketch theme with selectable shell themes and localStorage preferences.
Docker Compose runs api, worker, beat, mysql, redis, browser renderer, no-network document sandbox, frontend and mock google/groq services for offline tests.
scikit-learn/joblib ships the TF-IDF baseline; Playwright covers rendering and e2e; pytest, Vitest, ruff and mypy run in CI.
GitHub Actions CI with secret scanning; database migrations 0001-0008; no secrets committed.

AI models and external services
Text: offline TF-IDF baseline tfidf-logreg-v1 shipped by default (held-out F1 0.9932 / FPR 0.0067); optional fine-tuned Laya laya-email-ft-v1 (F1 0.9680 / FPR 0.0200) behind TEXT_MODEL_BACKEND=laya.
Links: deterministic SSRF-safe checks, page-source rules and visual brand matching; optional bounded Groq agent with deterministic fallback.
Google OAuth 2.0 + Gmail API + Pub/Sub with scopes gmail.modify, gmail.labels and gmail.send only for explicit user actions; mock-google simulator for offline e2e.
VirusTotal API v3 hash-only lookup (missing key or unknown hash is never clean); bundled GeoLite2-City for sender location; DNS/RDAP/TLS lookups.
Groq LLM (openai/gpt-oss-*) for on-click explanation only, using redacted structured evidence, saved once and cached; template fallback if unavailable.

## Slide 26

Technical Details: Hardware (Minimum)

Computing requirements
Processor: quad-core CPU (Intel i5 or equivalent).
Memory: 8 GB RAM minimum; 16 GB recommended for the full Compose stack and browser renderer.
Storage: 50 GB free for Docker images, MySQL/mail_store volume, reports and optional Laya model files (kept out of git).

Acceleration and environment
GPU: optional NVIDIA GPU with 6 GB VRAM only for optional Laya fine-tuning/inference; the default TF-IDF baseline runs on CPU.
Network: internet for Google OAuth/Gmail (or local mock-google), VirusTotal and optional Groq; the default baseline works offline.
Operating system: Windows 10/11, macOS or Linux with Docker support (or local Python 3.12 + Node 22 for non-Docker development).

## Slide 27

Expected Outcome

A working platform (Docker and non-Docker) that reads Gmail via OAuth or .eml uploads, analyses every email and returns a saved risk score and threat report.
Better coverage than single-filter tools because text, links, images and attachments are each analysed by an independent module with strict failure and INCOMPLETE semantics.
Forensic context on every report: sender IP/location, auth headers, file hashes, VirusTotal and sandbox evidence; Explain on demand is redacted and cached.
Consumer-friendly Gmail-style workspace: auto-routing, unread/read state, filters, pull-to-refresh, compose/reply with explicit confirmation, trusted senders, themes and Sent copies.
Verified end to end with offline mock-google/mock-groq Playwright flows and a 57-fixture mixed-set evaluation: flagged F1 1.0, FPR 0.0 and 57/57 severity expectations; live Google still needs owner GCP credentials.

## Slide 28

Conclusion and Future Scope

Conclusion
The platform brings text, link, image and document analysis into one pipeline and turns the results into one explainable risk score with an audit trail.
Its design (DFDs, use cases, classes, database and flows) keeps each check independent and testable, with shared contracts and an offline simulator.
Phase 9 delivered the consumer Gmail-style experience plus admin-only SOC controls while keeping privacy, explicit-action and no-delete rules.

Future scope
Complete live Google verification with owner GCP OAuth consent/PubSub setup and production-scale watch renewal.
Retrain and compare text/link models with consented analyst feedback, starting from the optional fine-tuned Laya checkpoint.
Link related emails into campaigns by sender, domain and file hash, and add mail-client add-ins plus more mail providers.
Multilingual phishing detection and OCR for text hidden inside images.
Richer policy controls and retention tooling that still respect the no-delete and no-auto-send guarantees.

## Slide 29

References

Google for Developers, "Gmail API Overview", developers.google.com/gmail/api.
VirusTotal, "VirusTotal API v3 Documentation", docs.virustotal.com.
P. Resnick (Ed.), "Internet Message Format", RFC 5322, IETF, 2008.
J. Klensin, "Simple Mail Transfer Protocol", RFC 5321, IETF, 2008.
Anti-Phishing Working Group, "Phishing Activity Trends Reports", apwg.org.
Verizon, "Data Breach Investigations Report" (annual), verizon.com/business/resources/reports/dbir.
J. Devlin et al., "BERT: Pre-training of Deep Bidirectional Transformers for Language Understanding", NAACL, 2019.
G. Booch, J. Rumbaugh and I. Jacobson, "The Unified Modeling Language User Guide", Addison-Wesley.
R. Elmasri and S. Navathe, "Fundamentals of Database Systems", Pearson.
