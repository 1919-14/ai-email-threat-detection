# Architecture

## Pipeline (8 stages)
1 Ingest → 2 Parse → [3 Text | 4 Link | 5 Image | 6 Document] in parallel → 7 Score → 8 Report
(Explain and Feedback are analyst-triggered.)

## Services
| Service | Role |
|---|---|
| api | FastAPI: REST, auth, explain, feedback |
| worker | Celery: ingest, parse, analyzers, scoring |
| beat | Periodic mailbox sync |
| browser | Isolated Playwright renderer for untrusted URLs (screenshot + HTML) |
| sandbox | No-network document analysis |
| frontend | React dashboard |
| mysql | Database |
| redis | Queue and cache |

## Repository layout
    backend/app/{api,core,db,schemas,ingest,parsing,analyzers,agent,intel,llm,scoring,reports,workers}
    backend/{alembic,tests}
    browser/   sandbox/   frontend/   ml/{data,train,eval}   samples/   docker/

## Core classes (from the class diagram)
- MailConnector.fetch_new_emails()  → GmailConnector, ImapConnector, EmlFolderConnector
- EmailParser.parse / extract_links / extract_attachments
- Analyzer (abstract).analyze(email) -> Verdict  → Text, Link, Image, Document
- ThreatIntelClient.geolocate(ip) / check_dns(domain) / lookup_hash(sha256)
- RiskScorer → ThreatReport; ExplanationService (Groq); FeedbackService

## Verdict contract
    {module, status: ok|partial|failed|skipped, label, score: 0..1,
     evidence: [{code, severity: info|low|medium|high|critical, detail}], model_version, duration_ms}

## Behaviour
- Idempotent ingest, unique (account_id, message_id). Fallback message_id = sha256 of raw MIME.
- Email status: fetched → parsed → analyzing → done | failed.
- Each analyzer has a timeout and retries; one failure never blocks the report.
- A new check = a new Analyzer subclass registered in one place.
