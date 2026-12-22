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
Our approach: Instead of trusting one filter, we examine every part of an email with a dedicated analysis module, trace where it came from, and give the analyst a single, explainable risk verdict.

## Slide 4

Introduction

What we are building: a platform that connects to a mailbox through the Gmail API or IMAP, splits each email into text, links, images and documents, and analyses every part with a specialised module.
How it works: fine-tuned Laya models read the message text and the page source code, an AI agent compares web-page screenshots with the genuine login pages, and DNS, VirusTotal and sandbox checks examine links and attachments.
What the analyst gets: one risk score, a saved threat report, the sender's geolocation as forensic evidence, and an optional plain-language explanation from an LLM when the analyst asks for it.
Why it matters: layered analysis catches threats that keyword filters and blacklists miss.

## Slide 5

Problem Statement and Motivation

The problem
Rule-based and blacklist filters struggle with new phishing wording, look-alike login pages and freshly registered domains.
Threats hide in unexpected places: payloads inside image data, malicious JavaScript inside documents, and links that only show their intent once the page loads.
Analysts often receive a verdict without reasons, and tracing where an email really came from is slow, manual work.

Our motivation
Give security teams one place where every part of an email is examined and scored.
Make results explainable, so decisions can be trusted and defended.
Keep forensic evidence (sender IP, location, file hashes, sandbox results) together with each report.

## Slide 6

Objectives

Build an automated pipeline that ingests emails from the Gmail API or IMAP and parses them into text, links, images and documents.
Detect spam and phishing in the email text with a fine-tuned language model (Laya), and trace the sender through header IP analysis and geolocation.
Identify phishing links by comparing page screenshots with the genuine login page, reviewing the page source code, and verifying DNS records.
Uncover hidden threats in images (bytes, metadata, hidden payloads) and documents (byte code, VirusTotal hash lookup, JavaScript objects, isolated sandbox).
Combine all verdicts into one risk score and a structured threat report that is saved for every email.
Offer an on-demand AI explanation of each report and capture analyst feedback for continuous improvement.

## Slide 7

Proposed Methodology

Proposed algorithm: eight stages
1. Ingest: fetch new emails from the Gmail API or IMAP and store the raw message.
2. Parse: split every email into text and headers, links, images and attachments.
3. Text check: read the header to find the sender IP and its location, then classify the text as spam or safe with the Laya model.
4. Link check: an AI agent captures the page screenshot and matches it with the genuine login page; Laya reviews the source code; DNS records are verified.

Stages 5 to 8
5. Image check: inspect the image bytes and metadata and look for hidden payloads.
6. Document check: inspect byte code, look up the file hash on VirusTotal, scan JavaScript objects and run the file in an isolated sandbox.
7. Risk scoring: combine the four verdicts into one risk score.
8. Report: build and save the threat report; the LLM explanation is created only when the analyst clicks Explain.

## Slide 8

Proposed Methodology: System Flowchart (1 of 2)

Flow of the whole project
Every email enters through the Gmail API or IMAP and is parsed once.
Parsing fans out into four independent branches: text, link, image and documents.
Text branch: header, sender IP and geolocation, then the Laya model decides spam or safe.
Link branch: an AI agent screenshots the page and a deep-learning model matches it with the original login page.
Image and document branches run byte, metadata, hash, JavaScript and sandbox checks.

## Slide 9

Proposed Methodology: System Flowchart (2 of 2)

Merging the branches
Laya, fine-tuned on code, labels each page source as suspicious or not suspicious.
The DNS check completes the link branch.
All branch outputs merge into risk scoring, then the explanation layer, then the final report.
The LLM explanation runs only when the analyst clicks explain, and the response is saved for every email.

## Slide 10

Data Flow Diagram: Level 0 (Context)

Context of the system
The whole platform is shown as one process that exchanges data with four outside parties.
Email administrator: gives access and settings, receives system status.
Mail provider (Gmail API / IMAP): receives fetch requests and returns raw emails.
Threat intel services (Geo IP, DNS, VirusTotal): answer lookup requests.
Security analyst: receives the threat report and sends feedback back.

## Slide 11

Data Flow Diagram: Level 1 (1 of 2)

Inside the platform
Eight processes: Ingest, Parse, Text, Link, Image, Document, Score risk and Report.
1.0 fetches new mail from the provider and stores it in D1 Emails.
2.0 splits each stored email by type: text and headers, URLs, images and attachments.
3.0 to 6.0 each return one verdict, using Geo IP, DNS and VirusTotal where they are needed.

## Slide 12

Data Flow Diagram: Level 1 (2 of 2)

The four verdicts are combined in 7.0 Score risk. Process 8.0 Report explains the verdict, keeps a copy in D2 (Reports and feedback), and exchanges threat reports and analyst feedback with the security analyst.

## Slide 13

Data Flow Diagram: Level 2 (1 of 3)

Detection processes (1)
Level 2 opens up the four detection processes into their sub-processes.
3.0 Text: header, sender IP and geolocation (Geo IP service), while the Laya classifier reads the body; 3.4 decides spam or safe.
4.0 Link: screenshot comparison with D3 (login pages), source-code analysis and the DNS check run side by side and merge in 4.4.

## Slide 14

Data Flow Diagram: Level 2 (2 of 3)

Detection processes (2)
5.0 Image: byte code, metadata and hidden-payload checks, merged in 5.4.
6.0 Document: byte code, JavaScript objects, sandbox run and VirusTotal hash lookup, merged in 6.5.
Every process still sends exactly one verdict to 7.0, so level 2 stays balanced with level 1.

## Slide 15

Data Flow Diagram: Level 2 (3 of 3)

Scoring and reporting
7.0 Score risk combines the four verdicts into one risk score.
8.1 builds the threat report; 8.2 stores and retrieves reports, explanations and feedback in D2.
8.3 creates the LLM explanation only when the analyst clicks Explain, then 8.2 saves it.

## Slide 16

Use Case Diagram (1 of 2)

Who does what
Four actors: email administrator, security analyst, mail provider and threat intel services.
The administrator configures mail access and settings and monitors system status.
Analyze email runs automatically and includes fetching, parsing and the four checks.
Threat intel services support the text, link and document checks.

## Slide 17

Use Case Diagram (2 of 2)

Generate threat report includes Analyze email and Score risk. The security analyst reviews reports and submits feedback. Explain report (LLM) is an optional extension that runs only when the analyst clicks Explain.

## Slide 18

Class Diagram (1 of 2)

Design of the analysis engine
An abstract Analyzer defines analyze(email); TextAnalyzer, LinkAnalyzer, ImageAnalyzer and DocumentAnalyzer extend it.
MailConnector fetches Email objects and EmailParser splits them into parts.
ThreatIntelClient wraps the Geo IP, DNS and VirusTotal lookups.
Every analyzer returns a Verdict with source, label, score and evidence.

## Slide 19

Class Diagram (2 of 2)

Scoring, reporting and people
RiskScorer takes one or more Verdicts and creates a ThreatReport.
A ThreatReport may have one Explanation, generated by ExplanationService (the LLM).
SecurityAnalyst reviews reports, asks for explanations and submits Feedback.
Because of inheritance, a new check only needs a new Analyzer subclass.

## Slide 20

Sequence Diagram (1 of 2)

Life of one email
This diagram follows one email through the system.
The ingest and parser component asks the mail provider for new emails, then splits them by type.
The four checks run in parallel (par) and use threat intel lookups where needed.
All verdicts reach the scorer and reporter, which score the risk, build the report, save it to D2 and send it to the analyst.

## Slide 21

Sequence Diagram (2 of 2)

After the report is shown, the analyst may click Explain: the request goes to the reporter, which calls the LLM service, saves the explanation and returns it. Analyst feedback is also saved in D2 for later review.

## Slide 22

Entity Relationship Diagram

How the data is stored
Eleven tables: MAIL_ACCOUNT, EMAIL, SENDER_GEO, LINK, ATTACHMENT, THREAT_REPORT, ANALYSIS_RESULT, EXPLANATION, FEEDBACK, ANALYST and REFERENCE_PAGE.
One email has one threat report; the report owns many analysis results, an optional explanation and feedback.
LINK can point to a REFERENCE_PAGE (store D3) for screenshot matching.
SENDER_GEO keeps the forensic location data: IP, country, city and coordinates.

## Slide 23

Activity Diagram (1 of 2)

From inbox to verdicts
The flow starts by fetching and parsing the email, then forks into four parallel checks.
Text: read header, geolocate IP, classify text. Link: screenshot against original login, source code, DNS.
Image and document branches run their own checks, including hash lookup and sandbox.
A join waits for every branch before the verdicts are combined.

## Slide 24

Activity Diagram (2 of 2)

From verdicts to feedback
Verdicts are combined into a risk score, the report is built and saved to D2, then shown to the analyst.
Two analyst decisions follow: was Explain clicked, and was feedback given?
A yes on the first generates and saves the LLM explanation; a yes on the second stores the feedback.
The flow then ends.

## Slide 25

Technical Details: Software

Languages, frameworks and tools
Python for the analysis engine and all machine-learning code.
FastAPI or Django for the back-end services and APIs.
React for the analyst dashboard.
Docker to keep the document sandbox isolated.
A relational database for emails, reports and feedback (see the ER diagram).

AI models and external services
PyTorch for the fine-tuned Laya models and the screenshot-matching deep-learning model.
Gmail API / IMAP for mail access.
VirusTotal API for file-hash reputation.
Geo IP and DNS lookup services for sender location and domain checks.
An LLM API for the on-demand explanation layer.

## Slide 26

Technical Details: Hardware (Minimum)

Computing requirements
Processor: quad-core CPU (Intel i5 or equivalent).
Memory: 8 GB RAM minimum, 16 GB recommended for model inference.
Storage: 50 GB free for emails, reports and model files.

Acceleration and environment
GPU: optional NVIDIA GPU with 6 GB VRAM to speed up model inference and fine-tuning.
Network: stable internet connection for the mail, VirusTotal, Geo IP, DNS and LLM services.
Operating system: Windows 10/11 or Linux with Docker support.

## Slide 27

Expected Outcome

A working prototype that reads a mailbox and returns a risk score and a threat report for every email.
Better coverage than single-filter tools, because text, links, images and attachments are each analysed by a dedicated module.
Forensic context on every report: sender IP and location, file hashes and sandbox findings.
Explainable results: an LLM explanation on demand, saved together with the email.
A feedback loop from analysts that can be used to improve the models over time.

## Slide 28

Conclusion and Future Scope

Conclusion
The platform brings text, link, image and document analysis into one pipeline and turns the results into a single risk score.
Its design (DFDs, use cases, classes, database and flows) keeps each check independent, so the system is easy to extend and test.
Explainability and forensic evidence make the verdicts easier to trust.

Future scope
Real-time scanning through mail-client add-ins and support for more mail providers.
Retraining the Laya models with analyst feedback.
Linking related emails into campaigns by sender, domain and file hash.
Multilingual phishing detection and OCR for text hidden in images.
Automatic quarantine and response actions.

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
