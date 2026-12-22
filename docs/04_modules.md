# Module specifications (thresholds and weights are proposed)

## Ingest
Gmail API with `gmail.readonly` OAuth, IMAP over TLS (BODY.PEEK so mail stays unread), and an .eml
folder/upload for tests and demo. Store raw MIME on a volume plus DB row. Credentials encrypted (Fernet).

## Parsing
Python `email` with `policy.default`. Extract headers, decoded text and HTML, links (href + visible
text + plain-text URLs, punycode/IDN normalised, anchor/domain mismatch flagged), inline and attached
images, attachments (magic-byte type, SHA-256, safe generated filename). Handle nested message/rfc822,
bad charsets, huge and malformed mail. Limits: 25 MB mail, 50 links, archive depth 3, size/ratio caps
against zip bombs.

## Sender IP and geolocation
Walk `Received` headers from the trusted (top) end; take the first public IP outside the provider's
own hops. Parse SPF/DKIM/DMARC from Authentication-Results. Geolocate with MaxMind GeoLite2 (local,
needs free licence) behind an interface. Gmail often hides the sender's IP: then report "unavailable".
Label it "sending server location", not the person's location; headers can be forged.

## Text analyzer (Laya)
Laya is an open-weights encoder "System One" decision model (typed questions → probabilities), not a
chat LLM. Verify its API first. Input: subject + body (chunk to its context limit, aggregate by max).
Questions: is_spam, is_phishing, category, urgency/credential request.
Fine-tune in ml/train on public corpora (e.g. Enron ham, SpamAssassin, Nazario phishing; check
licences), deduplicate, split 70/15/15, calibrate, save model card and metrics.
Before fine-tuning is done, use stock Laya plus a TF-IDF+LogReg baseline; keep the baseline as the
comparison in the report.

## Link analyzer (with the AI agent)
Fast checks: DNS A/MX/NS/TXT, domain age (RDAP), TLS certificate, redirects, lexical signals
(IP host, punycode, look-alike brand names, shorteners).
Render: browser service returns final URL, screenshot, HTML.
Visual match: compare with REFERENCE_PAGE screenshots. Start with perceptual hash + pretrained image
embeddings (PyTorch); fine-tune only if evaluation needs it. HIGH SIGNAL = looks like brand X but the
registrable domain is not one of brand X's.
Source: extract forms, password fields, external form actions, hidden iframes, obfuscated JS; classify
chunks with Laya fine-tuned on page code. Laya's context is small, so never pass whole pages; feed
extracted snippets, and combine with rules.

### Agent (Groq tool calling)
Bounded loop: max 6 steps, 30 s per URL. Tools: dns_lookup, domain_info, render_page,
compare_reference, analyze_source. Groq gpt-oss models do not support parallel tool calls, so call one
at a time. The agent chooses which checks to run and summarises evidence; the score comes from
deterministic tool outputs. Page and email content is untrusted data: delimit it, never let it change
instructions or tool permissions, validate every tool argument (only URLs from this email or their
redirects). If Groq fails, run a fixed tool sequence instead.

## Image analyzer
Magic bytes vs extension, data after end-of-image marker, embedded archive/executable signatures,
EXIF/metadata anomalies, LSB chi-square / entropy (weak signal only), decompression-bomb limits.

## Document analyzer
Static: type check, PDF (pdfid/pdf-parser style: /JavaScript, /OpenAction, /Launch, embedded files),
Office macros (oletools), YARA rules, entropy. VirusTotal v3 hash lookup only (never upload files),
cached, rate limited. "Unknown hash" is not "clean".
Sandbox: see docs/07. Run emulation/deeper parsing in the no-network container and record the log.

## Risk scoring
For modules with status ok/partial: risk = 100 * (1 - Π(1 - w_i * s_i))
w: text 0.6, link 0.9, image 0.5, document 0.95.
Overrides: VirusTotal malicious ≥3 engines → ≥90; brand visual match on wrong domain → ≥85.
Levels: 0-29 low, 30-59 medium, 60-79 high, 80-100 critical.
Any failed module → report flagged INCOMPLETE. Weights live in config. Store evidence behind the score.

## Explanation (Groq)
Only on click. Send structured evidence, not the full email; redact addresses and tokens. Model from
env (default openai/gpt-oss-120b; agent default openai/gpt-oss-20b). Save it; return the saved copy on
later clicks. Timeout, 429 backoff, and a template explanation as fallback.

## Feedback
Analyst marks correct / false positive / false negative + comment. Exportable for later retraining.

Quota: the Groq free plan may allow only very few requests per day. Run fast checks first, call the agent only for ambiguous URLs, cache results per URL, and fall back to the fixed tool sequence on 429. Check real limits in the Groq console.
