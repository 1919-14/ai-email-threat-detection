# Database (MySQL 8.4)
Canonical model: diagrams/06_er_canonical.png, implemented in ../db/schema.sql (manage with Alembic).
Relations: account 1-N email; email 1-1 sender_geo and threat_report; email 1-N link, attachment;
link N-1 reference_page (optional); report 1-N analysis_result, feedback; report 1-0..1 explanation.
Additions to the ER (proposed): secrets and password hash columns, message_hash dedupe, inline-image
flag, incomplete flag, model_version. Migrations also add `email.parse_error` (parser rejection
reason) and `link.is_domain_mismatch` (anchor-text domain differs from the target domain).
Use utf8mb4, UTC times, JSON for evidence. Raw mail and files live on volumes, paths in DB.
