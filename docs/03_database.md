# Database (MySQL 8.4)
Canonical model: diagrams/06_er_canonical.png, implemented in ../db/schema.sql (manage with Alembic
migrations `0001`–`0008`, applied automatically by the `api` container on startup).
Relations: analyst (user) 1-N mail_account; mail_account 1-N email; email 1-1 sender_geo and
threat_report; email 1-N link, attachment; link N-1 reference_page (optional); report 1-N
analysis_result, feedback; report 1-0..1 explanation. Phase 9 adds allowed_sender,
mailbox_action_audit, gmail_label, gmail_push_event and oauth_state.
Additions to the ER: secrets and password hash columns, message_hash dedupe, inline-image flag,
incomplete flag, model_version; migrations also add `email.parse_error` (parser rejection reason)
and `link.is_domain_mismatch` (anchor-text domain differs from the target domain).
Use utf8mb4, UTC times, JSON for evidence. Raw mail and files live on volumes, paths in DB.

## Phase 9 ecosystem additions (migration `0004_p9_ecosystem`, documented additions)

- `analyst.google_sub VARCHAR(255) NULL UNIQUE` (migration `0005_p9_google_identity`) links a verified Google account to the app user.
- Role enum `analyst.role` becomes `admin`/`user`; migration converts existing `analyst` rows to `user`
  (table/column names stay canonical; `analyst_id` in the schema/API is the user id).
- `mail_account` additions (nullable so legacy/IMAP/EML accounts keep working):
  `owner_user_id` (FK `analyst.analyst_id` ON DELETE SET NULL, indexed), `gmail_account_id` (unique,
  Google account id), `access_token_encrypted`, `refresh_token_encrypted`, `granted_scopes` (space-separated
  OAuth scopes), `token_expires_at`, `watch_expires_at`, `history_cursor` (Gmail historyId),
  `sync_status` (default `idle`), `last_error`. Email ownership is derived through
  `email.account_id -> mail_account.owner_user_id`; admins/SOC have global read access.
- `allowed_sender`: per-user Special Queue allowlist (`allowed_id`, `user_id` FK CASCADE, `kind`
  enum `email|domain`, normalized `value`, `note`, `created_at`; unique `(user_id, kind, value)`,
  index on `user_id`). Removing an entry deletes the row and writes an audit record.
- `mailbox_action_audit`: `audit_id`, nullable `user_id`/`account_id` (FK ON DELETE SET NULL), `action`,
  `message_id`, `labels_before`/`labels_after` JSON, `result` (default `ok`), `detail`, `created_at`;
  indexes on user/account/action/created_at. Every mailbox, allowlist, OAuth connect/disconnect and send
  action is recorded here.
- Migration `0006_p9_gmail_sync`: `email.gmail_message_id`/`gmail_thread_id`/`gmail_label_ids` JSON/`folder` (default `inbox`, unique per account+message id, indexed folder); `gmail_label` per-account label name/ID cache (unique account/name); `gmail_push_event` processed Pub/Sub message IDs for replay suppression.
- Migration `0007_p9_read_state`: `email.is_read` Boolean (default false, indexed) and `email.read_at` DateTime nullable; drives unread counts per folder (`GET /folders` returns total `count` and `unread_count`) and inbox unread/read filters; `POST /emails/{id}/read` and `/unread` set/clear them owner-scoped. Read state is local app state (Gmail UNREAD labels are not modified).
- Migration `0008_p9_sent_mail`: `email.recipients` VARCHAR(2048) nullable stores To/Cc summary for sent copies; successful Gmail compose/reply saves a local Sent folder copy (`folder='sent'`, read, no report) so users see their sent mail in the sidebar Sent folder.
- Migration `0010_p9_remote_images`: `email.remote_images` JSON stores extracted remote `<img src="http...">` references (url/domain/alt/dimensions/tracking flag) for image analysis and lazy verified rendering; older rows fall back to parsing raw MIME.
- `oauth_state`: single-use server-side OAuth state (`state_hash` CHAR(64) PK, `provider`, `purpose`,
  optional `user_id` FK CASCADE, encrypted PKCE `code_verifier_encrypted`, validated `next_path`,
  `created_at`, `expires_at` indexed). Expired/consumed rows are rejected/deleted.
