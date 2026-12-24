-- MySQL 8.4 current schema: canonical 11 tables + Phase 9 additions.
-- Managed by Alembic migrations 0001-0008 in backend/alembic/versions/.
-- Diagram: docs/diagrams/06_er_canonical.png (documentation: docs/03_database.md).
-- All tables use utf8mb4 / utf8mb4_0900_ai_ci and UTC DATETIME values.

CREATE TABLE mail_account (
  account_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  provider VARCHAR(20) NOT NULL,
  address VARCHAR(320) NOT NULL UNIQUE,
  auth_type VARCHAR(20) NOT NULL,
  secret_encrypted TEXT NULL,
  last_sync DATETIME NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'active',
  owner_user_id BIGINT NULL,
  gmail_account_id VARCHAR(128) NULL,
  access_token_encrypted TEXT NULL,
  refresh_token_encrypted TEXT NULL,
  granted_scopes TEXT NULL,
  token_expires_at DATETIME NULL,
  watch_expires_at DATETIME NULL,
  history_cursor VARCHAR(64) NULL,
  sync_status VARCHAR(20) NOT NULL DEFAULT 'idle',
  last_error VARCHAR(500) NULL,
  sync_total INT NULL,
  sync_processed INT NULL,
  sync_started_at DATETIME NULL,
  sync_phase VARCHAR(20) NULL,
  analysis_total INT NULL,
  analysis_processed INT NULL,
  CONSTRAINT uq_mail_account_gmail_account_id UNIQUE (gmail_account_id),
  KEY ix_mail_account_owner_user_id (owner_user_id),
  CONSTRAINT fk_mail_account_owner_user FOREIGN KEY (owner_user_id)
    REFERENCES analyst(analyst_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE analyst (
  analyst_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(320) NOT NULL UNIQUE,
  role ENUM('admin','user') NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  google_sub VARCHAR(255) NULL,
  CONSTRAINT uq_analyst_google_sub UNIQUE (google_sub)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE reference_page (
  page_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  brand VARCHAR(120) NOT NULL,
  login_url VARCHAR(2048) NOT NULL,
  allowed_domains JSON NULL,
  screenshot_path VARCHAR(512) NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE email (
  email_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT NOT NULL,
  message_id VARCHAR(512) NOT NULL,
  sender VARCHAR(512) NULL,
  sender_ip VARCHAR(45) NULL,
  subject TEXT NULL,
  received_at DATETIME NULL,
  raw_headers MEDIUMTEXT NULL,
  body MEDIUMTEXT NULL,
  raw_path VARCHAR(512) NULL,
  message_hash CHAR(64) NOT NULL,
  status ENUM('fetched','parsed','analyzing','done','failed') NOT NULL DEFAULT 'fetched',
  parse_error VARCHAR(255) NULL,
  gmail_message_id VARCHAR(128) NULL,
  gmail_thread_id VARCHAR(128) NULL,
  gmail_label_ids JSON NULL,
  folder VARCHAR(32) NOT NULL DEFAULT 'inbox',
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  read_at DATETIME NULL,
  recipients VARCHAR(2048) NULL,
  remote_images JSON NULL,
  CONSTRAINT uq_msg UNIQUE (account_id, message_hash),
  CONSTRAINT uq_email_account_gmail_message UNIQUE (account_id, gmail_message_id),
  KEY ix_email_folder (folder),
  KEY ix_email_is_read (is_read),
  CONSTRAINT email_ibfk_1 FOREIGN KEY (account_id) REFERENCES mail_account(account_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE sender_geo (
  geo_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  email_id BIGINT NOT NULL UNIQUE,
  sender_ip VARCHAR(45) NULL,
  country VARCHAR(80) NULL,
  city VARCHAR(120) NULL,
  latitude DECIMAL(9,6) NULL,
  longitude DECIMAL(9,6) NULL,
  CONSTRAINT sender_geo_ibfk_1 FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE link (
  link_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  email_id BIGINT NOT NULL,
  page_id BIGINT NULL,
  url TEXT NOT NULL,
  domain VARCHAR(255) NULL,
  anchor_text TEXT NULL,
  final_url TEXT NULL,
  dns_result JSON NULL,
  screenshot_path VARCHAR(512) NULL,
  is_domain_mismatch BOOLEAN NOT NULL DEFAULT FALSE,
  CONSTRAINT link_ibfk_1 FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE,
  CONSTRAINT link_ibfk_2 FOREIGN KEY (page_id) REFERENCES reference_page(page_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE attachment (
  attachment_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  email_id BIGINT NOT NULL,
  file_name VARCHAR(512) NULL,
  file_type VARCHAR(127) NULL,
  sha256 CHAR(64) NOT NULL,
  size BIGINT NULL,
  is_inline_image BOOLEAN NOT NULL DEFAULT FALSE,
  file_path VARCHAR(512) NULL,
  KEY ix_attachment_sha256 (sha256),
  CONSTRAINT attachment_ibfk_1 FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE threat_report (
  report_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  email_id BIGINT NOT NULL UNIQUE,
  risk_score DECIMAL(5,2) NOT NULL,
  risk_level ENUM('low','medium','high','critical') NOT NULL,
  is_incomplete BOOLEAN NOT NULL DEFAULT FALSE,
  summary TEXT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT threat_report_ibfk_1 FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE analysis_result (
  result_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  report_id BIGINT NOT NULL,
  module ENUM('text','link','image','document') NOT NULL,
  status VARCHAR(20) NOT NULL,
  verdict VARCHAR(40) NULL,
  score DECIMAL(5,4) NULL,
  evidence JSON NULL,
  model_version VARCHAR(80) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT analysis_result_ibfk_1 FOREIGN KEY (report_id) REFERENCES threat_report(report_id)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE explanation (
  explanation_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  report_id BIGINT NOT NULL UNIQUE,
  llm_model VARCHAR(80) NULL,
  explanation_text TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT explanation_ibfk_1 FOREIGN KEY (report_id) REFERENCES threat_report(report_id)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE feedback (
  feedback_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  report_id BIGINT NOT NULL,
  analyst_id BIGINT NOT NULL,
  label ENUM('correct','false_positive','false_negative') NOT NULL,
  comment TEXT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT feedback_ibfk_1 FOREIGN KEY (report_id) REFERENCES threat_report(report_id)
    ON DELETE CASCADE,
  CONSTRAINT feedback_ibfk_2 FOREIGN KEY (analyst_id) REFERENCES analyst(analyst_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Phase 9 ecosystem tables (migrations 0004-0006).
CREATE TABLE allowed_sender (
  allowed_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT NOT NULL,
  kind ENUM('email','domain') NOT NULL,
  value VARCHAR(320) NOT NULL,
  note VARCHAR(500) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT uq_allowed_sender_user_kind_value UNIQUE (user_id, kind, value),
  KEY ix_allowed_sender_user_id (user_id),
  CONSTRAINT fk_allowed_sender_user FOREIGN KEY (user_id) REFERENCES analyst(analyst_id)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE mailbox_action_audit (
  audit_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT NULL,
  account_id BIGINT NULL,
  action VARCHAR(64) NOT NULL,
  message_id VARCHAR(512) NULL,
  labels_before JSON NULL,
  labels_after JSON NULL,
  result VARCHAR(32) NOT NULL DEFAULT 'ok',
  detail VARCHAR(500) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY ix_mailbox_action_audit_user_id (user_id),
  KEY ix_mailbox_action_audit_account_id (account_id),
  KEY ix_mailbox_action_audit_action (action),
  KEY ix_mailbox_action_audit_created_at (created_at),
  CONSTRAINT fk_mailbox_action_audit_user FOREIGN KEY (user_id) REFERENCES analyst(analyst_id)
    ON DELETE SET NULL,
  CONSTRAINT fk_mailbox_action_audit_account FOREIGN KEY (account_id)
    REFERENCES mail_account(account_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE oauth_state (
  state_hash CHAR(64) PRIMARY KEY,
  provider VARCHAR(20) NOT NULL DEFAULT 'google',
  purpose VARCHAR(20) NOT NULL DEFAULT 'login',
  user_id BIGINT NULL,
  code_verifier_encrypted TEXT NULL,
  next_path VARCHAR(512) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL,
  KEY ix_oauth_state_expires_at (expires_at),
  CONSTRAINT fk_oauth_state_user FOREIGN KEY (user_id) REFERENCES analyst(analyst_id)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE gmail_label (
  label_cache_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  account_id BIGINT NOT NULL,
  name VARCHAR(120) NOT NULL,
  gmail_label_id VARCHAR(255) NOT NULL,
  kind VARCHAR(20) NOT NULL DEFAULT 'system',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT uq_gmail_label_account_name UNIQUE (account_id, name),
  KEY ix_gmail_label_account_id (account_id),
  CONSTRAINT fk_gmail_label_account FOREIGN KEY (account_id) REFERENCES mail_account(account_id)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE gmail_push_event (
  message_id VARCHAR(255) PRIMARY KEY,
  account_id BIGINT NULL,
  history_id VARCHAR(64) NULL,
  received_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY ix_gmail_push_event_account_id (account_id),
  CONSTRAINT fk_gmail_push_event_account FOREIGN KEY (account_id)
    REFERENCES mail_account(account_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
