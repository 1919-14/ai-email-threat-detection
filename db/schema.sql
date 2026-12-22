-- MySQL 8.4. Canonical ER (11 tables) plus proposed columns.
CREATE TABLE mail_account (
  account_id BIGINT AUTO_INCREMENT PRIMARY KEY, provider VARCHAR(20) NOT NULL,
  address VARCHAR(320) NOT NULL UNIQUE, auth_type VARCHAR(20) NOT NULL,
  secret_encrypted TEXT, last_sync DATETIME NULL, status VARCHAR(20) NOT NULL DEFAULT 'active');
CREATE TABLE analyst (
  analyst_id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120) NOT NULL,
  email VARCHAR(320) NOT NULL UNIQUE, role ENUM('admin','analyst') NOT NULL,
  password_hash VARCHAR(255) NOT NULL);
CREATE TABLE email (
  email_id BIGINT AUTO_INCREMENT PRIMARY KEY, account_id BIGINT NOT NULL,
  message_id VARCHAR(512) NOT NULL, sender VARCHAR(512), sender_ip VARCHAR(45),
  subject TEXT, received_at DATETIME, raw_headers MEDIUMTEXT, body MEDIUMTEXT,
  raw_path VARCHAR(512), message_hash CHAR(64) NOT NULL,
  status ENUM('fetched','parsed','analyzing','done','failed') NOT NULL DEFAULT 'fetched',
  UNIQUE KEY uq_msg (account_id, message_hash),
  FOREIGN KEY (account_id) REFERENCES mail_account(account_id));
CREATE TABLE sender_geo (
  geo_id BIGINT AUTO_INCREMENT PRIMARY KEY, email_id BIGINT NOT NULL UNIQUE,
  sender_ip VARCHAR(45), country VARCHAR(80), city VARCHAR(120),
  latitude DECIMAL(9,6), longitude DECIMAL(9,6),
  FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE);
CREATE TABLE reference_page (
  page_id BIGINT AUTO_INCREMENT PRIMARY KEY, brand VARCHAR(120) NOT NULL,
  login_url VARCHAR(2048) NOT NULL, allowed_domains JSON, screenshot_path VARCHAR(512));
CREATE TABLE link (
  link_id BIGINT AUTO_INCREMENT PRIMARY KEY, email_id BIGINT NOT NULL, page_id BIGINT NULL,
  url TEXT NOT NULL, domain VARCHAR(255), anchor_text TEXT, final_url TEXT, dns_result JSON,
  screenshot_path VARCHAR(512),
  FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE,
  FOREIGN KEY (page_id) REFERENCES reference_page(page_id));
CREATE TABLE attachment (
  attachment_id BIGINT AUTO_INCREMENT PRIMARY KEY, email_id BIGINT NOT NULL,
  file_name VARCHAR(512), file_type VARCHAR(127), sha256 CHAR(64) NOT NULL, size BIGINT,
  is_inline_image BOOLEAN NOT NULL DEFAULT FALSE, file_path VARCHAR(512),
  INDEX (sha256),
  FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE);
CREATE TABLE threat_report (
  report_id BIGINT AUTO_INCREMENT PRIMARY KEY, email_id BIGINT NOT NULL UNIQUE,
  risk_score DECIMAL(5,2) NOT NULL, risk_level ENUM('low','medium','high','critical') NOT NULL,
  is_incomplete BOOLEAN NOT NULL DEFAULT FALSE, summary TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (email_id) REFERENCES email(email_id) ON DELETE CASCADE);
CREATE TABLE analysis_result (
  result_id BIGINT AUTO_INCREMENT PRIMARY KEY, report_id BIGINT NOT NULL,
  module ENUM('text','link','image','document') NOT NULL, status VARCHAR(20) NOT NULL,
  verdict VARCHAR(40), score DECIMAL(5,4), evidence JSON, model_version VARCHAR(80),
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (report_id) REFERENCES threat_report(report_id) ON DELETE CASCADE);
CREATE TABLE explanation (
  explanation_id BIGINT AUTO_INCREMENT PRIMARY KEY, report_id BIGINT NOT NULL UNIQUE,
  llm_model VARCHAR(80), explanation_text TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (report_id) REFERENCES threat_report(report_id) ON DELETE CASCADE);
CREATE TABLE feedback (
  feedback_id BIGINT AUTO_INCREMENT PRIMARY KEY, report_id BIGINT NOT NULL,
  analyst_id BIGINT NOT NULL, label ENUM('correct','false_positive','false_negative') NOT NULL,
  comment TEXT, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (report_id) REFERENCES threat_report(report_id) ON DELETE CASCADE,
  FOREIGN KEY (analyst_id) REFERENCES analyst(analyst_id));
