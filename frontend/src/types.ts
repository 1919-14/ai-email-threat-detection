export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type RiskFilter = 'all' | RiskLevel;

export interface User {
  analyst_id: number;
  name: string;
  email: string;
  role: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface ReportBrief {
  report_id: number;
  risk_score: number;
  risk_level: RiskLevel;
  is_incomplete: boolean;
}

export interface EmailListItem {
  email_id: number;
  account_id: number;
  message_id: string;
  subject: string | null;
  sender: string | null;
  received_at: string | null;
  status: string;
  parse_error: string | null;
  folder?: string;
  snippet?: string | null;
  is_read?: boolean;
  read_at?: string | null;
  recipients?: string | null;
  report: ReportBrief | null;
}

export interface EmailListOut {
  items: EmailListItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface EmailLink {
  link_id: number;
  url: string;
  domain: string | null;
  anchor_text: string | null;
  is_domain_mismatch: boolean;
}

export interface EmailAttachment {
  attachment_id: number;
  file_name: string | null;
  file_type: string | null;
  sha256: string;
  size: number | null;
  is_inline_image: boolean;
  safe_image?: boolean;
}

export interface SenderGeo {
  sender_ip: string;
  country: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  label: string;
}

export interface AuthResults {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
}

export interface HeaderAnomaly {
  code: string;
  detail: string;
}

export interface RemoteImage {
  url: string;
  domain: string;
  alt: string | null;
  width: number | null;
  height: number | null;
  is_tracking: boolean;
}

export interface ThreadMessage {
  email_id: number;
  subject: string | null;
  sender: string | null;
  recipients: string | null;
  received_at: string | null;
  status: string;
  folder: string;
  is_read: boolean;
  read_at: string | null;
  body: string | null;
  sender_ip: string | null;
  sender_geo: SenderGeo | null;
  auth_results: AuthResults | null;
  header_anomalies: HeaderAnomaly[];
  links: EmailLink[];
  attachments: EmailAttachment[];
  report: ReportBrief | null;
  gmail_thread_id?: string | null;
  remote_images?: RemoteImage[];
  images_restricted?: boolean;
}

export interface EmailDetail extends EmailListItem {
  body: string | null;
  sender_ip: string | null;
  sender_geo: SenderGeo | null;
  auth_results: AuthResults | null;
  header_anomalies: HeaderAnomaly[];
  links: EmailLink[];
  attachments: EmailAttachment[];
  gmail_thread_id?: string | null;
  remote_images?: RemoteImage[];
  images_restricted?: boolean;
  thread?: ThreadMessage[];
}

export interface EvidenceItem {
  code: string;
  severity: string;
  detail: string;
}

export interface ModuleResult {
  module: string;
  status: string;
  label: string | null;
  score: number | null;
  evidence: EvidenceItem[];
  model_version: string | null;
}

export interface ReportListItem {
  report_id: number;
  email_id: number;
  subject: string | null;
  sender: string | null;
  received_at: string | null;
  risk_score: number;
  risk_level: RiskLevel;
  is_incomplete: boolean;
  created_at: string;
}

export interface ReportListOut {
  items: ReportListItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface ReportDetail extends ReportListItem {
  summary: string | null;
  modules: ModuleResult[];
  email: EmailDetail;
}

export interface EmailUploadOut {
  email_id: number;
  account_id: number;
  message_id: string;
  message_hash: string;
  status: string;
  duplicate: boolean;
  parse_error: string | null;
}

export interface ExplanationOut {
  report_id: number;
  explanation_text: string;
  llm_model: string;
  cached: boolean;
  created_at: string | null;
}

export type FeedbackLabel = 'correct' | 'false_positive' | 'false_negative';

export interface FeedbackOut {
  feedback_id: number;
  report_id: number;
  analyst_id: number;
  label: FeedbackLabel;
  comment: string | null;
  created_at: string | null;
}

export interface AccountOut {
  account_id: number;
  provider: string;
  address: string;
  auth_type: string;
  last_sync: string | null;
  status: string;
  has_secret: boolean;
}

export interface AccountCreatePayload {
  provider: 'gmail' | 'imap' | 'eml';
  address: string;
  auth_type: 'password' | 'oauth' | 'none';
  secret?: string | null;
}

export interface AccountSyncOut {
  account_id: number;
  status: string;
}

export interface ReferencePageOut {
  page_id: number;
  brand: string;
  login_url: string;
  allowed_domains: string[];
  has_screenshot: boolean;
}

export interface ReferencePageCreatePayload {
  brand: string;
  login_url: string;
  allowed_domains: string[];
}

export interface AttachmentInput {
  filename: string;
  content_type: string;
  data_base64: string;
}

export interface ComposeRequest {
  account_id?: number;
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject?: string;
  body: string;
  attachments?: AttachmentInput[];
  confirmed: boolean;
}

export interface ReplyRequest {
  body: string;
  attachments?: AttachmentInput[];
  to?: string | null;
  subject?: string | null;
  confirmed: boolean;
}

export interface SendResponse {
  message_id: string;
  thread_id: string | null;
  status: string;
  audit_id: number | null;
}

export interface RecipientSuggestion {
  email: string;
  name: string | null;
}

export interface StatusOut {
  status: 'ok' | 'degraded';
  version: string;
  dependencies: Record<string, 'ok' | 'unavailable' | 'not_configured'>;
  account_count: number;
  last_sync: string | null;
}

export interface FolderOut {
  key: string;
  name: string;
  label_name: string | null;
  count: number;
  unread_count?: number;
}

export interface EmailReadOut {
  email_id: number;
  is_read: boolean;
  read_at: string | null;
}

export interface GmailAccountStatus {
  account_id: number;
  address: string;
  gmail_account_id: string | null;
  granted_scopes: string[];
  status: string;
  sync_status: string;
  sync_total?: number | null;
  sync_processed?: number | null;
  sync_started_at?: string | null;
  sync_phase?: string | null;
  analysis_total?: number | null;
  analysis_processed?: number | null;
  token_expires_at: string | null;
  watch_expires_at: string | null;
  last_sync?: string | null;
  last_error: string | null;
}

export interface GmailStatusOut {
  connected: boolean;
  required_scopes: string[];
  accounts: GmailAccountStatus[];
  pending_analysis?: number;
}

export interface GmailConnectOut {
  authorize_url: string;
}

export interface AllowlistOut {
  allowed_id: number;
  user_id: number;
  owner_email: string | null;
  kind: 'email' | 'domain';
  value: string;
  note: string | null;
  created_at: string | null;
}

export interface AllowlistCreate {
  kind?: 'email' | 'domain';
  value: string;
  note?: string | null;
}

export interface SocOverview {
  emails_total: number;
  emails_processed: number;
  reports_total: number;
  incomplete_reports: number;
  high_critical: number;
  inbox: number;
  special_queue: number;
  verified: number;
  quarantined: number;
  spam: number;
  custom_folders: number;
  allowlisted: number;
  failed_modules: number;
  accounts_total: number;
  gmail_connected: number;
  sync_errors: number;
  watch_active: number;
  audit_events: number;
  last_sync: string | null;
}

export interface SocThreat {
  report_id: number;
  email_id: number;
  subject: string | null;
  sender: string | null;
  received_at: string | null;
  created_at: string;
  risk_score: number;
  risk_level: RiskLevel;
  is_incomplete: boolean;
  folder: string;
  owner_email: string | null;
  account_address: string | null;
}

export interface SocThreatListOut {
  items: SocThreat[];
  total: number;
  limit: number;
  offset: number;
}

export interface SocThreatQuery {
  level?: RiskLevel;
  date_from?: string;
  date_to?: string;
  folder?: string;
  incomplete?: boolean;
  search?: string;
  owner_email?: string;
  limit?: number;
  offset?: number;
}

export interface SocAccountHealth {
  account_id: number;
  provider: string;
  address: string;
  auth_type: string;
  status: string;
  owner_user_id: number | null;
  owner_email: string | null;
  last_sync: string | null;
  sync_status: string;
  last_error: string | null;
  watch_expires_at: string | null;
  watch_active: boolean;
  token_expires_at: string | null;
  has_gmail_tokens: boolean;
}

export interface SocAuditOut {
  audit_id: number;
  user_id: number | null;
  user_email: string | null;
  account_id: number | null;
  account_address: string | null;
  action: string;
  message_id: string | null;
  labels_before: string[];
  labels_after: string[];
  result: string;
  detail: string | null;
  created_at: string;
}

export interface SocAuditListOut {
  items: SocAuditOut[];
  total: number;
  limit: number;
  offset: number;
}
