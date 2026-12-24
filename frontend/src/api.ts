import type {
  AccountCreatePayload,
  AccountOut,
  AccountSyncOut,
  AllowlistCreate,
  AllowlistOut,
  ComposeRequest,
  EmailDetail,
  EmailListOut,
  EmailReadOut,
  EmailUploadOut,
  ExplanationOut,
  FeedbackLabel,
  FeedbackOut,
  FolderOut,
  GmailConnectOut,
  GmailStatusOut,
  LoginResponse,
  ReferencePageCreatePayload,
  ReferencePageOut,
  RecipientSuggestion,
  ReplyRequest,
  ReportDetail,
  ReportListOut,
  RiskLevel,
  SendResponse,
  SocAccountHealth,
  SocAuditListOut,
  SocOverview,
  SocThreatListOut,
  SocThreatQuery,
  StatusOut,
} from './types';

export const API_BASE = '/api/v1';

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'DELETE';
  token?: string;
  body?: unknown;
}

async function readErrorDetail(response: Response): Promise<string> {
  try {
    const payload = (await response.json()) as { detail?: unknown };
    if (typeof payload.detail === 'string' && payload.detail.trim() !== '') {
      return payload.detail;
    }
  } catch {
    // fall through to the generic message
  }
  return `Request failed with status ${response.status}`;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  let body: string | undefined;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: options.method ?? 'GET',
      headers,
      body,
    });
  } catch {
    throw new ApiError('Could not reach the API', 0);
  }

  if (!response.ok) {
    throw new ApiError(await readErrorDetail(response), response.status);
  }
  return (await response.json()) as T;
}

export function loginRequest(email: string, password: string): Promise<LoginResponse> {
  return request<LoginResponse>('/auth/login', {
    method: 'POST',
    body: { email, password },
  });
}

export interface ReportQuery {
  level?: RiskLevel;
  limit?: number;
  offset?: number;
}

export function fetchReports(token: string, query: ReportQuery = {}): Promise<ReportListOut> {
  const params = new URLSearchParams();
  if (query.level) {
    params.set('level', query.level);
  }
  if (query.limit !== undefined) {
    params.set('limit', String(query.limit));
  }
  if (query.offset !== undefined) {
    params.set('offset', String(query.offset));
  }
  const queryString = params.toString();
  return request<ReportListOut>(`/reports${queryString ? `?${queryString}` : ''}`, { token });
}

export function fetchReport(token: string, reportId: number): Promise<ReportDetail> {
  return request<ReportDetail>(`/reports/${reportId}`, { token });
}

export function explainReport(token: string, reportId: number): Promise<ExplanationOut> {
  return request<ExplanationOut>(`/reports/${reportId}/explain`, {
    method: 'POST',
    token,
  });
}

export function submitFeedback(
  token: string,
  reportId: number,
  payload: { label: FeedbackLabel; comment?: string | null },
): Promise<FeedbackOut> {
  return request<FeedbackOut>(`/reports/${reportId}/feedback`, {
    method: 'POST',
    token,
    body: payload,
  });
}

export function fetchAccounts(token: string): Promise<AccountOut[]> {
  return request<AccountOut[]>('/accounts', { token });
}

export function createAccount(
  token: string,
  payload: AccountCreatePayload,
): Promise<AccountOut> {
  return request<AccountOut>('/accounts', { method: 'POST', token, body: payload });
}

export function syncAccount(token: string, accountId: number): Promise<AccountSyncOut> {
  return request<AccountSyncOut>(`/accounts/${accountId}/sync`, {
    method: 'POST',
    token,
  });
}

export function fetchReferencePages(token: string): Promise<ReferencePageOut[]> {
  return request<ReferencePageOut[]>('/reference-pages', { token });
}

export function createReferencePage(
  token: string,
  payload: ReferencePageCreatePayload,
): Promise<ReferencePageOut> {
  return request<ReferencePageOut>('/reference-pages', {
    method: 'POST',
    token,
    body: payload,
  });
}

export function fetchStatus(token: string): Promise<StatusOut> {
  return request<StatusOut>('/status', { token });
}

export function composeEmail(token: string, payload: ComposeRequest): Promise<SendResponse> {
  return request<SendResponse>('/emails/compose', {
    method: 'POST',
    token,
    body: payload,
  });
}

export function replyEmail(
  token: string,
  emailId: number,
  payload: ReplyRequest,
): Promise<SendResponse> {
  return request<SendResponse>(`/emails/${emailId}/reply`, {
    method: 'POST',
    token,
    body: payload,
  });
}

export function fetchRecipientSuggestions(
  token: string,
  query: string,
): Promise<RecipientSuggestion[]> {
  const params = new URLSearchParams({ q: query });
  return request<RecipientSuggestion[]>(`/emails/recipient-suggestions?${params.toString()}`, {
    token,
  });
}

export function exchangeGoogleCode(code: string): Promise<LoginResponse> {
  return request<LoginResponse>('/auth/google/exchange', {
    method: 'POST',
    body: { code },
  });
}

export function fetchGoogleLoginStatus(): Promise<{ configured: boolean }> {
  return request<{ configured: boolean }>('/auth/google/status');
}

export function googleSignInUrl(next = '/inbox'): string {
  return `${API_BASE}/auth/google/start?next=${encodeURIComponent(next)}`;
}

export function fetchGmailStatus(token: string): Promise<GmailStatusOut> {
  return request<GmailStatusOut>('/gmail/status', { token });
}

export function connectGmail(token: string, next = '/inbox'): Promise<GmailConnectOut> {
  return request<GmailConnectOut>('/gmail/connect', {
    method: 'POST',
    token,
    body: { next },
  });
}

export function disconnectGmail(token: string): Promise<GmailStatusOut> {
  return request<GmailStatusOut>('/gmail/disconnect', {
    method: 'POST',
    token,
    body: {},
  });
}

export function syncGmailAccount(token: string, accountId: number): Promise<{ account_id: number; status: string }> {
  return request<{ account_id: number; status: string }>(`/gmail/accounts/${accountId}/sync`, {
    method: 'POST',
    token,
  });
}

export interface EmailQuery {
  folder?: string;
  search?: string;
  limit?: number;
  offset?: number;
  unread?: boolean;
  level?: RiskLevel;
  incomplete?: boolean;
}

export function fetchEmails(token: string, query: EmailQuery = {}): Promise<EmailListOut> {
  const params = new URLSearchParams();
  if (query.folder) {
    params.set('folder', query.folder);
  }
  if (query.search) {
    params.set('search', query.search);
  }
  if (query.unread !== undefined) {
    params.set('unread', String(query.unread));
  }
  if (query.level) {
    params.set('level', query.level);
  }
  if (query.incomplete !== undefined) {
    params.set('incomplete', String(query.incomplete));
  }
  if (query.limit !== undefined) {
    params.set('limit', String(query.limit));
  }
  if (query.offset !== undefined) {
    params.set('offset', String(query.offset));
  }
  const qs = params.toString();
  return request<EmailListOut>(`/emails${qs ? `?${qs}` : ''}`, { token });
}

export function markEmailRead(token: string, emailId: number): Promise<EmailReadOut> {
  return request<EmailReadOut>(`/emails/${emailId}/read`, {
    method: 'POST',
    token,
  });
}

export function markEmailUnread(token: string, emailId: number): Promise<EmailReadOut> {
  return request<EmailReadOut>(`/emails/${emailId}/unread`, {
    method: 'POST',
    token,
  });
}

export function fetchEmailDetail(token: string, emailId: number): Promise<EmailDetail> {
  return request<EmailDetail>(`/emails/${emailId}`, { token });
}

export function fetchFolders(token: string): Promise<FolderOut[]> {
  return request<FolderOut[]>('/folders', { token });
}

export interface MailboxActionResponse {
  email_id: number;
  folder: string;
  action: string;
  changed: boolean;
  labels_before: string[];
  labels_after: string[];
}

function emailAction(
  token: string,
  emailId: number,
  action: string,
  body?: unknown,
): Promise<MailboxActionResponse> {
  return request<MailboxActionResponse>(`/emails/${emailId}/${action}`, {
    method: 'POST',
    token,
    body,
  });
}

export function quarantineEmail(token: string, emailId: number) {
  return emailAction(token, emailId, 'quarantine');
}

export function verifyEmail(token: string, emailId: number) {
  return emailAction(token, emailId, 'verify');
}

export function unquarantineEmail(token: string, emailId: number) {
  return emailAction(token, emailId, 'unquarantine');
}

export function markSpamEmail(token: string, emailId: number) {
  return emailAction(token, emailId, 'mark-spam');
}

export function moveEmail(token: string, emailId: number, folder: string) {
  return emailAction(token, emailId, 'move', { folder });
}

export function fetchSocOverview(token: string): Promise<SocOverview> {
  return request<SocOverview>('/soc/overview', { token });
}

export function fetchSocThreats(
  token: string,
  query: SocThreatQuery = {},
): Promise<SocThreatListOut> {
  const params = new URLSearchParams();
  if (query.level) {
    params.set('level', query.level);
  }
  if (query.date_from) {
    params.set('date_from', query.date_from);
  }
  if (query.date_to) {
    params.set('date_to', query.date_to);
  }
  if (query.folder) {
    params.set('folder', query.folder);
  }
  if (query.incomplete !== undefined) {
    params.set('incomplete', String(query.incomplete));
  }
  if (query.search) {
    params.set('search', query.search);
  }
  if (query.owner_email) {
    params.set('owner_email', query.owner_email);
  }
  if (query.limit !== undefined) {
    params.set('limit', String(query.limit));
  }
  if (query.offset !== undefined) {
    params.set('offset', String(query.offset));
  }
  const qs = params.toString();
  return request<SocThreatListOut>(`/soc/threats${qs ? `?${qs}` : ''}`, { token });
}

export function fetchSocAllowlist(token: string): Promise<AllowlistOut[]> {
  return request<AllowlistOut[]>('/soc/allowlist', { token });
}

export function fetchSocAccountsHealth(token: string): Promise<SocAccountHealth[]> {
  return request<SocAccountHealth[]>('/soc/accounts-health', { token });
}

export function fetchSocAudit(
  token: string,
  options: { action?: string; result?: string; limit?: number; offset?: number } = {},
): Promise<SocAuditListOut> {
  const params = new URLSearchParams();
  if (options.action) {
    params.set('action', options.action);
  }
  if (options.result) {
    params.set('result', options.result);
  }
  if (options.limit !== undefined) {
    params.set('limit', String(options.limit));
  }
  if (options.offset !== undefined) {
    params.set('offset', String(options.offset));
  }
  const qs = params.toString();
  return request<SocAuditListOut>(`/soc/audit${qs ? `?${qs}` : ''}`, { token });
}

export function fetchAllowlist(token: string): Promise<AllowlistOut[]> {
  return request<AllowlistOut[]>('/allowlist', { token });
}

export function createAllowlistEntry(
  token: string,
  payload: AllowlistCreate,
): Promise<AllowlistOut> {
  return request<AllowlistOut>('/allowlist', {
    method: 'POST',
    token,
    body: payload,
  });
}

export function deleteAllowlistEntry(
  token: string,
  allowedId: number,
): Promise<{ allowed_id: number; deleted: boolean }> {
  return request<{ allowed_id: number; deleted: boolean }>(`/allowlist/${allowedId}`, {
    method: 'DELETE',
    token,
  });
}

export async function uploadEmail(token: string, file: File): Promise<EmailUploadOut> {
  const form = new FormData();
  form.append('file', file, file.name);
  let response: Response;
  try {
    response = await fetch(`${API_BASE}/emails/upload`, {
      method: 'POST',
      headers: { Accept: 'application/json', Authorization: `Bearer ${token}` },
      body: form,
    });
  } catch {
    throw new ApiError('Could not reach the API', 0);
  }
  if (!response.ok) {
    throw new ApiError(await readErrorDetail(response), response.status);
  }
  return (await response.json()) as EmailUploadOut;
}
