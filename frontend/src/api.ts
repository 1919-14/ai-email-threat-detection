import type {
  AccountCreatePayload,
  AccountOut,
  AccountSyncOut,
  ComposeRequest,
  EmailUploadOut,
  ExplanationOut,
  FeedbackLabel,
  FeedbackOut,
  LoginResponse,
  ReferencePageCreatePayload,
  ReferencePageOut,
  ReplyRequest,
  ReportDetail,
  ReportListOut,
  RiskLevel,
  SendResponse,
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
  method?: 'GET' | 'POST';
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
