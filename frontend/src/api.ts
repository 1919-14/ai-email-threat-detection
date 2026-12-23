import type {
  EmailUploadOut,
  LoginResponse,
  ReportDetail,
  ReportListOut,
  RiskLevel,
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
