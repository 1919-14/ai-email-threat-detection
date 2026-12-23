import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const userPayload = {
  analyst_id: 4,
  name: 'Asha Analyst',
  email: 'analyst@example.org',
  role: 'analyst',
};

const loginPayload = {
  access_token: 'jwt-token-123',
  token_type: 'bearer',
  user: userPayload,
};

const listPayload = {
  items: [
    {
      report_id: 7,
      email_id: 3,
      subject: 'URGENT: Your account will be suspended',
      sender: 'Account Security <security@paypa1.example>',
      received_at: '2026-12-20T14:02:00',
      risk_score: 85,
      risk_level: 'critical',
      is_incomplete: true,
      created_at: '2026-12-20T14:03:00',
    },
  ],
  total: 1,
  limit: 20,
  offset: 0,
};

const detailPayload = {
  ...listPayload.items[0],
  summary: 'Risk 85.00 (critical) [INCOMPLETE].',
  modules: [
    {
      module: 'text',
      status: 'ok',
      label: 'malicious',
      score: 0.9,
      model_version: 'rules-v0',
      evidence: [
        { code: 'text_credential_request', severity: 'high', detail: 'verify your password' },
      ],
    },
    {
      module: 'link',
      status: 'failed',
      label: 'incomplete',
      score: 0,
      model_version: 'rules-v0',
      evidence: [{ code: 'analyzer_error', severity: 'high', detail: 'Analyzer raised RuntimeError' }],
    },
    {
      module: 'image',
      status: 'skipped',
      label: 'not_applicable',
      score: 0,
      model_version: 'rules-v0',
      evidence: [],
    },
    {
      module: 'document',
      status: 'skipped',
      label: 'not_applicable',
      score: 0,
      model_version: 'rules-v0',
      evidence: [],
    },
  ],
  email: {
    email_id: 3,
    account_id: 1,
    message_id: '<phish@paypa1.example>',
    subject: 'URGENT: Your account will be suspended',
    sender: 'Account Security <security@paypa1.example>',
    received_at: '2026-12-20T14:02:00',
    status: 'done',
    parse_error: null,
    report: { report_id: 7, risk_score: 85, risk_level: 'critical', is_incomplete: true },
    body: 'Please verify your account.',
    links: [],
    attachments: [],
  },
};

function mockApi() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    if (url === '/api/v1/auth/login') {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        email?: string;
        password?: string;
      };
      if (body.password === 'wrong-password') {
        return jsonResponse({ detail: 'Invalid email or password' }, 401);
      }
      return jsonResponse(loginPayload);
    }
    if (url === '/api/v1/reports/7') {
      return jsonResponse(detailPayload);
    }
    if (url.startsWith('/api/v1/reports')) {
      return jsonResponse(listPayload);
    }
    return jsonResponse({ detail: 'Not found' }, 404);
  });
}

describe('App', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.location.hash = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
    window.location.hash = '';
  });

  it('shows the login screen when signed out', () => {
    mockApi();
    render(<App />);

    expect(screen.getByRole('heading', { name: /analyst login/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: /open the casebook/i })).toBeInTheDocument();
  });

  it('logs in, lists reports, opens an INCOMPLETE report detail and signs out', async () => {
    const fetchMock = mockApi();
    const user = userEvent.setup();
    render(<App />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'correct-password');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() =>
      expect(screen.getByText('URGENT: Your account will be suspended')).toBeInTheDocument(),
    );
    expect(screen.getByText('Asha Analyst')).toBeInTheDocument();
    expect(window.localStorage.getItem('aetd.token')).toBe('jwt-token-123');
    expect(window.location.hash).toBe('#/reports');

    // Open the report detail from the list.
    await user.click(screen.getByTestId('report-row-7'));
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /urgent: your account/i })).toBeInTheDocument(),
    );
    expect(window.location.hash).toBe('#/reports/7');
    expect(screen.getByRole('alert')).toHaveTextContent(/INCOMPLETE ANALYSIS/i);
    expect(screen.getByText('Please verify your account.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 3, name: /link analysis/i })).toBeInTheDocument();

    // Back to the list.
    await user.click(screen.getByRole('button', { name: /back to reports/i }));
    await waitFor(() => expect(window.location.hash).toBe('#/reports'));
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /threat reports/i })).toBeInTheDocument(),
    );

    // Sign out clears the stored session and returns to login.
    await user.click(screen.getByRole('button', { name: /sign out/i }));
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /analyst login/i })).toBeInTheDocument(),
    );
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/auth/login',
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('shows bad-credential errors and stays signed out', async () => {
    mockApi();
    const user = userEvent.setup();
    render(<App />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'wrong-password');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid email or password'),
    );
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
  });

  it('restores a stored session and opens a report hash route directly', async () => {
    window.localStorage.setItem('aetd.token', 'stored-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/reports/7';
    const fetchMock = mockApi();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /urgent: your account/i })).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/reports/7',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer stored-token' }),
      }),
    );
  });

  it('returns to login when the stored token is rejected with 401', async () => {
    window.localStorage.setItem('aetd.token', 'expired-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /analyst login/i })).toBeInTheDocument(),
    );
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
  });
});
