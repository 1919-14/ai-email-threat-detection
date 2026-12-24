import { render, screen, waitFor, within } from '@testing-library/react';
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
  role: 'user',
};

const loginPayload = {
  access_token: 'jwt-token-123',
  token_type: 'bearer',
  user: userPayload,
};

const reportBrief = {
  report_id: 7,
  risk_score: 85,
  risk_level: 'critical',
  is_incomplete: true,
};

const emailDetailPayload = {
  email_id: 3,
  account_id: 1,
  message_id: '<phish@paypa1.example>',
  subject: 'URGENT: Your account will be suspended',
  sender: 'Account Security <security@paypa1.example>',
  received_at: '2026-12-20T14:02:00',
  status: 'done',
  parse_error: null,
  folder: 'quarantine',
  snippet: 'Please verify your account.',
  is_read: false,
  read_at: null,
  recipients: null,
  report: reportBrief,
  body: 'Please verify your account.',
  sender_ip: null,
  sender_geo: null,
  auth_results: { spf: 'fail', dkim: 'none', dmarc: 'fail' },
  header_anomalies: [],
  links: [],
  attachments: [],
  gmail_thread_id: 'thread-1',
};

const emailListPayload = {
  items: [emailDetailPayload],
  total: 1,
  limit: 25,
  offset: 0,
};

const reportDetailPayload = {
  report_id: 7,
  email_id: 3,
  subject: 'URGENT: Your account will be suspended',
  sender: 'Account Security <security@paypa1.example>',
  received_at: '2026-12-20T14:02:00',
  risk_score: 85,
  risk_level: 'critical',
  is_incomplete: true,
  created_at: '2026-12-20T14:03:00',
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
  email: emailDetailPayload,
};

const foldersPayload = [
  { key: 'inbox', name: 'Inbox', label_name: null, count: 2, unread_count: 1 },
  { key: 'sent', name: 'Sent', label_name: 'SENT', count: 1, unread_count: 0 },
  { key: 'special_queue', name: 'Special Queue', label_name: 'Special-Queue', count: 0, unread_count: 0 },
  { key: 'verified', name: 'AI-Verified', label_name: 'AI-Verified', count: 1, unread_count: 1 },
  { key: 'quarantine', name: 'AI-Quarantine', label_name: 'AI-Quarantine', count: 1, unread_count: 1 },
  { key: 'spam', name: 'Spam', label_name: 'Spam', count: 0, unread_count: 0 },
];

const gmailStatusPayload = {
  connected: true,
  required_scopes: [],
  accounts: [
    {
      account_id: 1,
      address: 'analyst@example.org',
      gmail_account_id: 'sub-1',
      granted_scopes: ['https://www.googleapis.com/auth/gmail.modify'],
      status: 'active',
      sync_status: 'idle',
      token_expires_at: null,
      watch_expires_at: null,
      last_error: null,
    },
  ],
};

function mockApi(
  options: { exchangeError?: boolean; gmailStatus?: unknown } = {},
) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    if (url === '/api/v1/auth/google/status') {
      return jsonResponse({ configured: true });
    }
    if (url === '/api/v1/auth/google/exchange' && method === 'POST') {
      if (options.exchangeError) {
        return jsonResponse({ detail: 'Invalid or expired Google sign-in request' }, 400);
      }
      return jsonResponse(loginPayload);
    }
    if (url === '/api/v1/folders') {
      return jsonResponse(foldersPayload);
    }
    if (url === '/api/v1/gmail/status') {
      return jsonResponse(options.gmailStatus ?? gmailStatusPayload);
    }
    if (url === '/api/v1/gmail/accounts/1/sync' && method === 'POST') {
      return jsonResponse({ account_id: 1, status: 'queued' }, 202);
    }
    if (url === '/api/v1/emails/3/read' && method === 'POST') {
      return jsonResponse({ email_id: 3, is_read: true, read_at: '2026-12-20T14:10:00' });
    }
    if (url === '/api/v1/emails/3/unread' && method === 'POST') {
      return jsonResponse({ email_id: 3, is_read: false, read_at: null });
    }
    if (url === '/api/v1/emails/3' && method === 'GET') {
      return jsonResponse(emailDetailPayload);
    }
    if (url.startsWith('/api/v1/emails') && method === 'GET') {
      return jsonResponse(emailListPayload);
    }
    if (url === '/api/v1/reports/7' && method === 'GET') {
      return jsonResponse(reportDetailPayload);
    }
    if (url.startsWith('/api/v1/reports')) {
      return jsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
    }
    if (url === '/api/v1/soc/overview') {
      return jsonResponse({
        emails_total: 0,
        emails_processed: 0,
        reports_total: 0,
        incomplete_reports: 0,
        high_critical: 0,
        inbox: 0,
        special_queue: 0,
        verified: 0,
        quarantined: 0,
        spam: 0,
        custom_folders: 0,
        allowlisted: 0,
        failed_modules: 0,
        accounts_total: 0,
        gmail_connected: 0,
        sync_errors: 0,
        watch_active: 0,
        audit_events: 0,
        last_sync: null,
      });
    }
    if (url.startsWith('/api/v1/soc/threats')) {
      return jsonResponse({ items: [], total: 0, limit: 15, offset: 0 });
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

  it('shows the Google sign-in screen when signed out', () => {
    mockApi();
    render(<App />);

    expect(screen.getByRole('heading', { name: /sign in to mailsketch/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: /open the casebook/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /sign in with google/i })).toBeInTheDocument();
  });

  it('logs in with Google OAuth, opens the Gmail-like inbox, reader with Forensic Diagnosis and signs out', async () => {
    window.location.hash = '#/oauth?code=single-use-code&next=%2Finbox';
    const fetchMock = mockApi();
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    expect(screen.getByText('Asha Analyst')).toBeInTheDocument();
    expect(window.localStorage.getItem('aetd.token')).toBe('jwt-token-123');
    expect(window.location.hash).toBe('#/inbox');
    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    expect(screen.getByTestId('mail-row-3')).toHaveTextContent(
      'URGENT: Your account will be suspended',
    );
    expect(screen.getByTestId('mail-row-3')).toHaveAttribute('data-read', 'false');
    expect(screen.getByTestId('unread-quarantine')).toHaveTextContent('1');
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/emails?folder=inbox'),
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer jwt-token-123' }),
      }),
    );
    expect(screen.getByTestId('gmail-connected')).toBeInTheDocument();
    // A stale/never-synced Gmail account auto-queues a sync without clicking Sync now.
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/gmail/accounts/1/sync',
        expect.objectContaining({ method: 'POST' }),
      ),
    );

    // Open the reader from the inbox row; opening marks it read and refreshes folder counts.
    const foldersCallsBeforeRead = fetchMock.mock.calls.filter(
      ([url]) => String(url) === '/api/v1/folders',
    ).length;
    await user.click(screen.getByTestId('mail-row-3'));
    await waitFor(() =>
      expect(
        screen.getByRole('heading', { level: 1, name: /urgent: your account/i }),
      ).toBeInTheDocument(),
    );
    expect(window.location.hash).toBe('#/emails/3');
    expect(screen.getByTestId('email-body')).toHaveTextContent('Please verify your account.');
    // Forensic report starts closed with score/category + INCOMPLETE, content is visible first.
    expect(screen.getByTestId('forensic-collapsed')).toHaveTextContent(/INCOMPLETE · not fully verified/i);
    expect(screen.queryByTestId('forensic-diagnosis')).not.toBeInTheDocument();
    await user.click(screen.getByTestId('forensic-toggle'));
    expect(screen.getByTestId('forensic-diagnosis')).toBeInTheDocument();
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent(/needs caution/i);
    expect(screen.getByTestId('forensic-incomplete')).toHaveTextContent(/NOT fully verified/i);
    expect(screen.getByRole('heading', { level: 3, name: /link analysis/i })).toBeInTheDocument();
    expect(screen.getAllByText(/verify your password/i).length).toBeGreaterThan(0);
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.filter(([url]) => String(url) === '/api/v1/folders').length,
      ).toBeGreaterThan(foldersCallsBeforeRead),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/3/read',
      expect.objectContaining({ method: 'POST' }),
    );

    // Back to the inbox and then sign out.
    await user.click(screen.getByRole('button', { name: /back to inbox/i }));
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /ai-quarantine/i })).toBeInTheDocument(),
    );
    await user.click(screen.getByRole('button', { name: /sign out/i }));
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /sign in to mailsketch/i })).toBeInTheDocument(),
    );
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
  });

  it('shows only Google sign-in when signed out (no email/password form)', () => {
    mockApi();
    render(<App />);

    expect(screen.getByRole('button', { name: /sign in with google/i })).toBeInTheDocument();
    expect(screen.queryByLabelText(/email/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /sign in with password/i }),
    ).not.toBeInTheDocument();
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
  });

  it('restores a stored session and opens a reader hash route directly', async () => {
    window.localStorage.setItem('aetd.token', 'stored-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/emails/3';
    const fetchMock = mockApi();
    render(<App />);

    await waitFor(() =>
      expect(
        screen.getByRole('heading', { level: 1, name: /urgent: your account/i }),
      ).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/3',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer stored-token' }),
      }),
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
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === '/api/v1/auth/google/status') {
        return jsonResponse({ configured: true });
      }
      return jsonResponse({ detail: 'Not authenticated' }, 401);
    });
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /sign in to mailsketch/i })).toBeInTheDocument(),
    );
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
  });

  it('exchanges the OAuth callback code, stores the session and honors the safe next path', async () => {
    window.location.hash = '#/oauth?code=single-use-code&next=%2Finbox%3Fgmail%3Dconnected';
    const fetchMock = mockApi();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/auth/google/exchange',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ code: 'single-use-code' }),
      }),
    );
    expect(window.localStorage.getItem('aetd.token')).toBe('jwt-token-123');
    expect(window.location.hash).toBe('#/inbox?gmail=connected');
    expect(screen.getByTestId('gmail-connected-notice')).toHaveTextContent(/Gmail connected/i);
  });

  it('shows an OAuth callback error and returns to the login form', async () => {
    window.location.hash = '#/oauth?code=bad-code&next=%2Finbox';
    mockApi({ exchangeError: true });
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent(/invalid or expired google sign-in/i),
    );
    expect(window.localStorage.getItem('aetd.token')).toBeNull();
    await user.click(screen.getByRole('button', { name: /back to sign in/i }));
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /sign in to mailsketch/i })).toBeInTheDocument(),
    );
  });

  it('hides admin navigation for regular users and blocks the admin route', async () => {
    window.localStorage.setItem('aetd.token', 'user-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/admin';
    mockApi();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByText(/Admin access required/i)).toBeInTheDocument(),
    );
    expect(screen.queryByRole('button', { name: /^admin$/i })).not.toBeInTheDocument();
    const layout = screen.getByTestId('mail-layout');
    expect(within(layout).queryByText('Control room')).not.toBeInTheDocument();
  });

  it('hides the SOC toggle for regular users and blocks the SOC route', async () => {
    window.localStorage.setItem('aetd.token', 'user-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/soc';
    const fetchMock = mockApi();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByText(/SOC access required/i)).toBeInTheDocument(),
    );
    expect(screen.queryByTestId('soc-toggle')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith(
      '/api/v1/soc/overview',
      expect.anything(),
    );
  });

  it('opens Settings from the sidebar, applies a theme and persists reading preferences', async () => {
    window.localStorage.setItem('aetd.token', 'user-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/inbox';
    const fetchMock = mockApi();
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    expect(screen.getByTestId('mail-layout')).toHaveAttribute('data-theme', 'contrast');
    await user.click(screen.getByTestId('settings-link'));
    await waitFor(() => expect(screen.getByTestId('settings-page')).toBeInTheDocument());
    expect(window.location.hash).toBe('#/settings');
    await user.click(screen.getByTestId('theme-option-sketch'));
    expect(screen.getByTestId('mail-layout')).toHaveAttribute('data-theme', 'sketch');
    expect(window.localStorage.getItem('aetd.preferences')).toContain('"theme":"sketch"');
    await user.click(screen.getByTestId('pref-mark-read-on-open'));
    expect(window.localStorage.getItem('aetd.preferences')).toContain('"markReadOnOpen":false');
    await user.click(screen.getByRole('button', { name: /back to inbox/i }));
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    await user.click(screen.getByTestId('mail-row-3'));
    await waitFor(() =>
      expect(
        screen.getByRole('heading', { level: 1, name: /urgent: your account/i }),
      ).toBeInTheDocument(),
    );
    expect(screen.getByTestId('reader-read-state')).toHaveTextContent('Unread');
    expect(fetchMock).not.toHaveBeenCalledWith(
      '/api/v1/emails/3/read',
      expect.anything(),
    );
  });

  it('opens the Analyse custom mail dialog from the sidebar instead of an inbox bar', async () => {
    window.localStorage.setItem('aetd.token', 'user-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/inbox';
    mockApi();
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    expect(screen.queryByLabelText(/upload an email/i)).not.toBeInTheDocument();
    await user.click(screen.getByTestId('analyse-custom-mail'));
    expect(screen.getByRole('dialog')).toHaveTextContent(/Analyse custom mail/i);
    await user.click(screen.getByRole('button', { name: /close analyse custom mail/i }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('lets an admin toggle into the SOC view and back to the inbox', async () => {
    const adminPayload = {
      analyst_id: 1,
      name: 'Ada Admin',
      email: 'admin@example.org',
      role: 'admin',
    };
    window.localStorage.setItem('aetd.token', 'admin-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(adminPayload));
    window.location.hash = '#/inbox';
    const fetchMock = mockApi();
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    const toggle = screen.getByTestId('soc-toggle');
    expect(toggle).toHaveTextContent(/SOC view/i);
    await user.click(toggle);
    await waitFor(() => expect(screen.getByTestId('soc-dashboard')).toBeInTheDocument());
    expect(window.location.hash).toBe('#/soc');
    expect(screen.getByRole('heading', { level: 1, name: /SOC control room/i })).toBeInTheDocument();
    expect(screen.getByTestId('soc-toggle')).toHaveTextContent(/Back to inbox/i);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/soc/overview',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer admin-token' }),
      }),
    );

    await user.click(screen.getByTestId('soc-toggle'));
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeInTheDocument(),
    );
    expect(window.location.hash).toBe('#/inbox');
  });


  it('shows a persistent sync loading bar with x of y emails synced', async () => {
    window.localStorage.setItem('aetd.token', 'user-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/inbox';
    mockApi({
      gmailStatus: {
        connected: true,
        required_scopes: [],
        pending_analysis: 0,
        accounts: [
          {
            ...gmailStatusPayload.accounts[0],
            sync_status: 'syncing',
            sync_phase: 'syncing',
            sync_total: 86,
            sync_processed: 12,
          },
        ],
      },
    });
    render(<App />);
    await waitFor(() => expect(screen.getByTestId('sync-progress-bar')).toBeInTheDocument());
    const bar = screen.getByTestId('sync-progress-bar');
    expect(bar).toHaveTextContent('Syncing Gmail from analyst@example.org ? 12 of 86 emails synced');
    expect(bar).toHaveTextContent('14%');
    expect(bar).toHaveAttribute('data-phase', 'syncing');
    expect(screen.getByTestId('sync-progress-fill')).toHaveStyle({ width: '14%' });
  });

  it('shows analysis progress when synced mail is being analysed one by one', async () => {
    window.localStorage.setItem('aetd.token', 'user-token');
    window.localStorage.setItem('aetd.user', JSON.stringify(userPayload));
    window.location.hash = '#/inbox';
    mockApi({
      gmailStatus: {
        connected: true,
        required_scopes: [],
        pending_analysis: 5,
        accounts: [
          {
            ...gmailStatusPayload.accounts[0],
            sync_status: 'syncing',
            sync_phase: 'analysing',
            sync_total: 86,
            sync_processed: 86,
            analysis_total: 10,
            analysis_processed: 3,
          },
        ],
      },
    });
    render(<App />);
    await waitFor(() => expect(screen.getByTestId('sync-progress-bar')).toBeInTheDocument());
    const bar = screen.getByTestId('sync-progress-bar');
    expect(bar).toHaveTextContent('Analysing mail from analyst@example.org ? 3 of 10 analysed');
    expect(bar).toHaveAttribute('data-phase', 'analysing');
    expect(bar).toHaveTextContent('30%');
  });
});
