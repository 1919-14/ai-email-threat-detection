import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SocDashboardPage } from './SocDashboardPage';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const overviewPayload = {
  emails_total: 20,
  emails_processed: 18,
  reports_total: 18,
  incomplete_reports: 2,
  high_critical: 5,
  inbox: 4,
  special_queue: 1,
  verified: 7,
  quarantined: 4,
  spam: 1,
  custom_folders: 0,
  allowlisted: 3,
  failed_modules: 2,
  accounts_total: 4,
  gmail_connected: 2,
  sync_errors: 1,
  watch_active: 2,
  audit_events: 9,
  last_sync: '2026-12-20T09:00:00',
};

const threatsPayload = {
  items: [
    {
      report_id: 7,
      email_id: 5,
      subject: 'Urgent account suspension',
      sender: 'Account Security <security@paypa1.example>',
      received_at: '2026-12-20T14:02:00',
      created_at: '2026-12-20T14:03:00',
      risk_score: 91,
      risk_level: 'critical',
      is_incomplete: true,
      folder: 'inbox',
      owner_email: 'first@example.com',
      account_address: 'first@gmail.example',
    },
    {
      report_id: 8,
      email_id: 6,
      subject: 'Project newsletter',
      sender: 'Priya <priya@example.org>',
      received_at: '2026-12-19T10:00:00',
      created_at: '2026-12-19T10:01:00',
      risk_score: 4,
      risk_level: 'low',
      is_incomplete: false,
      folder: 'verified',
      owner_email: 'second@example.com',
      account_address: '/data/mail/second',
    },
  ],
  total: 2,
  limit: 15,
  offset: 0,
};

const accountsPayload = [
  {
    account_id: 1,
    provider: 'gmail',
    address: 'first@gmail.example',
    auth_type: 'oauth',
    status: 'active',
    owner_user_id: 2,
    owner_email: 'first@example.com',
    last_sync: '2026-12-20T09:00:00',
    sync_status: 'error',
    last_error: 'gmail_error:http_503',
    watch_expires_at: '2026-12-25T09:00:00',
    watch_active: true,
    token_expires_at: '2026-12-20T10:00:00',
    has_gmail_tokens: true,
  },
  {
    account_id: 2,
    provider: 'eml',
    address: '/data/mail/second',
    auth_type: 'none',
    status: 'active',
    owner_user_id: 3,
    owner_email: 'second@example.com',
    last_sync: null,
    sync_status: 'idle',
    last_error: null,
    watch_expires_at: null,
    watch_active: false,
    token_expires_at: null,
    has_gmail_tokens: false,
  },
];

const allowlistPayload = [
  {
    allowed_id: 11,
    user_id: 2,
    owner_email: 'first@example.com',
    kind: 'domain',
    value: 'bank.example',
    note: 'My bank',
    created_at: '2026-12-20T10:00:00',
  },
];

const auditPayload = {
  items: [
    {
      audit_id: 3,
      user_id: 2,
      user_email: 'first@example.com',
      account_id: 1,
      account_address: 'first@gmail.example',
      action: 'quarantine',
      message_id: 'gm-1',
      labels_before: ['INBOX'],
      labels_after: ['AI-Quarantine'],
      result: 'ok',
      detail: 'changed',
      created_at: '2026-12-20T14:05:00',
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
};

function mockSocApi() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    if (url === '/api/v1/soc/overview') {
      return jsonResponse(overviewPayload);
    }
    if (url.startsWith('/api/v1/soc/threats')) {
      return jsonResponse(threatsPayload);
    }
    if (url === '/api/v1/soc/accounts-health') {
      return jsonResponse(accountsPayload);
    }
    if (url === '/api/v1/soc/allowlist') {
      return jsonResponse(allowlistPayload);
    }
    if (url.startsWith('/api/v1/soc/audit')) {
      return jsonResponse(auditPayload);
    }
    if (url === '/api/v1/emails/5/quarantine' && method === 'POST') {
      return jsonResponse({
        email_id: 5,
        folder: 'quarantine',
        action: 'quarantine',
        changed: true,
        labels_before: ['INBOX'],
        labels_after: ['AI-Quarantine'],
      });
    }
    return jsonResponse({ detail: 'Not found' }, 404);
  });
}

describe('SocDashboardPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders aggregate metrics, filters the global queue and applies quarantine overrides', async () => {
    const fetchMock = mockSocApi();
    const navigate = vi.fn();
    const user = userEvent.setup();
    render(
      <SocDashboardPage token="admin-token" navigate={navigate} onUnauthorized={vi.fn()} />,
    );

    await waitFor(() =>
      expect(screen.getByTestId('soc-metric-emails-processed')).toHaveTextContent('18'),
    );
    expect(screen.getByTestId('soc-metric-quarantined')).toHaveTextContent('4');
    expect(screen.getByTestId('soc-metric-allowlisted')).toHaveTextContent('3');
    expect(screen.getByTestId('soc-metric-failed-modules')).toHaveTextContent('2');
    expect(screen.getByTestId('soc-metric-incomplete')).toHaveTextContent('2');
    expect(screen.getByTestId('soc-metric-sync-errors')).toHaveTextContent('1');

    await waitFor(() =>
      expect(screen.getByTestId('soc-threat-row-5')).toHaveTextContent('Urgent account suspension'),
    );
    const firstRow = screen.getByTestId('soc-threat-row-5');
    expect(firstRow).toHaveTextContent('INCOMPLETE');
    expect(firstRow).toHaveTextContent('first@example.com');
    expect(screen.getByTestId('soc-threat-row-6')).toHaveTextContent('Project newsletter');

    await user.selectOptions(screen.getByLabelText(/risk level/i), 'critical');
    await user.selectOptions(screen.getByLabelText(/^incomplete$/i), 'true');
    await user.type(screen.getByLabelText(/^search$/i), 'urgent');
    await user.click(screen.getByRole('button', { name: /apply filters/i }));
    await waitFor(() => {
      const urls = fetchMock.mock.calls.map(([input]) => String(input));
      const filtered = urls.find(
        (url) => url.startsWith('/api/v1/soc/threats?') && url.includes('level=critical'),
      );
      expect(filtered).toBeTruthy();
      expect(filtered).toContain('incomplete=true');
      expect(filtered).toContain('search=urgent');
    });

    const filteredRow = await screen.findByTestId('soc-threat-row-5');
    await user.click(within(filteredRow).getByRole('button', { name: /^quarantine$/i }));
    await waitFor(() =>
      expect(screen.getByTestId('soc-action-notice')).toHaveTextContent(
        /Override applied: Urgent account suspension moved to AI-Quarantine/i,
      ),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/5/quarantine',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer admin-token' }),
      }),
    );

    const refreshedRow = await screen.findByTestId('soc-threat-row-5');
    await user.click(within(refreshedRow).getByRole('button', { name: /open report/i }));
    expect(navigate).toHaveBeenCalledWith('/emails/5');
  });

  it('shows account/sync health, allowlist oversight and the audit log tabs', async () => {
    const fetchMock = mockSocApi();
    const user = userEvent.setup();
    render(
      <SocDashboardPage token="admin-token" navigate={vi.fn()} onUnauthorized={vi.fn()} />,
    );
    await waitFor(() => expect(screen.getByTestId('soc-threat-row-5')).toBeInTheDocument());

    await user.click(screen.getByTestId('soc-tab-accounts'));
    await waitFor(() =>
      expect(screen.getByTestId('soc-account-row-1')).toHaveTextContent('first@gmail.example'),
    );
    expect(screen.getByTestId('soc-account-row-1')).toHaveTextContent(/sync: error/i);
    expect(screen.getByTestId('soc-account-row-1')).toHaveTextContent(/watch active/i);
    expect(screen.getByTestId('soc-account-row-1')).toHaveTextContent(
      /gmail_error:http_503/,
    );
    expect(screen.getByTestId('soc-account-row-1')).toHaveTextContent(
      /encrypted OAuth tokens stored/i,
    );
    expect(screen.getByTestId('soc-account-row-2')).toHaveTextContent(/watch inactive/i);
    expect(document.body.textContent).not.toContain('SECRET');

    await user.click(screen.getByTestId('soc-tab-allowlist'));
    await waitFor(() =>
      expect(screen.getByTestId('soc-allowlist-row-11')).toHaveTextContent('bank.example'),
    );
    expect(screen.getByTestId('soc-allowlist-row-11')).toHaveTextContent('first@example.com');
    expect(screen.getByTestId('soc-allowlist-row-11')).toHaveTextContent('domain + subdomains');

    await user.click(screen.getByTestId('soc-tab-audit'));
    await waitFor(() =>
      expect(screen.getByTestId('soc-audit-row-3')).toHaveTextContent('quarantine'),
    );
    expect(screen.getByTestId('soc-audit-row-3')).toHaveTextContent('first@example.com');
    expect(screen.getByTestId('soc-audit-row-3')).toHaveTextContent('[INBOX]');
    expect(screen.getByTestId('soc-audit-row-3')).toHaveTextContent('[AI-Quarantine]');

    await user.type(screen.getByLabelText(/^action$/i), 'quarantine');
    await user.selectOptions(screen.getByLabelText(/^result$/i), 'ok');
    await user.click(screen.getByRole('button', { name: /filter audit/i }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/soc/audit?action=quarantine&result=ok&limit=50&offset=0',
        expect.objectContaining({
          headers: expect.objectContaining({ Authorization: 'Bearer admin-token' }),
        }),
      ),
    );
  });

  it('calls onUnauthorized when SOC APIs answer 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    const onUnauthorized = vi.fn();
    render(
      <SocDashboardPage token="expired" navigate={vi.fn()} onUnauthorized={onUnauthorized} />,
    );
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
  });
});
