import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { AdminPage } from './AdminPage';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const accountPayload = {
  account_id: 1,
  provider: 'imap',
  address: 'inbox@example.com',
  auth_type: 'password',
  last_sync: null,
  status: 'active',
  has_secret: true,
};

const referencePayload = {
  page_id: 5,
  brand: 'PayPal',
  login_url: 'https://www.paypal.com/signin',
  allowed_domains: ['paypal.com'],
  has_screenshot: true,
};

const statusPayload = {
  status: 'ok',
  version: '0.1.0',
  dependencies: { database: 'ok', redis: 'unavailable' },
  account_count: 2,
  last_sync: '2026-12-20T14:02:00',
};

describe('AdminPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
    window.location.hash = '';
  });

  it('lists accounts, creates one and queues a sync', async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === '/api/v1/accounts' && (init?.method ?? 'GET') === 'GET') {
          return jsonResponse([accountPayload]);
        }
        if (url === '/api/v1/accounts' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              ...accountPayload,
              account_id: 2,
              address: body.address,
              provider: body.provider,
              auth_type: body.auth_type,
            },
            201,
          );
        }
        if (url === '/api/v1/accounts/1/sync' && init?.method === 'POST') {
          return jsonResponse({ account_id: 1, status: 'queued' }, 202);
        }
        if (url === '/api/v1/gmail/connect' && init?.method === 'POST') {
          return jsonResponse({
            authorize_url: 'https://accounts.google.com/o/oauth2/v2/auth?state=abc',
          });
        }
        return jsonResponse({ detail: 'Not found' }, 404);
      });

    render(<AdminPage token="admin-token" onUnauthorized={vi.fn()} />);
    await waitFor(() => expect(screen.getByTestId('account-row-1')).toHaveTextContent('inbox@example.com'));
    expect(screen.getByTestId('account-row-1')).toHaveTextContent(/secret saved/i);
    expect(screen.queryByText(/imap-app-password/)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /sync now/i }));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/Sync queued for inbox@example.com/i));

    // Gmail is not offered as a raw-token form; it connects through Google OAuth.
    expect(
      Array.from(screen.getByLabelText(/^provider$/i).querySelectorAll('option')).map(
        (option) => (option as HTMLOptionElement).value,
      ),
    ).toEqual(['imap', 'eml']);
    expect(screen.queryByLabelText(/oauth token/i)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText(/mailbox address/i), 'new@example.com');
    await user.type(screen.getByLabelText(/imap app password/i), 'super-secret-token');
    await user.click(screen.getByRole('button', { name: /add account/i }));
    await waitFor(() => expect(screen.getByText(/Added imap account new@example.com/i)).toBeInTheDocument());

    const createCall = fetchMock.mock.calls.find(
      ([url, init]) => String(url) === '/api/v1/accounts' && init?.method === 'POST',
    );
    expect(createCall).toBeTruthy();
    expect(JSON.parse(String(createCall?.[1]?.body))).toEqual({
      provider: 'imap',
      address: 'new@example.com',
      auth_type: 'password',
      secret: 'super-secret-token',
    });
    expect(screen.getByLabelText(/imap app password/i)).toHaveValue('');
    // The secret is never rendered back to the page.
    expect(document.body.textContent).not.toContain('super-secret-token');
  });

  it('connects Gmail through the OAuth authorize URL without asking for a password', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === '/api/v1/accounts' && (init?.method ?? 'GET') === 'GET') {
        return jsonResponse([]);
      }
      if (url === '/api/v1/gmail/connect' && init?.method === 'POST') {
        return jsonResponse({
          authorize_url: 'https://accounts.google.com/o/oauth2/v2/auth?state=oauth-state',
        });
      }
      return jsonResponse({ detail: 'Not found' }, 404);
    });
    const navigateExternal = vi.fn();
    render(
      <AdminPage
        token="admin-token"
        onUnauthorized={vi.fn()}
        onNavigateExternal={navigateExternal}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('admin-gmail-connect')).toBeEnabled());
    expect(screen.queryByLabelText(/gmail.*password/i)).not.toBeInTheDocument();
    await user.click(screen.getByTestId('admin-gmail-connect'));
    await waitFor(() =>
      expect(navigateExternal).toHaveBeenCalledWith(
        'https://accounts.google.com/o/oauth2/v2/auth?state=oauth-state',
      ),
    );
    const call = fetchMock.mock.calls.find(([url]) => String(url) === '/api/v1/gmail/connect');
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ next: '/admin' });
  });

  it('manages reference pages and shows validation/API errors', async () => {
    const user = userEvent.setup();
    const pages: Array<typeof referencePayload> = [referencePayload];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === '/api/v1/reference-pages' && (init?.method ?? 'GET') === 'GET') {
        return jsonResponse(pages);
      }
      if (url === '/api/v1/reference-pages' && init?.method === 'POST') {
        const created = {
          ...referencePayload,
          page_id: 6,
          brand: 'Example Bank',
          login_url: 'https://bank.example/login',
          allowed_domains: ['bank.example', 'www.bank.example'],
        };
        pages.push(created);
        return jsonResponse(created, 201);
      }
      return jsonResponse({ detail: 'Not found' }, 404);
    });
    render(<AdminPage token="admin-token" onUnauthorized={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: /reference pages/i }));
    await waitFor(() => expect(screen.getByTestId('reference-row-5')).toHaveTextContent('PayPal'));
    expect(screen.getByTestId('reference-row-5')).toHaveTextContent(/screenshot saved/i);

    await user.type(screen.getByLabelText(/brand name/i), 'Example Bank');
    await user.type(screen.getByLabelText(/login page url/i), 'https://bank.example/login');
    await user.type(screen.getByLabelText(/allowed domains/i), 'bank.example, www.bank.example');
    await user.click(screen.getByRole('button', { name: /add reference page/i }));
    await waitFor(() => expect(screen.getByText(/Added reference page for Example Bank/i)).toBeInTheDocument());
    expect(screen.getByTestId('reference-row-6')).toHaveTextContent('bank.example, www.bank.example');
  });

  it('shows system status and dependency states', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === '/api/v1/status') {
        return jsonResponse(statusPayload);
      }
      return jsonResponse([]);
    });
    render(<AdminPage token="admin-token" onUnauthorized={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: /system status/i }));
    await waitFor(() => expect(screen.getByTestId('system-status')).toHaveTextContent('ok'));
    expect(screen.getByTestId('dependency-database')).toHaveTextContent('ok');
    expect(screen.getByTestId('dependency-redis')).toHaveTextContent('unavailable');
    expect(screen.getByText(/Accounts: 2/)).toBeInTheDocument();
  });

  it('hides admin nav for analysts and blocks direct admin routes', async () => {
    window.localStorage.setItem('aetd.token', 'analyst-token');
    window.localStorage.setItem(
      'aetd.user',
      JSON.stringify({ analyst_id: 4, name: 'Asha Analyst', email: 'analyst@example.org', role: 'user' }),
    );
    window.location.hash = '#/admin';
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).startsWith('/api/v1/reports')) {
        return jsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
      }
      return jsonResponse({ detail: 'Forbidden' }, 403);
    });
    render(<App />);
    await waitFor(() =>
      expect(screen.getByText(/Admin access required/i)).toBeInTheDocument(),
    );
    expect(screen.queryByRole('button', { name: /^admin$/i })).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith(
      '/api/v1/accounts',
      expect.objectContaining({ method: 'GET' }),
    );
  });

  it('shows admin nav for admins and opens the control room', async () => {
    const user = userEvent.setup();
    window.localStorage.setItem('aetd.token', 'admin-token');
    window.localStorage.setItem(
      'aetd.user',
      JSON.stringify({ analyst_id: 1, name: 'Ada Admin', email: 'admin@example.org', role: 'admin' }),
    );
    window.location.hash = '#/reports';
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url === '/api/v1/accounts') {
        return jsonResponse([accountPayload]);
      }
      if (url.startsWith('/api/v1/reports')) {
        return jsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
      }
      return jsonResponse({ detail: 'Not found' }, 404);
    });
    render(<App />);
    const adminLink = screen.getByRole('button', { name: /^admin$/i });
    await user.click(adminLink);
    await waitFor(() => expect(screen.getByTestId('admin-page')).toBeInTheDocument());
    expect(window.location.hash).toBe('#/admin');
    await waitFor(() => expect(screen.getByTestId('account-row-1')).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/accounts',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer admin-token' }),
      }),
    );
  });
});
