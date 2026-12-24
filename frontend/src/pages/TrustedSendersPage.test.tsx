import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { TrustedSendersPage } from './TrustedSendersPage';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const existingEntry = {
  allowed_id: 11,
  user_id: 4,
  owner_email: 'me@example.org',
  kind: 'domain' as const,
  value: 'bank.example',
  note: 'My bank',
  created_at: '2026-12-20T10:00:00',
};

describe('TrustedSendersPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('lists, adds and removes allowlist entries with clear future-mail notice', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/allowlist' && method === 'GET') {
        return jsonResponse([existingEntry]);
      }
      if (url === '/api/v1/allowlist' && method === 'POST') {
        const body = JSON.parse(String(init?.body)) as {
          kind: string;
          value: string;
          note?: string | null;
        };
        return jsonResponse(
          {
            allowed_id: 12,
            user_id: 4,
            owner_email: 'me@example.org',
            kind: body.kind,
            value: body.value,
            note: body.note ?? null,
            created_at: '2026-12-21T10:00:00',
          },
          201,
        );
      }
      if (url === '/api/v1/allowlist/11' && method === 'DELETE') {
        return jsonResponse({ allowed_id: 11, deleted: true });
      }
      return jsonResponse({ detail: 'Not found' }, 404);
    });
    const user = userEvent.setup();
    render(
      <TrustedSendersPage token="test-token" userEmail="me@example.org" onUnauthorized={vi.fn()} />,
    );

    await waitFor(() =>
      expect(screen.getByTestId('allowlist-row-11')).toHaveTextContent('bank.example'),
    );
    expect(screen.getByTestId('allowlist-row-11')).toHaveTextContent('My bank');

    await user.selectOptions(screen.getByLabelText(/^type$/i), 'email');
    await user.type(screen.getByLabelText(/email address/i), 'alerts@bank.example');
    await user.type(screen.getByLabelText(/note \(optional\)/i), 'Fraud alerts');
    await user.click(screen.getByRole('button', { name: /add to special queue/i }));
    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent(
        /alerts@bank\.example added to Special Queue/i,
      ),
    );
    const postCall = fetchMock.mock.calls.find(
      ([url, init]) => String(url) === '/api/v1/allowlist' && init?.method === 'POST',
    );
    expect(JSON.parse(String(postCall?.[1]?.body))).toEqual({
      kind: 'email',
      value: 'alerts@bank.example',
      note: 'Fraud alerts',
    });

    await user.click(screen.getByRole('button', { name: /remove bank\.example/i }));
    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent(/bank\.example removed/i),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/allowlist/11',
      expect.objectContaining({ method: 'DELETE' }),
    );
  });

  it('handles duplicate additions and hides remove for other owners', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/allowlist' && method === 'GET') {
        return jsonResponse([
          { ...existingEntry, allowed_id: 20, owner_email: 'someone.else@example.org' },
        ]);
      }
      if (url === '/api/v1/allowlist' && method === 'POST') {
        return jsonResponse({ detail: 'Sender or domain is already in the Special Queue' }, 409);
      }
      return jsonResponse({ detail: 'Unauthorized' }, 401);
    });
    const user = userEvent.setup();
    render(
      <TrustedSendersPage token="test-token" userEmail="me@example.org" onUnauthorized={vi.fn()} />,
    );
    await waitFor(() =>
      expect(screen.getByTestId('allowlist-row-20')).toHaveTextContent(
        'owner someone.else@example.org',
      ),
    );
    expect(screen.queryByRole('button', { name: /remove bank\.example/i })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText(/email address/i), 'dup@bank.example');
    await user.click(screen.getByRole('button', { name: /add to special queue/i }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent(/already in your special queue/i),
    );
  });
});
