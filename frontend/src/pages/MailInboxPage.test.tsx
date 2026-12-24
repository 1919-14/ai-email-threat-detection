import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MailInboxPage } from './MailInboxPage';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const emailPage = {
  items: [
    {
      email_id: 3,
      account_id: 1,
      message_id: '<phish@paypa1.example>',
      subject: 'URGENT: Your account will be suspended',
      sender: 'Account Security <security@paypa1.example>',
      received_at: '2026-12-20T14:02:00',
      status: 'done',
      parse_error: null,
      folder: 'quarantine',
      snippet: 'Please verify your account right now...',
      report: { report_id: 7, risk_score: 85, risk_level: 'critical', is_incomplete: true },
    },
    {
      email_id: 4,
      account_id: 1,
      message_id: '<pending@example.com>',
      subject: 'Waiting for analysis',
      sender: 'new@example.com',
      received_at: null,
      status: 'parsed',
      parse_error: null,
      folder: 'quarantine',
      snippet: null,
      report: null,
    },
  ],
  total: 30,
  limit: 25,
  offset: 25,
};

describe('MailInboxPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('loads the selected folder/search/offset and opens a message row', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(emailPage));
    const navigate = vi.fn();
    const onUnauthorized = vi.fn();
    const user = userEvent.setup();
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?folder=quarantine&q=invoice&offset=25"
        navigate={navigate}
        onUnauthorized={onUnauthorized}
      />,
    );

    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails?folder=quarantine&search=invoice&limit=25&offset=25',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
    expect(screen.getByRole('heading', { level: 1, name: /ai-quarantine/i })).toBeInTheDocument();
    expect(screen.getByTestId('mail-row-3')).toHaveTextContent('INCOMPLETE');
    expect(screen.getByTestId('mail-row-3')).toHaveTextContent('Please verify your account');
    expect(screen.getByTestId('mail-row-4')).toHaveTextContent(/Analysing/i);
    expect(screen.getByText(/Showing 26–27 of 30/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /previous/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /next/i })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: /previous/i }));
    expect(navigate).toHaveBeenCalledWith('/inbox?folder=quarantine&q=invoice');

    await user.click(screen.getByTestId('mail-row-3'));
    expect(navigate).toHaveBeenCalledWith('/emails/3');
  });

  it('shows an empty search state and retries an API failure', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValueOnce(new Error('connection refused'))
      .mockResolvedValueOnce(
        jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }),
      );
    const user = userEvent.setup();
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?q=missing"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );

    await waitFor(() => expect(screen.getByText('Could not load mail')).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: /try again/i }));
    await waitFor(() => expect(screen.getByText(/No mail matches this search/i)).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('redirects to login on 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    const onUnauthorized = vi.fn();
    render(
      <MailInboxPage
        token="expired"
        route="/inbox"
        navigate={vi.fn()}
        onUnauthorized={onUnauthorized}
      />,
    );
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
  });

  it('uploads an .eml file and refreshes the inbox', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === '/api/v1/emails/upload') {
        return jsonResponse(
          {
            email_id: 9,
            account_id: 1,
            message_id: '<clean@example.org>',
            message_hash: 'abc123',
            status: 'parsed',
            duplicate: false,
            parse_error: null,
          },
          201,
        );
      }
      return jsonResponse({ items: [], total: 0, limit: 25, offset: 0 });
    });
    const user = userEvent.setup();
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByText(/No mail in Inbox yet/i)).toBeInTheDocument());
    const file = new File(['Subject: Hi\r\n\r\nHello'], 'clean.eml', {
      type: 'message/rfc822',
    });
    await user.upload(screen.getByLabelText(/upload an email \(\.eml\)/i), file);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() =>
      expect(screen.getByText(/Uploaded clean\.eml as email #9/)).toBeInTheDocument(),
    );
    const uploadCall = fetchMock.mock.calls.find(([url]) => String(url) === '/api/v1/emails/upload');
    expect(uploadCall?.[1]).toEqual(
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
  });
});
