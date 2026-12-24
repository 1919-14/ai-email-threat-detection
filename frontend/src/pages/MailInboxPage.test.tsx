import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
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
      is_read: false,
      read_at: null,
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
      is_read: true,
      read_at: '2026-12-20T14:03:00',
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

  it('loads the selected folder/search/offset, shows unread vs read styling and opens a row', async () => {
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
    const unreadRow = screen.getByTestId('mail-row-3');
    expect(unreadRow).toHaveAttribute('data-read', 'false');
    expect(unreadRow).toHaveTextContent('UNREAD');
    expect(unreadRow).toHaveTextContent('INCOMPLETE');
    expect(unreadRow).toHaveTextContent('Please verify your account');
    const readRow = screen.getByTestId('mail-row-4');
    expect(readRow).toHaveAttribute('data-read', 'true');
    expect(readRow).toHaveTextContent('READ');
    expect(readRow).toHaveTextContent(/Analysing/i);
    expect(screen.getByText(/Showing 26–27 of 30/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /previous/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /next/i })).toBeDisabled();
    // The upload bar lives in the sidebar modal, not inside the inbox.
    expect(screen.queryByLabelText(/upload an email/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /previous/i }));
    expect(navigate).toHaveBeenCalledWith('/inbox?folder=quarantine&q=invoice');

    await user.click(screen.getByTestId('mail-row-3'));
    expect(navigate).toHaveBeenCalledWith('/emails/3');
  });

  it('applies unread/risk/INCOMPLETE filters through the route', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(emailPage));
    const navigate = vi.fn();
    const user = userEvent.setup();
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?status=unread&level=critical&incomplete=1"
        navigate={navigate}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails?folder=inbox&unread=true&level=critical&incomplete=true&limit=25&offset=0',
      expect.anything(),
    );
    expect(screen.getByLabelText(/read state/i)).toHaveValue('unread');
    expect(screen.getByLabelText(/risk level/i)).toHaveValue('critical');
    expect(screen.getByLabelText(/incomplete only/i)).toBeChecked();

    await user.selectOptions(screen.getByLabelText(/read state/i), 'read');
    expect(navigate).toHaveBeenCalledWith('/inbox?status=read&level=critical&incomplete=1');
    await user.selectOptions(screen.getByLabelText(/risk level/i), '');
    expect(navigate).toHaveBeenCalledWith('/inbox?status=unread&incomplete=1');

    navigate.mockClear();
    await user.click(screen.getByRole('button', { name: /clear filters/i }));
    expect(navigate).toHaveBeenCalledWith('/inbox');
  });

  it('shows an empty filtered state and retries an API failure', async () => {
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
    await waitFor(() =>
      expect(screen.getByText(/No mail matches these filters/i)).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('shows the loader bar while loading/refreshing and refreshes silently', async () => {
    let release: (value: Response) => void = () => {};
    const firstLoad = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockReturnValueOnce(firstLoad)
      .mockResolvedValue(jsonResponse(emailPage));
    const user = userEvent.setup();
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?folder=quarantine"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
        onMailboxChanged={vi.fn()}
      />,
    );
    expect(screen.getByTestId('mail-refresh-bar')).toBeInTheDocument();
    release(jsonResponse(emailPage));
    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    expect(screen.queryByTestId('mail-refresh-bar')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^refresh$/i }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('mail-row-3')).toBeInTheDocument();
  });

  it('pulls to refresh from a desktop trackpad overscroll while at the top', async () => {
    let release: (value: Response) => void = () => {};
    const secondLoad = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(emailPage))
      .mockReturnValueOnce(secondLoad);
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?folder=quarantine"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    const inbox = screen.getByTestId('mail-inbox');

    // Small overscroll shows the pulling state without firing a request yet.
    fireEvent.wheel(inbox, { deltaY: -40 });
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'pull');
    expect(screen.getByRole('status', { name: /pull to refresh/i })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Crossing the threshold triggers the same refresh path as the Refresh button.
    // The wheel release waits briefly before firing so the gesture cannot misfire.
    fireEvent.wheel(inbox, { deltaY: -160 });
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'release');
    expect(screen.getByRole('status', { name: /release to refresh/i })).toBeInTheDocument();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute(
        'data-phase',
        'refreshing',
      ),
    );
    expect(screen.getByRole('status', { name: /refreshing mail/i })).toBeInTheDocument();
    expect(screen.getByTestId('pull-refresh-spinner')).toBeInTheDocument();

    // Even after the API responds instantly, the spinner stays up for a beat.
    await act(async () => {
      release(jsonResponse(emailPage));
      await Promise.resolve();
    });
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute(
      'data-phase',
      'refreshing',
    );
    await waitFor(
      () =>
        expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'idle'),
      { timeout: 3000 },
    );
    expect(screen.queryByRole('status', { name: /refreshing mail/i })).not.toBeInTheDocument();
  });

  it('ignores pull gestures when the mailbox is scrolled down', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(emailPage));
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?folder=quarantine"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    const scrollSpy = vi.spyOn(window, 'scrollY', 'get').mockReturnValue(240);
    fireEvent.wheel(screen.getByTestId('mail-inbox'), { deltaY: -300 });
    scrollSpy.mockRestore();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'idle');
  });

  it('supports touch pull-to-refresh with release feedback', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(emailPage));
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?folder=quarantine"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('mail-row-3')).toBeInTheDocument());
    const inbox = screen.getByTestId('mail-inbox');

    // Below threshold: no refresh, snap back on release.
    fireEvent.touchStart(inbox, { touches: [{ clientX: 40, clientY: 100 }] });
    fireEvent.touchMove(inbox, { touches: [{ clientX: 40, clientY: 160 }] });
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'pull');
    fireEvent.touchEnd(inbox);
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'idle');
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Past threshold: "Release to refresh" then refresh on release.
    fireEvent.touchStart(inbox, { touches: [{ clientX: 40, clientY: 100 }] });
    fireEvent.touchMove(inbox, { touches: [{ clientX: 40, clientY: 260 }] });
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'release');
    expect(screen.getByRole('status', { name: /release to refresh/i })).toBeInTheDocument();
    await act(async () => {
      fireEvent.touchEnd(inbox);
    });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'refreshing');
    await waitFor(
      () =>
        expect(screen.getByTestId('pull-refresh-indicator')).toHaveAttribute('data-phase', 'idle'),
      { timeout: 3000 },
    );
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


  it('shows a helpful folder-specific empty state without a stale Connect Gmail prompt', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }),
    );
    render(
      <MailInboxPage
        token="test-token"
        route="/inbox?folder=spam"
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByText('No mail in Spam yet')).toBeInTheDocument());
    expect(
      screen.getByText('Spam-style mail detected by the analyzers will appear here automatically.'),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Connect Gmail to sync your mailbox/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Analyse custom mail in the sidebar/i)).not.toBeInTheDocument();
  });
});
