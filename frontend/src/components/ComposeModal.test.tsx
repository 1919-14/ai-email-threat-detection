import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ComposeModal } from './ComposeModal';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('ComposeModal', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('never sends automatically and requires confirmation before compose send', async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input) => {
        if (String(input).startsWith('/api/v1/emails/recipient-suggestions')) {
          return jsonResponse([]);
        }
        return jsonResponse({
          message_id: 'sent-42',
          thread_id: 'thread-9',
          status: 'sent',
          audit_id: 3,
        });
      });
    const onSent = vi.fn();
    const onClose = vi.fn();
    render(
      <ComposeModal
        token="test-token"
        mode="compose"
        onClose={onClose}
        onUnauthorized={vi.fn()}
        onSent={onSent}
      />,
    );
    expect(fetchMock).not.toHaveBeenCalled();

    await user.type(screen.getByLabelText(/^to$/i), 'bob@example.com, carol@example.com');
    await user.type(screen.getByLabelText(/^subject$/i), 'Hello team');
    await user.type(screen.getByLabelText(/^message$/i), 'Draft body text');
    expect(
      within(screen.getByRole('region', { name: /draft preview/i })).getByText(
        'Draft body text',
      ),
    ).toBeInTheDocument();
    const sendButton = screen.getByRole('button', { name: /^send$/i });
    expect(sendButton).toBeDisabled();
    await user.click(sendButton);
    expect(fetchMock.mock.calls.some(([url]) => String(url) === '/api/v1/emails/compose')).toBe(
      false,
    );

    await user.click(screen.getByRole('checkbox', { name: /confirm i want to send/i }));
    expect(sendButton).toBeEnabled();
    await user.click(sendButton);

    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent(/Message sent to Gmail \(id sent-42\)/i),
    );
    const composeCalls = fetchMock.mock.calls.filter(
      ([url]) => String(url) === '/api/v1/emails/compose',
    );
    expect(composeCalls).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/compose',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
    const call = composeCalls[0];
    expect(JSON.parse(String(call[1]?.body))).toEqual({
      to: ['bob@example.com', 'carol@example.com'],
      subject: 'Hello team',
      body: 'Draft body text',
      confirmed: true,
    });
    expect(onSent).toHaveBeenCalledWith(expect.objectContaining({ message_id: 'sent-42' }));
  });

  it('suggests known recipients while typing and sends attachments', async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (url.startsWith('/api/v1/emails/recipient-suggestions')) {
          return jsonResponse([{ email: 'alice@example.org', name: 'Alice' }]);
        }
        if (url === '/api/v1/emails/compose' && init?.method === 'POST') {
          return jsonResponse({
            message_id: 'sent-att',
            thread_id: null,
            status: 'sent',
            audit_id: 9,
          });
        }
        return jsonResponse({ detail: 'Not found' }, 404);
      });
    render(
      <ComposeModal
        token="test-token"
        mode="compose"
        onClose={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await user.type(screen.getByLabelText(/^to$/i), 'ali');
    await waitFor(() =>
      expect(screen.getByTestId('recipient-suggestions')).toHaveTextContent('alice@example.org'),
    );
    await user.click(screen.getByRole('button', { name: /alice@example\.org/i }));
    expect(screen.getByLabelText(/^to$/i)).toHaveValue('alice@example.org');
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/recipient-suggestions?q=ali',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
    await user.type(screen.getByLabelText(/^message$/i), 'See attached.');
    const file = new File(['hello attachment'], 'note.txt', { type: 'text/plain' });
    await user.upload(screen.getByLabelText(/attachments \(optional\)/i), file);
    await waitFor(() =>
      expect(screen.getByRole('list', { name: /selected attachments/i })).toHaveTextContent(
        'note.txt',
      ),
    );
    await user.click(screen.getByRole('checkbox', { name: /confirm i want to send/i }));
    await user.click(screen.getByRole('button', { name: /^send$/i }));
    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent(/Message sent to Gmail \(id sent-att\)/i),
    );
    const composeCall = fetchMock.mock.calls.find(
      ([url]) => String(url) === '/api/v1/emails/compose',
    );
    const body = JSON.parse(String(composeCall?.[1]?.body)) as {
      attachments?: Array<{ filename: string; content_type: string; data_base64: string }>;
    };
    expect(body.attachments).toHaveLength(1);
    expect(body.attachments?.[0]).toEqual({
      filename: 'note.txt',
      content_type: 'text/plain',
      data_base64: expect.any(String),
    });
    expect(body.attachments?.[0].data_base64).not.toBe('');
  });

  it('sends replies through the reply endpoint and surfaces errors for retry', async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ detail: 'Gmail could not send the message; nothing was sent' }, 502))
      .mockResolvedValueOnce(
        jsonResponse({
          message_id: 'reply-7',
          thread_id: 'thread-1',
          status: 'sent',
          audit_id: 4,
        }),
      );
    render(
      <ComposeModal
        token="test-token"
        mode="reply"
        replyEmailId={11}
        replyTo="sender@example.test"
        replySubject="Invoice question"
        onClose={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    expect(screen.getByLabelText(/^to$/i)).toHaveValue('sender@example.test');
    const replySubject = screen.getByLabelText(/^subject$/i);
    expect(replySubject).toHaveValue('Re: Invoice question');
    await user.clear(replySubject);
    await user.type(replySubject, 'Re: Updated invoice question');
    await user.type(screen.getByLabelText(/^message$/i), 'Thanks for the update.');
    await user.click(screen.getByRole('checkbox', { name: /confirm i want to send/i }));
    await user.click(screen.getByRole('button', { name: /^send$/i }));

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent(/nothing was sent/i),
    );
    expect(screen.getByRole('button', { name: /try sending again/i })).toBeEnabled();
    await user.click(screen.getByRole('button', { name: /try sending again/i }));

    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent(/Message sent to Gmail \(id reply-7\)/i),
    );
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/emails/11/reply',
      expect.objectContaining({ method: 'POST' }),
    );
    expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
      body: 'Thanks for the update.',
      to: 'sender@example.test',
      subject: 'Re: Updated invoice question',
      confirmed: true,
    });
  });

  it('calls onUnauthorized on 401', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    const onUnauthorized = vi.fn();
    render(
      <ComposeModal
        token="test-token"
        mode="reply"
        replyEmailId={5}
        replyTo="sender@example.test"
        onClose={vi.fn()}
        onUnauthorized={onUnauthorized}
      />,
    );
    await user.type(screen.getByLabelText(/^message$/i), 'hello');
    await user.click(screen.getByRole('checkbox', { name: /confirm i want to send/i }));
    await user.click(screen.getByRole('button', { name: /^send$/i }));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
  });
});
