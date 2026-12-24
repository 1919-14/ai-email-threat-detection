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
      .mockResolvedValue(
        jsonResponse({
          message_id: 'sent-42',
          thread_id: 'thread-9',
          status: 'sent',
          audit_id: 3,
        }),
      );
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
    expect(fetchMock).not.toHaveBeenCalled();

    await user.click(screen.getByRole('checkbox', { name: /confirm i want to send/i }));
    expect(sendButton).toBeEnabled();
    await user.click(sendButton);

    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent(/Message sent to Gmail \(id sent-42\)/i),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/compose',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
    const call = fetchMock.mock.calls[0];
    expect(JSON.parse(String(call[1]?.body))).toEqual({
      to: ['bob@example.com', 'carol@example.com'],
      subject: 'Hello team',
      body: 'Draft body text',
      confirmed: true,
    });
    expect(onSent).toHaveBeenCalledWith(expect.objectContaining({ message_id: 'sent-42' }));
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
    expect(screen.getByText(/To: sender@example.test/i)).toBeInTheDocument();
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
