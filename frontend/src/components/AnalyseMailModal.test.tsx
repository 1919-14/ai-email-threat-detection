import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AnalyseMailModal } from './AnalyseMailModal';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('AnalyseMailModal', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('asks for a file, uploads an .eml with the bearer token and reports success', async () => {
    const onUploaded = vi.fn();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse(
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
      ),
    );
    const user = userEvent.setup();
    render(
      <AnalyseMailModal
        token="test-token"
        onClose={vi.fn()}
        onUnauthorized={vi.fn()}
        onUploaded={onUploaded}
      />,
    );
    expect(screen.getByRole('dialog')).toHaveTextContent(/Analyse custom mail/i);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Choose an .eml file first.'),
    );
    const file = new File(['Subject: Hi\r\n\r\nHello'], 'clean.eml', {
      type: 'message/rfc822',
    });
    await user.upload(screen.getByLabelText(/upload an email \(\.eml\)/i), file);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() =>
      expect(screen.getByTestId('analyse-notice')).toHaveTextContent(
        /Uploaded clean\.eml as email #9/,
      ),
    );
    expect(onUploaded).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/upload',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
  });

  it('surfaces upload errors and handles 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'File too large' }, 413),
    );
    const user = userEvent.setup();
    const first = render(
      <AnalyseMailModal token="test-token" onClose={vi.fn()} onUnauthorized={vi.fn()} />,
    );
    const file = new File(['Subject: Hi\r\n\r\nHello'], 'huge.eml', {
      type: 'message/rfc822',
    });
    await user.upload(screen.getByLabelText(/upload an email \(\.eml\)/i), file);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('File too large'),
    );
    first.unmount();
    vi.restoreAllMocks();

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    const onUnauthorized = vi.fn();
    render(
      <AnalyseMailModal token="expired" onClose={vi.fn()} onUnauthorized={onUnauthorized} />,
    );
    await user.upload(screen.getByLabelText(/upload an email \(\.eml\)/i), file);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
  });
});
