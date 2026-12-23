import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ReportListPage } from './ReportListPage';
import type { ReportListOut, ReportListItem } from '../types';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const criticalReport: ReportListItem = {
  report_id: 7,
  email_id: 3,
  subject: 'URGENT: Your account will be suspended',
  sender: 'Account Security <security@paypa1.example>',
  received_at: '2026-12-20T14:02:00',
  risk_score: 85,
  risk_level: 'critical',
  is_incomplete: true,
  created_at: '2026-12-20T14:03:00',
};

const lowReport: ReportListItem = {
  report_id: 6,
  email_id: 2,
  subject: 'Project sync notes - Friday',
  sender: 'Priya Sharma <priya@example.org>',
  received_at: '2026-12-18T05:00:00',
  risk_score: 0,
  risk_level: 'low',
  is_incomplete: false,
  created_at: '2026-12-18T05:01:00',
};

const fullList: ReportListOut = {
  items: [criticalReport, lowReport],
  total: 25,
  limit: 20,
  offset: 0,
};

function renderPage(overrides: Partial<React.ComponentProps<typeof ReportListPage>> = {}) {
  const onSelect = vi.fn();
  const onUnauthorized = vi.fn();
  render(
    <ReportListPage
      token="test-token"
      onSelect={onSelect}
      onUnauthorized={onUnauthorized}
      {...overrides}
    />,
  );
  return { onSelect, onUnauthorized };
}

describe('ReportListPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('loads reports, shows sticky-note badges and marks INCOMPLETE reports', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(fullList));

    renderPage();

    await waitFor(() =>
      expect(screen.getByText('URGENT: Your account will be suspended')).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/reports?limit=20&offset=0',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
    expect(screen.getByText('Project sync notes - Friday')).toBeInTheDocument();

    const critical = screen.getByText('Critical risk').closest('[data-risk-level]');
    expect(critical).toHaveAttribute('data-risk-level', 'critical');
    expect(critical?.textContent).toContain('score 85.0');

    const low = screen.getByText('Low risk').closest('[data-risk-level]');
    expect(low).toHaveAttribute('data-risk-level', 'low');

    // Only the incomplete report carries the INCOMPLETE stamp.
    expect(screen.getAllByText('INCOMPLETE')).toHaveLength(1);
    expect(screen.getByText(/Showing 1–2 of 25/)).toBeInTheDocument();
  });

  it('filters by risk level and paginates with limit/offset', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes('level=high')) {
          return jsonResponse({
            items: [criticalReport],
            total: 1,
            limit: 20,
            offset: 0,
          } satisfies ReportListOut);
        }
        if (url.includes('offset=20')) {
          return jsonResponse({
            items: [lowReport],
            total: 25,
            limit: 20,
            offset: 20,
          } satisfies ReportListOut);
        }
        return jsonResponse(fullList);
      });
    const user = userEvent.setup();
    renderPage();

    await waitFor(() =>
      expect(screen.getByText('Project sync notes - Friday')).toBeInTheDocument(),
    );

    const highButton = screen.getByRole('button', { name: 'High' });
    expect(highButton).toHaveAttribute('aria-pressed', 'false');
    await user.click(highButton);

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/reports?level=high&limit=20&offset=0',
        expect.anything(),
      ),
    );
    expect(highButton).toHaveAttribute('aria-pressed', 'true');
    await waitFor(() =>
      expect(screen.queryByText('Project sync notes - Friday')).not.toBeInTheDocument(),
    );

    // Return to All, then page forward.
    await user.click(screen.getByRole('button', { name: 'All' }));
    await waitFor(() =>
      expect(screen.getByText('Project sync notes - Friday')).toBeInTheDocument(),
    );
    const nextButton = screen.getByRole('button', { name: /next/i });
    expect(nextButton).toBeEnabled();
    expect(screen.getByRole('button', { name: /previous/i })).toBeDisabled();
    await user.click(nextButton);

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/reports?limit=20&offset=20',
        expect.anything(),
      ),
    );
    await waitFor(() => expect(screen.getByText(/Showing 21–21 of 25/)).toBeInTheDocument());
  });

  it('selects a report when its row is clicked', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(fullList));
    const user = userEvent.setup();
    const { onSelect } = renderPage();

    await waitFor(() =>
      expect(screen.getByText('URGENT: Your account will be suspended')).toBeInTheDocument(),
    );

    await user.click(screen.getByTestId('report-row-7'));
    expect(onSelect).toHaveBeenCalledWith(7);

    await user.click(screen.getByTestId('report-row-6'));
    expect(onSelect).toHaveBeenCalledWith(6);
  });

  it('shows an empty state and an error with retry', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse({ items: [], total: 0, limit: 20, offset: 0 } satisfies ReportListOut),
      )
      .mockRejectedValueOnce(new Error('connection refused'))
      .mockResolvedValueOnce(jsonResponse(fullList));
    const user = userEvent.setup();
    renderPage();

    await waitFor(() => expect(screen.getByText(/no reports here yet/i)).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await waitFor(() => expect(screen.getByText('Could not load reports')).toBeInTheDocument());
    expect(screen.getByText('Could not reach the API')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /try again/i }));
    await waitFor(() =>
      expect(screen.getByText('URGENT: Your account will be suspended')).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('calls onUnauthorized when the API answers 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    const { onUnauthorized, onSelect } = renderPage();

    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
    expect(onSelect).not.toHaveBeenCalled();
    expect(screen.queryByText('Could not load reports')).not.toBeInTheDocument();
  });

  it('uploads a sample .eml with the bearer token and refreshes the list', async () => {
    const captured: { body: FormData | null } = { body: null };
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === '/api/v1/emails/upload') {
          captured.body = init?.body as FormData;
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
        return jsonResponse(fullList);
      });
    const user = userEvent.setup();
    const { onUnauthorized } = renderPage();

    await waitFor(() =>
      expect(screen.getByText('URGENT: Your account will be suspended')).toBeInTheDocument(),
    );
    const reportFetches = () =>
      fetchMock.mock.calls.filter(([input]) => String(input).startsWith('/api/v1/reports'))
        .length;
    expect(reportFetches()).toBe(1);

    const file = new File(['Subject: Hi\r\n\r\nHello'], 'clean.eml', {
      type: 'message/rfc822',
    });
    await user.upload(screen.getByLabelText(/upload an email \(\.eml\)/i), file);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));

    await waitFor(() =>
      expect(screen.getByText(/Uploaded clean\.eml as email #9/)).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/upload',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
    expect(captured.body).toBeInstanceOf(FormData);
    const sent = captured.body?.get('file');
    expect(sent).toBeInstanceOf(File);
    expect((sent as File).name).toBe('clean.eml');
    await waitFor(() => expect(reportFetches()).toBe(2));
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('asks for a file and surfaces upload errors', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url === '/api/v1/emails/upload') {
        return jsonResponse({ detail: 'File too large' }, 413);
      }
      return jsonResponse(fullList);
    });
    const user = userEvent.setup();
    renderPage();

    await waitFor(() =>
      expect(screen.getByText('Project sync notes - Friday')).toBeInTheDocument(),
    );
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Choose an .eml file first.'),
    );

    const file = new File(['Subject: Hi\r\n\r\nHello'], 'huge.eml', {
      type: 'message/rfc822',
    });
    await user.upload(screen.getByLabelText(/upload an email \(\.eml\)/i), file);
    await user.click(screen.getByRole('button', { name: /upload & queue analysis/i }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('File too large'),
    );
  });
});
