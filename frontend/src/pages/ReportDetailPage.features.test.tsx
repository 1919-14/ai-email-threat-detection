import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ReportDetailPage } from './ReportDetailPage';
import type { ReportDetail } from '../types';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeDetail(overrides: Partial<ReportDetail> = {}): ReportDetail {
  return {
    report_id: 7,
    email_id: 3,
    subject: 'Urgent account notice',
    sender: 'security@paypa1.example',
    received_at: '2026-12-20T14:02:00',
    risk_score: 85,
    risk_level: 'critical',
    is_incomplete: false,
    created_at: '2026-12-20T14:03:00',
    summary: 'Risk 85.00 (critical).',
    modules: [
      {
        module: 'text',
        status: 'ok',
        label: 'malicious',
        score: 0.9,
        model_version: 'tfidf-logreg-v1',
        evidence: [
          {
            code: 'text_credential_request',
            severity: 'high',
            detail: 'Credential request wording',
          },
        ],
      },
      {
        module: 'link',
        status: 'skipped',
        label: 'not_applicable',
        score: 0,
        model_version: 'rules-v0',
        evidence: [],
      },
      {
        module: 'image',
        status: 'skipped',
        label: 'not_applicable',
        score: 0,
        model_version: 'image-static-v1',
        evidence: [],
      },
      {
        module: 'document',
        status: 'skipped',
        label: 'not_applicable',
        score: 0,
        model_version: 'document-static-v1',
        evidence: [],
      },
    ],
    email: {
      email_id: 3,
      account_id: 1,
      message_id: '<phish@paypa1.example>',
      subject: 'Urgent account notice',
      sender: 'security@paypa1.example',
      received_at: '2026-12-20T14:02:00',
      status: 'done',
      parse_error: null,
      report: {
        report_id: 7,
        risk_score: 85,
        risk_level: 'critical',
        is_incomplete: false,
      },
      body: 'Please verify your account.',
      sender_ip: '203.0.113.10',
      sender_geo: {
        sender_ip: '203.0.113.10',
        country: 'Testland',
        city: 'Testville',
        latitude: 12.3457,
        longitude: 98.7654,
        label: 'sending server location',
      },
      auth_results: { spf: 'fail', dkim: 'none', dmarc: 'fail' },
      header_anomalies: [],
      links: [],
      attachments: [],
    },
    ...overrides,
  };
}

function renderPage(overrides: Partial<React.ComponentProps<typeof ReportDetailPage>> = {}) {
  const onBack = vi.fn();
  const onUnauthorized = vi.fn();
  const view = render(
    <ReportDetailPage
      token="test-token"
      reportId={7}
      onBack={onBack}
      onUnauthorized={onUnauthorized}
      {...overrides}
    />,
  );
  return { ...view, onBack, onUnauthorized };
}

describe('ReportDetailPage explain, feedback and map', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('explains on click, shows the post-it note and reuses the saved copy on the next click', async () => {
    const user = userEvent.setup();
    let explainCalls = 0;
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === '/api/v1/reports/7/explain' && init?.method === 'POST') {
          explainCalls += 1;
          return jsonResponse({
            report_id: 7,
            explanation_text: 'This message pressures you for credentials.',
            llm_model: 'openai/gpt-oss-120b',
            cached: explainCalls > 1,
            created_at: '2026-12-20T14:04:00',
          });
        }
        return jsonResponse(makeDetail());
      });
    renderPage();
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: /urgent account notice/i })).toBeInTheDocument(),
    );
    expect(screen.getByTestId('explanation-card')).toHaveTextContent(/Only calls the AI when you click/i);
    expect(screen.queryByTestId('explanation-text')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /explain this threat report/i }));
    await waitFor(() =>
      expect(screen.getByTestId('explanation-text')).toHaveTextContent(
        'This message pressures you for credentials.',
      ),
    );
    expect(screen.getByTestId('explanation-meta')).toHaveTextContent(/Freshly generated and saved/i);
    expect(screen.getByTestId('explanation-meta')).toHaveTextContent(/openai\/gpt-oss-120b/);

    await user.click(screen.getByRole('button', { name: /explain this threat report/i }));
    await waitFor(() =>
      expect(screen.getByTestId('explanation-meta')).toHaveTextContent(
        /Saved explanation reused \(no new AI call\)/i,
      ),
    );
    expect(explainCalls).toBe(2);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/reports/7/explain',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );
  });

  it('saves feedback with label and comment and announces success', async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        if (String(input) === '/api/v1/reports/7/feedback' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body)) as { label: string; comment: string | null };
          return jsonResponse(
            {
              feedback_id: 12,
              report_id: 7,
              analyst_id: 4,
              label: body.label,
              comment: body.comment,
              created_at: '2026-12-20T14:05:00',
            },
            201,
          );
        }
        return jsonResponse(makeDetail());
      });
    renderPage();
    await waitFor(() => expect(screen.getByTestId('feedback-card')).toBeInTheDocument());

    await user.click(screen.getByRole('radio', { name: /false positive/i }));
    await user.type(screen.getByLabelText(/comment \(optional\)/i), 'This is a real invoice.');
    await user.click(screen.getByRole('button', { name: /save feedback/i }));

    await waitFor(() =>
      expect(screen.getByTestId('feedback-notice')).toHaveTextContent(/Feedback saved \(#12\): False positive/i),
    );
    const call = fetchMock.mock.calls.find(([url]) => String(url) === '/api/v1/reports/7/feedback');
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      label: 'false_positive',
      comment: 'This is a real invoice.',
    });
    expect(screen.getByLabelText(/comment \(optional\)/i)).toHaveValue('');
  });

  it('renders the Leaflet sender map with caption and falls back gracefully offline', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(makeDetail()));
    renderPage();
    await waitFor(() => expect(screen.getByTestId('sender-map-region')).toBeInTheDocument());
    expect(screen.getByTestId('sender-map-region')).toHaveTextContent(/sending server location/i);
    expect(screen.getByTestId('sender-map-caption')).toHaveTextContent('12.3457, 98.7654');
    expect(screen.getByTestId('sender-map')).toHaveAttribute(
      'aria-label',
      expect.stringContaining('Map of sending server location'),
    );
    expect(screen.getByText(/OpenStreetMap contributors/)).toBeInTheDocument();
  });

  it('shows the offline map fallback when navigator reports offline', async () => {
    vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(makeDetail()));
    renderPage();
    await waitFor(() => expect(screen.getByTestId('sender-map-offline')).toBeInTheDocument());
    expect(screen.getByTestId('sender-map-offline')).toHaveTextContent(/unavailable offline/i);
    expect(screen.getByTestId('sender-map-caption')).toHaveTextContent('12.3457, 98.7654');
  });

  it('handles explain failures and 401 responses', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (String(input) === '/api/v1/reports/7/explain' && init?.method === 'POST') {
        return jsonResponse({ detail: 'Explainer unavailable' }, 500);
      }
      return jsonResponse(makeDetail());
    });
    const { onUnauthorized } = renderPage();
    await waitFor(() => expect(screen.getByTestId('explanation-card')).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: /explain this threat report/i }));
    await waitFor(() =>
      expect(screen.getByTestId('explanation-card').querySelector('[role="alert"]')).toHaveTextContent(
        'Explainer unavailable',
      ),
    );
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});
