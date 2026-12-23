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
    subject: 'URGENT: Your account will be suspended within 24 hours',
    sender: 'Account Security <security-alert@paypa1.example>',
    received_at: '2026-12-20T14:02:00',
    risk_score: 85,
    risk_level: 'critical',
    is_incomplete: true,
    created_at: '2026-12-20T14:03:00',
    summary: 'Risk 85.00 (critical) [INCOMPLETE]. Modules: text=malicious, link=error.',
    modules: [
      {
        module: 'text',
        status: 'ok',
        label: 'malicious',
        score: 0.9,
        model_version: 'rules-v0',
        evidence: [
          {
            code: 'text_credential_request',
            severity: 'high',
            detail: 'Credential request wording (1 match): password',
          },
        ],
      },
      {
        module: 'link',
        status: 'failed',
        label: 'incomplete',
        score: 0,
        model_version: 'rules-v0',
        evidence: [
          {
            code: 'analyzer_error',
            severity: 'high',
            detail: 'Analyzer raised RuntimeError',
          },
        ],
      },
      {
        module: 'image',
        status: 'skipped',
        label: 'not_applicable',
        score: 0,
        model_version: 'rules-v0',
        evidence: [],
      },
      {
        module: 'document',
        status: 'skipped',
        label: 'not_applicable',
        score: 0,
        model_version: 'rules-v0',
        evidence: [],
      },
    ],
    email: {
      email_id: 3,
      account_id: 1,
      message_id: '<phish@paypa1.example>',
      subject: 'URGENT: Your account will be suspended within 24 hours',
      sender: 'Account Security <security-alert@paypa1.example>',
      received_at: '2026-12-20T14:02:00',
      status: 'done',
      parse_error: null,
      report: {
        report_id: 7,
        risk_score: 85,
        risk_level: 'critical',
        is_incomplete: true,
      },
      body: 'URGENT: Your account will be suspended.\n\nVerify your account immediately. <script>alert("xss")</script>',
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
      header_anomalies: [
        {
          code: 'header_chain_mismatch',
          detail: "Received hop 1 from 'unknown' does not match hop 2 by 'mail.example'",
        },
      ],
      links: [
        {
          link_id: 11,
          url: 'https://paypa1.example/login',
          domain: 'paypa1.example',
          anchor_text: 'https://www.paypal.com/signin',
          is_domain_mismatch: true,
        },
        {
          link_id: 12,
          url: 'https://example.org/help',
          domain: 'example.org',
          anchor_text: null,
          is_domain_mismatch: false,
        },
      ],
      attachments: [
        {
          attachment_id: 21,
          file_name: 'invoice.pdf',
          file_type: 'application/pdf',
          sha256: 'a'.repeat(64),
          size: 2048,
          is_inline_image: false,
        },
      ],
    },
    ...overrides,
  };
}

function renderPage(
  overrides: Partial<React.ComponentProps<typeof ReportDetailPage>> = {},
) {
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

describe('ReportDetailPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders the score, INCOMPLETE banner, four module cards and evidence', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(makeDetail()));
    renderPage();

    await waitFor(() =>
      expect(
        screen.getByRole('heading', {
          level: 1,
          name: /URGENT: Your account will be suspended within 24 hours/i,
        }),
      ).toBeInTheDocument(),
    );

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/reports/7',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer test-token' }),
      }),
    );

    expect(screen.getByRole('img', { name: /risk score 85\.0 out of 100/i })).toHaveTextContent(
      '85.0',
    );
    expect(screen.getByText('Critical risk')).toBeInTheDocument();

    // INCOMPLETE appears both as banner (alert) and as stamps/tags.
    const banner = screen.getByRole('alert');
    expect(banner).toHaveTextContent(/INCOMPLETE ANALYSIS/i);
    expect(banner).toHaveTextContent(/not cleared as safe/i);
    expect(screen.getAllByText('INCOMPLETE').length).toBeGreaterThanOrEqual(1);

    for (const title of [
      /text analysis/i,
      /link analysis/i,
      /image analysis/i,
      /document analysis/i,
    ]) {
      expect(screen.getByRole('heading', { level: 3, name: title })).toBeInTheDocument();
    }
    expect(screen.getByText('malicious')).toBeInTheDocument();
    expect(screen.getByText('text_credential_request')).toBeInTheDocument();
    expect(screen.getByText(/Credential request wording/i)).toBeInTheDocument();
    expect(screen.getByText('analyzer_error')).toBeInTheDocument();
    expect(screen.getByText('Analyzer raised RuntimeError')).toBeInTheDocument();
    expect(screen.getByText(/Risk 85\.00 \(critical\)/)).toBeInTheDocument();
  });

  it('renders the email body as plain text, never raw HTML, and links as non-clickable text', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(makeDetail()));
    const { container } = renderPage();

    await waitFor(() => expect(screen.getByTestId('email-body')).toBeInTheDocument());

    const body = screen.getByTestId('email-body');
    expect(body.textContent).toContain('Verify your account immediately.');
    // A literal <script> string stays text: no script element is created or executed.
    expect(body.textContent).toContain('<script>alert("xss")</script>');
    expect(container.querySelector('script')).toBeNull();
    expect(body.querySelector('a')).toBeNull();
    expect(body.querySelector('img')).toBeNull();

    // No anchors anywhere: suspicious links render as plain text with a red underline.
    expect(screen.queryAllByRole('link')).toHaveLength(0);
    const suspiciousUrl = screen.getByText('https://paypa1.example/login');
    expect(suspiciousUrl.tagName).toBe('SPAN');
    expect(suspiciousUrl.className).toContain('text-marker');
    expect(suspiciousUrl.className).toContain('decoration-wavy');
    expect(screen.getByText(/Shown as: https:\/\/www\.paypal\.com\/signin/)).toBeInTheDocument();
    expect(screen.getByText('anchor mismatch')).toBeInTheDocument();

    const safeUrl = screen.getByText('https://example.org/help');
    expect(safeUrl.tagName).toBe('SPAN');
    expect(safeUrl.className).toContain('decoration-ballpoint');

    expect(screen.getByText('invoice.pdf')).toBeInTheDocument();
    expect(screen.getByText(/application\/pdf/)).toBeInTheDocument();
    expect(screen.getByText(/2\.0 KB/)).toBeInTheDocument();
    expect(screen.getByText('Links (2)')).toBeInTheDocument();
    expect(screen.getByText('Attachments (1)')).toBeInTheDocument();
    expect(screen.getByTestId('sender-geo')).toHaveTextContent('203.0.113.10');
    expect(screen.getByTestId('sender-geo')).toHaveTextContent('Testville, Testland');
    expect(screen.getByText('header_chain_mismatch', { exact: false })).toBeInTheDocument();
  });

  it('shows sender location as unavailable when no public IP is found', async () => {
    const detail = makeDetail();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        ...detail,
        email: {
          ...detail.email,
          sender_ip: null,
          sender_geo: null,
          auth_results: { spf: null, dkim: null, dmarc: null },
          header_anomalies: [],
        },
      }),
    );
    renderPage();

    await waitFor(() => expect(screen.getByTestId('sender-geo-unavailable')).toBeInTheDocument());
    expect(screen.getByTestId('sender-geo-unavailable')).toHaveTextContent(/unavailable/i);
    expect(screen.getAllByText('not provided')).toHaveLength(3);
  });

  it('does not show the INCOMPLETE banner for a complete low-risk report', async () => {
    const complete = makeDetail({
      risk_score: 4.25,
      risk_level: 'low',
      is_incomplete: false,
      summary: 'Risk 4.25 (low). All four modules finished.',
      modules: makeDetail().modules.map((module) =>
        module.module === 'link'
          ? { ...module, status: 'ok', label: 'clean', evidence: [] }
          : module,
      ),
    });
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(complete));
    renderPage();

    await waitFor(() => expect(screen.getByText('Low risk')).toBeInTheDocument());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.queryByText('INCOMPLETE ANALYSIS')).not.toBeInTheDocument();
    expect(screen.getByRole('img', { name: /risk score 4\.3 out of 100/i })).toBeInTheDocument();
  });

  it('handles 404/errors with retry and goes back on demand', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ detail: 'Report not found' }, 404))
      .mockResolvedValueOnce(jsonResponse(makeDetail()));
    const user = userEvent.setup();
    const { onBack } = renderPage();

    await waitFor(() => expect(screen.getByText('Report not found')).toBeInTheDocument());
    expect(screen.getByRole('alert')).toHaveTextContent(/could not load the report/i);

    await user.click(screen.getByRole('button', { name: /try again/i }));
    await waitFor(() =>
      expect(
        screen.getByRole('heading', {
          level: 1,
          name: /URGENT: Your account will be suspended within 24 hours/i,
        }),
      ).toBeInTheDocument(),
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await user.click(screen.getByRole('button', { name: /back to reports/i }));
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it('calls onUnauthorized on 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Not authenticated' }, 401),
    );
    const { onUnauthorized, onBack } = renderPage();

    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
    expect(onBack).not.toHaveBeenCalled();
    expect(screen.queryByText('Could not load the report')).not.toBeInTheDocument();
  });
});
