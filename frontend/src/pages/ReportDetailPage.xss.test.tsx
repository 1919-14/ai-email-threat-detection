import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ReportDetailPage } from './ReportDetailPage';
import type { ReportDetail } from '../types';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

/** Hostile fixture: script tags, event handlers and javascript: links in every field. */
function makeXssDetail(): ReportDetail {
  const subject = `<script>alert('subject')</script><img src=x onerror="alert('subject-img')">`;
  const sender = `Mallory <script>alert('sender')</script> <mallory@evil.example>`;
  const payload = `<script>alert('body')</script><img src=x onerror="alert('body-img')">`;
  return {
    report_id: 9,
    email_id: 4,
    subject,
    sender,
    received_at: '2026-12-20T14:02:00',
    risk_score: 91,
    risk_level: 'critical',
    is_incomplete: false,
    created_at: '2026-12-20T14:03:00',
    summary: `Risk 91 (critical) ${payload}`,
    modules: [
      {
        module: 'text',
        status: 'ok',
        label: 'malicious',
        score: 0.95,
        model_version: 'tfidf-logreg-v1',
        evidence: [
          {
            code: 'text_xss',
            severity: 'high',
            detail: `Evidence ${payload} and <a href="javascript:alert('evidence')">click</a>`,
          },
        ],
      },
      {
        module: 'link',
        status: 'failed',
        label: 'incomplete',
        score: 0,
        model_version: 'link-agent-v1',
        evidence: [
          {
            code: 'analyzer_error',
            severity: 'high',
            detail: 'Analyzer raised RuntimeError with <iframe src="https://evil.example"></iframe>',
          },
        ],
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
      email_id: 4,
      account_id: 1,
      message_id: '<xss@evil.example>',
      subject,
      sender,
      received_at: '2026-12-20T14:02:00',
      status: 'done',
      parse_error: null,
      report: { report_id: 9, risk_score: 91, risk_level: 'critical', is_incomplete: false },
      body: `Plain text body.\n${payload}\n<a href="javascript:alert('body-link')">click</a>`,
      sender_ip: '203.0.113.10',
      sender_geo: {
        sender_ip: '203.0.113.10',
        country: '<script>alert("geo")</script>',
        city: '<img src=x onerror="alert(\'geo-img\')">',
        latitude: 12.3457,
        longitude: 98.7654,
        label: 'sending server location',
      },
      auth_results: { spf: 'fail', dkim: 'none', dmarc: 'fail' },
      header_anomalies: [
        { code: 'header_chain_mismatch', detail: `<script>alert('header')</script>` },
      ],
      links: [
        {
          link_id: 1,
          url: `javascript:alert('link')`,
          domain: `<img src=x onerror="alert('domain')">`,
          anchor_text: `<script>alert('anchor')</script>`,
          is_domain_mismatch: true,
        },
        {
          link_id: 2,
          url: `https://evil.example/login?next="><script>alert('url')</script>`,
          domain: 'evil.example',
          anchor_text: null,
          is_domain_mismatch: false,
        },
      ],
      attachments: [
        {
          attachment_id: 1,
          file_name: `<img src=x onerror="alert('file')">.pdf`,
          file_type: `<script>alert('type')</script>`,
          sha256: 'f'.repeat(64),
          size: 123,
          is_inline_image: false,
        },
      ],
    },
  };
}

describe('XSS safety on report detail', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders hostile subject/body/evidence/link fields as inert literal text', async () => {
    const alertSpy = vi.fn();
    vi.stubGlobal('alert', alertSpy);
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(makeXssDetail()));
    const { container } = render(
      <ReportDetailPage
        token="test-token"
        reportId={9}
        onBack={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );

    await waitFor(() =>
      expect(screen.getByTestId('email-body')).toBeInTheDocument(),
    );

    // No executable elements or event-handler attributes anywhere.
    expect(container.querySelectorAll('script')).toHaveLength(0);
    const nonMapImages = Array.from(container.querySelectorAll('img')).filter(
      (image) => image.closest('[data-testid="sender-map"]') === null,
    );
    expect(nonMapImages).toHaveLength(0);
    expect(container.querySelectorAll('iframe')).toHaveLength(0);
    expect(container.querySelectorAll('object, embed')).toHaveLength(0);
    expect(container.querySelectorAll('a[href]')).toHaveLength(0);
    expect(container.querySelectorAll('[onerror], [onload], [onclick]')).toHaveLength(0);

    // The hostile strings survive only as visible text.
    expect(screen.getByTestId('email-body').textContent).toContain(
      `<script>alert('body')</script>`,
    );
    expect(container.textContent).toContain(`<script>alert('subject')</script>`);
    expect(container.textContent).toContain('javascript:alert(\'link\')');
    expect(container.textContent).toContain(`<img src=x onerror="alert('file')">.pdf`);
    expect(container.textContent).toContain(
      `https://evil.example/login?next="><script>alert('url')</script>`,
    );
    expect(alertSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it('never uses dangerouslySetInnerHTML or .innerHTML in frontend source files', () => {
    const sources = import.meta.glob('../**/*.{ts,tsx}', {
      query: '?raw',
      import: 'default',
      eager: true,
    }) as Record<string, string>;
    const sourceFiles = Object.entries(sources).filter(([path]) => !path.includes('.test.'));
    expect(sourceFiles.length).toBeGreaterThan(5);
    for (const [path, source] of sourceFiles) {
      expect(source, path).not.toMatch(/dangerouslySetInnerHTML/);
      expect(source, path).not.toMatch(/\.innerHTML\s*=/);
    }
  });
});
