import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MailReaderPage } from './MailReaderPage';
import type { EmailDetail, ReportDetail } from '../types';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const emailDetail: EmailDetail = {
  email_id: 3,
  account_id: 1,
  message_id: '<phish@paypa1.example>',
  subject: 'URGENT: Your account will be suspended',
  sender: 'Account Security <security-alert@paypa1.example>',
  received_at: '2026-12-20T14:02:00',
  status: 'done',
  parse_error: null,
  folder: 'inbox',
  snippet: 'Please verify your account.',
  is_read: false,
  read_at: null,
  report: { report_id: 7, risk_score: 85, risk_level: 'critical', is_incomplete: false },
  body: 'Please verify your account.\nDo not share your password.',
  sender_ip: '203.0.113.10',
  sender_geo: null,
  auth_results: { spf: 'fail', dkim: 'none', dmarc: 'fail' },
  header_anomalies: [{ code: 'header_chain_mismatch', detail: 'hop mismatch' }],
  links: [
    {
      link_id: 11,
      url: 'https://paypa1.example/login',
      domain: 'paypa1.example',
      anchor_text: 'https://www.paypal.com/signin',
      is_domain_mismatch: true,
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
  gmail_thread_id: 'thread-1',
};

const reportDetail: ReportDetail = {
  report_id: 7,
  email_id: 3,
  subject: emailDetail.subject,
  sender: emailDetail.sender,
  received_at: emailDetail.received_at,
  risk_score: 85,
  risk_level: 'critical',
  is_incomplete: false,
  created_at: '2026-12-20T14:03:00',
  summary: 'Risk 85.00 (critical). Strong phishing signs.',
  modules: [
    {
      module: 'text',
      status: 'ok',
      label: 'malicious',
      score: 0.9,
      model_version: 'rules-v0',
      evidence: [
        { code: 'text_credential_request', severity: 'high', detail: 'asks for password' },
      ],
    },
    {
      module: 'link',
      status: 'ok',
      label: 'malicious',
      score: 0.8,
      model_version: 'rules-v0',
      evidence: [
        { code: 'link_domain_mismatch', severity: 'high', detail: 'anchor mismatch' },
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
  email: emailDetail,
};

function mockReader(overrides: Partial<EmailDetail> = {}) {
  const detail = { ...emailDetail, ...overrides };
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    if (url === '/api/v1/emails/3' && method === 'GET') {
      return jsonResponse(detail);
    }
    if (url === '/api/v1/reports/7' && method === 'GET') {
      return jsonResponse({ ...reportDetail, email: detail });
    }
    if (url.startsWith('/api/v1/attachments/') && url.endsWith('/content') && method === 'GET') {
      return new Response(new Blob(['png-bytes'], { type: 'image/png' }), {
        status: 200,
        headers: { 'Content-Type': 'image/png' },
      });
    }
    if (url.startsWith('/api/v1/emails/3/remote-image') && method === 'GET') {
      return new Response(new Blob(['remote-png'], { type: 'image/png' }), {
        status: 200,
        headers: { 'Content-Type': 'image/png' },
      });
    }
    if (url === '/api/v1/emails/3/read' && method === 'POST') {
      return jsonResponse({
        email_id: 3,
        is_read: true,
        read_at: '2026-12-20T14:10:00',
      });
    }
    if (url === '/api/v1/emails/3/unread' && method === 'POST') {
      return jsonResponse({ email_id: 3, is_read: false, read_at: null });
    }
    if (url === '/api/v1/emails/3/quarantine' && method === 'POST') {
      return jsonResponse({
        email_id: 3,
        folder: 'quarantine',
        action: 'quarantine',
        changed: true,
        labels_before: ['INBOX'],
        labels_after: ['AI-Quarantine'],
      });
    }
    if (url === '/api/v1/allowlist' && method === 'POST') {
      const body = JSON.parse(String(init?.body)) as { kind: string; value: string };
      return jsonResponse(
        {
          allowed_id: 5,
          user_id: 4,
          owner_email: null,
          kind: body.kind,
          value: body.value,
          note: null,
          created_at: '2026-12-21T10:00:00',
        },
        201,
      );
    }
    return jsonResponse({ detail: 'Not found' }, 404);
  });
}

describe('MailReaderPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders the reader, Forensic Diagnosis, plain body, inert links and mailbox actions', async () => {
    const fetchMock = mockReader();
    const user = userEvent.setup();
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );

    await waitFor(() =>
      expect(
        screen.getByRole('heading', { level: 1, name: /urgent: your account/i }),
      ).toBeInTheDocument(),
    );
    // The message content is first and the full forensic report starts collapsed.
    expect(screen.getByTestId('email-body')).toHaveTextContent('Do not share your password.');
    expect(screen.getByTestId('forensic-collapsed')).toHaveTextContent(/High risk/i);
    expect(screen.getByTestId('forensic-collapsed')).toHaveTextContent(/category: critical risk/i);
    expect(screen.queryByTestId('forensic-diagnosis')).not.toBeInTheDocument();
    expect(screen.getByTestId('reader-read-state')).toHaveTextContent('Read');
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/3/read',
      expect.objectContaining({ method: 'POST' }),
    );

    await user.click(screen.getByTestId('forensic-toggle'));
    expect(screen.getByTestId('forensic-diagnosis')).toHaveTextContent(/High risk/i);
    expect(screen.getByTestId('forensic-finding-credential_request')).toBeInTheDocument();
    expect(screen.getByTestId('email-body')).toHaveTextContent('Do not share your password.');
    expect(screen.queryAllByRole('link')).toHaveLength(0);
    const suspicious = screen.getByText('https://paypa1.example/login');
    expect(suspicious.tagName).toBe('SPAN');
    expect(suspicious.className).toContain('text-marker');
    expect(screen.getAllByText('anchor mismatch').length).toBeGreaterThan(0);
    expect(screen.getByText('invoice.pdf')).toBeInTheDocument();
    expect(screen.getByText(/application\/pdf/)).toBeInTheDocument();
    expect(screen.getByText(/2\.0 KB/)).toBeInTheDocument();
    expect(screen.getByTestId('reader-folder')).toHaveTextContent('Inbox');
    // Feedback is only shown for AI spam/quarantine folders, not every mail.
    expect(screen.queryByTestId('feedback-card')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /^quarantine$/i }));
    await waitFor(() =>
      expect(screen.getByTestId('reader-action-notice')).toHaveTextContent(
        /Moved to AI-Quarantine - now in AI-Quarantine\. Gmail labels updated\./i,
      ),
    );
    const actionCall = fetchMock.mock.calls.find(
      ([url, init]) => String(url) === '/api/v1/emails/3/quarantine' && init?.method === 'POST',
    );
    expect(actionCall).toBeTruthy();
    expect(actionCall?.[1]?.headers).toEqual(
      expect.objectContaining({ Authorization: 'Bearer test-token' }),
    );
  });

  it('shows feedback only on quarantine/spam mail and lets any message be replied to', async () => {
    const fetchMock = mockReader({ folder: 'quarantine', gmail_thread_id: null });
    const user = userEvent.setup();
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('feedback-card')).toBeInTheDocument());
    expect(screen.getByTestId('feedback-card')).toHaveTextContent(
      /AI automatically moved this message to AI-Quarantine/i,
    );
    expect(screen.getByRole('button', { name: /^reply$/i })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^reply$/i }));
    const dialog = screen.getByRole('dialog');
    expect(screen.getByLabelText(/^to$/i)).toHaveValue(
      'Account Security <security-alert@paypa1.example>',
    );
    expect(screen.getByLabelText(/^subject$/i)).toHaveValue(
      'Re: URGENT: Your account will be suspended',
    );
    expect(dialog).toHaveTextContent(/remain editable/i);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/3/read',
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('marks a message read manually when markReadOnOpen is off', async () => {
    const fetchMock = mockReader();
    const user = userEvent.setup();
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
        markReadOnOpen={false}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('reader-read-state')).toHaveTextContent('Unread'));
    expect(
      fetchMock.mock.calls.some(([url]) => String(url) === '/api/v1/emails/3/read'),
    ).toBe(false);
    await user.click(screen.getByRole('button', { name: /mark read/i }));
    await waitFor(() => expect(screen.getByTestId('reader-read-state')).toHaveTextContent('Read'));
    expect(screen.getByTestId('reader-action-notice')).toHaveTextContent(/Marked as read/i);
  });

  it('marks a read message unread from the reader toolbar', async () => {
    const fetchMock = mockReader();
    const onMailboxChanged = vi.fn();
    const user = userEvent.setup();
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
        onMailboxChanged={onMailboxChanged}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('reader-read-state')).toHaveTextContent('Read'));
    await waitFor(() => expect(onMailboxChanged).toHaveBeenCalled());
    await user.click(screen.getByRole('button', { name: /mark unread/i }));
    await waitFor(() =>
      expect(screen.getByTestId('reader-read-state')).toHaveTextContent('Unread'),
    );
    expect(screen.getByTestId('reader-action-notice')).toHaveTextContent(/Marked as unread/i);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/emails/3/unread',
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('allows sender/domain into Special Queue and opens the reply composer', async () => {
    const fetchMock = mockReader();
    const user = userEvent.setup();
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /always allow security-alert@paypa1\.example/i })).toBeInTheDocument(),
    );
    await user.click(
      screen.getByRole('button', { name: /always allow security-alert@paypa1\.example/i }),
    );
    await waitFor(() =>
      expect(screen.getByTestId('reader-action-notice')).toHaveTextContent(
        /security-alert@paypa1\.example added to Special Queue/i,
      ),
    );
    const firstPost = fetchMock.mock.calls.find(
      ([url, init]) => String(url) === '/api/v1/allowlist' && init?.method === 'POST',
    );
    expect(JSON.parse(String(firstPost?.[1]?.body))).toEqual({
      kind: 'email',
      value: 'security-alert@paypa1.example',
    });

    await user.click(screen.getByRole('button', { name: /always allow domain paypa1\.example/i }));
    await waitFor(() =>
      expect(screen.getByTestId('reader-action-notice')).toHaveTextContent(
        /paypa1\.example added to Special Queue/i,
      ),
    );

    await user.click(screen.getByRole('button', { name: /^reply$/i }));
    expect(screen.getByRole('dialog')).toHaveTextContent(/Reply with Gmail/i);
    expect(screen.getByLabelText(/^to$/i)).toHaveValue(
      'Account Security <security-alert@paypa1.example>',
    );
    expect(screen.getByLabelText(/^subject$/i)).toHaveValue(
      'Re: URGENT: Your account will be suspended',
    );
  });

  it('surfaces retryable action failures without pretending the folder changed', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/emails/3') {
        return jsonResponse(emailDetail);
      }
      if (url === '/api/v1/reports/7') {
        return jsonResponse(reportDetail);
      }
      if (url === '/api/v1/emails/3/quarantine' && method === 'POST') {
        return jsonResponse({ detail: 'Gmail action failed; please retry' }, 503);
      }
      return jsonResponse({ detail: 'Not found' }, 404);
    });
    const user = userEvent.setup();
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByRole('button', { name: /^quarantine$/i })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: /^quarantine$/i }));
    await waitFor(() =>
      expect(screen.getByTestId('reader-action-error')).toHaveTextContent(
        'Gmail action failed; please retry',
      ),
    );
    expect(screen.getByTestId('reader-folder')).toHaveTextContent('Inbox');
  });

  it('shows pending analysis when the email has no report yet', async () => {
    mockReader({
      report: null,
      folder: 'inbox',
    });
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByText(/Analysis is still running/i)).toBeInTheDocument());
    expect(screen.getByTestId('forensic-collapsed')).toHaveTextContent(/Analysis pending/i);
    await userEvent.setup().click(screen.getByTestId('forensic-toggle'));
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent(/Not analysed yet/i);
    expect(screen.getByTestId('forensic-diagnosis')).toBeInTheDocument();
  });

  it('renders a Sent mailbox copy with To, content and no forensic/analysis pending block', async () => {
    mockReader({
      folder: 'sent',
      recipients: 'priya@example.org, bob@example.com',
      sender: 'me@example.com',
      report: null,
      gmail_thread_id: null,
    });
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('mail-reader')).toBeInTheDocument());
    expect(screen.getByText(/To: priya@example\.org, bob@example\.com/i)).toBeInTheDocument();
    expect(screen.getByTestId('reader-folder')).toHaveTextContent('Sent');
    expect(screen.getByTestId('email-body')).toBeInTheDocument();
    expect(screen.queryByTestId('forensic-collapsed')).not.toBeInTheDocument();
    expect(screen.queryByText(/Analysis is still running/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^reply$/i })).not.toBeInTheDocument();
  });

  it('renders hostile fields as inert text with no anchors or executable elements', async () => {
    const subject = `<script>alert('subject')</script>`;
    const body = `Plain text <script>alert('body')</script> <img src=x onerror="alert(1)">`;
    mockReader({
      subject,
      body,
      sender: `Mallory <script>alert('sender')</script> <mallory@evil.example>`,
      links: [
        {
          link_id: 1,
          url: `javascript:alert('link')`,
          domain: 'evil.example',
          anchor_text: `<script>alert('anchor')</script>`,
          is_domain_mismatch: true,
        },
      ],
    });
    const { container } = render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('email-body')).toBeInTheDocument());
    expect(container.querySelectorAll('script')).toHaveLength(0);
    expect(container.querySelectorAll('iframe')).toHaveLength(0);
    expect(container.querySelectorAll('a[href]')).toHaveLength(0);
    expect(container.querySelectorAll('[onerror], [onload], [onclick]')).toHaveLength(0);
    expect(screen.getByTestId('email-body').textContent).toContain(
      `<script>alert('body')</script>`,
    );
    expect(screen.getByText(`javascript:alert('link')`).tagName).toBe('SPAN');
  });
});


describe('MailReaderPage conversation thread and verified images', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows the earlier sent mail above the received reply like a conversation', async () => {
    mockReader({
      subject: 'Re: testing',
      body: 'Reply below the previous mail.',
      thread: [
        {
          email_id: 2,
          subject: 'testing',
          sender: 'me@example.com',
          recipients: 'friend@example.com',
          received_at: '2026-12-24T18:04:22',
          status: 'done',
          folder: 'sent',
          is_read: true,
          read_at: '2026-12-24T18:04:22',
          body: 'Original sent message body.',
          sender_ip: null,
          sender_geo: null,
          auth_results: null,
          header_anomalies: [],
          links: [],
          attachments: [],
          report: null,
          gmail_thread_id: 'thread-1',
        },
        {
          email_id: 3,
          subject: 'Re: testing',
          sender: 'Friend <friend@example.com>',
          recipients: null,
          received_at: '2026-12-24T18:09:41',
          status: 'done',
          folder: 'verified',
          is_read: true,
          read_at: '2026-12-24T18:09:41',
          body: 'Reply below the previous mail.',
          sender_ip: null,
          sender_geo: null,
          auth_results: null,
          header_anomalies: [],
          links: [],
          attachments: [],
          report: emailDetail.report,
          gmail_thread_id: 'thread-1',
        },
      ],
    });
    const { container } = render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('thread-history')).toBeInTheDocument());
    const history = screen.getByTestId('thread-history');
    expect(history).toHaveTextContent(/Conversation/);
    expect(history).toHaveTextContent('2 messages');
    expect(screen.getByTestId('thread-message-2')).toHaveTextContent('To: friend@example.com');
    expect(screen.getByTestId('thread-body-2')).toHaveTextContent('Original sent message body.');
    expect(screen.getByTestId('email-body')).toHaveTextContent('Reply below the previous mail.');
    const article = container.querySelector('article');
    expect(article).not.toBeNull();
    if (article) {
      expect(history.compareDocumentPosition(article) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    }
  });

  it('renders only images verified safe and hides unsafe images', async () => {
    const createObjectURL = vi.fn(() => 'blob:safe-image');
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, configurable: true });
    mockReader({
      attachments: [
        {
          attachment_id: 21,
          file_name: 'logo.png',
          file_type: 'image/png',
          sha256: 'a'.repeat(64),
          size: 2048,
          is_inline_image: true,
          safe_image: true,
        },
        {
          attachment_id: 22,
          file_name: 'suspicious.png',
          file_type: 'image/png',
          sha256: 'b'.repeat(64),
          size: 100,
          is_inline_image: true,
          safe_image: false,
        },
      ],
    });
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('safe-image-21')).toBeInTheDocument());
    const image = screen.getByTestId('safe-image-21').querySelector('img');
    expect(image).not.toBeNull();
    expect(image?.getAttribute('src')).toBe('blob:safe-image');
    expect(image?.getAttribute('alt')).toBe('logo.png');
    expect(screen.getByTestId('image-not-rendered-22')).toHaveTextContent(
      /not verified safe/i,
    );
    expect(screen.getByTestId('safe-image-21')).toHaveTextContent('Verified safe image');
  });
});


describe('MailReaderPage remote HTML images', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders remote image tags through the authenticated proxy', async () => {
    Object.defineProperty(URL, 'createObjectURL', {
      value: vi.fn(() => 'blob:remote-safe'),
      configurable: true,
    });
    Object.defineProperty(URL, 'revokeObjectURL', { value: vi.fn(), configurable: true });
    mockReader({
      remote_images: [
        {
          url: 'https://images.example.test/logo.png',
          domain: 'images.example.test',
          alt: 'Brand logo',
          width: 120,
          height: 40,
          is_tracking: false,
        },
      ],
      images_restricted: false,
    });
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('remote-image-3-0')).toBeInTheDocument());
    const image = screen.getByTestId('remote-image-3-0').querySelector('img');
    expect(image?.getAttribute('src')).toBe('blob:remote-safe');
    expect(image?.getAttribute('alt')).toBe('Brand logo');
  });

  it('hides images when the email was detected as malicious', async () => {
    mockReader({
      remote_images: [
        {
          url: 'https://images.example.test/logo.png',
          domain: 'images.example.test',
          alt: 'Brand logo',
          width: null,
          height: null,
          is_tracking: false,
        },
      ],
      images_restricted: true,
    });
    render(
      <MailReaderPage
        token="test-token"
        emailId={3}
        navigate={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await waitFor(() => expect(screen.getByTestId('images-restricted')).toBeInTheDocument());
    expect(screen.getByTestId('images-restricted')).toHaveTextContent(
      /detected as malicious/i,
    );
    expect(screen.queryByTestId('remote-image-3-0')).not.toBeInTheDocument();
  });
});
