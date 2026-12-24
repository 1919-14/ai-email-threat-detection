import { expect, test } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const PHISHING_SAMPLE = fileURLToPath(new URL('../../samples/phishing-text.eml', import.meta.url));
const XSS_SAMPLE = fileURLToPath(new URL('../../samples/xss.eml', import.meta.url));
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? 'e2e-admin@example.com';
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? 'e2e-admin-password';
const MOCK_GROQ_URL = process.env.E2E_MOCK_GROQ_URL ?? 'http://127.0.0.1:18080';
const MOCK_GOOGLE_URL = process.env.E2E_MOCK_GOOGLE_URL ?? 'http://127.0.0.1:18081';

async function uploadSample(page: import('@playwright/test').Page, file: string) {
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await page.getByTestId('analyse-custom-mail').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Analyse custom mail');
  await dialog.locator('#eml-upload').setInputFiles(file);
  await dialog.getByRole('button', { name: /upload & queue analysis/i }).click();
  await expect(
    dialog.getByRole('status').filter({ hasText: /Uploaded|Already in the casebook/ }),
  ).toBeVisible();
  await dialog.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
}

async function loginAsAdmin(
  page: import('@playwright/test').Page,
  request: import('@playwright/test').APIRequestContext,
) {
  const response = await request.post('/api/v1/auth/login', {
    data: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
  });
  expect(response.ok()).toBeTruthy();
  const payload = (await response.json()) as {
    access_token: string;
    user: { analyst_id: number; name: string; email: string; role: string };
  };
  await page.goto('/');
  await page.evaluate(
    ({ token, user }) => {
      window.localStorage.setItem('aetd.token', token);
      window.localStorage.setItem('aetd.user', JSON.stringify(user));
    },
    { token: payload.access_token, user: payload.user },
  );
  await page.goto('/#/inbox');
  await page.reload();
  await expect(page.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeVisible();
}

async function waitForMailRow(page: import('@playwright/test').Page, text?: string) {
  const row = text
    ? page.locator('[data-testid^="mail-row-"][data-has-report="true"]', { hasText: text })
    : page.locator('[data-testid^="mail-row-"][data-has-report="true"]');
  await expect(async () => {
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(row.first()).toBeVisible({ timeout: 1_500 });
  }).toPass({ intervals: [1_000, 1_500, 2_000], timeout: 75_000 });
  return row.first();
}

test('upload, reader, Forensic Diagnosis, cached explain, feedback and inert XSS fixture', async ({
  page,
  request,
}) => {
  const dialogs: string[] = [];
  page.on('dialog', async (dialog) => {
    dialogs.push(dialog.message());
    await dialog.dismiss();
  });

  await loginAsAdmin(page, request);

  // 1) Upload the phishing sample through the sidebar Analyse custom mail dialog.
  await uploadSample(page, PHISHING_SAMPLE);

  // All mail shows every folder regardless of automatic quarantine/verified/spam routing.
  await page.getByTestId('folder-all').click();
  await expect(page.getByRole('heading', { level: 1, name: /all mail/i })).toBeVisible();
  const row = await waitForMailRow(page, 'URGENT');
  await row.click();

  await expect(
    page.getByRole('heading', { level: 1, name: /URGENT: Your account will be suspended/i }),
  ).toBeVisible();
  // Content is visible immediately; the forensic report starts collapsed.
  await expect(page.getByTestId('email-body')).toBeVisible();
  await expect(page.getByTestId('forensic-collapsed')).toBeVisible();
  await expect(page.getByTestId('forensic-diagnosis')).toHaveCount(0);
  await page.getByTestId('forensic-toggle').click();
  await expect(page.getByTestId('forensic-diagnosis')).toBeVisible();
  for (const moduleName of ['text', 'link', 'image', 'document']) {
    await expect(
      page.getByRole('heading', { level: 3, name: new RegExp(`${moduleName} analysis`, 'i') }),
    ).toBeVisible();
  }

  // 2) Explain on click; the second click shows the saved copy and makes no new Groq call.
  await page.getByRole('button', { name: /explain this threat report/i }).click();
  await expect(page.getByTestId('explanation-text')).toContainText('E2E mock explanation');
  await expect(page.getByTestId('explanation-meta')).toContainText('Freshly generated and saved');
  await page.getByRole('button', { name: /explain this threat report/i }).click();
  await expect(page.getByTestId('explanation-meta')).toContainText(
    'Saved explanation reused (no new AI call)',
  );
  const stats = await request.get(`${MOCK_GROQ_URL}/stats`);
  expect(stats.ok()).toBeTruthy();
  const statsBody = (await stats.json()) as { explain_calls: number };
  expect(statsBody.explain_calls).toBe(1);

  // 3) Submit feedback.
  await page.getByRole('radio', { name: /false positive/i }).check();
  await page.getByLabel(/comment \(optional\)/i).fill('E2E: customer invoice test comment');
  await page.getByRole('button', { name: /save feedback/i }).click();
  await expect(page.getByTestId('feedback-notice')).toContainText('Feedback saved');
  await expect(page.getByTestId('feedback-notice')).toContainText('False positive');

  // 4) Upload the hostile XSS fixture and verify it displays as inert text in the reader.
  await page.getByTestId('folder-all').click();
  await expect(page.getByRole('heading', { level: 1, name: /all mail/i })).toBeVisible();
  await uploadSample(page, XSS_SAMPLE);
  const xssRow = await waitForMailRow(page, 'alert(1)');
  await xssRow.click();
  await expect(
    page.getByRole('heading', { level: 1, name: /<script>alert\(1\)<\/script>/i }),
  ).toBeVisible();
  const article = page.locator('article');
  await expect(article).toBeVisible();
  expect(await article.locator('script').count()).toBe(0);
  expect(await article.locator('a[href]').count()).toBe(0);
  expect(await article.locator('[onerror], [onload], [onclick]').count()).toBe(0);
  await expect(article).toContainText("Mallory <script>alert('sender-xss')</script>");
  expect(dialogs).toEqual([]);
});

test('admin toggles into the SOC control room and back to the inbox', async ({ page, request }) => {
  await loginAsAdmin(page, request);

  const toggle = page.getByTestId('soc-toggle');
  await expect(toggle).toContainText('SOC view');
  await toggle.click();
  await expect(page.getByRole('heading', { level: 1, name: /SOC control room/i })).toBeVisible();
  await expect(page.getByTestId('soc-metric-emails-processed')).toBeVisible();
  await expect(page.getByTestId('soc-tab-threats')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByTestId('soc-toggle')).toContainText('Back to inbox');

  await page.getByTestId('soc-tab-accounts').click();
  await expect(page.getByRole('heading', { name: /accounts, sync and watch health/i })).toBeVisible();
  await page.getByTestId('soc-tab-audit').click();
  await expect(page.getByRole('heading', { name: /recent mailbox action audit/i })).toBeVisible();

  await page.getByTestId('soc-toggle').click();
  await expect(page.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeVisible();
});

async function waitForAutoMailRow(page: import('@playwright/test').Page, text: string) {
  const row = page.locator('[data-testid^="mail-row-"][data-has-report="true"]', {
    hasText: text,
  });
  await expect(row.first()).toBeVisible({ timeout: 45_000 });
  return row.first();
}

test('Google mock sign-in, Gmail sync, reader actions, reply/compose attachments, unread filters and SOC audit', async ({
  page,
  request,
}) => {
  await page.goto('/');
  await page.getByRole('button', { name: /sign in with google/i }).click();
  await expect(page.getByRole('heading', { name: /Mock Google sign-in/i })).toBeVisible();
  await page.getByRole('button', { name: /allow access/i }).click();
  await expect(page.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeVisible({
    timeout: 30_000,
  });
  await expect(page.getByTestId('gmail-connected')).toBeVisible();
  await expect(page.getByTestId('gmail-connected')).toContainText('e2e.customer@example.test');

  // Gmail auto-syncs and the inbox auto-refreshes; no manual Sync now/Refresh needed.
  await page.getByTestId('folder-all').click();
  await expect(page.getByRole('heading', { level: 1, name: /all mail/i })).toBeVisible();
  const cleanRow = await waitForAutoMailRow(page, 'Project sync notes - Friday');
  await expect(cleanRow).toHaveAttribute('data-read', 'false');
  await expect(page.getByTestId('unread-all')).not.toHaveText('0');
  await expect(page.getByTestId('mail-inbox')).not.toContainText('Upload an email (.eml)');

  await cleanRow.click();
  await expect(
    page.getByRole('heading', { level: 1, name: /Project sync notes - Friday/i }),
  ).toBeVisible();
  await expect(page.getByTestId('email-body')).toContainText("Here are the notes from Friday's project sync");
  await expect(page.getByTestId('forensic-collapsed')).toBeVisible();
  await page.getByTestId('forensic-toggle').click();
  await expect(page.getByTestId('forensic-diagnosis')).toBeVisible();

  await page.getByRole('button', { name: /always allow priya\.sharma@example\.org/i }).click();
  await expect(page.getByTestId('reader-action-notice')).toContainText(
    'priya.sharma@example.org added to Special Queue',
  );
  await page.getByRole('button', { name: /^quarantine$/i }).click();
  await expect(page.getByTestId('reader-action-notice')).toContainText('Moved to AI-Quarantine');
  await expect(page.getByTestId('feedback-card')).toBeVisible();

  // Reply auto-fills sender and Re: subject, and both stay editable.
  await page.getByRole('button', { name: /^reply$/i }).click();
  const replyDialog = page.getByRole('dialog');
  await expect(replyDialog.getByLabel(/^to$/i)).toHaveValue(
    'Priya Sharma <priya.sharma@example.org>',
  );
  await expect(replyDialog.getByLabel(/^subject$/i)).toHaveValue(
    'Re: Project sync notes - Friday',
  );
  await replyDialog.getByLabel(/^subject$/i).fill('Re: Updated project sync notes');
  await replyDialog.locator('#compose-body').fill('Thanks Priya, reviewing the notes.');
  await replyDialog.getByRole('checkbox', { name: /confirm i want to send/i }).check();
  await replyDialog.getByRole('button', { name: /^send$/i }).click();
  await expect(replyDialog.getByRole('status')).toContainText(/Message sent to Gmail/);
  await replyDialog.getByRole('button', { name: 'Close', exact: true }).click();

  // Compose with recipient suggestions and an attachment.
  await page.getByTestId('compose-button').click();
  const composeDialog = page.getByRole('dialog');
  await composeDialog.getByLabel(/^to$/i).fill('pri');
  const suggestions = composeDialog.getByTestId('recipient-suggestions');
  await expect(suggestions).toContainText('priya.sharma@example.org');
  await suggestions.getByRole('button', { name: /priya\.sharma@example\.org/i }).first().click();
  await expect(composeDialog.getByLabel(/^to$/i)).toHaveValue('priya.sharma@example.org');
  await composeDialog.getByLabel(/^subject$/i).fill('Follow-up notes');
  await composeDialog.locator('#compose-body').fill('Attached is the short note.');
  await composeDialog.locator('#compose-attachments').setInputFiles({
    name: 'note.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('attachment body'),
  });
  await expect(composeDialog.getByRole('list', { name: /selected attachments/i })).toContainText(
    'note.txt',
  );
  await composeDialog.getByRole('checkbox', { name: /confirm i want to send/i }).check();
  await composeDialog.getByRole('button', { name: /^send$/i }).click();
  await expect(composeDialog.getByRole('status')).toContainText(/Message sent to Gmail/);
  await composeDialog.getByRole('button', { name: 'Close', exact: true }).click();

  const simState = await request.get(`${MOCK_GOOGLE_URL}/__sim/state`);
  expect(simState.ok()).toBeTruthy();
  const sim = (await simState.json()) as { send_count: number; modify_calls: number };
  expect(sim.send_count).toBeGreaterThanOrEqual(2);
  expect(sim.modify_calls).toBeGreaterThanOrEqual(1);

  // Read mail becomes muted, marked READ and unread counts drop.
  await page.getByRole('button', { name: /back to inbox/i }).click();
  await expect(page.getByTestId('unread-all')).toHaveText('2');
  await page.getByTestId('folder-all').click();
  const readRow = await waitForMailRow(page, 'Project sync notes - Friday');
  await expect(readRow).toHaveAttribute('data-read', 'true');
  await expect(readRow).toContainText('READ');

  // Sent folder shows every message we composed/replied to, with To and editable subject.
  await page.getByTestId('folder-sent').click();
  await expect(page.getByRole('heading', { level: 1, name: /^Sent$/i })).toBeVisible();
  const sentRows = page.locator('[data-testid^="mail-row-"]');
  await expect(sentRows.filter({ hasText: 'Re: Updated project sync notes' })).toBeVisible();
  await expect(sentRows.filter({ hasText: 'Follow-up notes' })).toBeVisible();
  await expect(sentRows.filter({ hasText: 'To: priya.sharma@example.org' }).first()).toBeVisible();
  await page.getByTestId('folder-all').click();
  await expect(page.getByRole('heading', { level: 1, name: /all mail/i })).toBeVisible();

  // Inbox filters (unread/risk/INCOMPLETE) are wired through the route.
  await page.getByLabel(/read state/i).selectOption('unread');
  await expect(page).toHaveURL(/status=unread/);
  await page.getByLabel(/risk level/i).selectOption('critical');
  await expect(page).toHaveURL(/level=critical/);
  await page.getByLabel(/incomplete only/i).check();
  await expect(page).toHaveURL(/incomplete=1/);

  // Settings theme option persists and updates the shell.
  await page.getByTestId('settings-link').click();
  await expect(page.getByRole('heading', { level: 1, name: /^settings$/i })).toBeVisible();
  await page.getByTestId('theme-option-blackout').click();
  await expect(page.getByTestId('mail-layout')).toHaveAttribute('data-theme', 'blackout');
  await page.getByTestId('settings-link').click();
  await expect(page.getByTestId('mail-layout')).toHaveAttribute('data-theme', 'blackout');

  // Sign out, admin signs in and checks SOC oversight/audit.
  await page.getByRole('button', { name: /sign out/i }).click();
  await loginAsAdmin(page, request);
  await page.getByTestId('soc-toggle').click();
  await expect(page.getByRole('heading', { level: 1, name: /SOC control room/i })).toBeVisible();
  await expect(page.getByTestId('soc-metric-allowlisted')).not.toHaveText(/^Allowlisted0$/);
  await page.getByTestId('soc-tab-accounts').click();
  await expect(page.getByText('e2e.customer@example.test').first()).toBeVisible();
  await expect(page.getByText(/watch active/i).first()).toBeVisible();
  await page.getByTestId('soc-tab-audit').click();
  await page.getByLabel(/^action$/i).fill('send');
  await page.getByRole('button', { name: /filter audit/i }).click();
  await expect(
    page.locator('[data-testid^="soc-audit-row-"]').filter({ hasText: 'send' }).first(),
  ).toBeVisible();
});
