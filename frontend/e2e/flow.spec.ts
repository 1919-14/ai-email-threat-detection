import { expect, test } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const PHISHING_SAMPLE = fileURLToPath(new URL('../../samples/phishing-text.eml', import.meta.url));
const XSS_SAMPLE = fileURLToPath(new URL('../../samples/xss.eml', import.meta.url));
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? 'e2e-admin@example.com';
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? 'e2e-admin-password';
const MOCK_GROQ_URL = process.env.E2E_MOCK_GROQ_URL ?? 'http://127.0.0.1:18080';

async function openUploadForm(page: import('@playwright/test').Page) {
  await page.locator('details').first().evaluate((element: HTMLDetailsElement) => {
    element.open = true;
  });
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

  await page.goto('/');
  await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
  await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
  await page.getByRole('button', { name: /sign in with password/i }).click();
  await expect(page.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeVisible();

  // 1) Upload the phishing sample through the real Gmail-like inbox UI.
  await openUploadForm(page);
  await page.setInputFiles('#eml-upload', PHISHING_SAMPLE);
  await page.getByRole('button', { name: /upload & queue analysis/i }).click();
  await expect(
    page.getByRole('status').filter({ hasText: /Uploaded|Already in the casebook/ }),
  ).toBeVisible();

  // All mail shows every folder regardless of automatic quarantine/verified routing.
  await page.getByTestId('folder-all').click();
  await expect(page.getByRole('heading', { level: 1, name: /all mail/i })).toBeVisible();
  const row = await waitForMailRow(page, 'URGENT');
  await row.click();

  await expect(
    page.getByRole('heading', { level: 1, name: /URGENT: Your account will be suspended/i }),
  ).toBeVisible();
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
  await openUploadForm(page);
  await page.setInputFiles('#eml-upload', XSS_SAMPLE);
  await page.getByRole('button', { name: /upload & queue analysis/i }).click();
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

test('admin toggles into the SOC control room and back to the inbox', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
  await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
  await page.getByRole('button', { name: /sign in with password/i }).click();
  await expect(page.getByRole('heading', { level: 1, name: /^inbox$/i })).toBeVisible();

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
