import { chromium } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(here, '../../docs/screenshots');
mkdirSync(outDir, { recursive: true });

const baseURL = process.env.CAPTURE_BASE_URL ?? 'http://127.0.0.1:3000';
const demoEmail = process.env.CAPTURE_DEMO_EMAIL ?? 'analyst@aetd.local';
const demoPassword = process.env.CAPTURE_DEMO_PASSWORD ?? 'analyst-demo-password';
const adminEmail = process.env.CAPTURE_ADMIN_EMAIL ?? '';
const adminPassword = process.env.CAPTURE_ADMIN_PASSWORD ?? '';

async function shot(page, name, fullPage = false) {
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(250);
  await page.screenshot({ path: resolve(outDir, name), fullPage });
  console.log('saved', name);
}

async function loginWithApiSession(page, email, password) {
  await page.goto(`${baseURL}/`);
  const response = await page.request.post(`${baseURL}/api/v1/auth/login`, {
    data: { email, password },
  });
  if (!response.ok()) {
    throw new Error(`API login failed for ${email}: HTTP ${response.status()}`);
  }
  const payload = await response.json();
  await page.evaluate(
    ({ token, user }) => {
      window.localStorage.setItem('aetd.token', token);
      window.localStorage.setItem('aetd.user', JSON.stringify(user));
    },
    { token: payload.access_token, user: payload.user },
  );
  await page.goto(`${baseURL}/#/inbox`);
  await page.reload();
  await page.getByRole('heading', { level: 1, name: /^inbox$/i }).waitFor({ timeout: 30000 });
}

const browser = await chromium.launch();
try {
  // 1) Login page
  const loginContext = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const loginPage = await loginContext.newPage();
  await loginPage.goto(`${baseURL}/`);
  await loginPage.getByRole('heading', { name: /sign in to mailsketch/i }).waitFor();
  await loginPage.getByTestId('google-sign-in').waitFor();
  await shot(loginPage, 'login.png');
  await loginContext.close();

  // 2) Demo customer: inbox, reader, compose, settings, trusted senders
  const demoContext = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await demoContext.newPage();
  await loginWithApiSession(page, demoEmail, demoPassword);

  // Keep the inbox tidy: move the synthetic XSS fixture out of Inbox into quarantine.
  await page.evaluate(async () => {
    const token = window.localStorage.getItem('aetd.token');
    if (!token) return;
    const headers = { Authorization: `Bearer ${token}` };
    const response = await fetch('/api/v1/emails?search=alert(1)', { headers });
    if (!response.ok) return;
    const payload = await response.json();
    for (const item of payload.items ?? []) {
      await fetch(`/api/v1/emails/${item.email_id}/quarantine`, {
        method: 'POST',
        headers,
      });
    }
  });
  await page.reload();
  await page.getByRole('heading', { level: 1, name: /^inbox$/i }).waitFor();
  await page.locator('[data-testid^="mail-row-"]').first().waitFor({ timeout: 15000 });
  await page.waitForTimeout(600);
  await shot(page, 'inbox.png');

  // Quarantine folder and a critical phishing message (content-first reader).
  await page.getByTestId('folder-quarantine').click();
  await page.getByRole('heading', { level: 1, name: /AI-Quarantine/i }).waitFor();
  const quarantineRow = page
    .locator('[data-testid^="mail-row-"]', { hasText: 'Action required: mailbox password expires today' })
    .first();
  await quarantineRow.waitFor({ timeout: 20000 });
  await quarantineRow.click();
  await page.getByRole('heading', { level: 1, name: /Action required: mailbox password/i }).waitFor();
  await page.getByTestId('email-body').waitFor();
  await page.getByTestId('forensic-collapsed').waitFor();
  await shot(page, 'reader-content-collapsed.png');

  await page.getByTestId('forensic-toggle').click();
  await page.getByTestId('forensic-diagnosis').waitFor();
  await shot(page, 'reader-forensic-expanded.png');

  // Compose with recipient suggestion and attachment area.
  await page.getByTestId('compose-button').click();
  const compose = page.getByRole('dialog');
  await compose.getByLabel(/^to$/i).fill('pri');
  await compose.getByTestId('recipient-suggestions').waitFor({ timeout: 15000 });
  await compose
    .getByTestId('recipient-suggestions')
    .getByRole('button', { name: /priya/i })
    .first()
    .click();
  await compose.getByLabel(/^subject$/i).fill('Project sync follow-up');
  await compose.locator('#compose-body').fill('Hi Priya,\n\nAttached are my notes from the sync. Let me know what you think.\n\nThanks!');
  await compose.locator('#compose-attachments').setInputFiles({
    name: 'sync-notes.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('Project sync notes for Friday.\n'),
  });
  await compose.getByRole('list', { name: /selected attachments/i }).waitFor();
  await shot(page, 'compose-attachments.png');
  await compose.getByRole('button', { name: /close compose window/i }).click();

  // Settings with theme options.
  await page.getByTestId('settings-link').click();
  await page.getByTestId('settings-page').waitFor();
  await shot(page, 'settings.png', true);

  // Trusted senders page.
  await page.getByTestId('trusted-senders-link').click();
  await page.getByTestId('trusted-senders-page').waitFor();
  const existingTrusted = await page
    .locator('[data-testid^="allowlist-row-"]', { hasText: 'bank.example' })
    .count();
  if (existingTrusted === 0) {
    await page.getByLabel(/^type$/i).selectOption('domain');
    await page.getByLabel(/^domain$/i).fill('bank.example');
    await page.getByLabel(/note \(optional\)/i).fill('My bank alerts');
    await page.getByRole('button', { name: /add to special queue/i }).click();
    await page.getByTestId('trusted-senders-page').getByRole('status').waitFor({ timeout: 15000 });
  }
  await shot(page, 'trusted-senders.png');
  await demoContext.close();

  // 3) Admin SOC dashboard
  if (adminEmail && adminPassword) {
    const adminContext = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    const adminPage = await adminContext.newPage();
    await loginWithApiSession(adminPage, adminEmail, adminPassword);
    await adminPage.getByTestId('soc-toggle').click();
    await adminPage.getByRole('heading', { level: 1, name: /SOC control room/i }).waitFor();
    await adminPage.getByTestId('soc-metric-emails-processed').waitFor();
    await adminPage.locator('[data-testid^="soc-threat-row-"]').first().waitFor({ timeout: 15000 }).catch(() => {});
    await shot(adminPage, 'soc-dashboard.png');
    await adminContext.close();
  } else {
    console.warn('Skipping SOC screenshot (CAPTURE_ADMIN_EMAIL/PASSWORD not set)');
  }

  // 4) Google mock sign-in -> connected Gmail + synced inbox
  const googleContext = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const googlePage = await googleContext.newPage();
  await googlePage.goto(`${baseURL}/`);
  await googlePage.getByRole('button', { name: /sign in with google/i }).click();
  await googlePage.getByRole('heading', { name: /Mock Google sign-in/i }).waitFor();
  await googlePage.getByRole('button', { name: /allow access/i }).click();
  await googlePage.getByRole('heading', { level: 1, name: /^inbox$/i }).waitFor({ timeout: 30000 });
  await googlePage.getByTestId('gmail-connected').waitFor({ timeout: 20000 });
  await googlePage.getByTestId('folder-all').click();
  await googlePage.getByRole('heading', { level: 1, name: /all mail/i }).waitFor();
  await googlePage.locator('[data-testid^="mail-row-"][data-has-report="true"]').first().waitFor({ timeout: 20000 });
  await shot(googlePage, 'gmail-connected-inbox.png');
  await googleContext.close();
} finally {
  await browser.close();
}
