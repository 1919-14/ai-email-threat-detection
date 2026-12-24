// Render diagram HTML pages to PNG/JPEG with Playwright Chromium.
// Usage: node scripts/render_diagrams.mjs <manifest.json>
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(path.resolve('frontend/package.json'));
const { chromium } = require('playwright');

const manifestPath = process.argv[2];
if (!manifestPath) {
  console.error('manifest path required');
  process.exit(1);
}
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
const browser = await chromium.launch();
try {
  for (const item of manifest) {
    const page = await browser.newPage({
      viewport: { width: item.width, height: item.height },
      deviceScaleFactor: 2,
    });
    const html = fs.readFileSync(item.html, 'utf-8');
    await page.setContent(html, { waitUntil: 'load' });
    await page.evaluate(() => document.fonts ? document.fonts.ready : null);
    const outPath = item.output;
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    if (outPath.toLowerCase().endsWith('.jpeg') || outPath.toLowerCase().endsWith('.jpg')) {
      await page.screenshot({ path: outPath, type: 'jpeg', quality: 93 });
    } else {
      await page.screenshot({ path: outPath, type: 'png' });
    }
    console.log('rendered', outPath);
    await page.close();
  }
} finally {
  await browser.close();
}
