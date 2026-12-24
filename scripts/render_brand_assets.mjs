// Render brand SVG assets to PNG with Playwright Chromium.
// Usage: node scripts/render_brand_assets.mjs
import { createRequire } from 'node:module';
import { mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const require = createRequire(path.resolve('frontend/package.json'));
const { chromium } = require('playwright');

const outputs = [
  {
    svg: 'docs/brand/mailsketch-logo.svg',
    png: 'docs/brand/mailsketch-logo.png',
    width: 1600,
    height: 480,
    scale: 2,
    transparent: true,
  },
  {
    svg: 'frontend/public/favicon.svg',
    png: 'docs/brand/mailsketch-icon.png',
    width: 512,
    height: 512,
    scale: 2,
    transparent: true,
  },
  {
    svg: 'frontend/public/favicon.svg',
    png: 'frontend/public/favicon-32.png',
    width: 32,
    height: 32,
    scale: 1,
    transparent: true,
  },
  {
    svg: 'frontend/public/favicon.svg',
    png: 'frontend/public/apple-touch-icon.png',
    width: 180,
    height: 180,
    scale: 1,
    transparent: true,
  },
];

const browser = await chromium.launch();
try {
  for (const item of outputs) {
    const svg = readFileSync(item.svg, 'utf-8');
    const page = await browser.newPage({
      viewport: { width: item.width, height: item.height },
      deviceScaleFactor: item.scale,
    });
    await page.setContent(
      `<!doctype html><html><body style="margin:0;background:transparent">${svg}</body></html>`,
      { waitUntil: 'load' },
    );
    const element = page.locator('svg').first();
    mkdirSync(path.dirname(item.png), { recursive: true });
    await element.screenshot({ path: item.png, omitBackground: item.transparent });
    console.log('rendered', item.png);
    await page.close();
  }
} finally {
  await browser.close();
}
