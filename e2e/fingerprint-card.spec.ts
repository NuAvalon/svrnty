import { test, expect, type Page } from '@playwright/test';
import { build, type Plugin } from 'esbuild';
import { join } from 'node:path';

/**
 * The owner's card, drawn in a browser at phone width, with a 64-character fingerprint: every character is on
 * the card, the copy action puts exactly the plain lowercase hex on the clipboard (never the shown text, which
 * carries spaces), and the fingerprint line does not overflow its column.
 */
const FP64 = 'a1b2c3d4'.repeat(8); // exactly 64 hex chars — must match the harness

const withoutCircom: Plugin = {
  name: 'without-circom',
  setup(b) {
    b.onResolve({ filter: /^circomlibjs$/ }, () => ({ path: 'circomlibjs', namespace: 'empty' }));
    b.onLoad({ filter: /.*/, namespace: 'empty' }, () => ({ contents: 'module.exports = {};', loader: 'js' }));
  },
};

let bundle = '';

test.beforeAll(async () => {
  const out = await build({
    entryPoints: ['e2e/helpers/fingerprint-card-harness.tsx'],
    bundle: true, format: 'iife', platform: 'browser', write: false, logLevel: 'silent', jsx: 'automatic',
    alias: { '@': join(process.cwd(), 'src') },
    define: { 'process.env.NODE_ENV': '"development"', 'process.env': '{}' },
    plugins: [withoutCircom],
  });
  bundle = out.outputFiles[0].text;
});

async function openCard(page: Page) {
  await page.route('**/*', (r) => {
    if (new URL(r.request().url()).pathname === '/__card_harness__') {
      // The same baseline the app runs under: tailwind preflight sets border-box everywhere and zeroes the body margin.
      return r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>card harness</title><style>*,*::before,*::after{box-sizing:border-box}body{margin:0}</style>' });
    }
    return r.fulfill({ status: 204, body: '' });
  });
  await page.goto('/__card_harness__');
  await page.addScriptTag({ content: bundle });
  await expect(page.getByTestId('identity-card-fingerprint')).toBeVisible();
}

test.describe('phone width (375px)', () => {
  test.use({ viewport: { width: 375, height: 667 } });

  test('the card shows every character of the fingerprint, grouped with spaces', async ({ page }) => {
    await openCard(page);
    const shown = await page.getByTestId('identity-card-fingerprint').innerText();
    expect(shown.replace(/\s/g, '')).toBe(FP64);
    expect(shown).not.toContain('·');
    expect(shown.trim()).toBe(FP64.match(/.{1,4}/g)!.join(' '));
  });

  test('the copy action puts exactly the plain lowercase hex on the clipboard', async ({ page, context, browserName }) => {
    test.skip(browserName !== 'chromium', 'clipboard permissions are a chromium path here');
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: 'http://localhost:3000' });
    await openCard(page);
    await page.getByTestId('identity-card-copy-fingerprint').click();
    await expect(page.getByTestId('identity-card-copy-fingerprint')).toHaveText('Copied');
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    expect(clip).toBe(FP64);
    expect(clip).not.toContain(' ');
  });

  test('the fingerprint line wraps inside its column — no horizontal overflow at phone width', async ({ page }) => {
    await openCard(page);
    const overflow = await page.getByTestId('identity-card-fingerprint').evaluate((el) => el.scrollWidth - el.clientWidth);
    expect(overflow).toBeLessThanOrEqual(1);
    const cardOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(cardOverflow).toBeLessThanOrEqual(1);
  });
});
