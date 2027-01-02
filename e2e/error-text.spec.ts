import { test, expect, type Page } from '@playwright/test';
import { build, type Plugin } from 'esbuild';
import { join } from 'node:path';

/**
 * The drained catch, exercised for real in a browser: an error whose message carries typed text is thrown
 * into it, and that text reaches neither the screen nor the log. A positive control proves the catch
 * really ran (the screen's own sentence is there). A setError(String(err)) in the menu catch turns this red.
 */
const MENU_TYPED = 'TYPEDTEXT-4d2b88-menu';

const withoutCircom: Plugin = {
  name: 'without-circom',
  setup(b) {
    b.onResolve({ filter: /^circomlibjs$/ }, () => ({ path: 'circomlibjs', namespace: 'empty' }));
    b.onLoad({ filter: /.*/, namespace: 'empty' }, () => ({ contents: 'module.exports = {};', loader: 'js' }));
  },
};

let menuBundle = '';

test.beforeAll(async () => {
  const menu = await build({
    entryPoints: ['e2e/helpers/error-text-menu-harness.tsx'],
    bundle: true, format: 'iife', platform: 'browser', write: false, logLevel: 'silent', jsx: 'automatic',
    define: { 'process.env.NODE_ENV': '"development"', 'process.env': '{}' },
    plugins: [withoutCircom],
    alias: {
      '@': join(process.cwd(), 'src'),
      '@/lib/identity/client-store': join(process.cwd(), 'e2e/helpers/doubles/client-store-double.ts'),
    },
  });
  menuBundle = menu.outputFiles[0].text;
});

async function openHarness(page: Page, bundle: string, path: string) {
  await page.route('**/*', (r) => {
    if (new URL(r.request().url()).pathname === path) {
      return r.fulfill({
        contentType: 'text/html',
        // The same baseline the app runs under: tailwind preflight sets border-box everywhere and zeroes the body margin.
        body: '<!doctype html><title>harness</title><style>*,*::before,*::after{box-sizing:border-box}body{margin:0}</style>',
      });
    }
    return r.fulfill({ status: 204, body: '' });
  });
  await page.goto(path);
}

const consoleLines = (page: Page) => page.evaluate(() => (window as unknown as { __consoleLines: string[] }).__consoleLines ?? []);

test.describe('the session menu delete catch', () => {
  test('typed text reaches neither the screen nor the log; the generic sentence is there', async ({ page }) => {
    await openHarness(page, menuBundle, '/__menu__');
    await page.addScriptTag({ content: menuBundle });
    await page.getByTestId('session-account-menu').click();
    await page.getByText('Delete local copy…').click();
    await page.getByPlaceholder('Passphrase').fill('harness-passphrase');
    await page.getByRole('button', { name: 'Delete local copy', exact: true }).click();
    await expect(page.getByText('Could not delete local copy')).toBeVisible({ timeout: 15_000 });
    expect(await page.locator('body').innerText()).not.toContain(MENU_TYPED);
    expect((await consoleLines(page)).join('\n')).not.toContain(MENU_TYPED);
  });
});
