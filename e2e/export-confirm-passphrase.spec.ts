import { test, expect, type Page } from '@playwright/test';

/**
 * Confirming the unlock passphrase before an export, on the real screens. A wrong one locks the app and exports nothing; the passphrase the device was set up with still unlocks it
 * afterwards, and then the export goes through. What a wrong entry may never do to records saved in the same moment is measured in export-check-keeps-session.test.ts, where the moment
 * can be chosen; this spec is the plain path around it.
 *
 * The page reloads as soon as the dialog reports a locked session. So the dialog's own line is recorded from inside the page, with the time it stood there, and kept in sessionStorage,
 * which outlives the reload. The time is reported, not asserted.
 */
const UNLOCK_PW = 'unlock-e2e-pass-one';
const WRONG_PW = 'unlock-e2e-pass-oen';
const KEY_PW = 'key-file-e2e-pass-3333';

test.setTimeout(300_000);
test.use({ actionTimeout: 60_000 });

const RECORD = () => {
  const KEY = 'e2e-dialog-lines';
  const seen = new Map<string, number>();
  const note = (line: string, ms: number | null) => {
    const all = JSON.parse(sessionStorage.getItem(KEY) ?? '{}') as Record<string, number | null>;
    all[line] = ms;
    sessionStorage.setItem(KEY, JSON.stringify(all));
  };
  const look = () => {
    for (const el of Array.from(document.querySelectorAll('[role="dialog"] [role="alert"]'))) {
      const line = (el.textContent ?? '').trim();
      if (line && !seen.has(line)) { seen.set(line, performance.now()); note(line, null); }
    }
  };
  new MutationObserver(look).observe(document, { subtree: true, childList: true, characterData: true });
  window.addEventListener('pagehide', () => { for (const [line, at] of seen) note(line, Math.round(performance.now() - at)); });
};

async function mint(page: Page) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Confirm E2E');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(UNLOCK_PW);
  await page.getByPlaceholder('Confirm passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await expect(page.getByTestId('seed-phrase-display')).toBeVisible({ timeout: 90_000 });
  await page.getByRole('checkbox', { name: /written this down offline/i }).check();
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 60_000 });
}

async function confirmForKeys(page: Page, passphrase: string) {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('card-actions-toggle').click();
  await page.getByText('Download Keys', { exact: true }).click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(passphrase);
  await page.getByRole('button', { name: /^continue$/i }).click();
}

test('a wrong passphrase in the export dialog locks the app and exports nothing; the right one still unlocks it and then exports', async ({ page }) => {
  await page.addInitScript(RECORD);
  let downloads = 0;
  page.on('download', () => { downloads++; });
  await mint(page);

  await confirmForKeys(page, WRONG_PW);
  await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(downloads, 'a wrong passphrase exports nothing').toBe(0);
  const lines = await page.evaluate(() => JSON.parse(sessionStorage.getItem('e2e-dialog-lines') ?? '{}') as Record<string, number | null>);
  test.info().annotations.push({ type: 'dialog line and how long it stood there (ms)', description: JSON.stringify(lines) });
  console.log('[export-confirm-e2e] dialog lines, ms on screen before the reload:', JSON.stringify(lines));

  // the typed text did not become the device's passphrase: it doesn't open the lock screen, and the one from the setup does
  await page.getByPlaceholder('Enter passphrase').fill(WRONG_PW);
  await page.getByRole('button', { name: /^unlock$/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible();
  await page.getByPlaceholder('Enter passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^unlock$/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 60_000 });

  await confirmForKeys(page, UNLOCK_PW);
  await expect(page.getByPlaceholder('Enter a strong password')).toBeVisible({ timeout: 60_000 });
  await page.getByPlaceholder('Enter a strong password').fill(KEY_PW);
  await page.getByPlaceholder('Confirm your password').fill(KEY_PW);
  const download = page.waitForEvent('download', { timeout: 120_000 });
  await page.getByRole('button', { name: /download encrypted key/i }).click();
  expect(await (await download).failure()).toBeNull();
});
