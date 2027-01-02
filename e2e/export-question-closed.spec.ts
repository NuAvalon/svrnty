import { test, expect, type Page } from '@playwright/test';
import { confirmRecovery } from './fixtures/confirm-recovery';

/**
 * "Confirm it's you" before an export: an answer that arrives after the question was closed counts for nothing. Without that, the next person who opens the
 * same export on the unlocked phone is not asked, or the key download opens by itself. The check is slowed down here, so "closed while checking" is no matter of luck.
 */
const PW = 'unlock-e2e-pass-phrase';
const ask = (page: Page) => page.getByPlaceholder('Your everyday unlock passphrase');
const answers = (page: Page) => page.evaluate(() => (window as unknown as { __answers: number }).__answers);
const slow = (page: Page, on: boolean) => page.evaluate((v) => { (window as unknown as { __slow: boolean }).__slow = v; }, on);

async function signUp(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __slow: boolean; __answers: number; __held: Array<() => void> | null };
    w.__slow = false; w.__answers = 0; w.__held = null;
    const real = crypto.subtle.deriveKey.bind(crypto.subtle);
    crypto.subtle.deriveKey = (async (...a: Parameters<typeof real>) => {
      const wait = w.__slow;
      const held = w.__held;
      const key = await real(...a);
      if (held) await new Promise<void>((go) => held.push(go));
      if (wait) { await new Promise((r) => setTimeout(r, 1_500)); w.__answers += 1; }
      return key;
    }) as typeof real;
  });
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Asked Again');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
  await page.getByPlaceholder('Confirm passphrase').fill(PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 15_000 });
  await page.getByRole('tab', { name: 'Identity' }).click();
}

const exports_ = [
  ['Full Backup', (page: Page) => page.getByTestId('full-backup-open')],
  ['Download Keys', (page: Page) => page.getByText('Download Keys', { exact: true })],
  ['Export Contacts', (page: Page) => page.getByText('Export Contacts', { exact: true })],
] as const;

for (const [name, entry] of exports_) {
  test(`${name}: closed while the passphrase is being checked -> nothing opens by itself, and the next opening asks again`, async ({ page }) => {
    test.setTimeout(120_000);
    await signUp(page);
    const open = async () => {
      if (!(await entry(page).isVisible())) await page.getByTestId('card-actions-toggle').click();
      await entry(page).click();
      await expect(ask(page)).toBeVisible();
    };
    await open();
    await ask(page).fill(PW);
    await slow(page, true);
    const before = await answers(page);
    await page.getByRole('button', { name: /^continue$/i }).click();
    await expect(page.getByText('Checking…')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toHaveCount(0);
    expect(await answers(page), 'closed before the answer came').toBe(before);
    await expect.poll(() => answers(page), { timeout: 20_000 }).toBeGreaterThan(before);
    await slow(page, false);
    await page.waitForTimeout(1_500); // the answer has come; whatever it would open has had its time
    await expect(page.getByRole('dialog')).toHaveCount(0);

    await open();
    await expect(ask(page)).toHaveValue('');
    await expect(page.getByRole('button', { name: /^continue$/i })).toBeDisabled();

    // Control: an answer to the question that is still open does go through.
    await ask(page).fill(PW);
    await page.getByRole('button', { name: /^continue$/i }).click();
    await expect(ask(page)).toHaveCount(0, { timeout: 20_000 });
    await expect(page.getByRole('dialog')).toHaveCount(1);
  });
}

test('a WRONG passphrase that answers after the question was closed still locks the app', async ({ page }) => {
  test.setTimeout(120_000);
  await signUp(page);
  await page.getByTestId('card-actions-toggle').click();
  await page.getByText('Download Keys', { exact: true }).click();
  await ask(page).fill('not-the-passphrase-1');
  await slow(page, true);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await expect(page.getByText('Checking…')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByPlaceholder('Enter passphrase')).toBeVisible({ timeout: 30_000 });
});

test('closed by the PARENT while the passphrase is being checked -> the next opening is empty and can be used', async ({ page }) => {
  test.setTimeout(120_000);
  await signUp(page);
  const open = async () => {
    if (!(await page.getByText('Download Keys', { exact: true }).isVisible())) await page.getByTestId('card-actions-toggle').click();
    await page.getByText('Download Keys', { exact: true }).click();
    await expect(ask(page)).toBeVisible();
  };
  await open();
  await ask(page).fill(PW);
  await slow(page, true);
  const before = await answers(page);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await expect(page.getByText('Checking…')).toBeVisible();
  // The parent's own close, past the dialog's: nothing on the screen does this today, so it is called where the parent handed it in.
  const closed = await ask(page).evaluate((el) => {
    type Fiber = { return: Fiber | null; memoizedProps: Record<string, unknown> | null };
    const key = Object.keys(el).find((k) => k.startsWith('__reactFiber$'));
    let f = key ? (el as unknown as Record<string, Fiber>)[key] : null;
    while (f && !(f.memoizedProps && 'onAuthenticated' in f.memoizedProps && 'exportLabel' in f.memoizedProps)) f = f.return;
    if (!f) return false;
    (f.memoizedProps!.onClose as () => void)();
    return true;
  });
  expect(closed, 'the question was found').toBe(true);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(await answers(page), 'closed before the answer came').toBe(before);
  await expect.poll(() => answers(page), { timeout: 20_000 }).toBeGreaterThan(before);
  await slow(page, false);
  await page.waitForTimeout(1_500);
  await expect(page.getByRole('dialog')).toHaveCount(0);

  await open();
  await expect(ask(page)).toHaveValue('');
  await expect(page.getByRole('button', { name: /^cancel$/i })).toBeEnabled();
  await ask(page).fill(PW);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await expect(ask(page)).toHaveCount(0, { timeout: 20_000 });
  await expect(page.getByRole('dialog')).toHaveCount(1);
});

test('Continue and Enter while the first check still runs -> one question gives ONE export', async ({ page }) => {
  test.setTimeout(120_000);
  await signUp(page);
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.getByRole('button', { name: /more/i }).click();
  await page.getByRole('menuitem', { name: /export contacts as json/i }).click();
  await ask(page).fill(PW);
  let downloads = 0;
  page.on('download', () => { downloads += 1; });
  type Held = { __held: Array<() => void> | null };
  const waiting = () => page.evaluate(() => (window as unknown as Held).__held!.length);
  await page.evaluate(() => { (window as unknown as Held).__held = []; });
  await ask(page).press('Enter');
  await expect.poll(waiting, { timeout: 20_000 }).toBeGreaterThan(0);
  const one = await waiting();
  await ask(page).press('Enter');
  await expect.poll(waiting, { timeout: 20_000 }).toBe(one * 2);
  // Both checks answer in the same moment, before the screen has drawn again.
  await page.evaluate(() => { const w = window as unknown as Held; const all = w.__held!; w.__held = null; all.forEach((go) => go()); });
  await expect.poll(() => downloads, { timeout: 20_000 }).toBeGreaterThan(0);
  await page.waitForTimeout(1_500);
  expect(downloads).toBe(1);
});
