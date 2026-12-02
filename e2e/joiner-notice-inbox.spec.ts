import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { seedAliceWithBob } from './fixtures/deposit-note';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

/**
 * The failed-check notice on the SCREEN, in a REAL browser: real IndexedDB, the app's own issued-code store, the real Notes inbox.
 *  - N-1 a link whose reply failed a check shows ONE line in the agreed words (compared with the composer's own output computed in the page), as a polite status; Dismiss clears it; switching away and back (the inbox unmounts and
 *        reads the store again) still shows nothing, and the stored row carries the dismissal. A reload is not used: the session unlock lives in memory only.
 *  - N-2 a NEW failed reply after the dismissal brings the line back as ONE line in the again form; dismissing again clears it.
 *  - N-3 a notice that expired unseen (dropped past the 30-day ceiling) shows the expired-only line, and a dismissal clears it.
 *  - N-4 a failed reply that lands AFTER the screen read and BEFORE the click is not dismissed with the line the user saw: the stored dismissal covers the count the screen showed, and the line is back in the again form.
 * The poll that counts a reply is covered on the real poll in node (src/lib/sync/joiner-notice-flag.test.ts); the seed here uses the SAME store functions the poll's flush calls.
 */
const PASS = 'e2e-passphrase-notices';
const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const HARNESS = (() => { let cached: string | null = null; return () => (cached ??= bundle('e2e/helpers/joiner-notice-harness.ts')); })();

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

async function setup(page: Page, name: string): Promise<string> {
  await genesis(page, name);
  await seedAliceWithBob(page);
  await page.addScriptTag({ content: HARNESS() });
  await page.evaluate((p) => window.__jn.init(p), PASS);
  const owner = await page.evaluate(() => window.__jn.ownerFp());
  expect(owner, 'precondition: the real owner fingerprint').toMatch(/^[0-9a-f]{40,64}$/);
  return owner;
}
const openNotes = async (page: Page) => { await page.getByTestId('tab-notes').click(); await expect(page.getByTestId('notes-inbox')).toBeVisible(); };
/** Leave the inbox and come back: the component unmounts and mounts again, so only what is STORED can still be on screen. */
const remount = async (page: Page) => { await page.getByRole('tab', { name: 'Contacts', exact: true }).click(); await openNotes(page); };

test.describe('failed-check notice in the inbox (real browser)', () => {
  test('N-1: one line in the agreed words as a polite status; Dismiss clears it; it stays gone after the inbox is mounted again; the dismissal is on the stored row', async ({ page }) => {
    test.setTimeout(180_000);
    const owner = await setup(page, 'Alice Notice');
    await page.evaluate(([o]) => window.__jn.seedFlagged(o, 'E2Eaaa', 2), [owner]);
    const expected = await page.evaluate(([o]) => window.__jn.expectedOne(o), [owner]);
    await openNotes(page);
    const notice = page.getByTestId('notes-joiner-notice');
    await expect(notice).toBeVisible({ timeout: 30_000 });
    await expect(notice).toHaveAttribute('role', 'status');
    await expect(notice).toContainText(expected);
    expect((await notice.innerText()).replace(/\s+/g, ' ').replace(/dismiss/i, '').trim(), 'the block shows the composed words and nothing else').toBe(expected);
    const dismiss = page.getByTestId('notes-joiner-notice-dismiss');
    await expect(dismiss).toHaveAttribute('aria-label', 'Dismiss this notice about your links');
    await dismiss.click();
    await expect(notice).toHaveCount(0);
    await remount(page);
    await expect(notice).toHaveCount(0);
    const row = await page.evaluate(([o]) => window.__jn.row(o, 'E2Eaaa'), [owner]);
    expect(row?.dismissedAtFailed, 'the dismissal is on the stored row, with the count it covered').toBe(2);
  });

  test('N-2: a NEW failed reply after the dismissal brings the line back as ONE line (the again form); dismissing it again clears it', async ({ page }) => {
    test.setTimeout(180_000);
    const owner = await setup(page, 'Alice Again');
    await page.evaluate(([o]) => window.__jn.seedFlagged(o, 'E2Ebbb', 1), [owner]);
    await openNotes(page);
    await page.getByTestId('notes-joiner-notice-dismiss').click();
    await expect(page.getByTestId('notes-joiner-notice')).toHaveCount(0);
    await page.evaluate(([o]) => window.__jn.failAgain(o, 'E2Ebbb', 3), [owner]);
    const again = await page.evaluate(([o]) => window.__jn.expectedAgain(o), [owner]);
    await remount(page);
    const notice = page.getByTestId('notes-joiner-notice');
    await expect(notice).toBeVisible({ timeout: 30_000 });
    await expect(notice).toContainText(again);
    expect(await notice.locator('p').count(), 'ONE line, however many new failures').toBe(1);
    await page.getByTestId('notes-joiner-notice-dismiss').click();
    await remount(page);
    await expect(notice).toHaveCount(0);
  });

  test('N-3: a notice that expired unseen (dropped past the 30-day ceiling) shows the expired-only line; a dismissal clears it', async ({ page }) => {
    test.setTimeout(180_000);
    const owner = await setup(page, 'Alice Expired');
    await page.evaluate(([o]) => window.__jn.seedFlagged(o, 'E2Eccc', 1), [owner]);
    await page.evaluate(([o]) => window.__jn.touchAtOffset(o, 'E2Eddd', 7 + 31), [owner]);
    expect(await page.evaluate(([o]) => window.__jn.row(o, 'E2Eccc'), [owner]), 'the row was dropped at the ceiling').toBeNull();
    expect(await page.evaluate(([o]) => window.__jn.expiredCount(o), [owner]), 'and counted once').toBe(1);
    const expected = await page.evaluate(() => window.__jn.expectedExpiredOnly(1));
    await openNotes(page);
    const notice = page.getByTestId('notes-joiner-notice');
    await expect(notice).toBeVisible({ timeout: 30_000 });
    await expect(notice).toContainText(expected);
    await page.getByTestId('notes-joiner-notice-dismiss').click();
    await remount(page);
    await expect(notice).toHaveCount(0);
    expect(await page.evaluate(([o]) => window.__jn.expiredCount(o), [owner]), 'a dismissal clears the count').toBe(0);
  });

  test('N-4: a failed reply that lands after the screen read and before the click is NOT dismissed with the line the user saw: it is back in the again form', async ({ page }) => {
    test.setTimeout(180_000);
    const owner = await setup(page, 'Alice Race');
    await page.evaluate(([o]) => window.__jn.seedFlagged(o, 'E2Eeee', 1), [owner]);
    await openNotes(page);
    const notice = page.getByTestId('notes-joiner-notice');
    await expect(notice).toBeVisible({ timeout: 30_000 });
    await expect(notice).toContainText(await page.evaluate(([o]) => window.__jn.expectedOne(o), [owner]));
    // three more failed replies land now, and Dismiss is clicked in the SAME page turn: the screen's last read (one failure) is all the user saw, and the next read is up to 15 s away
    await page.evaluate(async ([o]) => {
      await window.__jn.failAgain(o, 'E2Eeee', 3);
      (document.querySelector('[data-testid="notes-joiner-notice-dismiss"]') as HTMLElement).click();
    }, [owner]);
    await expect(notice).toHaveCount(0);
    await expect.poll(async () => (await page.evaluate(([o]) => window.__jn.row(o, 'E2Eeee'), [owner]))?.dismissedAtFailed, { timeout: 15_000 }).toBe(1);
    const row = await page.evaluate(([o]) => window.__jn.row(o, 'E2Eeee'), [owner]);
    expect(row?.replayFailed, 'the three late failures are stored').toBe(4);
    await remount(page);
    await expect(notice).toBeVisible({ timeout: 30_000 });
    await expect(notice).toContainText(await page.evaluate(([o]) => window.__jn.expectedAgain(o), [owner]));
    expect(await notice.locator('p').count(), 'ONE line').toBe(1);
  });
});
