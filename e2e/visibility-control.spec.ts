import { test, expect, type Page } from '@playwright/test';
import { build, type Plugin } from 'esbuild';
import { join } from 'node:path';
import type { VisibilityHarness } from './helpers/visibility-control-harness';

/**
 * The per-contact visibility switch on the live contact card, drawn in a real browser over an in-memory book. Real: the control, the save path with its locks, the
 * read-back, the rule for the server's list. Replaced: the two store calls and the one server call (helpers/visibility-fake-book.ts), so a read can fail or come late.
 * What it holds: the screen says only what is stored. Unknown is never shown as private, and "couldn't save" is never shown for a choice that was saved.
 */
const ADA = 'a'.repeat(64);
const BOB = 'b'.repeat(64);
const PRIVATE_ADA = 'Private: "Ada" can\'t show or introduce you.';
const NOT_SAVED = "Couldn't save. Try again.";

const FAKE = join(process.cwd(), 'e2e/helpers/visibility-fake-book.ts');
const REAL = { 'client-store': 'src/lib/identity/client-store.ts', 'reconcile-allowed-hook': 'src/lib/sync/reconcile-allowed-hook.ts' } as const;
const TAKEN_OVER = { 'client-store': 'getContactByFingerprint, updateContactIf, isLinked', 'reconcile-allowed-hook': 'reconcileAllowedOnConsentChange' } as const;

// Each module keeps all its real exports; only the named calls are taken over.
const fakeBook: Plugin = {
  name: 'fake-book',
  setup(b) {
    b.onResolve({ filter: /(^|\/)(client-store|reconcile-allowed-hook)$/ }, (a) => ({ path: a.path.split('/').pop() as string, namespace: 'fake' }));
    b.onResolve({ filter: /^real:/ }, (a) => ({ path: join(process.cwd(), REAL[a.path.slice(5) as keyof typeof REAL]) }));
    b.onLoad({ filter: /.*/, namespace: 'fake' }, (a) => ({
      contents: `export * from 'real:${a.path}';\nexport { ${TAKEN_OVER[a.path as keyof typeof TAKEN_OVER]} } from ${JSON.stringify(FAKE)};`,
      loader: 'ts',
      resolveDir: process.cwd(),
    }));
    // Needs Node built-ins a browser bundle does not have, and nothing here calls it.
    b.onResolve({ filter: /^circomlibjs$/ }, () => ({ path: 'circomlibjs', namespace: 'empty' }));
    b.onLoad({ filter: /.*/, namespace: 'empty' }, () => ({ contents: 'module.exports = {};', loader: 'js' }));
  },
};

let bundle = '';
test.beforeAll(async () => {
  const out = await build({
    entryPoints: ['e2e/helpers/visibility-control-harness.tsx'],
    bundle: true, format: 'iife', platform: 'browser', write: false, logLevel: 'silent', jsx: 'automatic',
    alias: { '@': join(process.cwd(), 'src') },
    define: { 'process.env.NODE_ENV': '"development"', 'process.env': '{}' },
    plugins: [fakeBook],
  });
  bundle = out.outputFiles[0].text;
});

test.beforeEach(async ({ page }) => {
  await page.route('**/__visibility_harness__', (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>harness</title>' }));
  await page.goto('/__visibility_harness__');
  await page.addScriptTag({ content: bundle });
});

type W = { __vis: VisibilityHarness };
const put = (page: Page, fp: string, name: string, share: Record<string, unknown> = {}) =>
  page.evaluate(([f, n, s]) => (window as unknown as W).__vis.put(f, n, s), [fp, name, share] as const);
const show = (page: Page, fp: string, name: string) =>
  page.evaluate(([f, n]) => (window as unknown as W).__vis.show(f, n), [fp, name] as const);
const set = (page: Page, flags: Partial<Record<'failReads' | 'failReadsAfterWrite' | 'failWrites' | 'holdNextRead', boolean>>) =>
  page.evaluate((f) => { Object.assign((window as unknown as W).__vis.book, f); }, flags);
const release = (page: Page) => page.evaluate(() => (window as unknown as W).__vis.releaseHeldReads());
const heldCount = (page: Page) => page.evaluate(() => (window as unknown as W).__vis.book.held.length);
const otherTab = (page: Page) => page.evaluate(() => (window as unknown as W).__vis.changedInAnotherTab());
const state = (page: Page, fp: string) => page.evaluate((f) => {
  const { book } = (window as unknown as W).__vis;
  return { writes: book.writes, server: book.server, metadata: book.rows.find((r) => r.fingerprint === f)?.metadata };
}, fp);
const theSwitch = (page: Page) => page.getByRole('switch');

test('V1 a contact who is shown: on, the help is on the screen, and nothing says private', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toHaveAccessibleName('Show "Ada" as someone I know');
  await expect(theSwitch(page)).toBeChecked();
  await expect(page.getByText('People you both know can see that you know each other', { exact: false })).toBeVisible();
  await expect(page.getByText('Private:', { exact: false })).toHaveCount(0);
});

test('V2 a contact who is private: off, and the screen says so', async ({ page }) => {
  await put(page, ADA, 'Ada', { per_contact_private: true });
  await show(page, ADA, 'Ada');
  await expect(page.getByText(PRIVATE_ADA)).toBeVisible();
  await expect(theSwitch(page)).not.toBeChecked();
  await expect(theSwitch(page)).toBeEnabled();
});

test('V3 going private stores it, keeps every other setting, and tells the server once', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await theSwitch(page).click();
  await expect(page.getByText(PRIVATE_ADA)).toBeVisible();
  const s = await state(page, ADA);
  expect(s.metadata).toEqual({ notes: 'kept', share_settings: { share_card: true, open_visibility: true, per_contact_private: true, know_choice: 'private' } });
  expect(s.writes).toBe(1);
  expect(s.server).toEqual([{ senderFp: ADA, consent: { trusted: true, openVisibility: true, blocked: false, perContactPrivate: true } }]);
});

test('V4 the FIRST read fails: off, unchangeable, and no sentence about what is set; a later good read brings it back', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await set(page, { failReads: true });
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toBeDisabled();
  await expect(theSwitch(page)).not.toBeChecked();
  await expect(page.getByText('Private:', { exact: false })).toHaveCount(0);
  await expect(page.getByText(NOT_SAVED)).toHaveCount(0);
  await set(page, { failReads: false });
  await otherTab(page);
  await expect(theSwitch(page)).toBeEnabled();
  await expect(theSwitch(page)).toBeChecked();
});

test('V5 the write fails: the screen says it, keeps what is stored, and the server hears nothing', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await set(page, { failWrites: true });
  await theSwitch(page).click();
  await expect(page.getByText(NOT_SAVED)).toBeVisible();
  await expect(theSwitch(page)).toBeChecked();
  const s = await state(page, ADA);
  expect(s.writes).toBe(0);
  expect(s.server).toEqual([]);
});

test('V6 saved, but it cannot be read back: neither "couldn\'t save" nor "private", and the server still closes the door', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toBeChecked();
  await set(page, { failReadsAfterWrite: true });
  await theSwitch(page).click();
  await expect(theSwitch(page)).not.toBeChecked();
  await expect(theSwitch(page)).toBeDisabled();
  await expect(page.getByText(NOT_SAVED)).toHaveCount(0);
  await expect(page.getByText('Private:', { exact: false })).toHaveCount(0);
  const s = await state(page, ADA);
  expect(s.writes).toBe(1);
  expect(s.server).toEqual([{ senderFp: ADA, consent: { trusted: false, openVisibility: false, blocked: false, perContactPrivate: false } }]);
});

test('V7 an older answer that comes late does not undo what the owner just chose', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toBeChecked();
  await set(page, { holdNextRead: true });
  await otherTab(page);                                      // this read takes "shown" now and answers later
  await expect.poll(() => heldCount(page)).toBe(1);
  await theSwitch(page).click();
  await expect(page.getByText(PRIVATE_ADA)).toBeVisible();
  await release(page);
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  await expect(page.getByText(PRIVATE_ADA)).toBeVisible();
  await expect(theSwitch(page)).not.toBeChecked();
});

test('V8 the next person never shows the last one\'s value, not even while their own is being read', async ({ page }) => {
  await put(page, ADA, 'Ada', { per_contact_private: true });
  await put(page, BOB, 'Bob');
  await show(page, ADA, 'Ada');
  await expect(page.getByText(PRIVATE_ADA)).toBeVisible();
  await set(page, { holdNextRead: true });
  await show(page, BOB, 'Bob');
  await expect.poll(() => heldCount(page)).toBe(1);
  await expect(theSwitch(page)).toHaveCount(0);
  await expect(page.getByText('Private:', { exact: false })).toHaveCount(0);
  await release(page);
  await expect(theSwitch(page)).toHaveAccessibleName('Show "Bob" as someone I know');
  await expect(theSwitch(page)).toBeChecked();
});

test('V9 a blank name, or one that only looks blank, gets our own words, without quotes', async ({ page }) => {
  await put(page, ADA, '', { per_contact_private: true });
  for (const name of ['', '   ', '\u200b\u2060']) {
    await show(page, ADA, name);
    await expect(theSwitch(page)).toHaveAccessibleName('Show this person as someone I know');
    await expect(page.getByText('Private: this person can\'t show or introduce you.')).toBeVisible();
  }
});

test('V10 a change made in another tab shows up here', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toBeChecked();
  await put(page, ADA, 'Ada', { per_contact_private: true });
  await otherTab(page);
  await expect(page.getByText(PRIVATE_ADA)).toBeVisible();
});

test('V11 a contact whose id the save would refuse gets no switch', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toHaveCount(1);              // the control: the page does draw one
  await show(page, ADA.toUpperCase(), 'Ada');
  await expect(theSwitch(page)).toHaveCount(0);
});

const HAND_LOCKED_ADA = '"Ada" stays private until your phones are linked. After that, you choose who sees them.';
const linkAda = (page: Page) => page.evaluate((f) => { (window as unknown as W).__vis.book.linked.push(f); }, ADA);

test('H1 added by hand, phones not linked: the switch is off and held shut, and the screen says why (never "Private:")', async ({ page }) => {
  await put(page, ADA, 'Ada', { know_origin: 'hand', know_choice: 'pending' });
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toHaveAttribute('aria-checked', 'false');
  await expect(theSwitch(page)).toBeDisabled();
  await expect(page.getByTestId('visibility-hand-locked')).toHaveText(HAND_LOCKED_ADA);
  await expect(page.getByText(PRIVATE_ADA)).toHaveCount(0);
  expect((await state(page, ADA)).writes).toBe(0);
});

test('H2 added by hand and linked: the switch opens, still off (linking shows nobody), and a tap shows them', async ({ page }) => {
  await put(page, ADA, 'Ada', { know_origin: 'hand', know_choice: 'pending' });
  await linkAda(page);
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toBeEnabled();
  await expect(theSwitch(page)).toHaveAttribute('aria-checked', 'false');
  await expect(page.getByTestId('visibility-hand-locked')).toHaveCount(0);
  await theSwitch(page).click();
  await expect(theSwitch(page)).toHaveAttribute('aria-checked', 'true');
});

test('H3 added by hand and already shown, phones not linked: it stays on and can still be turned off', async ({ page }) => {
  await put(page, ADA, 'Ada', { know_origin: 'hand', know_choice: 'shown', per_contact_private: false });
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toHaveAttribute('aria-checked', 'true');
  await expect(theSwitch(page)).toBeEnabled();
  await theSwitch(page).click();
  await expect(theSwitch(page)).toHaveAttribute('aria-checked', 'false');
  await expect(page.getByTestId('visibility-hand-locked')).toHaveText(HAND_LOCKED_ADA);
});

const knowRun = (page: Page, says: { unclear?: string[]; linkAgain?: string[] } | null) =>
  page.evaluate((x) => (window as unknown as W).__vis.knowRun(x), says);
const notices = (page: Page) => page.getByTestId('know-card-notice');
const COUNTS_PRIVATE = 'Your choice for "Ada" can\'t be read, so "Ada" counts as private.';

test('K1 the choice can\'t be read: the card says that the person counts as private only while a run says so, and stops when the choice can be read again', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await set(page, { failReads: true });
  await show(page, ADA, 'Ada');
  await expect(theSwitch(page)).toBeDisabled();
  await expect(notices(page)).toHaveCount(0);
  await knowRun(page, { unclear: [ADA] }); // the run starts after the card was opened
  await expect(notices(page)).toHaveText([COUNTS_PRIVATE]);
  await set(page, { failReads: false });
  await otherTab(page);
  await expect(theSwitch(page)).toBeChecked();
  await expect(notices(page)).toHaveCount(0);
});

test('K2 lines that only linking again brings back: said on that person\'s card, not on the next one\'s, and gone with the run', async ({ page }) => {
  await put(page, ADA, 'Ada');
  await put(page, BOB, 'Bob');
  await knowRun(page, { linkAgain: [ADA] });
  await show(page, ADA, 'Ada');
  await expect(notices(page)).toHaveText(['Lines with "Ada" have stopped and won\'t come back by themselves.']);
  await show(page, BOB, 'Bob');
  await expect(theSwitch(page)).toHaveAccessibleName('Show "Bob" as someone I know');
  await expect(notices(page)).toHaveCount(0);
  await show(page, ADA, 'Ada');
  await expect(notices(page)).toHaveCount(1);
  await knowRun(page, null); // locked, or the run ended
  await expect(notices(page)).toHaveCount(0);
});
