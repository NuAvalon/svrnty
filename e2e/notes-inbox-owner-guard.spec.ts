import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

/**
 * The inbox keeps showing nothing of an identity once the screen has moved on from it: the REAL NotesInbox is mounted in a bare page (real notes store and IndexedDB; only the failed-check notice read, the cant-open rows read and the
 * key loader are replaced, by reads this test can hold open and release). Each identity has its own marker: a notice dated for it, and a count of messages that could not be opened. Every animation frame is sampled, so a line that is
 * on screen for one frame fails the test as surely as one that stays. Nothing here depends on timing: a read is held on a promise and released when the test says so.
 *  - O-1 (run twice: the old identity's reads land late with a value, and FAIL late) the identity switches while reads for BOTH identities are out: none of the old one's lines is on any frame after the switch (the new one's reads are held, so the screen has to be empty meanwhile), the new one's lines appear when its reads
 *        land, and the old reads landing after that do not blank them.
 *  - O-2 the notes store locks while reads are out, or before a re-read: the lines are gone, not left from before.
 *  - O-3 the screen is for A but the notes store is open for B from the start: nothing of A or B shows, and no read is even started.
 *  - O-4 / O-5 the cant-open line's own Dismiss writes into the open notes store: into this identity's (control), and NOT into another identity's when the store was opened for it under the screen.
 */
const bundle = (): string => execFileSync('node', ['e2e/helpers/bundle-notes-owner-harness.mjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const HARNESS = (() => { let cached: string | null = null; return () => (cached ??= bundle()); })();

async function open(page: Page) {
  await page.route('**/__owner-guard-harness', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><html><body><div id="root"></div></body></html>' }));
  await page.goto('/__owner-guard-harness');
  await page.addScriptTag({ content: HARNESS() });
  await expect.poll(() => page.evaluate(() => typeof window.__oh)).toBe('object');
  return page.evaluate(() => ({ A: window.__oh.A, B: window.__oh.B, dayA: window.__oh.dayLabel(window.__oh.A), dayB: window.__oh.dayLabel(window.__oh.B), deadA: window.__oh.deadLabel(window.__oh.A), deadB: window.__oh.deadLabel(window.__oh.B) }));
}
const text = (page: Page) => page.evaluate(() => window.__oh.text());
const settle = (page: Page) => page.evaluate(() => window.__oh.nextFrames(4));
/** A on screen with its notice and its cant-open line, the store opened by the component itself. */
async function showA(page: Page, o: Awaited<ReturnType<typeof open>>) {
  await page.evaluate((a) => window.__oh.mount(a), o.A);
  await expect.poll(() => text(page), { timeout: 30_000 }).toContain(o.dayA);
  await expect.poll(() => text(page)).toContain(o.deadA);
}

test.describe('the inbox shows nothing of an identity the screen has moved on from (real component, real store)', () => {
  for (const late of ['value', 'error'] as const) {
    test(`O-1 (${late}): the identity switches while reads for BOTH identities are out: nothing of the old one is on any frame, the new one appears when its reads land, and the old reads ${late === 'value' ? 'landing' : 'FAILING'} after that do not blank it`, async ({ page }) => {
      const o = await open(page);
      await showA(page, o);
      await page.evaluate(([a, b]) => { for (const fp of [a, b]) { window.__oh.holdFor('notice', fp); window.__oh.holdFor('dead', fp); } window.__oh.nudge(); }, [o.A, o.B]);
      await expect.poll(() => page.evaluate(() => window.__oh.heldCount())).toBe(2); // A's two reads are out
      // the frame count is taken right after the identity on screen has changed (setIdentity commits synchronously): until then A is legitimately on screen
      const mark = await page.evaluate(async (b) => { window.__oh.lock(); await window.__oh.openStoreFor(b); window.__oh.setIdentity(b); return window.__oh.mark(); }, o.B);
      await expect.poll(() => page.evaluate(() => window.__oh.heldCount())).toBe(4); // and B's two reads are out too
      await settle(page);
      const duringHold = await text(page);
      expect(duringHold, 'while the new identity\'s reads are out, the old identity\'s notice is not on screen').not.toContain(o.dayA);
      expect(duringHold, 'nor its cant-open line').not.toContain(o.deadA);
      expect(await page.evaluate((b) => window.__oh.releaseFor(b), o.B), 'the new identity\'s reads land').toBe(2);
      await expect.poll(() => text(page), { timeout: 30_000 }).toContain(o.dayB);
      await expect.poll(() => text(page)).toContain(o.deadB);
      // a switch locks the store, so the old identity's in-flight read is the one most likely to THROW: the catch path must leave the new identity alone too
      expect(await page.evaluate(([how, a]) => (how === 'value' ? window.__oh.releaseFor(a) : window.__oh.failFor(a)), [late, o.A] as const), `the old identity's reads ${late === 'value' ? 'land' : 'fail'} LATE, after the new one is on screen`).toBe(2);
      await settle(page);
      const frames = await page.evaluate((i) => window.__oh.framesSince(i), mark);
      expect(frames.length, 'frames were sampled after the switch').toBeGreaterThan(3);
      expect(frames.filter((f) => f.includes(o.dayA)).length, 'frames showing the old identity\'s notice after the switch').toBe(0);
      expect(frames.filter((f) => f.includes(o.deadA)).length, 'frames showing the old identity\'s cant-open line after the switch').toBe(0);
      const now = await text(page);
      expect(now, 'the new identity\'s notice is still there after the old read ended').toContain(o.dayB);
      expect(now, 'and its cant-open line').toContain(o.deadB);
    });
  }

  test('O-2: the notes store locks while reads are out, or before a re-read: the lines are gone, not left from before', async ({ page }) => {
    const o = await open(page);
    await showA(page, o);
    await page.evaluate((a) => { window.__oh.holdFor('notice', a); window.__oh.holdFor('dead', a); window.__oh.nudge(); }, o.A);
    await expect.poll(() => page.evaluate(() => window.__oh.heldCount())).toBe(2);
    await page.evaluate(() => window.__oh.lock());
    await page.evaluate(() => { window.__oh.releaseAll(); window.__oh.clearHolds(); });
    await settle(page);
    let now = await text(page);
    expect(now, 'a read that lands on a locked store shows no notice').not.toContain(o.dayA);
    expect(now, 'and no cant-open line').not.toContain(o.deadA);
    // again from a clean screen: lock first, with nothing in flight, then a re-read
    await page.evaluate(async (a) => { await window.__oh.openStoreFor(a); window.__oh.nudge(); }, o.A);
    await expect.poll(() => text(page), { timeout: 30_000 }).toContain(o.dayA);
    await expect.poll(() => text(page)).toContain(o.deadA);
    await page.evaluate(() => { window.__oh.lock(); window.__oh.nudge(); });
    await settle(page);
    now = await text(page);
    expect(now, 'a re-read on a locked store clears the notice').not.toContain(o.dayA);
    expect(now, 'and the cant-open line').not.toContain(o.deadA);
  });

  test('O-3: the screen is for A but the notes store is open for B from the start: nothing of either shows, and no read is started', async ({ page }) => {
    const o = await open(page);
    await page.evaluate((b) => window.__oh.openStoreFor(b), o.B);
    await page.evaluate((a) => window.__oh.mount(a), o.A);
    await settle(page);
    await page.evaluate(() => window.__oh.nudge());
    await settle(page);
    const frames = await page.evaluate(() => window.__oh.framesSince(0));
    for (const [what, marker] of [['A\'s notice', o.dayA], ['B\'s notice', o.dayB], ['A\'s cant-open line', o.deadA], ['B\'s cant-open line', o.deadB]] as const) {
      expect(frames.filter((f) => f.includes(marker)).length, `frames showing ${what}`).toBe(0);
    }
    expect(await page.evaluate(() => window.__oh.calls()), 'no read was started for a store that is not this identity\'s').toEqual({ notice: [], dead: [] });
  });
  test('O-4 (control): Dismiss on the cant-open line writes the dismissal into the store that is open, which is this identity\'s', async ({ page }) => {
    const o = await open(page);
    await showA(page, o);
    await expect.poll(() => text(page)).toContain(await page.evaluate(() => window.__oh.sLabel()));
    await page.getByTestId('notes-cant-open-dismiss').click();
    await expect.poll(() => page.evaluate(() => window.__oh.sWrites().length)).toBe(1);
    expect((await page.evaluate(() => window.__oh.sWrites()))[0].store, 'written into A\'s own store').toBe(o.A);
  });

  test('O-5: the screen is A, the notes store is opened for B WITHOUT the identity on screen changing, and Dismiss is pressed on the cant-open line: nothing is written to B\'s store', async ({ page }) => {
    const o = await open(page);
    await showA(page, o);
    await expect.poll(() => text(page)).toContain(await page.evaluate(() => window.__oh.sLabel()));
    await page.evaluate(async (b) => { window.__oh.lock(); await window.__oh.openStoreFor(b); }, o.B); // the UI's own flow never does this; the harness forces it
    expect(await page.evaluate(() => window.__oh.storeOwner()), 'precondition: the open store is B\'s').toBe(o.B);
    await page.getByTestId('notes-cant-open-dismiss').click();
    await settle(page);
    expect(await page.evaluate(() => window.__oh.sWrites()), 'no dismissal was written into the other identity\'s store').toEqual([]);
  });
});
