import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

/**
 * The persisted replay store (src/lib/sync/gate-claim-store.ts over client-store.ts), in a REAL browser: real IndexedDB, real AES-GCM under the real session key, real cross-tab
 * transactions. The unit tests (gate-claim-store.test.ts, gate-claim-glue.test.ts) hold the rules against fake-indexeddb; this proves the REAL browser honours them, which a fake cannot:
 *  - P-2  a claim accepted before a page reload is REFUSED after it (the store persists; it is not memory);
 *  - P-1  two pages of ONE context, the very FIRST claims of a key racing (so the salt is created by whoever gets there): twenty claims split across both pages, exactly ONE wins;
 *  - P-1x the same with the salt already stored;
 *  - G-21 two pages find the SAME corrupt salt at once: ONE reset in total, one salt row, both on the same salt (a blind write would give each its own);
 *  - P-4  lock = unload: a claim while locked is a FAULT that writes nothing; after unlock the earlier claim is still refused;
 *  - P-3  no export of the real identity carries a claim row or the salt (the control finds them in the raw store);
 *  - CONTROL two pages race a deliberately NON-ATOMIC claim on a scratch database: BOTH win at least once only if the pages truly overlapped in this run, so it proves the race tests had overlap to work with (it does NOT prove their own salt loads overlapped: that is measured by killing e1 repeatedly).
 */
const PASS = 'e2e-passphrase-1234';
const SALT_FOUND_AS = /^[0-9a-f]{64}$/;

const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const HARNESS = (() => { let cached: string | null = null; return () => (cached ??= bundle('e2e/helpers/gate-claim-harness.ts')); })();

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

/** The harness on a page, with the session unlocked by the passphrase the identity was made with. */
async function arm(page: Page): Promise<void> {
  await page.addScriptTag({ content: HARNESS() });
  await page.evaluate((p) => window.__gc.init(p), PASS);
}

/** Page A = genesis + harness; returns the owner fingerprint (the real, canonical one). */
async function setup(page: Page): Promise<string> {
  await genesis(page, 'Claire');
  await arm(page);
  const owner = await page.evaluate(() => window.__gc.ownerFp());
  expect(owner, 'precondition: the real owner fingerprint is the canonical 64-hex form the store requires').toMatch(SALT_FOUND_AS);
  return owner;
}

/** A SECOND page of the same browser context (same origin, same IndexedDB), armed and unlocked. */
async function secondPage(page: Page): Promise<Page> {
  const other = await page.context().newPage();
  await other.goto('/');
  await arm(other);
  return other;
}

test('P-2 a claim accepted before a reload is refused after it: unsettled = busy, settled = duplicate (the store persists)', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 1, 'env-a'), [owner])).toBe('won');
  await page.reload();
  await arm(page);
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 1, 'env-b'), [owner]), 'a DIFFERENT envelope, after a reload, does not win the same key').toBe('busy');
  await page.evaluate(([o]) => window.__gc.settle(o, 1, 'env-a'), [owner]);
  await page.reload();
  await arm(page);
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 1, 'env-c'), [owner]), 'once settled, a replay is a duplicate, still after another reload').toBe('duplicate');
  expect(await page.evaluate(([o]) => window.__gc.claimRows(o), [owner]), 'one row for the one key').toBe(1);
  expect((await page.evaluate(([o]) => window.__gc.saltRows(o), [owner])).length, 'one salt').toBe(1);
});

test('P-1 two pages, the FIRST claims of a key (the salt does not exist yet): twenty claims split across both pages, exactly ONE wins, one salt, one row', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  const other = await secondPage(page);
  expect(await page.evaluate(([o]) => window.__gc.saltRows(o), [owner]), 'precondition: no salt yet').toEqual([]);
  const startAt = Date.now() + 500; // BOTH pages start at this wall-clock instant: a few ms apart, not one evaluate round-trip apart
  const [a, b] = await Promise.all([
    page.evaluate(({ o, t }) => window.__gc.claimManyAt(o, 7, 10, 'a', t), { o: owner, t: startAt }),
    other.evaluate(({ o, t }) => window.__gc.claimManyAt(o, 7, 10, 'b', t), { o: owner, t: startAt }),
  ]);
  const all = [...a, ...b];
  expect(all.filter((x) => x === 'won'), 'exactly ONE claim of the one key won, across two pages').toHaveLength(1);
  expect(all.filter((x) => x === 'busy'), 'the other nineteen were busy').toHaveLength(19);
  expect(await page.evaluate(([o]) => window.__gc.claimRows(o), [owner]), 'one row').toBe(1);
  expect((await page.evaluate(([o]) => window.__gc.saltRows(o), [owner])).length, 'ONE salt, though two pages raced to create it').toBe(1);
});

test('P-1x two pages, the salt already stored: twenty claims of one key split across both, exactly ONE wins, and both pages see the same row after', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 9, 'env-first'), [owner])).toBe('won'); // makes the salt, on another key
  const other = await secondPage(page);
  const startAt = Date.now() + 500; // BOTH pages start at this wall-clock instant: a few ms apart, not one evaluate round-trip apart
  const [a, b] = await Promise.all([
    page.evaluate(({ o, t }) => window.__gc.claimManyAt(o, 7, 10, 'a', t), { o: owner, t: startAt }),
    other.evaluate(({ o, t }) => window.__gc.claimManyAt(o, 7, 10, 'b', t), { o: owner, t: startAt }),
  ]);
  const all = [...a, ...b];
  expect(all.filter((x) => x === 'won')).toHaveLength(1);
  expect(all.filter((x) => x === 'busy')).toHaveLength(19);
  expect(await page.evaluate(([o]) => window.__gc.claimRows(o), [owner]), 'the first key and the raced key: two rows').toBe(2);
  // the page that LOST sees the winner's row too: its own later claim of that key is refused
  expect(await other.evaluate(([o]) => window.__gc.claim(o, 7, 'env-late'), [owner])).toBe('busy');
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 7, 'env-late-2'), [owner])).toBe('busy');
});

/** What a barrier that REALLY engaged on the salt's decrypt on both pages reports. G-21 asserts it; G-21c shows a barrier that never engages reports something else. */
const BARRIER_MET = { arrived: 2, passes: { a: 1, b: 1 }, passedA: 1, passedB: 1 };

/** The barrier's meeting point on two pages: an ARMED page's decrypt calls it, it resolves only when BOTH pages have arrived, and a timeout REJECTS (the claim throws, the test FAILS: it is never a skip). */
async function installBarrier(page: Page, other: Page): Promise<{ report(passedA: number, passedB: number): { arrived: number; passes: { a: number; b: number }; passedA: number; passedB: number } }> {
  const passes = { a: 0, b: 0 };
  let arrived = 0;
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const meet = async (who: 'a' | 'b'): Promise<void> => {
    arrived++;
    if (arrived === 2) release();
    await Promise.race([gate, new Promise<never>((_, rej) => setTimeout(() => rej(new Error('BARRIER TIMEOUT: the other page never read the damaged salt')), 15_000))]);
    passes[who]++;
  };
  await page.exposeFunction('__gcBarrier', () => meet('a'));
  await other.exposeFunction('__gcBarrier', () => meet('b'));
  return { report: (passedA, passedB) => ({ arrived, passes: { ...passes }, passedA, passedB }) };
}

test('G-21 two pages find the SAME damaged salt at once: ONE reset in total, ONE salt row, both pages on the same salt (a BARRIER makes the overlap certain)', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  const other = await secondPage(page);
  // A salt row that PARSES and fails AUTHENTICATION (a damaged sealed row, or a changed key: the case ClaimSaltCorrupt exists for). It must reach AES-GCM: a row that fails JSON.parse never gets there
  // (the unit tier covers that path, G7). Neither page has loaded the salt yet.
  const planted = JSON.stringify({ enc_version: await page.evaluate(() => window.__gc.encVersion()), iv: randomBytes(12).toString('base64'), ciphertext: randomBytes(64).toString('base64') });
  await page.evaluate(({ o, v }) => window.__gc.plantSalt(o, v), { o: owner, v: planted });
  // The BARRIER: each page, after its decrypt of the salt has REJECTED, waits until BOTH pages have reached that point. So both pages have read the damaged salt before EITHER replaces it, in every run: a
  // correct compare-and-swap gives exactly one reset, a blind replace gives each page its own salt. A timeout rejects (the claim throws and this test FAILS: the barrier can fail, it is not a skip).
  const probe = await installBarrier(page, other);
  await Promise.all([page.evaluate((o) => window.__gc.armBarrier(o), owner), other.evaluate((o) => window.__gc.armBarrier(o), owner)]);
  const startAt = Date.now() + 500;
  const [a, b] = await Promise.all([
    page.evaluate(({ o, t }) => window.__gc.claimOutcomeAt(o, 5, 'env-a', t), { o: owner, t: startAt }),
    other.evaluate(({ o, t }) => window.__gc.claimOutcomeAt(o, 5, 'env-b', t), { o: owner, t: startAt }),
  ]);
  const [passedA, passedB] = await Promise.all([page.evaluate(() => window.__gc.disarmBarrier()), other.evaluate(() => window.__gc.disarmBarrier())]);
  expect(probe.report(passedA, passedB), 'BOTH pages passed the barrier exactly once, ON THE SALT\'S decrypt (else the barrier never engaged and this run proves nothing)').toEqual(BARRIER_MET);
  expect(a, 'a damaged salt is not a stall for page A').toHaveProperty('answer');
  expect(b, 'nor for page B').toHaveProperty('answer');
  const answers = [(a as { answer: string }).answer, (b as { answer: string }).answer];
  expect(answers.filter((x) => x === 'won'), 'both pages are on the SAME salt, so the one key was won ONCE (a blind replace would give each page its own salt and BOTH would win)').toHaveLength(1);
  const countA = await page.evaluate(([o]) => window.__gc.counts(o), [owner]);
  const countB = await other.evaluate(([o]) => window.__gc.counts(o), [owner]);
  const resets = (countA['store-reset'] ?? 0) + (countB['store-reset'] ?? 0);
  expect(resets, 'exactly ONE page replaced the salt; the other took the winner\'s').toBe(1);
  const salts = await page.evaluate(([o]) => window.__gc.saltRows(o), [owner]);
  expect(salts, 'one salt row').toHaveLength(1);
  expect(salts[0], 'and it is a sealed salt, not the planted damaged row').not.toBe(planted);
});

test('G-21b an UNRELATED rejecting decrypt does NOT take the barrier: it engages on the salt\'s decrypt only', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  let calls = 0;
  await page.exposeFunction('__gcBarrier', async () => { calls++; });
  await page.evaluate((o) => window.__gc.armBarrier(o), owner);
  for (let i = 0; i < 3; i++) expect(await page.evaluate(() => window.__gc.unrelatedReject()), 'control: the decrypt really REJECTS, through the patched decrypt').toBe('rejected');
  expect(calls, 'no unrelated rejection reached the barrier').toBe(0);
  expect(await page.evaluate(() => window.__gc.barrierState()), 'still armed, nothing passed').toEqual({ armed: true, passed: 0 });
  expect(await page.evaluate(() => window.__gc.disarmBarrier())).toBe(0);
});

test('G-21c a barrier that NEVER engages is REPORTED unmet (armed for another owner, the salt\'s decrypt does not match): G-21 cannot pass silently', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  const other = await secondPage(page);
  const planted = JSON.stringify({ enc_version: await page.evaluate(() => window.__gc.encVersion()), iv: randomBytes(12).toString('base64'), ciphertext: randomBytes(64).toString('base64') });
  await page.evaluate(({ o, v }) => window.__gc.plantSalt(o, v), { o: owner, v: planted });
  const probe = await installBarrier(page, other);
  const notTheOwner = '0'.repeat(owner.length);
  await Promise.all([page.evaluate((o) => window.__gc.armBarrier(o), notTheOwner), other.evaluate((o) => window.__gc.armBarrier(o), notTheOwner)]);
  const startAt = Date.now() + 500;
  await Promise.all([
    page.evaluate(({ o, t }) => window.__gc.claimOutcomeAt(o, 5, 'env-a', t), { o: owner, t: startAt }),
    other.evaluate(({ o, t }) => window.__gc.claimOutcomeAt(o, 5, 'env-b', t), { o: owner, t: startAt }),
  ]);
  const [passedA, passedB] = await Promise.all([page.evaluate(() => window.__gc.disarmBarrier()), other.evaluate(() => window.__gc.disarmBarrier())]);
  const report = probe.report(passedA, passedB);
  expect(report, 'the salt\'s decrypt never matched, so no page reached the barrier').toEqual({ arrived: 0, passes: { a: 0, b: 0 }, passedA: 0, passedB: 0 });
  expect(report, 'and that is NOT what G-21 accepts').not.toEqual(BARRIER_MET);
});

test('P-5 TWO REAL PAGES, one salt rotation: page A rotates; page B, still holding the OLD salt, must THROW a fault and never win under it; its next claim wins ONCE and A sees it busy', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  const other = await secondPage(page);
  // B loads the salt by making one claim at epoch 100 (its row expires at 110). A has not touched the store.
  expect(await other.evaluate(([o]) => window.__gc.claimAtEpoch(o, 1, 'e0', 100), [owner]), 'B holds the salt').toEqual({ answer: 'won' });
  const saltBefore = await page.evaluate(([o]) => window.__gc.saltRows(o), [owner]);
  await page.evaluate(([o]) => window.__gc.rotateSalt(o, 120), [owner]); // A loads, prunes the expired row, rotates
  const saltAfter = await page.evaluate(([o]) => window.__gc.saltRows(o), [owner]);
  expect(saltAfter, 'CONTROL: the salt row really CHANGED between the two pages (else this run proves nothing)').not.toEqual(saltBefore);
  const stale = await other.evaluate(([o]) => window.__gc.claimAtEpoch(o, 2, 'e1', 120), [owner]);
  expect(stale, 'B holds the OLD salt: winning under it would be a silent replay, so it must THROW').toHaveProperty('threw');
  expect((stale as { threw: string }).threw).toMatch(/salt changed/);
  expect(await page.evaluate(([o]) => window.__gc.claimRows(o), [owner]), 'and it wrote nothing').toBe(0);
  expect(await other.evaluate(([o]) => window.__gc.claimAtEpoch(o, 2, 'e1', 120), [owner]), 'the retry reloads the new salt and wins ONCE').toEqual({ answer: 'won' });
  expect(await page.evaluate(([o]) => window.__gc.claimAtEpoch(o, 2, 'e2', 120), [owner]), 'A, on the new salt, sees it').toEqual({ answer: 'busy' });
  expect(await page.evaluate(([o]) => window.__gc.claimRows(o), [owner]), 'one row for one message').toBe(1);
});

test('P-4 lock = unload: a claim while locked is a FAULT and writes nothing; after unlock an earlier claim is still refused', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 3, 'env-a'), [owner])).toBe('won');
  const rowsBefore = await page.evaluate(() => window.__gc.allRowKeys());
  await page.evaluate(() => window.__gc.lock());
  const locked = await page.evaluate(([o]) => window.__gc.claimOutcome(o, 4, 'env-x'), [owner]);
  expect(locked, 'a claim while locked is a fault, not an answer').toHaveProperty('threw');
  expect(await page.evaluate(() => window.__gc.allRowKeys()), 'and it wrote nothing').toEqual(rowsBefore);
  await page.evaluate((p) => window.__gc.init(p), PASS);
  expect(await page.evaluate(([o]) => window.__gc.claim(o, 3, 'env-b'), [owner]), 'after unlock the earlier claim is still refused').toBe('busy');
});

test('P-3 no export of the real identity carries a claim row or the salt (the control finds them in the raw store)', async ({ page }) => {
  test.setTimeout(150_000);
  const owner = await setup(page);
  for (let i = 1; i <= 3; i++) expect(await page.evaluate(([o, n]) => window.__gc.claim(o as string, n as number, 'env-' + n), [owner, i])).toBe('won');
  const raw = (await page.evaluate(() => window.__gc.allRowKeys())).join('\n');
  expect(raw, 'control: the raw store holds the claim rows').toContain(`gc:${owner}:`);
  expect(raw, 'control: and the salt').toContain(`gc_salt:${owner}`);
  const exported = await page.evaluate(([o]) => window.__gc.exportText(o), [owner]);
  expect(exported.length, 'the export is not empty (so the check is not vacuous)').toBeGreaterThan(200);
  expect(exported).not.toContain('gc:');
  expect(exported).not.toContain('gc_salt');
});

test('CONTROL: two pages race a deliberately NON-ATOMIC claim (read in one transaction, put in another) on a scratch database: BOTH pages win at least once, so in this run the two pages really overlapped', async ({ page }) => {
  test.setTimeout(150_000);
  await page.goto('/');
  const other = await page.context().newPage();
  await other.goto('/');
  const DB = 'scratch-gc-ctl-' + Math.random().toString(36).slice(2);
  const startAt = Date.now() + 500;
  const race = (p: Page, tag: string) => p.evaluate(async ({ db, tg, t }) => {
    const openDB = () => new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(db, 1);
      r.onupgradeneeded = () => { r.result.createObjectStore('settings', { keyPath: 'key' }); };
      r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error);
    });
    // what a store WITHOUT compare-and-swap does: look in one transaction, decide, write in another (a pause between them widens the window)
    const claim = async (i: number): Promise<'won' | 'busy'> => {
      const d = await openDB();
      const had = await new Promise<boolean>((res, rej) => { const q = d.transaction('settings', 'readonly').objectStore('settings').get('gc:race'); q.onsuccess = () => res(q.result !== undefined); q.onerror = () => rej(q.error); });
      if (had) return 'busy';
      await new Promise((r) => setTimeout(r, 100));
      return new Promise<'won'>((res, rej) => { const tx = d.transaction('settings', 'readwrite'); tx.objectStore('settings').put({ key: 'gc:race', value: tg + i }); tx.oncomplete = () => res('won'); tx.onerror = () => rej(tx.error); });
    };
    await new Promise((r) => setTimeout(r, Math.max(0, t - Date.now())));
    return Promise.all(Array.from({ length: 10 }, (_, i) => claim(i)));
  }, { db: DB, tg: tag, t: startAt });
  const [a, b] = await Promise.all([race(page, 'a'), race(other, 'b')]);
  const winsA = a.filter((x) => x === 'won').length;
  const winsB = b.filter((x) => x === 'won').length;
  // A page can only win if it looked BEFORE the other page's write committed: both winning means their look-then-write windows overlapped. If either won nothing, the pages did NOT overlap in this run and the run is VOID.
  expect(winsA, 'page A won at least once (else this run is VOID: the pages did not overlap)').toBeGreaterThan(0);
  expect(winsB, 'page B won at least once (else this run is VOID: the pages did not overlap)').toBeGreaterThan(0);
  expect(winsA + winsB, 'a non-atomic claim lets more than one claimer win').toBeGreaterThan(1);
});
