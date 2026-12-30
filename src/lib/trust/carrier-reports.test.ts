// src/lib/trust/carrier-reports.test.ts: what the owner is told about Know's run: each standing fact appears once, ends when it is over, and goes with the run.
// Run: npx tsx --test src/lib/trust/carrier-reports.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { REPORT_ALL_ROWS_MS, REPORT_RECHECK_MS, createRunReports, type ReportSources } from './carrier-reports';

const B = 'b'.repeat(64);
const C = 'c'.repeat(64);
function rig() {
  let told = 0;
  const asked: string[] = [];
  const s = { bookOk: true, quiet: false };
  const src: ReportSources = {
    book: async () => { asked.push('book'); if (!s.bookOk) throw new Error('unreadable'); },
    noAnswers: async () => { asked.push('rows'); return s.quiet; },
  };
  return { r: createRunReports(() => { told++; }), s, src, asked, told: () => told };
}
const NONE = { bookUnreadable: false, leftOut: 0, unclear: [], stuck: null, noAnswers: false };

test('RP1 nothing wrong: nothing is told, and a look asks nothing but the one pass an hour', async () => {
  const t = rig();
  for (let i = 0; i < 100; i++) await t.r.check(t.src, i * 5_000);
  assert.deepEqual(t.asked, ['rows']);
  await t.r.check(t.src, REPORT_ALL_ROWS_MS);
  assert.deepEqual(t.asked, ['rows', 'rows']);
  assert.deepEqual([t.r.read(), t.told()], [NONE, 0]);
});

test('RP2 left out and unclear: the latest per person, told once, and gone when a plan says so', () => {
  const t = rig();
  t.r.onCut(B, [C, 'd']);
  t.r.onCut(B, [C, 'd']);
  t.r.onCut(C, [B]);
  t.r.onUnreadable(B, [C]);
  t.r.onUnreadable(C, [C]);
  assert.deepEqual(t.r.read(), { ...NONE, leftOut: 2, unclear: [C] });
  assert.equal(t.told(), 2, 'a report that says the same again tells nobody');
  t.r.onCut(B, []);
  assert.equal(t.r.read().leftOut, 1);
  t.r.onCut(C, []);
  t.r.onUnreadable(B, []);
  t.r.onUnreadable(C, []);
  assert.deepEqual(t.r.read(), NONE);
});

test('RP3 the book: a doubt is looked at once; unreadable is asked again every minute, and ends', async () => {
  const t = rig();
  await t.r.check(t.src, 0);
  t.asked.length = 0;
  t.r.doubtBook();
  await t.r.check(t.src, 5_000);
  await t.r.check(t.src, 10_000);
  assert.deepEqual([t.asked, t.told()], [['book'], 0], 'a failure that was not the book');
  t.s.bookOk = false;
  t.r.doubtBook();
  await t.r.check(t.src, 15_000);
  assert.equal(t.r.read().bookUnreadable, true);
  await t.r.check(t.src, 20_000);
  assert.equal(t.asked.length, 2, 'not at every look');
  t.s.bookOk = true;
  await t.r.check(t.src, 15_000 + REPORT_RECHECK_MS);
  assert.deepEqual([t.r.read().bookUnreadable, t.told()], [false, 2]);
});

test('RP4 link again: every change is told, the report names nobody; a clock set back delays no check', async () => {
  const t = rig();
  t.r.onLinkAgain();
  t.r.onLinkAgain();
  assert.deepEqual([t.told(), t.r.read()], [2, NONE]);
  t.s.bookOk = false;
  t.r.doubtBook();
  await t.r.check(t.src, 10 * REPORT_ALL_ROWS_MS);
  assert.equal(t.r.read().bookUnreadable, true);
  t.s.bookOk = true;
  await t.r.check(t.src, 0);
  assert.equal(t.r.read().bookUnreadable, false);
});

test('RP5 stuck and no answers; a listener or a source that throws stops nothing', async () => {
  const r = createRunReports(() => { throw new Error('screen'); });
  const t = rig();
  t.s.quiet = true;
  r.onStuck('many');
  await r.check(t.src, 0);
  await r.check({ ...t.src, noAnswers: async () => { throw new Error('x'); } }, REPORT_ALL_ROWS_MS);
  assert.deepEqual(r.read(), { ...NONE, stuck: 'many', noAnswers: true });
});

test('RP6 [static] the one builder of the carrier hands every report on, and gives the carrier the plain key list', () => {
  const src = readFileSync('src/lib/trust/carrier-host.ts', 'utf8');
  for (const m of ['onRelinkNeeded', 'onResetHeld', 'onPeerRestored']) assert.equal(src.split(`carrier.${m}(`).length, 2, m);
  assert.match(src, /createKnowFill\(owner, carrier, \{ now, onCut: reports\.onCut, onUnreadable: reports\.onUnreadable, onPairs \}\)/);
  assert.match(src, /keys: createCarrierKeys\(createCarrierKeyPorts\(owner\)\),/);
});

test('RP3b while somebody\'s table waits the book is asked once a minute, though nobody said that something failed; nobody waiting: not at all', async () => {
  const t = rig();
  let waits = true;
  const src: ReportSources = { ...t.src, waiting: () => waits };
  await t.r.check(src, 0);
  for (let at = 5_000; at < REPORT_RECHECK_MS; at += 5_000) await t.r.check(src, at);
  assert.equal(t.asked.filter((x) => x === 'book').length, 1, 'once in the first minute');
  t.s.bookOk = false;
  await t.r.check(src, REPORT_RECHECK_MS);
  assert.deepEqual([t.r.read().bookUnreadable, t.told()], [true, 1]);
  t.s.bookOk = true;
  await t.r.check(src, 2 * REPORT_RECHECK_MS);
  assert.deepEqual([t.r.read().bookUnreadable, t.told()], [false, 2]);
  waits = false;
  t.asked.length = 0;
  for (let i = 3; i < 10; i++) await t.r.check(src, i * REPORT_RECHECK_MS);
  assert.deepEqual(t.asked, []);
});

test('RP7 "only linking again": asked again once a minute while it was said, a read that fails changes nothing, the end is told once', async () => {
  const t = rig();
  const flags: Record<string, boolean | null> = { [B]: true, [C]: true };
  const asked: string[] = [];
  const src: ReportSources = { ...t.src, relink: async (p) => { asked.push(p); const f = flags[p]; if (f === null) throw new Error('unreadable'); return f; } };
  await t.r.check(src, 0);
  assert.deepEqual(asked, [], 'nobody was told, so nobody is asked');
  t.r.onLinkSaid(B, true);
  t.r.onLinkSaid(C, true);
  t.r.onLinkSaid(C, false);
  for (let at = 5_000; at < 5_000 + REPORT_RECHECK_MS; at += 5_000) await t.r.check(src, at);
  assert.deepEqual([asked, t.told()], [[B], 0]);
  flags[B] = null;
  await t.r.check(src, 2 * REPORT_RECHECK_MS);
  assert.deepEqual([asked.length, t.told()], [2, 0]);
  flags[B] = false;
  await t.r.check(src, 3 * REPORT_RECHECK_MS);
  await t.r.check(src, 9 * REPORT_RECHECK_MS);
  assert.deepEqual([asked.length, t.told()], [3, 1]);
});
