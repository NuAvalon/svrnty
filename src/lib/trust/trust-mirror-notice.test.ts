// Run: npx tsx --test src/lib/trust/trust-mirror-notice.test.ts
//
// A screen that offers Trust has to redraw when the evidence changes: the mirror loads after an unlock, is dropped and reloaded on every write to the lists, and is cleared on lock. The notice says ONLY that
// something changed; a subscriber re-reads through trustOffered. It fires after the change, never before, carries no data, cannot be stopped by a throwing subscriber, and has no await in it.
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as E from './effective-trust';

const A = 'a'.repeat(64);
const OWNER = '1'.repeat(64);
type Sub = (fn: (...args: unknown[]) => void) => () => void;
// Every subscription a test makes is dropped after the test, pass or fail, so a red names the test that is really wrong: a subscriber left behind by a failing test (a throwing one, say) would otherwise throw into the next tests.
const subscribed: Array<() => void> = [];
afterEach(() => {
  for (const off of subscribed.splice(0)) off();
  E.clearTrustMirror();
});
const subscribe = (fn: (...args: unknown[]) => void): (() => void) => {
  const off = ((E as unknown as { onTrustMirrorChange: Sub }).onTrustMirrorChange)(fn);
  subscribed.push(off);
  return off;
};
const readers = (outbound: string[], issued: string[]): E.TrustEvidenceReaders => ({
  grants: async () => [],
  outbound: async () => outbound,
  issued: async () => issued,
  latched: async () => [],
});

test('N1 a successful load fires the notice AFTER the mirror is readable', async () => {
  E.clearTrustMirror();
  const seen: boolean[] = [];
  const off = subscribe(() => { seen.push(E.trustOffered(OWNER, A)); });
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  off();
  assert.deepEqual(seen, [true], 'one notice, and the subscriber already reads the new evidence');
  E.clearTrustMirror();
});

test('N2 an invalidate fires the notice AFTER the mirror is gone (the option is already hidden when the screen redraws)', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  const seen: boolean[] = [];
  const off = subscribe(() => { seen.push(E.trustOffered(OWNER, A)); });
  E.invalidateTrustMirror(OWNER);
  off();
  assert.deepEqual(seen, [false]);
  E.clearTrustMirror();
});

test('N3 the clear on lock fires it too, and trustOffered is false by then (the option hides when the session locks)', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  const seen: boolean[] = [];
  const off = subscribe(() => { seen.push(E.trustOffered(OWNER, A)); });
  E.clearTrustMirror();
  off();
  assert.deepEqual(seen, [false]);
});

test('N4 a failed load drops what the mirror held and fires; a load that LOSES a race fires nothing', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  let n = 0;
  const off = subscribe(() => { n += 1; });
  const failing: E.TrustEvidenceReaders = { ...readers([A], [A]), outbound: async () => { throw new Error('locked'); } };
  assert.equal(await E.loadTrustMirror(OWNER, failing), false);
  assert.equal(E.trustOffered(OWNER, A), false);
  assert.equal(n, 1, 'the failed load deleted the mirror: one notice');
  n = 0;
  let release!: () => void;
  const gate = new Promise<void>((res) => { release = res; });
  const slow: E.TrustEvidenceReaders = { ...readers([A], [A]), outbound: async () => { await gate; return [A]; } };
  const p = E.loadTrustMirror(OWNER, slow);
  E.clearTrustMirror(); // a lock lands while the slow load is in flight: one notice for the clear
  const afterClear = n;
  release();
  assert.equal(await p, false, 'the slow load lost: nothing published');
  assert.equal(n, afterClear, 'and the lost load fired nothing more');
  off();
});

test('N5 the notice carries NO data: the subscriber is called with no arguments', async () => {
  E.clearTrustMirror();
  const argCounts: number[] = []; // load, invalidate, load, clear: four changes
  const off = subscribe((...args) => { argCounts.push(args.length); });
  await E.loadTrustMirror(OWNER, readers([A], [A]));
  E.invalidateTrustMirror(OWNER);
  await E.loadTrustMirror(OWNER, readers([A], [A]));
  E.clearTrustMirror();
  off();
  assert.deepEqual(argCounts, [0, 0, 0, 0]);
});

test('N6 a subscriber that throws stops neither the change nor the other subscribers', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  const calls: string[] = [];
  const offBad = subscribe(() => { calls.push('bad'); throw new Error('boom'); });
  const offGood = subscribe(() => { calls.push('good'); });
  assert.doesNotThrow(() => E.clearTrustMirror());
  assert.equal(E.trustOffered(OWNER, A), false, 'the mirror IS cleared');
  assert.deepEqual(calls, ['bad', 'good'], 'the second subscriber WAS called');
  offBad();
  offGood();
});

test('N7 unsubscribe stops the calls and is safe to call twice', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  let n = 0;
  const off = subscribe(() => { n += 1; });
  E.invalidateTrustMirror(OWNER);
  assert.equal(n, 1);
  off();
  assert.doesNotThrow(() => off());
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  E.invalidateTrustMirror(OWNER);
  assert.equal(n, 1, 'no call after unsubscribe');
});

test('N8 the loop is synchronous and survives a subscriber that subscribes or unsubscribes during the notice', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  const calls: string[] = [];
  let offB: () => void = () => undefined;
  const offA = subscribe(() => { calls.push('A'); offB(); const offC = subscribe(() => { calls.push('C'); }); offC(); });
  offB = subscribe(() => { calls.push('B'); });
  E.clearTrustMirror();
  assert.deepEqual(calls, ['A', 'B'], 'synchronous: both ran before clearTrustMirror returned; the list was copied, so B still ran although A unsubscribed it');
  calls.length = 0;
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  calls.length = 0; // the load itself fired a notice: count only the clear
  E.clearTrustMirror();
  assert.deepEqual(calls, ['A'], 'the next notice: B is gone, C was unsubscribed at once');
  offA();
});

test('N9 GUARD: the module still imports nothing, and the decision readers stay pure (no subscriber list is read by them)', () => {
  const text = readFileSync(join(process.cwd(), 'src', 'lib', 'trust', 'effective-trust.ts'), 'utf8');
  assert.deepEqual([...text.matchAll(/^import\s[^;]*?from\s+'([^']+)'/gm)].map((m) => m[1]), [], 'effective-trust.ts imports nothing');
  const code = text.split('\n').filter((l) => !l.trim().startsWith('//') && !l.trim().startsWith('*') && !l.trim().startsWith('/*')).join('\n');
  for (const banned of ['await fetch', 'indexedDB', 'localStorage', 'Date.now', 'Math.random']) assert.ok(!code.includes(banned), `uses ${banned}`);
  // the decision readers do not touch the subscriber list or the notice
  for (const name of ['effectiveTrustedIn', 'trustOfferedIn']) {
    const at = text.indexOf(`export function ${name}(`);
    assert.ok(at >= 0, name);
    const end = text.indexOf('\n}\n', at);
    const body = text.slice(at, end);
    assert.ok(!body.includes('mirrorSubscribers') && !body.includes('notifyMirrorChanged'), `${name} names the subscriber list or the notice`);
  }
});

test('N10 the notice fires only when what a reader can see changed: an invalidate with nothing loaded, a FAILED load with nothing loaded, and a clear of an empty mirror fire nothing; a failed load over a loaded mirror still fires once', async () => {
  E.clearTrustMirror();
  let n = 0;
  subscribe(() => { n += 1; });
  E.invalidateTrustMirror(OWNER);
  assert.equal(n, 0, 'invalidate with nothing loaded');
  const failing: E.TrustEvidenceReaders = { ...readers([A], [A]), outbound: async () => { throw new Error('locked'); } };
  assert.equal(await E.loadTrustMirror(OWNER, failing), false);
  assert.equal(n, 0, 'a failed load with nothing loaded');
  E.clearTrustMirror();
  assert.equal(n, 0, 'a clear of an empty mirror');
  assert.equal(await E.loadTrustMirror(OWNER, readers([A], [A])), true);
  assert.equal(n, 1, 'a successful load always fires');
  assert.equal(await E.loadTrustMirror(OWNER, failing), false);
  assert.equal(n, 2, 'a failed load over a loaded mirror fires: the mirror was deleted');
  E.clearTrustMirror();
  assert.equal(n, 2, 'and that clear found it already empty');
});

test('N11 no loop: a subscriber that starts a load whenever the option is not offered, with readers that fail (a locked session), makes ONE load, not a stream of them', async () => {
  E.clearTrustMirror();
  const failing: E.TrustEvidenceReaders = { ...readers([A], [A]), outbound: async () => { throw new Error('locked'); } };
  let loads = 0;
  subscribe(() => {
    if (!E.trustOffered(OWNER, A) && loads < 50) { loads += 1; void E.loadTrustMirror(OWNER, failing); }
  });
  loads += 1;
  await E.loadTrustMirror(OWNER, failing); // the first load, started by the screen
  await new Promise((res) => setTimeout(res, 20));
  assert.equal(loads, 1, 'the failed load fired nothing (nothing was loaded), so nothing started another');
});
