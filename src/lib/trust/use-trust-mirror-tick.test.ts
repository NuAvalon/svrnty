// src/lib/trust/use-trust-mirror-tick.test.ts
// A screen that offers Trust has to redraw when the mirror changes. Its hook ONLY bumps a counter: it never starts a load, never invalidates, never clears (a subscriber that did could loop: the mirror
// notifies on every successful load). One test per screen pins that the screen uses the shared hook and subscribes nowhere else.
// Run: npx tsx --test src/lib/trust/use-trust-mirror-tick.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { clearTrustMirror, invalidateTrustMirror, loadTrustMirror } from '@/lib/trust/effective-trust';
import { subscribeTrustMirrorTick } from '@/lib/trust/use-trust-mirror-tick';

const OWNER = 'f'.repeat(64);
const A = 'a1'.repeat(32);
const readers = { grants: async () => [], outbound: async () => [A], issued: async () => [A], latched: async () => [] };
beforeEach(() => clearTrustMirror());

test('K1 the subscription calls the counter once per change the mirror reports (a successful load, a drop of something held, a clear of something held)', async () => {
  let n = 0;
  const off = subscribeTrustMirrorTick(() => { n += 1; });
  await loadTrustMirror(OWNER, readers);
  assert.equal(n, 1, 'a load');
  invalidateTrustMirror(OWNER);
  assert.equal(n, 2, 'a drop of what was held');
  invalidateTrustMirror(OWNER);
  assert.equal(n, 2, 'nothing held: no notice');
  await loadTrustMirror(OWNER, readers);
  clearTrustMirror();
  assert.equal(n, 4, 'a load and a clear of what was held');
  off();
});

test('K2 after unsubscribe (the screen unmounted) nothing is called', async () => {
  let n = 0;
  const off = subscribeTrustMirrorTick(() => { n += 1; });
  off();
  await loadTrustMirror(OWNER, readers);
  invalidateTrustMirror(OWNER);
  assert.equal(n, 0);
});

test('K3 the counter does not start a load: with a counter that only counts, one load is one notice (no loop)', async () => {
  let n = 0;
  const off = subscribeTrustMirrorTick(() => { n += 1; });
  await loadTrustMirror(OWNER, readers);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(n, 1);
  off();
});

const read = (p: string): string => readFileSync(join(process.cwd(), p), 'utf8');
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

test('K4 the hook file: it subscribes once through onTrustMirrorChange and its code names no load, no invalidate, no clear, no refresh, no await, no fetch', () => {
  const code = strip(read('src/lib/trust/use-trust-mirror-tick.ts'));
  assert.equal([...code.matchAll(/onTrustMirrorChange\(/g)].length, 1);
  assert.doesNotMatch(code, /loadTrustMirror|invalidateTrustMirror|clearTrustMirror|refreshTrustMirror|\bawait\b|\bfetch\b|\basync\b/);
  assert.match(code, /setTick\(\(n\) => n \+ 1\)/, 'it only bumps a number');
  assert.match(code, /import \{ onTrustMirrorChange \} from '@\/lib\/trust\/effective-trust';/, 'it imports that one name only');
});

test('K5 SCREEN ContactManagement: uses the shared hook once and subscribes to the mirror nowhere else', () => {
  const src = strip(read('src/components/ContactManagement.tsx'));
  assert.match(src, /import \{ useTrustMirrorTick \} from '@\/lib\/trust\/use-trust-mirror-tick';/);
  assert.equal([...src.matchAll(/useTrustMirrorTick\(\)/g)].length, 1);
  assert.doesNotMatch(src, /onTrustMirrorChange|loadTrustMirror|invalidateTrustMirror|clearTrustMirror|refreshTrustMirror/);
});

test('K6 SCREEN TrustMap: uses the shared hook once and subscribes to the mirror nowhere else', () => {
  const src = strip(read('src/components/TrustMap.tsx'));
  assert.match(src, /import \{ useTrustMirrorTick \} from '@\/lib\/trust\/use-trust-mirror-tick';/);
  assert.equal([...src.matchAll(/useTrustMirrorTick\(\)/g)].length, 1);
  assert.doesNotMatch(src, /onTrustMirrorChange|loadTrustMirror|invalidateTrustMirror|clearTrustMirror|refreshTrustMirror/);
});

test('K7 the hook\'s one effect RETURNS the subscription (a screen that unmounts unsubscribes), with an empty dependency list', () => {
  const code = strip(read('src/lib/trust/use-trust-mirror-tick.ts'));
  assert.equal([...code.matchAll(/useEffect\(/g)].length, 1, 'one effect');
  assert.match(code, /useEffect\(\(\) => (\{\s*return )?subscribeTrustMirrorTick\(\(\) => setTick\(\(n\) => n \+ 1\)\)(;\s*\})?, \[\]\);/);
  assert.doesNotMatch(code, /useEffect\(\(\) => \{\s*subscribeTrustMirrorTick\(/, 'a block body that drops the returned unsubscribe leaks one subscriber per mount');
});
