// Run: npx tsx --test src/lib/trust/effective-trust.test.ts
//
// Trust only for mutual contacts: the ONE check. A person counts as trusted only when three SEALED facts all hold: the owner's
// own grant, a pass FROM that person, and a pass the owner ISSUED to that person. Nothing on the contact record decides anything.
// This file covers the pure part: the AND, the canonical id, and the in-memory mirror (epoch, version, fail closed, per owner).
// The sealed grant record and the writers that keep the mirror fresh are covered in their own files.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  clearTrustMirror,
  effectiveTrusted,
  effectiveTrustedIn,
  invalidateTrustMirror,
  loadTrustMirror,
  type TrustEvidenceReaders,
} from './effective-trust';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);
const D = 'd'.repeat(64);
const OWNER = '1'.repeat(64);
const OTHER_OWNER = '2'.repeat(64);

const sets = (grants: string[], outbound: string[], issued: string[]) => ({
  grants: new Set(grants),
  outbound: new Set(outbound),
  issued: new Set(issued),
});

const readers = (grants: string[], outbound: string[], issued: string[]): TrustEvidenceReaders => ({
  grants: async () => grants,
  outbound: async () => outbound,
  issued: async () => issued,
});

/** A promise settled by hand, so a test decides when a reader "comes back". */
function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test('N1 one-sided: any pair of the three facts, or a single one, is not trusted', () => {
  assert.equal(effectiveTrustedIn(sets([A], [], []), A), false, 'grant alone');
  assert.equal(effectiveTrustedIn(sets([], [A], []), A), false, 'their pass alone');
  assert.equal(effectiveTrustedIn(sets([], [], [A]), A), false, 'my pass alone');
  assert.equal(effectiveTrustedIn(sets([A], [A], []), A), false, 'grant + their pass, none issued');
  assert.equal(effectiveTrustedIn(sets([A], [], [A]), A), false, 'grant + my pass, none from them');
  assert.equal(effectiveTrustedIn(sets([], [A], [A]), A), false, 'both passes, no grant (a mutual pair nobody trusted)');
});

test('N2 each of the three facts is needed on its own: removing any one turns a true into a false', () => {
  assert.equal(effectiveTrustedIn(sets([A], [A], [A]), A), true, 'control: all three');
  assert.equal(effectiveTrustedIn(sets([], [A], [A]), A), false, 'no grant');
  assert.equal(effectiveTrustedIn(sets([A], [], [A]), A), false, 'no pass from them');
  assert.equal(effectiveTrustedIn(sets([A], [A], []), A), false, 'no pass issued to them');
});

test('N2b the facts are about the SAME person: three different people do not add up to one', () => {
  assert.equal(effectiveTrustedIn(sets([A], [B], [C]), A), false);
  assert.equal(effectiveTrustedIn(sets([A], [B], [C]), B), false);
  assert.equal(effectiveTrustedIn(sets([A], [A], [B]), A), false, 'grant and their pass for A, my pass for B');
  assert.equal(effectiveTrustedIn(sets([A, B], [A, B], [A]), B), false, 'B has a grant and their pass but I issued B nothing');
  assert.equal(effectiveTrustedIn(sets([A, B], [A, B], [A, B]), B), true, 'control: B with all three');
});

test('N11 only a canonical person id can be trusted: anything else is false even when a set holds it', () => {
  const bad: unknown[] = ['A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), '', ' ' + 'a'.repeat(64), 'a'.repeat(64) + '\n', 'a'.repeat(63) + 'g', undefined, null, 0, 123, {}, [], ['a'.repeat(64)]];
  for (const peer of bad) {
    const all = new Set<unknown>([peer as string, 'A'.repeat(64), 'a'.repeat(63), '']);
    const ev = { grants: all as Set<string>, outbound: all as Set<string>, issued: all as Set<string> };
    assert.equal(effectiveTrustedIn(ev, peer), false, `peer ${JSON.stringify(peer)}`);
  }
  assert.equal(effectiveTrustedIn(sets([A], [A], [A]), A), true, 'control');
});

test('no evidence is no trust: a missing evidence object is false', () => {
  assert.equal(effectiveTrustedIn(null, A), false);
  assert.equal(effectiveTrustedIn(undefined as never, A), false);
});

test('mirror: false before any load, true only for the mutual and granted person after it', async () => {
  clearTrustMirror();
  assert.equal(effectiveTrusted(OWNER, A), false, 'before the load');
  // One person per missing fact, so a list read into the wrong slot shows up: B lacks my pass, C lacks a grant, D lacks their pass.
  assert.equal(await loadTrustMirror(OWNER, readers([A, B, D], [A, B, C], [A, C, D])), true, 'the load reports success');
  assert.equal(effectiveTrusted(OWNER, A), true, 'A: grant, their pass, my pass');
  assert.equal(effectiveTrusted(OWNER, B), false, 'B: grant and their pass, but I issued nothing');
  assert.equal(effectiveTrusted(OWNER, C), false, 'C: both passes, never granted');
  assert.equal(effectiveTrusted(OWNER, D), false, 'D: grant and my pass, but no pass from them');
  clearTrustMirror();
});

test('N8 a load that comes back AFTER a lock (clear) leaves the mirror empty', async () => {
  clearTrustMirror();
  const slow = deferred<string[]>();
  const pending = loadTrustMirror(OWNER, { grants: () => slow.promise, outbound: async () => [A], issued: async () => [A] });
  clearTrustMirror(); // the session locks while the grants are still being read
  slow.resolve([A]);
  assert.equal(await pending, false, 'a load that lost the race reports it did not load');
  assert.equal(effectiveTrusted(OWNER, A), false, 'nothing refilled the cleared mirror');
});

test('N8b a load that comes back AFTER an invalidate does not publish what it read before the write', async () => {
  clearTrustMirror();
  const slow = deferred<string[]>();
  const pending = loadTrustMirror(OWNER, { grants: async () => [A], outbound: async () => [A], issued: () => slow.promise });
  invalidateTrustMirror(OWNER); // a pass was written while the issued list was being read
  slow.resolve([A]);
  assert.equal(await pending, false);
  assert.equal(effectiveTrusted(OWNER, A), false, 'the pre-write read is dropped');
  assert.equal(await loadTrustMirror(OWNER, readers([A], [A], [A])), true, 'a fresh load after the write works');
  assert.equal(effectiveTrusted(OWNER, A), true);
  clearTrustMirror();
});

test('N8c only the NEWEST load publishes: an older slow read that lands after a newer load does not replace it', async () => {
  clearTrustMirror();
  const slow = deferred<string[]>();
  const older = loadTrustMirror(OWNER, { grants: () => slow.promise, outbound: async () => [A], issued: async () => [A] });
  assert.equal(await loadTrustMirror(OWNER, readers([B], [B], [B])), true, 'the newer load lands first');
  assert.equal(effectiveTrusted(OWNER, B), true);
  slow.resolve([A]); // the older read finally answers, with A granted
  assert.equal(await older, false, 'the older load reports it was superseded');
  assert.equal(effectiveTrusted(OWNER, A), false, 'the older evidence did not replace the newer');
  assert.equal(effectiveTrusted(OWNER, B), true, 'the newer evidence stands');
  clearTrustMirror();
});

test('N8d an older load that FAILS after a newer load published does not wipe what the newer one loaded', async () => {
  clearTrustMirror();
  const slow = deferred<string[]>();
  const older = loadTrustMirror(OWNER, { grants: () => slow.promise, outbound: async () => [A], issued: async () => [A] });
  assert.equal(await loadTrustMirror(OWNER, readers([B], [B], [B])), true);
  slow.reject(new Error('unreadable')); // the older read fails late
  assert.equal(await older, false);
  assert.equal(effectiveTrusted(OWNER, B), true, 'the newer evidence stands');
  clearTrustMirror();
});

test('N9 a write invalidates: true, then false at once, then true again after the reload', async () => {
  clearTrustMirror();
  await loadTrustMirror(OWNER, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(OWNER, A), true);
  invalidateTrustMirror(OWNER);
  assert.equal(effectiveTrusted(OWNER, A), false, 'stale reads false immediately, never a stale true');
  await loadTrustMirror(OWNER, readers([A], [A], []));
  assert.equal(effectiveTrusted(OWNER, A), false, 'the reload sees the pass gone');
  await loadTrustMirror(OWNER, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(OWNER, A), true);
  clearTrustMirror();
});

test('N9b an invalidate or a read written with the owner id in another letter case still hits the same mirror (no stale true behind a case difference)', async () => {
  const lower = 'ab'.repeat(32);
  const upper = 'AB'.repeat(32);
  clearTrustMirror();
  await loadTrustMirror(lower, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(upper, A), true, 'read under the other case');
  invalidateTrustMirror(upper);
  assert.equal(effectiveTrusted(lower, A), false, 'the invalidate under the other case reached it');
  await loadTrustMirror(upper, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(lower, A), true, 'a load under the other case fills the same mirror');
  clearTrustMirror();
});

test('N9c a non-canonical owner id is ignored by every call: not loaded, not trusted, nothing to invalidate, nothing thrown', async () => {
  clearTrustMirror();
  const odd: unknown[] = ['1'.repeat(63), '1'.repeat(65), ' ' + '1'.repeat(64), '1'.repeat(64) + '\n', 'g'.repeat(64), '', 'owner', undefined, null, 5, {}, ['1'.repeat(64)]];
  for (const o of odd) {
    assert.equal(await loadTrustMirror(o as string, readers([A], [A], [A])), false, `load ${JSON.stringify(o)}`);
    assert.equal(effectiveTrusted(o as string, A), false, `read ${JSON.stringify(o)}`);
    assert.doesNotThrow(() => invalidateTrustMirror(o as string), `invalidate ${JSON.stringify(o)}`);
  }
  assert.equal(await loadTrustMirror(OWNER, readers([A], [A], [A])), true, 'control: a canonical owner loads');
  assert.equal(effectiveTrusted(OWNER, A), true);
  clearTrustMirror();
});

test('N9d the readers are asked about the CANONICAL owner id, whatever spelling the caller used (the mirror and the readers always name the same owner)', async () => {
  clearTrustMirror();
  const asked: string[] = [];
  const spy = (list: string[]) => async (o: string) => { asked.push(o); return list; };
  const upper = 'AB'.repeat(32);
  assert.equal(await loadTrustMirror(upper, { grants: spy([A]), outbound: spy([A]), issued: spy([A]) }), true);
  assert.deepEqual(asked, ['ab'.repeat(32), 'ab'.repeat(32), 'ab'.repeat(32)], 'all three readers got the lower-case id');
  assert.equal(effectiveTrusted('ab'.repeat(32), A), true);
  clearTrustMirror();
});

test('T8 fail closed: a reader that throws, or hands back anything but a list of canonical ids, loads nothing and throws nothing', async () => {
  const cases: Array<[string, TrustEvidenceReaders]> = [
    ['grants throws', { grants: async () => { throw new Error('locked'); }, outbound: async () => [A], issued: async () => [A] }],
    ['outbound throws', { grants: async () => [A], outbound: async () => { throw new Error('unreadable'); }, issued: async () => [A] }],
    ['issued throws', { grants: async () => [A], outbound: async () => [A], issued: async () => { throw new Error('unreadable'); } }],
    ['not a list', { grants: async () => 'nope' as never, outbound: async () => [A], issued: async () => [A] }],
    ['a non-canonical id in the list', { grants: async () => [A], outbound: async () => ['A'.repeat(64)], issued: async () => [A] }],
    ['a non-string in the list', { grants: async () => [A], outbound: async () => [A], issued: async () => [5 as never] }],
    ['a duplicate in the list', { grants: async () => [A, A], outbound: async () => [A], issued: async () => [A] }],
  ];
  for (const [name, r] of cases) {
    clearTrustMirror();
    assert.equal(await loadTrustMirror(OWNER, r), false, name);
    assert.equal(effectiveTrusted(OWNER, A), false, `${name}: not trusted`);
  }
});

test('T8c a reload that FAILS, with no invalidate before it, drops the earlier TRUE', async () => {
  clearTrustMirror();
  await loadTrustMirror(OWNER, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(OWNER, A), true);
  assert.equal(await loadTrustMirror(OWNER, { grants: async () => [A], outbound: async () => [A], issued: async () => { throw new Error('locked'); } }), false);
  assert.equal(effectiveTrusted(OWNER, A), false, 'not knowing is not trusted');
  clearTrustMirror();
});

test('T8b a failed reload does not leave the earlier TRUE standing', async () => {
  clearTrustMirror();
  await loadTrustMirror(OWNER, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(OWNER, A), true);
  invalidateTrustMirror(OWNER);
  assert.equal(await loadTrustMirror(OWNER, { grants: async () => [A], outbound: async () => { throw new Error('unreadable'); }, issued: async () => [A] }), false);
  assert.equal(effectiveTrusted(OWNER, A), false);
  clearTrustMirror();
});

test('the mirror is per owner: one owner loaded says nothing about another, and invalidate touches only its own', async () => {
  clearTrustMirror();
  await loadTrustMirror(OWNER, readers([A], [A], [A]));
  assert.equal(effectiveTrusted(OTHER_OWNER, A), false, 'another owner was never loaded');
  await loadTrustMirror(OTHER_OWNER, readers([B], [B], [B]));
  assert.equal(effectiveTrusted(OTHER_OWNER, A), false, 'the other owner trusts B, not A');
  assert.equal(effectiveTrusted(OTHER_OWNER, B), true);
  invalidateTrustMirror(OWNER);
  assert.equal(effectiveTrusted(OWNER, A), false, 'invalidated');
  assert.equal(effectiveTrusted(OTHER_OWNER, B), true, 'the other owner is untouched');
  clearTrustMirror();
  assert.equal(effectiveTrusted(OTHER_OWNER, B), false, 'a clear (lock, logout, identity switch) empties every owner');
});

test('effectiveTrusted never throws: a missing or odd owner, or peer, is simply false', () => {
  clearTrustMirror();
  for (const owner of [undefined, null, '', 0, {}] as unknown[]) {
    for (const peer of [undefined, null, '', A, 5, {}] as unknown[]) {
      assert.equal(effectiveTrusted(owner as string, peer), false);
    }
  }
});

test('N10 the module decides from sealed evidence only: it reads no contact field, makes no network call, imports no store', () => {
  const src = readFileSync(new URL('./effective-trust.ts', import.meta.url), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  const imports = code.split('\n').filter((l) => /^\s*import\b/.test(l));
  assert.deepEqual(imports, [], 'a pure module with no imports at all');
  assert.doesNotMatch(code, /\bfetch\s*\(|XMLHttpRequest|WebSocket|navigator\.sendBeacon/, 'no network call');
  assert.doesNotMatch(code, /\.(trusted|trust_level|trusted_since|verified_at)\b/, 'never reads the contact record');
});
