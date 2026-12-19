// src/lib/trust/trust-item.test.ts
// Which people get a Trust item on a card: trusted OR (not blocked AND the owner holds a pass from them and has issued one to them). One helper, both screens call it. The mirror (effective-trust.ts)
// is the real one, filled through its real loader with fake readers.
// Run: npx tsx --test src/lib/trust/trust-item.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { clearTrustMirror, loadTrustMirror } from '@/lib/trust/effective-trust';
import { trustItemShown } from '@/lib/trust/trust-item';

const OWNER = 'f'.repeat(64);
const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const colons = (hex: string): string => hex.replace(/(..)/g, '$1:').slice(0, -1);

async function load(ev: { grants?: string[]; outbound?: string[]; issued?: string[]; latched?: string[] }): Promise<void> {
  const ok = await loadTrustMirror(OWNER, { grants: async () => ev.grants ?? [], outbound: async () => ev.outbound ?? [], issued: async () => ev.issued ?? [], latched: async () => ev.latched ?? [] });
  assert.equal(ok, true, 'precondition: the mirror loaded');
}
const show = (fp: unknown, flags: { trusted?: boolean; blocked?: boolean } = {}): boolean => trustItemShown(OWNER, fp, { trusted: !!flags.trusted, blocked: !!flags.blocked });
beforeEach(() => clearTrustMirror());

test('T1 a mutual contact (a pass held from them AND a pass issued to them) gets the Trust item, with no grant needed', async () => {
  await load({ outbound: [A], issued: [A] });
  assert.equal(show(A), true);
});

test('T2 a one-sided contact does not: a pass from them only, a pass to them only, or neither', async () => {
  await load({ outbound: [A, B] , issued: [B] });
  assert.equal(show(A), false, 'a pass from them only');
  await load({ outbound: [B], issued: [A, B] });
  assert.equal(show(A), false, 'a pass to them only');
  assert.equal(show('c3'.repeat(32)), false, 'neither');
});

test('T3 a BLOCKED mutual contact does not get Trust', async () => {
  await load({ outbound: [A], issued: [A] });
  assert.equal(show(A, { blocked: true }), false);
});

test('T4 an already trusted contact keeps its item (Remove trust), whatever the mirror says, blocked or not', async () => {
  assert.equal(show(A, { trusted: true }), true, 'mirror not loaded');
  await load({ outbound: [], issued: [] });
  assert.equal(show(A, { trusted: true }), true, 'mirror loaded, nothing names them');
  assert.equal(show(A, { trusted: true, blocked: true }), true, 'trusted and blocked');
});

test('T5 the fingerprint is cleaned by the one person-id rule first: a colon-form or capitals row of a mutual person still gets the item', async () => {
  await load({ outbound: [A], issued: [A] });
  assert.equal(show(colons(A)), true, 'colons');
  assert.equal(show(colons(A).toUpperCase()), true, 'colons and capitals');
  assert.equal(show(` ${A.toUpperCase()} `), true, 'padded capitals');
});

test('T6 a row that is not a person id never gets the item: none, blank, not hex, a 40-hex, a number, an object', async () => {
  await load({ outbound: [A], issued: [A] });
  for (const bad of [undefined, null, '', '   ', 'not-hex', 'ab'.repeat(20), A.slice(1), `${A}x`, 12345, {}, []]) assert.equal(show(bad), false, String(bad));
});

test('T7 whatever is not loaded reads "no item": before the first load, after a clear (lock, logout, switch), and for an owner that is not an id', async () => {
  assert.equal(show(A), false, 'before the first load');
  await load({ outbound: [A], issued: [A] });
  assert.equal(show(A), true);
  clearTrustMirror();
  assert.equal(show(A), false, 'after a clear');
  await load({ outbound: [A], issued: [A] });
  for (const owner of ['', 'short', 'g'.repeat(64), undefined as unknown as string]) assert.equal(trustItemShown(owner, A, { trusted: false, blocked: false }), false, String(owner));
});

test('T8 the item is about the pair of passes only: a grant alone does not make it, and a latch alone does not hide it (the screens hide a blocked contact by its own flag, T3)', async () => {
  await load({ grants: [A], outbound: [], issued: [] });
  assert.equal(show(A), false, 'a grant alone');
  await load({ grants: [A], outbound: [A], issued: [A], latched: [A] });
  assert.equal(show(A), true, 'latched but not flagged: still offered');
});

const read = (p: string): string => readFileSync(join(process.cwd(), p), 'utf8');
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

test('T9 WIRING (ContactManagement): the Trust item is gated by trustItemShown with the OWNER fingerprint, the row\'s fingerprint, trusted and the blocked flag; the old gate is gone', () => {
  const src = strip(read('src/components/ContactManagement.tsx'));
  assert.match(src, /import \{ trustItemShown \} from '@\/lib\/trust\/trust-item';/);
  assert.match(src, /\{svrn && !pending && trustItemShown\(fingerprint, focused\.fingerprint, \{ trusted, blocked: isContactBlocked\(focused\) \}\) \? \(/);
  assert.doesNotMatch(src, /svrn && !pending && \(trusted \|\| !isContactBlocked\(focused\)\)/, 'the old gate (offered to everyone not blocked)');
  assert.equal([...src.matchAll(/trustItemShown\(/g)].length, 1, 'one call in the screen');
});

test('T10 WIRING (TrustMap): the Trust item is gated by trustItemShown with the OWNER fingerprint and the edge\'s peer fingerprint, trusted and blocked', () => {
  const src = strip(read('src/components/TrustMap.tsx'));
  assert.match(src, /import \{ trustItemShown \} from '@\/lib\/trust\/trust-item';/);
  assert.match(src, /\{!isPending\(focusEdge\) && onTrustToggle && trustItemShown\(ownerFingerprint, focusEdge\.peer_fingerprint, \{ trusted: !!focusEdge\.trusted, blocked: !!focusEdge\.blocked \}\) && \(/);
  assert.equal([...src.matchAll(/trustItemShown\(/g)].length, 1, 'one call in the screen');
});
