// Run: npx tsx --test src/lib/trust/know-scheme.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { dhPsiX25519 as S, knowElementV2Input, KNOW_ELEMENT_TAG_V2 } from './know-scheme';
import { knowElementInput, KNOW_ELEMENT_TAG } from './know-producer';
import { isAcceptablePoint } from './psi-section';
import { KNOW_SCHEME_V1 } from './know-batch';

const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fp = (i: number) => i.toString(16).padStart(64, '0');
const A = fp(0xa11ce), B = fp(0xb0b);
const sid = () => rng(16);

/** One whole run, initiator A with set xs, responder B with set ys; returns the xs A learns are shared. */
function run(xs: string[], ys: string[], session = sid()) {
  const a = S.newSecret(rng), b = S.newSecret(rng);
  const sent = S.blind(a, A, B, session, xs);
  const reblinded = S.reblind(b, sent);
  const answer = S.blind(b, B, A, session, ys);
  return S.matches(a, reblinded, answer).map((i) => xs[i]);
}

test('S1 a real run finds exactly the shared entries, in either direction, and a run each way gives both sides the same set (K5)', () => {
  const xs = [fp(1), fp(2), fp(3), fp(4)], ys = [fp(3), fp(9), fp(1), fp(8), fp(7)];
  assert.deepEqual(run(xs, ys).sort(), [fp(1), fp(3)]);
  assert.deepEqual(run(ys, xs).sort(), [fp(1), fp(3)]);
  assert.deepEqual(run(xs, [fp(99)]), []);
});

test('S2 every element is usable: 400 candidates blind without a refusal (a raw HKDF u has its top bit set about half the time)', () => {
  const xs = Array.from({ length: 400 }, (_, i) => fp(i + 1));
  const out = S.blind(S.newSecret(rng), A, B, sid(), xs);
  assert.equal(out.length, 400);
  assert.ok(out.every(isAcceptablePoint));
});

test('S3 the element is bound to the pair (either order) and to the run: another session or another pair finds nothing', () => {
  assert.deepEqual(knowElementV2Input(A, B, new Uint8Array(16), fp(5)), knowElementV2Input(B, A, new Uint8Array(16), fp(5)));
  const a = S.newSecret(rng), b = S.newSecret(rng);
  const s1 = sid(), s2 = sid();
  const reblinded = S.reblind(b, S.blind(a, A, B, s1, [fp(5)]));
  assert.deepEqual(S.matches(a, reblinded, S.blind(b, B, A, s2, [fp(5)])), [], 'other session');
  const C = fp(0xc);
  assert.deepEqual(S.matches(a, reblinded, S.blind(b, C, A, s1, [fp(5)])), [], 'other pair');
});

test('S4 the v2 tag keeps these elements apart from the roll-era elements (a different input for the same pair and candidate)', () => {
  assert.notEqual(KNOW_ELEMENT_TAG_V2, KNOW_ELEMENT_TAG);
  const v2 = knowElementV2Input(A, B, new Uint8Array(16), fp(5));
  const v1 = knowElementInput(A, B, 0, fp(5));
  assert.notDeepEqual(v2, v1);
});

test('S5 received points are checked: a small-order or non-canonical point makes reblind and matches throw (the caller drops the run)', () => {
  const b = S.newSecret(rng);
  assert.throws(() => S.reblind(b, [new Uint8Array(32)]), /refused point/);
  const top = S.filler(rng); top[31] |= 0x80;
  assert.throws(() => S.reblind(b, [top]), /refused point/);
  assert.throws(() => S.matches(b, [], [new Uint8Array(32)]), /refused point/);
});

test('S6 a filler point never matches and looks like a blinded one; inputs are checked; the version is v1', () => {
  assert.equal(S.version, KNOW_SCHEME_V1);
  const a = S.newSecret(rng), b = S.newSecret(rng), s = sid();
  const sent = S.blind(a, A, B, s, [fp(1)]);
  const answer = [S.filler(rng), S.filler(rng)];
  assert.ok(answer.every(isAcceptablePoint));
  assert.deepEqual(S.matches(a, S.reblind(b, sent), answer), []);
  assert.throws(() => S.blind(a, 'nope', B, s, [fp(1)]), /canonical/);
  assert.throws(() => S.blind(a, A, B, s, ['XYZ']), /canonical/);
  assert.throws(() => S.blind(a, A, B, new Uint8Array(8), [fp(1)]), /16 bytes/);
});
