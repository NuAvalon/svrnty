// Run: npx tsx --test src/lib/trust/know-scheme.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dhPsiX25519 as S, knowElementV3Input, KNOW_ELEMENT_TAG_V3 } from './know-scheme';
import { knowElementInput, KNOW_ELEMENT_TAG } from './know-producer';
import { isAcceptablePoint } from './psi-section';
import { KNOW_SCHEME_V2 } from './know-batch';

const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fp = (i: number) => i.toString(16).padStart(64, '0');
const A = fp(0xa11ce), B = fp(0xb0b);
const sid = () => rng(16);
/** A test token for a person: 32 fixed bytes derived from the id, so two test phones hold the same one unless a test says otherwise. */
const tok = (id: string) => new Uint8Array(createHash('sha256').update(`test token of ${id}`).digest());
/** Candidates as the scheme takes them: each id with its token. */
const cs = (ids: string[]) => ids.map((id) => ({ id, token: tok(id) }));

/** One whole run, initiator `from` with set xs, responder `to` with set ys; returns the xs the initiator learns are shared. */
function run(xs: string[], ys: string[], session = sid(), from = A, to = B) {
  const a = S.newSecret(rng), b = S.newSecret(rng);
  const sent = S.blind(a, from, to, session, cs(xs));
  const reblinded = S.reblind(b, sent);
  const answer = S.blind(b, from, to, session, cs(ys)); // the responder blinds for the SAME run: (initiator, responder)
  return S.matches(a, reblinded, answer).map((i) => xs[i]);
}

test('S1 a real run finds exactly the shared entries, in either direction, and a run each way gives both sides the same set (K5)', () => {
  const xs = [fp(1), fp(2), fp(3), fp(4)], ys = [fp(3), fp(9), fp(1), fp(8), fp(7)];
  assert.deepEqual(run(xs, ys).sort(), [fp(1), fp(3)]);
  assert.deepEqual(run(ys, xs).sort(), [fp(1), fp(3)]);
  assert.deepEqual(run(xs, [fp(99)]), []);
  assert.deepEqual(run(xs, ys, sid(), B, A).sort(), [fp(1), fp(3)], 'and with the roles the other way round');
});

test('S2 every element is usable: 400 candidates blind without a refusal (a raw HKDF u has its top bit set about half the time)', () => {
  const xs = Array.from({ length: 400 }, (_, i) => fp(i + 1));
  const out = S.blind(S.newSecret(rng), A, B, sid(), cs(xs));
  assert.equal(out.length, 400);
  assert.ok(out.every(isAcceptablePoint));
});

test('S3 the element is bound to the pair IN ROLE ORDER and to the run: another session, another pair or the roles swapped finds nothing', () => {
  const zero = new Uint8Array(16);
  const t5 = tok(fp(5));
  assert.notDeepEqual(knowElementV3Input(A, B, zero, fp(5), t5), knowElementV3Input(B, A, zero, fp(5), t5), 'the order of the two ends is part of the input');
  // The layout, byte for byte: LP(tag) || LP(initiator) || LP(responder) || LP(session id) || LP(x) || LP(token), 4-byte big-endian lengths.
  const lp = (b: Uint8Array) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
  const utf8 = (s2: string) => Buffer.from(s2, 'utf8');
  const input = Buffer.from(knowElementV3Input(B, A, zero, fp(5), t5));
  assert.deepEqual(input, Buffer.concat([lp(utf8('svrnty:know-element:v3')), lp(utf8(B)), lp(utf8(A)), lp(zero), lp(utf8(fp(5))), lp(t5)]));
  assert.equal(input.length, (4 + 22) + (4 + 64) + (4 + 64) + (4 + 16) + (4 + 64) + (4 + 32), 'six fields, 286 bytes');
  assert.deepEqual(input.subarray(-36), Buffer.concat([Buffer.from([0, 0, 0, 32]), t5]), 'the token is the LAST field, after the candidate id');
  const a = S.newSecret(rng), b = S.newSecret(rng);
  const s1 = sid(), s2 = sid();
  const five = cs([fp(5)]);
  const reblinded = S.reblind(b, S.blind(a, A, B, s1, five));
  assert.deepEqual(S.matches(a, reblinded, S.blind(b, A, B, s1, five)), [0], 'the same run: found');
  assert.deepEqual(S.matches(a, reblinded, S.blind(b, A, B, s2, five)), [], 'other session');
  const C = fp(0xc);
  assert.deepEqual(S.matches(a, reblinded, S.blind(b, A, C, s1, five)), [], 'other pair');
  assert.deepEqual(S.matches(a, reblinded, S.blind(b, B, A, s1, five)), [], 'the same pair and session with the roles swapped');
});

test('S3b my own initiate points sent back to me are worthless: answering them as a responder and taking that answer for my run finds nothing', () => {
  // I started a run toward B (secret a). B returns my points as ITS initiate under the same session id; I answer as the responder of B's run
  // (secret b2) and B hands those two streams back as its reply to my run. It knows none of xs and did no curve operation.
  const xs = cs([fp(1), fp(2), fp(3)]);
  const a = S.newSecret(rng), b2 = S.newSecret(rng), s = sid();
  const mine = S.blind(a, A, B, s, xs);
  const reblinded = S.reblind(b2, mine);
  const answer = S.blind(b2, B, A, s, xs);
  assert.deepEqual(S.matches(a, reblinded, answer), []);
});

test('S4 the v3 tag keeps these elements apart from the roll-era elements (a different input for the same pair and candidate)', () => {
  assert.equal(KNOW_ELEMENT_TAG_V3, 'svrnty:know-element:v3');
  assert.notEqual(KNOW_ELEMENT_TAG_V3, KNOW_ELEMENT_TAG);
  const v3 = knowElementV3Input(A, B, new Uint8Array(16), fp(5), tok(fp(5)));
  const v1 = knowElementInput(A, B, 0, fp(5));
  assert.notDeepEqual(v3, v1);
});

test('S5 received points are checked: a small-order or non-canonical point makes reblind and matches throw (the caller drops the run)', () => {
  const b = S.newSecret(rng);
  assert.throws(() => S.reblind(b, [new Uint8Array(32)]), /refused point/);
  const top = S.filler(rng); top[31] |= 0x80;
  assert.throws(() => S.reblind(b, [top]), /refused point/);
  assert.throws(() => S.matches(b, [], [new Uint8Array(32)]), /refused point/);
});

test('S6 a filler point never matches and looks like a blinded one; inputs are checked; the version is 2', () => {
  assert.equal(S.version, KNOW_SCHEME_V2);
  assert.equal(S.version, 2);
  const a = S.newSecret(rng), b = S.newSecret(rng), s = sid();
  const one = cs([fp(1)]);
  const sent = S.blind(a, A, B, s, one);
  const answer = [S.filler(rng), S.filler(rng)];
  assert.ok(answer.every(isAcceptablePoint));
  assert.deepEqual(S.matches(a, S.reblind(b, sent), answer), []);
  assert.throws(() => S.blind(a, 'nope', B, s, one), /canonical/);
  assert.throws(() => S.blind(a, A, A, s, one), /two different ends/, 'a run with one end has no roles to tell apart');
  assert.throws(() => S.blind(a, A, B, s, [{ id: 'XYZ', token: tok('XYZ') }]), /canonical/);
  assert.throws(() => S.blind(a, A, B, new Uint8Array(8), one), /16 bytes/);
});
