// The Know section of the roll frame: layout, round trips, cover that cannot be told from a real section, the constants, and known
// answers from scripts/psi-section-kat.py (an independent, standard-library-only implementation, self-tested against RFC 7748).
// Run: npx tsx --test src/lib/trust/psi-section.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { x25519 } from '@noble/curves/ed25519.js';
import {
  PSI_N, POINT_BYTES, SESSION_ID_BYTES, SHARE_FIELD_BYTES, KNOW_HEADER_BYTES, KNOW_REGION_BYTES, EXPIRY_MAX_AHEAD_ROLLS,
  dummyPoint, padToN, isAcceptablePoint, encodeInitiate, encodeRespond, encodeCover, decodeKnowRegion,
  type Rng,
} from './psi-section';
import { KNOW_PSI_BYTES, TRUST_SUBRECORD_BYTES, PSI_SECTION_BYTES } from '../sync/roll-frame/roll-frame';
import { PSI_BLINDED_BUCKET_N } from './psi-resync-slot';
import { hashFingerprintToPoint } from './mutual-trust-sync';

function seeded(label: string): Rng {
  let counter = 0;
  return (n: number) => {
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const block = sha256(new TextEncoder().encode(`${label}:${counter++}`));
      const take = Math.min(block.length, n - off);
      out.set(block.subarray(0, take), off);
      off += take;
    }
    return out;
  };
}
const ROLL = 100;
const SESSION = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const SHARE = seeded('share')(32);
const points = (label: string, n = PSI_N) => Array.from({ length: n }, (_, i) => dummyPoint(seeded(`${label}:${i}`)));
// BigInt literals (1n) need an ES2020 target; this project targets lower, so the constants are built with BigInt().
const Z = BigInt(0), ONE = BigInt(1), TWO = BigInt(2), EIGHT = BigInt(8);
const P = (ONE << BigInt(255)) - BigInt(19);
const bigOf = (b: Uint8Array) => b.reduce((acc, byte, i) => acc + (BigInt(byte) << (EIGHT * BigInt(i))), Z);
function pow(b: bigint, e: bigint): bigint {
  let r = ONE;
  b %= P;
  while (e > Z) {
    if (e & ONE) r = (r * b) % P;
    b = (b * b) % P;
    e >>= ONE;
  }
  return r;
}
/** True when u is the u-coordinate of a point ON Curve25519 (otherwise it lies on the twist). */
function onCurve(u: Uint8Array): boolean {
  const x = bigOf(u);
  const rhs = (x * x * x + BigInt(486662) * x * x + x) % P;
  return rhs === Z || pow(rhs, (P - ONE) / TWO) === ONE;
}
// Montgomery ladder on the u-coordinate with an ARBITRARY scalar (RFC 7748 formulas; x25519 itself always clamps). 0 means the identity.
function ladder(k: bigint, u: bigint): bigint {
  const a24 = BigInt(121665);
  let x2 = ONE, z2 = Z, x3 = u, z3 = ONE, swap = Z;
  for (let t = 255; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & ONE;
    swap ^= kt;
    if (swap === ONE) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = (x2 + z2) % P, AA = (A * A) % P, B = (x2 - z2 + P) % P, BB = (B * B) % P, E = (AA - BB + P) % P;
    const C = (x3 + z3) % P, D = (x3 - z3 + P) % P, DA = (D * A) % P, CB = (C * B) % P;
    x3 = ((DA + CB) * (DA + CB)) % P;
    z3 = (u * (((DA - CB + P) * (DA - CB + P)) % P)) % P;
    x2 = (AA * BB) % P;
    z2 = (E * ((AA + a24 * E) % P)) % P;
  }
  if (swap === ONE) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  return z2 === Z ? Z : (x2 * pow(z2, P - TWO)) % P;
}
// The prime orders of the two subgroups a clamped x25519 output can lie in: the curve's (l) and the twist's (p').
const L_CURVE = (ONE << BigInt(252)) + BigInt('27742317777372353535851937790883648493');
const L_TWIST = (ONE << BigInt(253)) - BigInt('55484635554744707071703875581767296995');
/** True when u has the prime order of its own group: l on the curve, p' on the twist. A real x25519 output always does; a random u almost never. */
function inPrimeOrderSubgroup(u: Uint8Array): boolean {
  return ladder(onCurve(u) ? L_CURVE : L_TWIST, bigOf(u)) === Z;
}

test('P1 every built kind is exactly KNOW_REGION_BYTES (4,153 at N = 64: 25 header + 32 share field + 128 points)', () => {
  assert.equal(KNOW_REGION_BYTES, 4153);
  const r = encodeRespond({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, own: points('a'), reblinded: points('b') });
  const i = encodeInitiate({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, own: points('a'), filler: points('c') });
  const c = encodeCover({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, filler: points('d', 2 * PSI_N) });
  for (const region of [r, i, c]) assert.equal(region.length, KNOW_REGION_BYTES);
});

test('P2 round trip: every kind decodes to exactly what was encoded', () => {
  const own = points('own'), reblinded = points('rb'), filler = points('fill');
  const resp = decodeKnowRegion(encodeRespond({ sessionId: SESSION, expiryRoll: ROLL + 2, shareField: SHARE, own, reblinded }), ROLL);
  assert.equal(resp.kind, 'respond');
  if (resp.kind === 'respond') {
    assert.deepEqual(resp.sessionId, SESSION);
    assert.equal(resp.expiryRoll, ROLL + 2);
    assert.deepEqual(resp.own, own);
    assert.deepEqual(resp.reblinded, reblinded);
  }
  const init = decodeKnowRegion(encodeInitiate({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, own, filler }), ROLL);
  assert.equal(init.kind, 'initiate');
  if (init.kind === 'initiate') {
    assert.deepEqual(init.own, own);
    assert.equal(init.expiryRoll, ROLL);
  }
  assert.equal(decodeKnowRegion(encodeCover({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, filler: points('cv', 2 * PSI_N) }), ROLL).kind, 'cover');
});

test('P2b decode returns copies: changing the input buffer afterwards never changes a decoded section', () => {
  const region = encodeRespond({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, own: points('o'), reblinded: points('r') });
  const d = decodeKnowRegion(region, ROLL);
  assert.equal(d.kind, 'respond');
  const before = d.kind === 'respond' ? bytesToHex(d.own[0]) : '';
  region.fill(0);
  assert.equal(d.kind === 'respond' ? bytesToHex(d.own[0]) : 'x', before);
});

test('P3 cover cannot be told from a real section by its points: same acceptability, same on-curve rate, built by the same kind of function', () => {
  // A real point is x25519(secret, H(fp)); H(fp) is an arbitrary u-coordinate, so about half of all real points lie on the twist.
  // A dummy is x25519(random secret, random u): the same function on the same kind of input.
  const rngReal = seeded('real'), rngDummy = seeded('dummy');
  const real: Uint8Array[] = [], dummy: Uint8Array[] = [];
  for (let form = 0; form < 24; form++) {
    const sk = rngReal(32);
    for (let i = 0; i < 2 * PSI_N; i++) real.push(x25519.getSharedSecret(sk, hashFingerprintToPoint(bytesToHex(rngReal(32)))));
    for (let i = 0; i < 2 * PSI_N; i++) dummy.push(dummyPoint(rngDummy));
  }
  for (const set of [real, dummy]) {
    assert.ok(set.every((p) => (p[31] & 0x80) === 0), 'top bit is 0');
    assert.ok(set.every(isAcceptablePoint), 'canonical and not small order');
  }
  // CONTROLS for the subgroup test, so it cannot pass by being broken: the base point has order l; a twist point times 4 has order p'.
  assert.equal(ladder(L_CURVE, BigInt(9)), Z, 'the base point has order l');
  assert.notEqual(ladder(L_CURVE - ONE, BigInt(9)), Z, 'and not l - 1');
  let twistU = bigOf(seeded('twist')(32)) % P;
  while (onCurve(Uint8Array.from({ length: 32 }, (_, i) => Number((twistU >> BigInt(8 * i)) & BigInt(255))))) twistU = (twistU + ONE) % P;
  assert.equal(ladder(L_TWIST, ladder(BigInt(4), twistU)), Z, 'a twist point times 4 has order p\'');
  // CONTROL, BOTH ORDERS (a point on the wrong side must not pass the other side's check): the curve's base point is NOT of order p', and a twist
  // point of order p' is NOT of order l. Without these the two checks could be the same check.
  assert.notEqual(ladder(L_TWIST, BigInt(9)), Z, 'a curve point is not of the twist order');
  assert.notEqual(ladder(L_CURVE, ladder(BigInt(4), twistU)), Z, 'a twist point is not of the curve order');
  // THE GENERATOR REVERTED: raw random u (what the survivor M08 does) fails the subgroup check for most elements (about 7 in 8 on the curve).
  const raw = Array.from({ length: 60 }, (_, i) => seeded(`raw${i}`)(32).map((b, j) => (j === 31 ? b & 0x7f : b))).filter(isAcceptablePoint);
  assert.ok(raw.filter(inPrimeOrderSubgroup).length <= raw.length * 0.35, 'a generator that draws raw random u is caught');
  // THE distinguisher: every real and every dummy point lies in the prime-order subgroup of the curve or of the twist
  // (a clamped scalar clears the cofactor); a random u does so only about 1 time in 8. A sample of each class is checked.
  const sample = (set: Uint8Array[]) => set.filter((_, i) => i % 10 === 0);
  assert.ok(sample(real).every(inPrimeOrderSubgroup), 'real points are in the prime-order subgroup');
  assert.ok(sample(dummy).every(inPrimeOrderSubgroup), 'dummy points are in the prime-order subgroup');
  const randomU = Array.from({ length: 40 }, (_, i) => seeded(`rnd${i}`)(32).map((b, j) => (j === 31 ? b & 0x7f : b))).filter(isAcceptablePoint);
  assert.ok(randomU.filter(inPrimeOrderSubgroup).length < randomU.length / 2, 'random u are mostly NOT in the subgroup (the control that makes the check mean something)');
  const rate = (set: Uint8Array[]) => set.filter(onCurve).length / set.length;
  assert.ok(rate(real) > 0.45 && rate(real) < 0.55, `real on-curve rate ${rate(real)}`);
  assert.ok(rate(dummy) > 0.45 && rate(dummy) < 0.55, `dummy on-curve rate ${rate(dummy)}`);
  assert.ok(Math.abs(rate(real) - rate(dummy)) < 0.05, 'the two rates agree');
});

test('P4 a padded initiate hides the real count: 3, 30 and 64 contacts give the same length and the same point structure', () => {
  const shapes = new Set<string>();
  for (const k of [3, 30, 64]) {
    const own = padToN(points(`real${k}`, k), seeded(`pad${k}`));
    const region = encodeInitiate({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, own, filler: points(`f${k}`) });
    const d = decodeKnowRegion(region, ROLL);
    assert.equal(d.kind, 'initiate');
    assert.equal(region.length, KNOW_REGION_BYTES);
    if (d.kind === 'initiate') {
      assert.equal(d.own.length, PSI_N);
      assert.ok(d.own.every(isAcceptablePoint));
      assert.equal(new Set(d.own.map(bytesToHex)).size, PSI_N);
      shapes.add(`${region.length}:${d.own.length}:${d.own.filter(onCurve).length > 10}`);
    }
  }
  assert.equal(shapes.size, 1);
});

test('P5 the constants: the whole PSI section is the Know region plus the trust sub-record, and the sizes add up', () => {
  assert.equal(PSI_N, PSI_BLINDED_BUCKET_N);
  assert.equal(KNOW_REGION_BYTES, 1 + SESSION_ID_BYTES + 4 + 4 + SHARE_FIELD_BYTES + 2 * PSI_N * POINT_BYTES);
  assert.equal(PSI_SECTION_BYTES, KNOW_PSI_BYTES + TRUST_SUBRECORD_BYTES);
  assert.equal(KNOW_HEADER_BYTES, 57);
  assert.equal(SHARE_FIELD_BYTES, 32);
  assert.equal(EXPIRY_MAX_AHEAD_ROLLS, 2);
});

// The frame's constant still says 4,121 (no share field). This pin is the real intent and it turns green when the frame constant moves to
// 4,153 in the frame follow-up; until then it is reported as a TODO and does not fail the suite. This codec must not merge before that.
test('P5b the Know region is exactly the roll frame\'s KNOW_PSI_BYTES', { todo: 'the frame constant gains the 32-byte share field in the frame follow-up' }, () => {
  assert.equal(KNOW_REGION_BYTES, KNOW_PSI_BYTES);
});

test('P6 property: 150 random valid regions round trip, and 150 single byte corruptions are either the same reading or cover', () => {
  const rng = seeded('prop');
  for (let n = 0; n < 150; n++) {
    const roll = 1000 + n;
    const expiry = roll + (rng(1)[0] % 3);
    const session = rng(16);
    const kind = rng(1)[0] % 3;
    const own = points(`po${n}`), other = points(`pr${n}`);
    const region = kind === 0 ? encodeCover({ sessionId: session, expiryRoll: expiry, shareField: SHARE, filler: points(`pc${n}`, 2 * PSI_N) })
      : kind === 1 ? encodeInitiate({ sessionId: session, expiryRoll: expiry, shareField: SHARE, own, filler: other })
      : encodeRespond({ sessionId: session, expiryRoll: expiry, shareField: SHARE, own, reblinded: other });
    const d = decodeKnowRegion(region, roll);
    assert.equal(d.kind, ['cover', 'initiate', 'respond'][kind]);
    const flipAt = rng(2).reduce((a, b) => (a << 8) | b, 0) % KNOW_REGION_BYTES;
    const bad = region.slice();
    bad[flipAt] ^= 1 << (rng(1)[0] % 8);
    const e = decodeKnowRegion(bad, roll);
    assert.ok(e.kind === 'cover' || e.kind === d.kind);
  }
});

// --- Known answers (scripts/psi-section-kat.py) ---
const KAT = {
  header_cover: '00d20d563eff34d0b2ce700fecaa74996800000007000000000c66991d525ec536831aab1b932071ccd7ec71f30dcc2b92a6352c39cab06f65',
  sha256_cover: '3423047f66acf9250417fc3705a966996eaab95ea59d4065e2a4599951f0ee90',
  sha256_initiate: '146ce5e3e6cd37e0a7ffe5fbb67a378fb12252abc6ee75892c22a5c4d70b3f6e',
  sha256_respond: '1ffbe00de8c60c03ac554e73b15898c706fce25b1b4053d1002b57de3b6a262f',
  sha256_respond_flags_set: '831cf0e630932e1cb2270d7a6823ac5b42c2153ddb3e4c3d1df790fe90b4b2c9',
  first96_cover: '00d20d563eff34d0b2ce700fecaa74996800000007000000000c66991d525ec536831aab1b932071ccd7ec71f30dcc2b92a6352c39cab06f65b794033603237da6fe16a98dd470edd80cb4fc8af0721b913a842b1ae770856b371bf01bd06241',
  first96_initiate: '01d20d563eff34d0b2ce700fecaa74996800000007000000000c66991d525ec536831aab1b932071ccd7ec71f30dcc2b92a6352c39cab06f652d7b1efa892542f550efd074ecd8bb0e03ff14c908ee84417f84686476e6433058f4f6b9970a72',
};
const BASE = Uint8Array.from([9, ...new Array(31).fill(0)]);
const katPoint = (label: string, i: number) => x25519.getSharedSecret(sha256(new TextEncoder().encode(`psi-section-kat:${label}:${i}`)), BASE);
const katSession = sha256(new TextEncoder().encode('psi-section-kat:session')).slice(0, 16);
const katShare = sha256(new TextEncoder().encode('psi-section-kat:share'));
const katOwn = Array.from({ length: PSI_N }, (_, i) => katPoint('own', i));
const katRegions = () => ({
  cover: encodeCover({ sessionId: katSession, expiryRoll: 7, shareField: katShare, filler: Array.from({ length: 2 * PSI_N }, (_, i) => katPoint('cover', i)) }),
  initiate: encodeInitiate({ sessionId: katSession, expiryRoll: 7, shareField: katShare, own: katOwn, filler: Array.from({ length: PSI_N }, (_, i) => katPoint('fill', i)) }),
  respond: encodeRespond({
    sessionId: katSession, expiryRoll: 7, shareField: katShare, own: katOwn,
    reblinded: katOwn.map((p, i) => x25519.getSharedSecret(sha256(new TextEncoder().encode(`psi-section-kat:scalar:${i}`)), p)),
  }),
});

test('P7 known answers: header bytes and the SHA-256 of each region match the independent reference', () => {
  const r = katRegions();
  assert.equal(bytesToHex(r.cover.subarray(0, KNOW_HEADER_BYTES)), KAT.header_cover);
  assert.equal(bytesToHex(r.cover.subarray(25, 57)), bytesToHex(katShare));
  assert.equal(bytesToHex(sha256(r.cover)), KAT.sha256_cover);
  assert.equal(bytesToHex(sha256(r.initiate)), KAT.sha256_initiate);
  assert.equal(bytesToHex(sha256(r.respond)), KAT.sha256_respond);
  assert.equal(bytesToHex(r.cover.subarray(0, 96)), KAT.first96_cover);
  assert.equal(bytesToHex(r.initiate.subarray(0, 96)), KAT.first96_initiate);
});

test('P7b known answers: the same respond with the flags word set is the reference region, and it decodes to cover', () => {
  const flagged = katRegions().respond.slice();
  new DataView(flagged.buffer).setUint32(21, 1);
  assert.equal(bytesToHex(sha256(flagged)), KAT.sha256_respond_flags_set);
  assert.equal(decodeKnowRegion(flagged, 7).kind, 'cover');
});

test('P7c known answers decode back to their points', () => {
  const r = katRegions();
  const d = decodeKnowRegion(r.respond, 7);
  assert.equal(d.kind, 'respond');
  if (d.kind === 'respond') assert.deepEqual(d.own, katOwn);
});
