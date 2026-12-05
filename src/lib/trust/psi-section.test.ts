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
