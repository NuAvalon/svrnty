// src/lib/trust/trust-line-slot.test.ts
// Trust-line slot primitives: known answers from scripts/trust-line-kat.py (an independent stdlib implementation),
// the presenter rule, both phones agreeing from real identity keys, separation, and strict input refusal.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils.js';
import { deriveSharedSecret } from '../crypto/mutual-trust';
import {
  TRUST_LINE_SLOT_BYTES,
  TrustLineError,
  presenterOf,
  trustLineKey,
  presentSlot,
  vouchSlot,
  mySlotFor,
} from './trust-line-slot';

// From: python3 scripts/trust-line-kat.py
const KAT = {
  k_bs_hex: '5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a',
  presenter_fp: '2222222222222222222222222222222222222222222222222222222222222222',
  voucher_fp: '3333333333333333333333333333333333333333333333333333333333333333',
  viewer_fp: '4444444444444444444444444444444444444444444444444444444444444444',
  viewer2_fp: '1111111111111111111111111111111111111111111111111111111111111111',
  roll: 20061,
  k_line_hex: '5a1c86279949f81649cc56bcee7b1f5340dc744f57145f13a0909b3bd2463999',
  present_hex: '4c35b2e398215ff6039bf5fbdef195cc79c4e060d4f9d0176424ad142b7d93a8',
  vouch_hex: '130227d7fbec000be4457d7c1e3c5cba368e1a905e61088c445d9326469b0555',
  present_next_roll_hex: '65798b28e330122b429031f89955e4ccaae8edfbc296691ea44ba8aae1bfcc8d',
  present_viewer2_hex: '13cb3b94588a21a79daa9ea99b8e7ab510ecf37e44a0772ac1f0eee192a6e00a',
  present_roll_max_hex: 'da5a0a4e8d1159dbc746cb5f20d5d60732b7f12b15593633f7011c935e5abb51',
};
const kBS = hexToBytes(KAT.k_bs_hex);
const LO = KAT.presenter_fp;
const HI = KAT.voucher_fp;
const VIEWER = KAT.viewer_fp;

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    assert.ok(e instanceof TrustLineError, `expected TrustLineError, got ${String(e)}`);
    return e.code;
  }
  assert.fail('expected a throw');
}

test('KAT: line key, present, vouch, next roll, another viewer, max roll match the Python reference', () => {
  const k = trustLineKey(kBS, LO, HI);
  assert.equal(bytesToHex(k), KAT.k_line_hex);
  const x = presentSlot(k, VIEWER, KAT.roll);
  assert.equal(bytesToHex(x), KAT.present_hex);
  assert.equal(bytesToHex(vouchSlot(x, LO)), KAT.vouch_hex);
  assert.equal(bytesToHex(presentSlot(k, VIEWER, KAT.roll + 1)), KAT.present_next_roll_hex);
  assert.equal(bytesToHex(presentSlot(k, KAT.viewer2_fp, KAT.roll)), KAT.present_viewer2_hex);
  assert.equal(bytesToHex(presentSlot(k, VIEWER, 2 ** 32 - 1)), KAT.present_roll_max_hex);
});

test('the lower fingerprint presents, whichever order the pair is given in; both phones derive the same key', () => {
  assert.deepEqual(presenterOf(LO, HI), { presenter: LO, voucher: HI });
  assert.deepEqual(presenterOf(HI, LO), { presenter: LO, voucher: HI });
  assert.deepEqual(trustLineKey(kBS, HI, LO), trustLineKey(kBS, LO, HI));
  assert.equal(code(() => presenterOf(LO, LO)), 'self-pair');
  assert.equal(code(() => trustLineKey(kBS, HI, HI)), 'self-pair');
});

test('from real identity keys: both phones agree, and a viewer lights the line only with the right presenter', () => {
  const seed = (b: number) => new Uint8Array(32).fill(b);
  const bob = { sk: seed(0x0b), pk: ed25519.getPublicKey(seed(0x0b)) };
  const sally = { sk: seed(0x5a), pk: ed25519.getPublicKey(seed(0x5a)) };
  const fpOf = (pk: Uint8Array) => bytesToHex(sha256(pk));
  const fpBob = fpOf(bob.pk);
  const fpSally = fpOf(sally.pk);
  const kBob = deriveSharedSecret(bob.sk, sally.pk);
  const kSally = deriveSharedSecret(sally.sk, bob.pk);
  assert.deepEqual(kBob, kSally, 'the pair secret is symmetric');
  const alice = bytesToHex(randomBytes(32));
  const fromBob = mySlotFor({ kBS: kBob, myFp: fpBob, peerFp: fpSally, viewerFp: alice, roll: 7 });
  const fromSally = mySlotFor({ kBS: kSally, myFp: fpSally, peerFp: fpBob, viewerFp: alice, roll: 7 });
  const { presenter, voucher } = presenterOf(fpBob, fpSally);
  const [xFromPresenter, zFromVoucher] = presenter === fpBob ? [fromBob, fromSally] : [fromSally, fromBob];
  // Alice hashes the presenter's slot with the presenter's fingerprint and finds the voucher's slot.
  assert.deepEqual(vouchSlot(xFromPresenter, presenter), zFromVoucher);
  // With the wrong fingerprint (the voucher's), or the slots swapped, nothing matches.
  assert.notDeepEqual(vouchSlot(xFromPresenter, voucher), zFromVoucher);
  assert.notDeepEqual(vouchSlot(zFromVoucher, voucher), xFromPresenter);
  // The presenter's slot is exactly presentSlot over the ordered pair's key.
  assert.deepEqual(xFromPresenter, presentSlot(trustLineKey(kBob, fpBob, fpSally), alice, 7));
});

test('separation: each viewer, roll, pair and pair secret gives its own slot; the vouch never equals the present', () => {
  const k = trustLineKey(kBS, LO, HI);
  const x = presentSlot(k, VIEWER, 5);
  const seen = new Set<string>([bytesToHex(x)]);
  const others = [
    presentSlot(k, KAT.viewer2_fp, 5),
    presentSlot(k, VIEWER, 6),
    presentSlot(k, VIEWER, 0),
    presentSlot(trustLineKey(kBS, LO, '55'.repeat(32)), VIEWER, 5), // same pair secret, a different pair
    presentSlot(trustLineKey(new Uint8Array(32).fill(0x5b), LO, HI), VIEWER, 5),
    vouchSlot(x, LO),
    k,
    kBS,
  ];
  for (const o of others) {
    assert.equal(o.length, 32);
    assert.ok(!seen.has(bytesToHex(o)), 'collision');
    seen.add(bytesToHex(o));
  }
  assert.equal(TRUST_LINE_SLOT_BYTES, 32);
  for (const s of [x, vouchSlot(x, LO), k]) assert.equal(s.length, TRUST_LINE_SLOT_BYTES);
});

test('strict input: bad pair secret, fingerprint, roll or slot is refused, never silently used', () => {
  const k = trustLineKey(kBS, LO, HI);
  for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0)]) {
    assert.equal(code(() => trustLineKey(bad, LO, HI)), 'bad-pair-secret');
  }
  assert.equal(code(() => trustLineKey('x' as unknown as Uint8Array, LO, HI)), 'bad-pair-secret');
  for (const fp of ['22'.repeat(31), '22'.repeat(33), 'AA'.repeat(32), 'zz'.repeat(32), '', ` ${'22'.repeat(32)}`]) {
    assert.equal(code(() => presenterOf(fp, HI)), 'bad-fingerprint', JSON.stringify(fp));
    assert.equal(code(() => trustLineKey(kBS, LO, fp)), 'bad-fingerprint');
    assert.equal(code(() => presentSlot(k, fp, 1)), 'bad-fingerprint');
    assert.equal(code(() => vouchSlot(new Uint8Array(32), fp)), 'bad-fingerprint');
  }
  for (const roll of [-1, 0.5, Number.NaN, 2 ** 32, Number.POSITIVE_INFINITY, '1' as unknown as number]) {
    assert.equal(code(() => presentSlot(k, VIEWER, roll)), 'bad-roll', String(roll));
  }
  for (const s of [new Uint8Array(31), new Uint8Array(33)]) {
    assert.equal(code(() => presentSlot(s, VIEWER, 1)), 'bad-line-key');
    assert.equal(code(() => vouchSlot(s, LO)), 'bad-slot');
  }
});

test('mySlotFor refuses a slot about the pair addressed to either member of the pair, or a pair with myself', () => {
  const base = { kBS, myFp: LO, peerFp: HI, viewerFp: VIEWER, roll: 3 };
  assert.equal(code(() => mySlotFor({ ...base, viewerFp: LO })), 'viewer-in-pair');
  assert.equal(code(() => mySlotFor({ ...base, viewerFp: HI })), 'viewer-in-pair');
  assert.equal(code(() => mySlotFor({ ...base, peerFp: LO })), 'self-pair');
  // The presenter side returns x; the voucher side returns vouch(x, presenter).
  const x = mySlotFor(base);
  assert.deepEqual(x, presentSlot(trustLineKey(kBS, LO, HI), VIEWER, 3));
  assert.deepEqual(mySlotFor({ ...base, myFp: HI, peerFp: LO }), vouchSlot(x, LO));
});

test('outputs are fresh arrays: changing one never changes the next result', () => {
  const k = trustLineKey(kBS, LO, HI);
  const a = presentSlot(k, VIEWER, 1);
  a.fill(0);
  assert.equal(bytesToHex(presentSlot(k, VIEWER, 1)) === bytesToHex(a), false);
  k.fill(0);
  assert.equal(bytesToHex(trustLineKey(kBS, LO, HI)), KAT.k_line_hex);
});
