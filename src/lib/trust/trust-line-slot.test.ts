// src/lib/trust/trust-line-slot.test.ts
// Trust-line slot primitives: known answers from scripts/trust-line-kat.py (an independent stdlib implementation),
// the presenter rule, both phones agreeing from real identity keys, the relabel and one-sided NEGs, separation, and
// strict input refusal.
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
  pairSlots,
  mySlotFor,
  voucherKeyFor,
  lineHolds,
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
  presenter_slot_hex: '68090a9b899b5cb366c3e9f575055c9d92c4a89f5bff23d8f50a23a194265968',
  voucher_slot_hex: '0dd26397d0874277b35323b06f37354fa10bd1b3ca9fc6a2150c9ca2ce85bd75',
  presenter_slot_next_roll_hex: '916c5c3b181c6b4c3a54923eb54e176629624d90edd992dfff408a5e8ad37428',
  voucher_slot_viewer2_hex: 'cafc9dd3dce979185a28c54d451029ae8b9434d64ee4c94e318038fd19f91951',
  presenter_slot_roll_max_hex: 'eaf034effb130d7140912bce14d0ccf30a2c2b9457997b9e86dee2b5c611fbe2',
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

/** The reference matcher a viewer runs: index slots by first half, look up voucherKeyFor, confirm with lineHolds. */
function lines(tables: Record<string, Uint8Array[]>): string[] {
  const byFirstHalf = new Map<string, { sender: string; slot: Uint8Array }[]>();
  for (const [sender, slots] of Object.entries(tables)) {
    for (const slot of slots) {
      const key = bytesToHex(slot.subarray(0, 16));
      byFirstHalf.set(key, [...(byFirstHalf.get(key) ?? []), { sender, slot }]);
    }
  }
  const out = new Set<string>();
  for (const [p, slots] of Object.entries(tables)) {
    for (const a of slots) {
      for (const { sender: v, slot: b } of byFirstHalf.get(bytesToHex(voucherKeyFor(a, p))) ?? []) {
        if (v !== p && lineHolds(a, p, b, v)) out.add(`${p.slice(0, 2)}-${v.slice(0, 2)}`);
      }
    }
  }
  return [...out].sort();
}

test('KAT: line key and both slots, next roll, another viewer, max roll match the Python reference', () => {
  const k = trustLineKey(kBS, LO, HI);
  assert.equal(bytesToHex(k), KAT.k_line_hex);
  const s = pairSlots(k, LO, HI, VIEWER, KAT.roll);
  assert.equal(bytesToHex(s.presenterSlot), KAT.presenter_slot_hex);
  assert.equal(bytesToHex(s.voucherSlot), KAT.voucher_slot_hex);
  assert.equal(bytesToHex(pairSlots(k, LO, HI, VIEWER, KAT.roll + 1).presenterSlot), KAT.presenter_slot_next_roll_hex);
  assert.equal(bytesToHex(pairSlots(k, LO, HI, KAT.viewer2_fp, KAT.roll).voucherSlot), KAT.voucher_slot_viewer2_hex);
  assert.equal(bytesToHex(pairSlots(k, LO, HI, VIEWER, 2 ** 32 - 1).presenterSlot), KAT.presenter_slot_roll_max_hex);
  assert.ok(lineHolds(s.presenterSlot, LO, s.voucherSlot, HI));
});

test('the lower fingerprint presents, whichever order the pair is given in; both phones derive the same key', () => {
  assert.deepEqual(presenterOf(LO, HI), { presenter: LO, voucher: HI });
  assert.deepEqual(presenterOf(HI, LO), { presenter: LO, voucher: HI });
  assert.deepEqual(trustLineKey(kBS, HI, LO), trustLineKey(kBS, LO, HI));
  assert.equal(code(() => presenterOf(LO, LO)), 'self-pair');
  assert.equal(code(() => trustLineKey(kBS, HI, HI)), 'self-pair');
});

test('from real identity keys: both phones agree, and the viewer lights exactly that line', () => {
  const seed = (b: number) => new Uint8Array(32).fill(b);
  const bob = { sk: seed(0x0b), pk: ed25519.getPublicKey(seed(0x0b)) };
  const sally = { sk: seed(0x5a), pk: ed25519.getPublicKey(seed(0x5a)) };
  const fpBob = bytesToHex(sha256(bob.pk));
  const fpSally = bytesToHex(sha256(sally.pk));
  const kBob = deriveSharedSecret(bob.sk, sally.pk);
  const kSally = deriveSharedSecret(sally.sk, bob.pk);
  assert.deepEqual(kBob, kSally, 'the pair secret is symmetric');
  const alice = bytesToHex(randomBytes(32));
  const fromBob = mySlotFor({ kBS: kBob, myFp: fpBob, peerFp: fpSally, viewerFp: alice, roll: 7 });
  const fromSally = mySlotFor({ kBS: kSally, myFp: fpSally, peerFp: fpBob, viewerFp: alice, roll: 7 });
  const { presenter, voucher } = presenterOf(fpBob, fpSally);
  const tables = { [fpBob]: [fromBob, randomBytes(32)], [fpSally]: [randomBytes(32), fromSally] };
  assert.deepEqual(lines(tables), [`${presenter.slice(0, 2)}-${voucher.slice(0, 2)}`]);
  // Each side's slot is exactly its half of pairSlots over the ordered pair's key.
  const s = pairSlots(trustLineKey(kBob, fpBob, fpSally), presenter, voucher, alice, 7);
  assert.deepEqual(presenter === fpBob ? fromBob : fromSally, s.presenterSlot);
  assert.deepEqual(presenter === fpBob ? fromSally : fromBob, s.voucherSlot);
});

// The relabel NEGs: one end of a real line hands its half to a third party (who is also the viewer's contact).
const bob = '1'.repeat(64); // lowest: presents
const sally = '5'.repeat(64);
const carol = '7'.repeat(64); // accomplice, fp > bob
const dave = '3'.repeat(64);
const alice = '9'.repeat(64); // the viewer
const real = pairSlots(trustLineKey(kBS, bob, sally), bob, sally, alice, 20061);
const filler = () => randomBytes(32);

test('honest: Bob presents, Sally vouches: exactly the line Bob-Sally', () => {
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [real.voucherSlot], [carol]: [filler()] }), ['11-55']);
});

test('NEG relabel by the voucher: Sally hands her slot to Carol (as is, or rebuilt with Carol\'s fp): no line', () => {
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [filler()], [carol]: [real.voucherSlot] }), []);
  // Sally knows K_line, so she can rebuild any variant; binding Carol instead of Bob into the vouch half fails too.
  const rebuilt = pairSlots(trustLineKey(kBS, bob, sally), carol, sally, alice, 20061).voucherSlot;
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [filler()], [carol]: [rebuilt] }), []);
  assert.equal(lineHolds(real.presenterSlot, bob, real.voucherSlot, carol), false);
});

test('NEG relabel by the presenter: Bob hands his half to Dave (with a check half for Sally or for Dave): no line', () => {
  const k = trustLineKey(kBS, bob, sally);
  const forDave = pairSlots(k, bob, dave, alice, 20061).presenterSlot; // t, plus c(k, Dave): built with Bob's K_line
  assert.deepEqual(lines({ [bob]: [filler()], [dave]: [real.presenterSlot], [sally]: [real.voucherSlot] }), []);
  assert.deepEqual(lines({ [bob]: [filler()], [dave]: [forDave], [sally]: [real.voucherSlot] }), []);
  assert.equal(lineHolds(real.presenterSlot, dave, real.voucherSlot, sally), false);
});

test('NEG one-sided: a presenter slot alone, or a voucher slot alone, lights nothing', () => {
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [filler()] }), []);
  assert.deepEqual(lines({ [bob]: [filler()], [sally]: [real.voucherSlot] }), []);
  // The voucher's half alone can't be tested against candidate partners: its check value needs the presenter's half.
  for (const x of [bob, carol, dave]) assert.equal(lineHolds(filler(), x, real.voucherSlot, sally), false);
});

test('NEG halves from different lines, viewers or rolls never combine', () => {
  const k = trustLineKey(kBS, bob, sally);
  const otherViewer = pairSlots(k, bob, sally, '8'.repeat(64), 20061);
  const otherRoll = pairSlots(k, bob, sally, alice, 20062);
  const otherPair = pairSlots(trustLineKey(kBS, bob, carol), bob, carol, alice, 20061);
  for (const v of [otherViewer.voucherSlot, otherRoll.voucherSlot, otherPair.voucherSlot]) {
    assert.equal(lineHolds(real.presenterSlot, bob, v, sally), false);
  }
  assert.equal(lineHolds(otherRoll.presenterSlot, bob, real.voucherSlot, sally), false);
  // Swapped roles: the voucher's slot presented as if it were the presenter's.
  assert.equal(lineHolds(real.voucherSlot, sally, real.presenterSlot, bob), false);
});

test('separation: each viewer, roll, pair and pair secret gives its own slots; no half repeats', () => {
  const k = trustLineKey(kBS, LO, HI);
  const variants = [
    pairSlots(k, LO, HI, VIEWER, 5),
    pairSlots(k, LO, HI, KAT.viewer2_fp, 5),
    pairSlots(k, LO, HI, VIEWER, 6),
    pairSlots(k, LO, HI, VIEWER, 0),
    pairSlots(trustLineKey(kBS, LO, '55'.repeat(32)), LO, '55'.repeat(32), VIEWER, 5), // same secret, another pair
    pairSlots(trustLineKey(new Uint8Array(32).fill(0x5b), LO, HI), LO, HI, VIEWER, 5),
  ];
  const seen = new Set<string>([bytesToHex(k), bytesToHex(kBS)]);
  for (const s of variants) {
    for (const slot of [s.presenterSlot, s.voucherSlot]) {
      assert.equal(slot.length, TRUST_LINE_SLOT_BYTES);
      for (const half of [slot.subarray(0, 16), slot.subarray(16)]) {
        assert.ok(!seen.has(bytesToHex(half)), 'a half repeated');
        seen.add(bytesToHex(half));
      }
    }
  }
  assert.equal(TRUST_LINE_SLOT_BYTES, 32);
});

test('strict input: bad pair secret, line key, fingerprint, roll or slot is refused, never silently used', () => {
  const k = trustLineKey(kBS, LO, HI);
  const s = pairSlots(k, LO, HI, VIEWER, 1);
  for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0)]) {
    assert.equal(code(() => trustLineKey(bad, LO, HI)), 'bad-pair-secret');
    assert.equal(code(() => pairSlots(bad, LO, HI, VIEWER, 1)), 'bad-line-key');
    assert.equal(code(() => voucherKeyFor(bad, LO)), 'bad-slot');
    assert.equal(code(() => lineHolds(bad, LO, s.voucherSlot, HI)), 'bad-slot');
    assert.equal(code(() => lineHolds(s.presenterSlot, LO, bad, HI)), 'bad-slot');
  }
  assert.equal(code(() => trustLineKey('x' as unknown as Uint8Array, LO, HI)), 'bad-pair-secret');
  for (const f of ['22'.repeat(31), '22'.repeat(33), 'AA'.repeat(32), 'zz'.repeat(32), '', ` ${'22'.repeat(32)}`]) {
    const n = JSON.stringify(f);
    assert.equal(code(() => presenterOf(f, HI)), 'bad-fingerprint', n);
    assert.equal(code(() => trustLineKey(kBS, LO, f)), 'bad-fingerprint', n);
    assert.equal(code(() => pairSlots(k, f, HI, VIEWER, 1)), 'bad-fingerprint', n);
    assert.equal(code(() => pairSlots(k, LO, f, VIEWER, 1)), 'bad-fingerprint', n);
    assert.equal(code(() => pairSlots(k, LO, HI, f, 1)), 'bad-fingerprint', n);
    assert.equal(code(() => voucherKeyFor(s.presenterSlot, f)), 'bad-fingerprint', n);
    assert.equal(code(() => lineHolds(s.presenterSlot, f, s.voucherSlot, HI)), 'bad-fingerprint', n);
    assert.equal(code(() => lineHolds(s.presenterSlot, LO, s.voucherSlot, f)), 'bad-fingerprint', n);
    assert.equal(code(() => mySlotFor({ kBS, myFp: LO, peerFp: HI, viewerFp: f, roll: 1 })), 'bad-fingerprint', n);
  }
  for (const r of [-1, 0.5, Number.NaN, 2 ** 32, Number.POSITIVE_INFINITY, '1' as unknown as number]) {
    assert.equal(code(() => pairSlots(k, LO, HI, VIEWER, r)), 'bad-roll', String(r));
  }
});

test('mySlotFor refuses a slot about the pair addressed to either member of the pair, or a pair with myself', () => {
  const base = { kBS, myFp: LO, peerFp: HI, viewerFp: VIEWER, roll: 3 };
  assert.equal(code(() => mySlotFor({ ...base, viewerFp: LO })), 'viewer-in-pair');
  assert.equal(code(() => mySlotFor({ ...base, viewerFp: HI })), 'viewer-in-pair');
  assert.equal(code(() => mySlotFor({ ...base, peerFp: LO })), 'self-pair');
  const s = pairSlots(trustLineKey(kBS, LO, HI), LO, HI, VIEWER, 3);
  assert.deepEqual(mySlotFor(base), s.presenterSlot);
  assert.deepEqual(mySlotFor({ ...base, myFp: HI, peerFp: LO }), s.voucherSlot);
});

test('outputs are fresh arrays: changing one never changes a later result', () => {
  const k = trustLineKey(kBS, LO, HI);
  const s = pairSlots(k, LO, HI, VIEWER, 1);
  s.presenterSlot.fill(0);
  s.voucherSlot.fill(0);
  const again = pairSlots(k, LO, HI, VIEWER, 1);
  assert.equal(bytesToHex(again.presenterSlot).startsWith('00000000'), false);
  assert.ok(lineHolds(again.presenterSlot, LO, again.voucherSlot, HI));
  const key = voucherKeyFor(again.presenterSlot, LO);
  key.fill(0);
  assert.deepEqual(voucherKeyFor(again.presenterSlot, LO), again.voucherSlot.subarray(0, 16));
  k.fill(0);
  assert.equal(bytesToHex(trustLineKey(kBS, LO, HI)), KAT.k_line_hex);
});
