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
  TRUST_LINE_PRF_BYTES,
  TRUST_LINE_BIND_BYTES,
  TrustLineError,
  type TrustLineRole,
  presenterOf,
  trustLineKey,
  pairSlots,
  mySlotFor,
  voucherKeyFor,
  lineHolds,
} from './trust-line-slot';

// From: python3 scripts/trust-line-kat.py (the unsuffixed vectors are role alpha)
const KAT = {
  k_bs_hex: '5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a',
  presenter_fp: '2222222222222222222222222222222222222222222222222222222222222222',
  voucher_fp: '3333333333333333333333333333333333333333333333333333333333333333',
  viewer_fp: '4444444444444444444444444444444444444444444444444444444444444444',
  viewer2_fp: '1111111111111111111111111111111111111111111111111111111111111111',
  roll: 20061,
  k_line_hex: 'be8d55231d68ae536169e2a3d0d2eb88f8e82ba2041fb5b76d8b55129d2e0d0e',
  presenter_slot_hex: '3aa5e957fb97e90ee008f07b3e14a4fc667439c484448820',
  voucher_slot_hex: '713793876f3ba48c00763e8ba2f40f09ae6fc2d130dff309',
  presenter_slot_next_roll_hex: 'bc585c6db9f861c8f4744ccd2945c59801e541441fb74fa7',
  voucher_slot_viewer2_hex: '15d4b28f9769c62d6d832b6ac1f90df5a036a809ea533c97',
  presenter_slot_roll_max_hex: '29156421e2f0b46c36cf0275a47f09844959af0553b88369',
  k_line_beta_hex: '534b144030679ce071a6c8b238672214426f0045c9d9c8b4ba4f39885e0bcc10',
  presenter_slot_beta_hex: '362650fbc2492ae1d538ce3c999d426420e12f76323661cf',
  voucher_slot_beta_hex: '57464bfe803513da9fd7007c426d09448845d01786cdc185',
};
const kBS = hexToBytes(KAT.k_bs_hex);
const LO = KAT.presenter_fp;
const HI = KAT.voucher_fp;
const VIEWER = KAT.viewer_fp;
const SLOT = TRUST_LINE_SLOT_BYTES;
const BIND = TRUST_LINE_BIND_BYTES;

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
      const key = bytesToHex(slot.subarray(0, BIND));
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
  const k = trustLineKey(kBS, LO, HI, 'alpha');
  assert.equal(bytesToHex(k), KAT.k_line_hex);
  const s = pairSlots(k, LO, HI, VIEWER, KAT.roll);
  assert.equal(bytesToHex(s.presenterSlot), KAT.presenter_slot_hex);
  assert.equal(bytesToHex(s.voucherSlot), KAT.voucher_slot_hex);
  assert.equal(bytesToHex(pairSlots(k, LO, HI, VIEWER, KAT.roll + 1).presenterSlot), KAT.presenter_slot_next_roll_hex);
  assert.equal(bytesToHex(pairSlots(k, LO, HI, KAT.viewer2_fp, KAT.roll).voucherSlot), KAT.voucher_slot_viewer2_hex);
  assert.equal(bytesToHex(pairSlots(k, LO, HI, VIEWER, 2 ** 32 - 1).presenterSlot), KAT.presenter_slot_roll_max_hex);
  assert.ok(lineHolds(s.presenterSlot, LO, s.voucherSlot, HI));
  const kb = trustLineKey(kBS, LO, HI, 'beta');
  assert.equal(bytesToHex(kb), KAT.k_line_beta_hex);
  const sb = pairSlots(kb, LO, HI, VIEWER, KAT.roll);
  assert.equal(bytesToHex(sb.presenterSlot), KAT.presenter_slot_beta_hex);
  assert.equal(bytesToHex(sb.voucherSlot), KAT.voucher_slot_beta_hex);
  assert.ok(lineHolds(sb.presenterSlot, LO, sb.voucherSlot, HI));
});

test('layout: every part counts; the lookup key reads only t, and each binding covers its whole 16 bytes', () => {
  const s = pairSlots(trustLineKey(kBS, LO, HI, 'alpha'), LO, HI, VIEWER, 9);
  const flip = (slot: Uint8Array, i: number) => {
    const x = slot.slice();
    x[i] ^= 1;
    return x;
  };
  // presenter t = [0,8), c = [8,24); voucher z = [0,16), k = [16,24): one flipped bit anywhere in either slot breaks the line.
  for (let i = 0; i < SLOT; i++) {
    assert.equal(lineHolds(flip(s.presenterSlot, i), LO, s.voucherSlot, HI), false, `presenter byte ${i}`);
    assert.equal(lineHolds(s.presenterSlot, LO, flip(s.voucherSlot, i), HI), false, `voucher byte ${i}`);
  }
  // The lookup key depends on t only: c can change without moving it, t can't.
  const key = voucherKeyFor(s.presenterSlot, LO);
  assert.equal(key.length, BIND);
  assert.deepEqual(voucherKeyFor(flip(s.presenterSlot, SLOT - 1), LO), key);
  assert.deepEqual(voucherKeyFor(flip(s.presenterSlot, TRUST_LINE_PRF_BYTES - 1), LO).length, BIND);
  assert.notDeepEqual(voucherKeyFor(flip(s.presenterSlot, TRUST_LINE_PRF_BYTES - 1), LO), key);
});

test('the lower fingerprint presents, whichever order the pair is given in; both phones derive the same key', () => {
  assert.deepEqual(presenterOf(LO, HI), { presenter: LO, voucher: HI });
  assert.deepEqual(presenterOf(HI, LO), { presenter: LO, voucher: HI });
  for (const r of ['alpha', 'beta'] as const) assert.deepEqual(trustLineKey(kBS, HI, LO, r), trustLineKey(kBS, LO, HI, r));
  assert.notDeepEqual(trustLineKey(kBS, LO, HI, 'alpha'), trustLineKey(kBS, LO, HI, 'beta'), 'the two roles are two keys');
  assert.equal(code(() => presenterOf(LO, LO)), 'self-pair');
  assert.equal(code(() => trustLineKey(kBS, HI, HI, 'alpha')), 'self-pair');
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
  const fromBob = mySlotFor({ kBS: kBob, myFp: fpBob, peerFp: fpSally, viewerFp: alice, roll: 7, role: 'alpha' });
  const fromSally = mySlotFor({ kBS: kSally, myFp: fpSally, peerFp: fpBob, viewerFp: alice, roll: 7, role: 'alpha' });
  const { presenter, voucher } = presenterOf(fpBob, fpSally);
  const tables = { [fpBob]: [fromBob, randomBytes(SLOT)], [fpSally]: [randomBytes(SLOT), fromSally] };
  assert.deepEqual(lines(tables), [`${presenter.slice(0, 2)}-${voucher.slice(0, 2)}`]);
  // Each side's slot is exactly its half of pairSlots over the ordered pair's key.
  const s = pairSlots(trustLineKey(kBob, fpBob, fpSally, 'alpha'), presenter, voucher, alice, 7);
  assert.deepEqual(presenter === fpBob ? fromBob : fromSally, s.presenterSlot);
  assert.deepEqual(presenter === fpBob ? fromSally : fromBob, s.voucherSlot);
});

// The relabel NEGs: one end of a real line hands its half to a third party (who is also the viewer's contact).
const bob = '1'.repeat(64); // lowest: presents
const sally = '5'.repeat(64);
const carol = '7'.repeat(64); // accomplice, fp > bob
const dave = '3'.repeat(64);
const alice = '9'.repeat(64); // the viewer
const real = pairSlots(trustLineKey(kBS, bob, sally, 'alpha'), bob, sally, alice, 20061);
const filler = () => randomBytes(SLOT);

test('honest: Bob presents, Sally vouches: exactly the line Bob-Sally', () => {
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [real.voucherSlot], [carol]: [filler()] }), ['11-55']);
});

test('NEG relabel by the voucher: Sally hands her slot to Carol (as is, or rebuilt with Carol\'s fp): no line', () => {
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [filler()], [carol]: [real.voucherSlot] }), []);
  // Sally knows K_line, so she can rebuild any variant; binding Carol instead of Bob into the vouch half fails too.
  const rebuilt = pairSlots(trustLineKey(kBS, bob, sally, 'alpha'), carol, sally, alice, 20061).voucherSlot;
  assert.deepEqual(lines({ [bob]: [real.presenterSlot], [sally]: [filler()], [carol]: [rebuilt] }), []);
  assert.equal(lineHolds(real.presenterSlot, bob, real.voucherSlot, carol), false);
});

test('NEG relabel by the presenter: Bob hands his half to Dave (with a check half for Sally or for Dave): no line', () => {
  const k = trustLineKey(kBS, bob, sally, 'alpha');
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
  const k = trustLineKey(kBS, bob, sally, 'alpha');
  const otherViewer = pairSlots(k, bob, sally, '8'.repeat(64), 20061);
  const otherRoll = pairSlots(k, bob, sally, alice, 20062);
  const otherPair = pairSlots(trustLineKey(kBS, bob, carol, 'alpha'), bob, carol, alice, 20061);
  for (const v of [otherViewer.voucherSlot, otherRoll.voucherSlot, otherPair.voucherSlot]) {
    assert.equal(lineHolds(real.presenterSlot, bob, v, sally), false);
  }
  assert.equal(lineHolds(otherRoll.presenterSlot, bob, real.voucherSlot, sally), false);
  // Swapped roles: the voucher's slot presented as if it were the presenter's.
  assert.equal(lineHolds(real.voucherSlot, sally, real.presenterSlot, bob), false);
});

test('separation: each viewer, roll, pair and pair secret gives its own slots; no half repeats', () => {
  const k = trustLineKey(kBS, LO, HI, 'alpha');
  const variants = [
    pairSlots(k, LO, HI, VIEWER, 5),
    pairSlots(k, LO, HI, KAT.viewer2_fp, 5),
    pairSlots(k, LO, HI, VIEWER, 6),
    pairSlots(k, LO, HI, VIEWER, 0),
    pairSlots(trustLineKey(kBS, LO, '55'.repeat(32), 'alpha'), LO, '55'.repeat(32), VIEWER, 5), // same secret, another pair
    pairSlots(trustLineKey(new Uint8Array(32).fill(0x5b), LO, HI, 'alpha'), LO, HI, VIEWER, 5),
    pairSlots(trustLineKey(kBS, LO, HI, 'beta'), LO, HI, VIEWER, 5), // same pair, viewer and roll, other role
  ];
  const seen = new Set<string>([bytesToHex(k), bytesToHex(kBS)]);
  const PRF = TRUST_LINE_PRF_BYTES;
  for (const s of variants) {
    assert.equal(s.presenterSlot.length, SLOT);
    assert.equal(s.voucherSlot.length, SLOT);
    // presenter = t(PRF) || c(BIND); voucher = z(BIND) || k(PRF)
    const parts = [s.presenterSlot.subarray(0, PRF), s.presenterSlot.subarray(PRF), s.voucherSlot.subarray(0, BIND), s.voucherSlot.subarray(BIND)];
    for (const part of parts) {
      assert.ok(!seen.has(bytesToHex(part)), 'a part repeated');
      seen.add(bytesToHex(part));
    }
  }
  assert.deepEqual([TRUST_LINE_PRF_BYTES, TRUST_LINE_BIND_BYTES, TRUST_LINE_SLOT_BYTES], [8, 16, 24]);
});

test('strict input: bad pair secret, line key, fingerprint, roll or slot is refused, never silently used', () => {
  const k = trustLineKey(kBS, LO, HI, 'alpha');
  const s = pairSlots(k, LO, HI, VIEWER, 1);
  for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0), new Uint8Array(24)]) {
    assert.equal(code(() => trustLineKey(bad, LO, HI, 'alpha')), 'bad-pair-secret');
    assert.equal(code(() => pairSlots(bad, LO, HI, VIEWER, 1)), 'bad-line-key');
  }
  for (const bad of [new Uint8Array(23), new Uint8Array(25), new Uint8Array(0), new Uint8Array(32)]) {
    assert.equal(code(() => voucherKeyFor(bad, LO)), 'bad-slot');
    assert.equal(code(() => lineHolds(bad, LO, s.voucherSlot, HI)), 'bad-slot');
    assert.equal(code(() => lineHolds(s.presenterSlot, LO, bad, HI)), 'bad-slot');
  }
  assert.equal(code(() => trustLineKey('x' as unknown as Uint8Array, LO, HI, 'alpha')), 'bad-pair-secret');
  for (const f of ['22'.repeat(31), '22'.repeat(33), 'AA'.repeat(32), 'zz'.repeat(32), '', ` ${'22'.repeat(32)}`]) {
    const n = JSON.stringify(f);
    assert.equal(code(() => presenterOf(f, HI)), 'bad-fingerprint', n);
    assert.equal(code(() => trustLineKey(kBS, LO, f, 'alpha')), 'bad-fingerprint', n);
    assert.equal(code(() => pairSlots(k, f, HI, VIEWER, 1)), 'bad-fingerprint', n);
    assert.equal(code(() => pairSlots(k, LO, f, VIEWER, 1)), 'bad-fingerprint', n);
    assert.equal(code(() => pairSlots(k, LO, HI, f, 1)), 'bad-fingerprint', n);
    assert.equal(code(() => voucherKeyFor(s.presenterSlot, f)), 'bad-fingerprint', n);
    assert.equal(code(() => lineHolds(s.presenterSlot, f, s.voucherSlot, HI)), 'bad-fingerprint', n);
    assert.equal(code(() => lineHolds(s.presenterSlot, LO, s.voucherSlot, f)), 'bad-fingerprint', n);
    assert.equal(code(() => mySlotFor({ kBS, myFp: LO, peerFp: HI, viewerFp: f, roll: 1, role: 'alpha' })), 'bad-fingerprint', n);
  }
  for (const r of ['gamma', '', 'ALPHA', 'alpha ', 'Beta', undefined, null, 0]) {
    const bad = r as unknown as TrustLineRole;
    assert.equal(code(() => trustLineKey(kBS, LO, HI, bad)), 'bad-role', String(r));
    assert.equal(code(() => mySlotFor({ kBS, myFp: LO, peerFp: HI, viewerFp: VIEWER, roll: 1, role: bad })), 'bad-role', String(r));
  }
  for (const r of [-1, 0.5, Number.NaN, 2 ** 32, Number.POSITIVE_INFINITY, '1' as unknown as number]) {
    assert.equal(code(() => pairSlots(k, LO, HI, VIEWER, r)), 'bad-roll', String(r));
  }
});

test('mySlotFor refuses a slot about the pair addressed to either member of the pair, or a pair with myself', () => {
  const base = { kBS, myFp: LO, peerFp: HI, viewerFp: VIEWER, roll: 3, role: 'alpha' as TrustLineRole };
  assert.equal(code(() => mySlotFor({ ...base, viewerFp: LO })), 'viewer-in-pair');
  assert.equal(code(() => mySlotFor({ ...base, viewerFp: HI })), 'viewer-in-pair');
  assert.equal(code(() => mySlotFor({ ...base, peerFp: LO })), 'self-pair');
  const s = pairSlots(trustLineKey(kBS, LO, HI, 'alpha'), LO, HI, VIEWER, 3);
  assert.deepEqual(mySlotFor(base), s.presenterSlot);
  assert.deepEqual(mySlotFor({ ...base, myFp: HI, peerFp: LO }), s.voucherSlot);
  const b = pairSlots(trustLineKey(kBS, LO, HI, 'beta'), LO, HI, VIEWER, 3);
  assert.deepEqual(mySlotFor({ ...base, role: 'beta' }), b.presenterSlot);
  assert.deepEqual(mySlotFor({ ...base, myFp: HI, peerFp: LO, role: 'beta' }), b.voucherSlot);
});

// The rule: the viewer Knows one end and mutually trusts the other. Who gets which role is the builder's job (A4/A5);
// this reference sender rule is the role table from the security review, so the test shows the derivation enforces the
// rule whatever the viewer's client does with the slots it holds.
type Rel = 'trusts' | 'knows';
function sent(end: string, peer: string, viewer: string, rel: Rel, k: Uint8Array): Uint8Array[] {
  const presenter = presenterOf(end, peer).presenter === end;
  const roles: TrustLineRole[] = presenter
    ? rel === 'trusts' ? ['alpha', 'beta'] : ['beta']
    : rel === 'trusts' ? ['beta'] : ['alpha'];
  return roles.map((role) => mySlotFor({ kBS: k, myFp: end, peerFp: peer, viewerFp: viewer, roll: 20061, role }));
}

test("the rule by derivation: lit iff the viewer trusts at least one end; Knows both, trusts neither: dark", () => {
  const rows: [Rel, Rel, string[]][] = [
    ['trusts', 'knows', ['11-55']], // trusts the presenter, only Knows the voucher: alpha
    ['knows', 'trusts', ['11-55']], // only Knows the presenter, trusts the voucher: beta
    ['trusts', 'trusts', ['11-55']], // trusts both: beta
    ['knows', 'knows', []], // Knows both, trusts neither: P's beta and V's alpha never match
  ];
  for (const [toBob, toSally, want] of rows) {
    const tables = {
      [bob]: [...sent(bob, sally, alice, toBob, kBS), filler()],
      [sally]: [filler(), ...sent(sally, bob, alice, toSally, kBS)],
    };
    assert.deepEqual(lines(tables), want, `viewer ${toBob} Bob, ${toSally} Sally`);
  }
});

test('NEG roles never cross: an alpha half and a beta half of the same bond, viewer and roll never make a line', () => {
  const a = pairSlots(trustLineKey(kBS, bob, sally, 'alpha'), bob, sally, alice, 20061);
  const b = pairSlots(trustLineKey(kBS, bob, sally, 'beta'), bob, sally, alice, 20061);
  assert.equal(lineHolds(a.presenterSlot, bob, b.voucherSlot, sally), false);
  assert.equal(lineHolds(b.presenterSlot, bob, a.voucherSlot, sally), false);
  assert.ok(lineHolds(a.presenterSlot, bob, a.voucherSlot, sally));
  assert.ok(lineHolds(b.presenterSlot, bob, b.voucherSlot, sally));
  // A modified viewer holding every slot both ends ever sent it still lights only same-role pairs.
  assert.deepEqual(lines({ [bob]: [b.presenterSlot], [sally]: [a.voucherSlot] }), []);
});

test('outputs are fresh arrays: changing one never changes a later result', () => {
  const k = trustLineKey(kBS, LO, HI, 'alpha');
  const s = pairSlots(k, LO, HI, VIEWER, 1);
  s.presenterSlot.fill(0);
  s.voucherSlot.fill(0);
  const again = pairSlots(k, LO, HI, VIEWER, 1);
  assert.equal(bytesToHex(again.presenterSlot).startsWith('0000'), false);
  assert.ok(lineHolds(again.presenterSlot, LO, again.voucherSlot, HI));
  const key = voucherKeyFor(again.presenterSlot, LO);
  key.fill(0);
  assert.deepEqual(voucherKeyFor(again.presenterSlot, LO), again.voucherSlot.subarray(0, BIND));
  k.fill(0);
  assert.equal(bytesToHex(trustLineKey(kBS, LO, HI, 'alpha')), KAT.k_line_hex);
});
