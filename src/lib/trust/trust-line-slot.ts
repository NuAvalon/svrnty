// src/lib/trust/trust-line-slot.ts
/**
 * Trust-line slot primitives. Library only: nothing calls it yet. The slot table codec, the viewer matcher and the
 * builder are separate modules.
 *
 * A trust line P-V is shown to a viewer A in a roll only if BOTH ends put a slot for A in what they send A that roll.
 * For the pair, the LOWER fingerprint presents (P) and the HIGHER vouches (V). Both hold the pair secret k_BS.
 *
 *   K_line = HKDF-SHA256(k_BS, salt = none, info = 'svrnty-trust-line-v1' || LP(fp_P) || LP(fp_V), 32)
 *   t      = HMAC-SHA256(K_line, 't' || fp_A(32 raw) || u64be(roll))[0..16]
 *   k      = HMAC-SHA256(K_line, 'k' || fp_A(32 raw) || u64be(roll))[0..16]
 *   c(k,V) = SHA-256(LP('svrnty-trust-line-c-v1') || LP(k) || LP(fp_V(32 raw)))[0..16]
 *   z(t,P) = SHA-256(LP('svrnty-trust-line-vouch-v1') || LP(t) || LP(fp_P(32 raw)))[0..16]
 *   P's slot = t || c(k, V)          V's slot = z(t, P) || k                      (32 bytes each)
 *
 * The line P-V holds for slot a (from sender P) and slot b (from sender V) only if b[0..16] = z(a[0..16], P) AND
 * a[16..32] = c(b[16..32], V): each end's slot binds the OTHER end's fingerprint, and that binding can only be checked
 * with the other end's slot. So one end can't hand its half of a real line to a third party and have it shown as a
 * line with that third party, and a slot from one end alone lights nothing and can't be tested against candidates.
 * Two people can always show a line between THEMSELVES (both consent, which is what a line means); they can't put a
 * third party in one. Forging a half that matches an honest party's needs a 2^128 preimage.
 *
 * Only the pair holds k_BS (crypto/mutual-trust.ts deriveSharedSecret), so nobody else can produce t or k, and a viewer
 * can't compute them for any other viewer or roll. Every slot is uniform 32 bytes (hash and HMAC outputs), so a table
 * fills unused slots with random bytes and nobody can tell them apart.
 *
 * Version: this is derivation v1. The roll frame header's VERSION byte is the switch for any later derivation (for
 * example a post-quantum pair secret): a new derivation ships under a new frame VERSION, so a receiver never mixes
 * slots from two derivations.
 *
 * LP is the shared lp-tlv.ts framing (uint32 big-endian byte length). Inside K_line's info the fingerprints are their
 * UTF-8 hex strings (as psi-epoch-note.ts does); everywhere else they are the 32 raw bytes.
 * Known answers: trust-line-slot.test.ts, from scripts/trust-line-kat.py (standard library only, no shared code).
 */
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { lpBin, lpStr, u64be } from '../crypto/lp-tlv';
import { ctEqual } from '../crypto/ct-equal';

export const TRUST_LINE_SLOT_BYTES = 32;
const HALF = 16;

const LINE_INFO = 'svrnty-trust-line-v1';
const VOUCH_DOMAIN = 'svrnty-trust-line-vouch-v1';
const CHECK_DOMAIN = 'svrnty-trust-line-c-v1';
const LABEL_T = utf8ToBytes('t');
const LABEL_K = utf8ToBytes('k');
const CANONICAL_FP = /^[0-9a-f]{64}$/;
const ROLL_MAX = 2 ** 32 - 1; // the roll frame carries the roll as a u32

export type TrustLineErrorCode =
  | 'bad-pair-secret'
  | 'bad-fingerprint'
  | 'bad-roll'
  | 'bad-line-key'
  | 'bad-slot'
  | 'self-pair'
  | 'viewer-in-pair';

export class TrustLineError extends Error {
  constructor(readonly code: TrustLineErrorCode, detail: string) {
    super(`trust-line-slot: ${code}: ${detail}`);
    this.name = 'TrustLineError';
  }
}

function fp(name: string, v: unknown): string {
  if (typeof v !== 'string' || !CANONICAL_FP.test(v)) {
    throw new TrustLineError('bad-fingerprint', `${name} must be 64 lowercase hex`);
  }
  return v;
}

function bytes32(code: 'bad-pair-secret' | 'bad-line-key' | 'bad-slot', name: string, v: unknown): Uint8Array {
  if (!(v instanceof Uint8Array) || v.length !== 32) throw new TrustLineError(code, `${name} must be 32 bytes`);
  return v;
}

function roll(v: unknown): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > ROLL_MAX) {
    throw new TrustLineError('bad-roll', 'roll must be an integer in 0..2^32-1');
  }
  return v;
}

/** Which of the pair presents (the lower fingerprint) and which vouches. Refuses a pair with itself. */
export function presenterOf(fpA: string, fpB: string): { presenter: string; voucher: string } {
  const a = fp('fpA', fpA);
  const b = fp('fpB', fpB);
  if (a === b) throw new TrustLineError('self-pair', 'a pair needs two different fingerprints');
  return a < b ? { presenter: a, voucher: b } : { presenter: b, voucher: a };
}

/** K_line for the pair, the same on both phones whatever order the pair is given in. */
export function trustLineKey(kBS: Uint8Array, fpA: string, fpB: string): Uint8Array {
  const secret = bytes32('bad-pair-secret', 'k_BS', kBS);
  const { presenter, voucher } = presenterOf(fpA, fpB);
  const info = concatBytes(utf8ToBytes(LINE_INFO), lpStr(presenter), lpStr(voucher));
  return hkdf(sha256, secret, undefined, info, 32);
}

function prf16(kLine: Uint8Array, label: Uint8Array, viewer: Uint8Array, rollNumber: number): Uint8Array {
  return hmac(sha256, kLine, concatBytes(label, viewer, u64be(rollNumber))).slice(0, HALF);
}

function checkHalf(k: Uint8Array, fpVoucher: string): Uint8Array {
  return sha256(concatBytes(lpStr(CHECK_DOMAIN), lpBin(k), lpBin(hexToBytes(fpVoucher)))).slice(0, HALF);
}

function vouchHalf(t: Uint8Array, fpPresenter: string): Uint8Array {
  return sha256(concatBytes(lpStr(VOUCH_DOMAIN), lpBin(t), lpBin(hexToBytes(fpPresenter)))).slice(0, HALF);
}

/** Both ends' slots for one viewer and roll, from K_line (each end SENDS only its own: see mySlotFor). */
export function pairSlots(
  kLine: Uint8Array,
  fpPresenter: string,
  fpVoucher: string,
  fpViewer: string,
  rollNumber: number,
): { presenterSlot: Uint8Array; voucherSlot: Uint8Array } {
  const key = bytes32('bad-line-key', 'K_line', kLine);
  const P = fp('fpPresenter', fpPresenter);
  const V = fp('fpVoucher', fpVoucher);
  const viewer = hexToBytes(fp('fpViewer', fpViewer));
  const r = roll(rollNumber);
  const t = prf16(key, LABEL_T, viewer, r);
  const k = prf16(key, LABEL_K, viewer, r);
  return { presenterSlot: concatBytes(t, checkHalf(k, V)), voucherSlot: concatBytes(vouchHalf(t, P), k) };
}

/**
 * The slot I put in my frame to `viewerFp` for my bond with `peerFp`. Refuses a viewer who is one of the pair (a line
 * is never shown to its own ends) and a pair with myself.
 */
export function mySlotFor(p: { kBS: Uint8Array; myFp: string; peerFp: string; viewerFp: string; roll: number }): Uint8Array {
  const { presenter, voucher } = presenterOf(p.myFp, p.peerFp);
  if (p.viewerFp === p.myFp || p.viewerFp === p.peerFp) {
    throw new TrustLineError('viewer-in-pair', 'a line is never shown to either end of it');
  }
  const s = pairSlots(trustLineKey(p.kBS, p.myFp, p.peerFp), presenter, voucher, p.viewerFp, p.roll); // validates the viewer
  return p.myFp === presenter ? s.presenterSlot : s.voucherSlot;
}

/**
 * The viewer's lookup key for slot `a` from `fpSender`, taking that sender as the presenter: the first half a matching
 * voucher's slot must carry. A matcher indexes every slot by its first half, looks this up, then confirms with lineHolds.
 */
export function voucherKeyFor(a: Uint8Array, fpSender: string): Uint8Array {
  const slot = bytes32('bad-slot', 'a', a);
  return vouchHalf(slot.slice(0, HALF), fp('fpSender', fpSender));
}

/**
 * True only if slot `a` from `fpP` and slot `b` from `fpV` are the two halves of one real line P-V. False for any
 * non-matching pair; throws only on malformed input. Both halves are compared in constant time.
 */
export function lineHolds(a: Uint8Array, fpP: string, b: Uint8Array, fpV: string): boolean {
  const sa = bytes32('bad-slot', 'a', a);
  const sb = bytes32('bad-slot', 'b', b);
  const P = fp('fpP', fpP);
  const V = fp('fpV', fpV);
  const firstOk = ctEqual(sb.slice(0, HALF), vouchHalf(sa.slice(0, HALF), P));
  const secondOk = ctEqual(sa.slice(HALF), checkHalf(sb.slice(HALF), V));
  return firstOk && secondOk;
}
