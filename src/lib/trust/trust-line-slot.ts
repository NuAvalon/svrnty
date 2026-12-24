// src/lib/trust/trust-line-slot.ts
/**
 * Trust-line slot primitives. Library only: nothing calls it yet. The slot table codec, the viewer matcher and the
 * builder are separate modules.
 *
 * A trust line P-V is shown to a viewer A in a roll only if BOTH ends put a slot for A in what they send A that roll.
 * For the pair, the LOWER fingerprint presents (P) and the HIGHER vouches (V). Both hold the pair secret k_BS.
 *
 * ROLES (Peter's rule: A sees P-V when A Knows one end and mutually trusts the other). Each bond has two line keys,
 * one per role, and a slot only ever matches a slot of the SAME role:
 *   alpha: P sends it to viewers P mutually trusts; V sends it to viewers V Knows but doesn't trust.
 *   beta:  V sends it to viewers V mutually trusts; P sends it to every viewer P Knows, trusted or not.
 * So A lights the line if A trusts P (alpha, or beta via P), or trusts V (beta); a viewer who Knows both ends and
 * trusts neither gets P's beta and V's alpha, which never match. The rule is enforced by the derivation, not by the
 * viewer's client. WHO gets WHICH role is the builder's job (A4/A5); this module only derives.
 *
 *   K_line = HKDF-SHA256(k_BS, salt = none, info = 'svrnty-trust-line-v1' || LP(role) || LP(fp_P) || LP(fp_V), 32)
 *            role = 'alpha' | 'beta' (UTF-8)
 *   t      = HMAC-SHA256(K_line, 't' || fp_A(32 raw) || u64be(roll))[0..8]
 *   k      = HMAC-SHA256(K_line, 'k' || fp_A(32 raw) || u64be(roll))[0..8]
 *   c(k,V) = SHA-256(LP('svrnty-trust-line-c-v1') || LP(k) || LP(fp_V(32 raw)))[0..16]
 *   z(t,P) = SHA-256(LP('svrnty-trust-line-vouch-v1') || LP(t) || LP(fp_P(32 raw)))[0..16]
 *   P's slot = t(8) || c(k, V)(16)       V's slot = z(t, P)(16) || k(8)                (24 bytes each)
 *
 * The line P-V holds for slot a (from sender P) and slot b (from sender V) only if b[0..16] = z(a[0..8], P) AND
 * a[8..24] = c(b[16..24], V): each end's slot binds the OTHER end's fingerprint, and that binding can only be checked
 * with the other end's slot. So one end can't hand its half of a real line to a third party and have it shown as a
 * line with that third party, and a slot from one end alone lights nothing and can't be tested against candidates.
 * Two people can always show a line between THEMSELVES (both consent, which is what a line means); they can't put a
 * third party in one.
 *
 * Sizes: the 8-byte PRF parts (t, k) keep testing one end's half against a candidate partner at 2^64 per (slot,
 * candidate). Each 16-byte binding part (c, z) is 64 bits larger than the 8-byte part it is computed from, so an
 * accomplice who knows K_line and tries all 2^64 values of that part still hits a target binding with probability
 * ~2^-64: the relabel needs a solution that almost surely doesn't exist, which more compute (classical or Grover)
 * can't fix.
 *
 * Only the pair holds k_BS (crypto/mutual-trust.ts deriveSharedSecret), so nobody else can produce t or k, and a viewer
 * can't compute them for any other viewer or roll. Every slot is uniform 24 bytes (hash and HMAC outputs), so a table
 * fills unused slots with random bytes and nobody can tell them apart.
 *
 * Version: this is derivation v1 (the role label was added before any slot was sent, so it stays v1). The roll frame header's VERSION byte is the switch for any later derivation (for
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

/** The PRF part (t, k) and the binding part (c, z) of a slot. A matcher indexes voucher slots by their binding part. */
export const TRUST_LINE_PRF_BYTES = 8;
export const TRUST_LINE_BIND_BYTES = 16;
export const TRUST_LINE_SLOT_BYTES = TRUST_LINE_PRF_BYTES + TRUST_LINE_BIND_BYTES; // 24

/** Which of the bond's two line keys a slot is derived from (see ROLES above). */
export type TrustLineRole = (typeof ROLES)[number];
const PRF = TRUST_LINE_PRF_BYTES;
const BIND = TRUST_LINE_BIND_BYTES;

const LINE_INFO = 'svrnty-trust-line-v1';
const ROLES = ['alpha', 'beta'] as const;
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
  | 'bad-role'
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

function bytesOf(code: 'bad-pair-secret' | 'bad-line-key' | 'bad-slot', name: string, v: unknown, len: number): Uint8Array {
  if (!(v instanceof Uint8Array) || v.length !== len) throw new TrustLineError(code, `${name} must be ${len} bytes`);
  return v;
}

function roll(v: unknown): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > ROLL_MAX) {
    throw new TrustLineError('bad-roll', 'roll must be an integer in 0..2^32-1');
  }
  return v;
}

function role(v: unknown): TrustLineRole {
  if (typeof v !== 'string' || !(ROLES as readonly string[]).includes(v)) {
    throw new TrustLineError('bad-role', "role must be 'alpha' or 'beta'");
  }
  return v as TrustLineRole;
}

/** Which of the pair presents (the lower fingerprint) and which vouches. Refuses a pair with itself. */
export function presenterOf(fpA: string, fpB: string): { presenter: string; voucher: string } {
  const a = fp('fpA', fpA);
  const b = fp('fpB', fpB);
  if (a === b) throw new TrustLineError('self-pair', 'a pair needs two different fingerprints');
  return a < b ? { presenter: a, voucher: b } : { presenter: b, voucher: a };
}

/** K_line for the pair and role, the same on both phones whatever order the pair is given in. */
export function trustLineKey(kBS: Uint8Array, fpA: string, fpB: string, lineRole: TrustLineRole): Uint8Array {
  const secret = bytesOf('bad-pair-secret', 'k_BS', kBS, 32);
  const r = role(lineRole);
  const { presenter, voucher } = presenterOf(fpA, fpB);
  const info = concatBytes(utf8ToBytes(LINE_INFO), lpStr(r), lpStr(presenter), lpStr(voucher));
  return hkdf(sha256, secret, undefined, info, 32);
}

function prf(kLine: Uint8Array, label: Uint8Array, viewer: Uint8Array, rollNumber: number): Uint8Array {
  return hmac(sha256, kLine, concatBytes(label, viewer, u64be(rollNumber))).slice(0, PRF);
}

function checkHalf(k: Uint8Array, fpVoucher: string): Uint8Array {
  return sha256(concatBytes(lpStr(CHECK_DOMAIN), lpBin(k), lpBin(hexToBytes(fpVoucher)))).slice(0, BIND);
}

function vouchHalf(t: Uint8Array, fpPresenter: string): Uint8Array {
  return sha256(concatBytes(lpStr(VOUCH_DOMAIN), lpBin(t), lpBin(hexToBytes(fpPresenter)))).slice(0, BIND);
}

/** Both ends' slots for one viewer and roll, from K_line (each end SENDS only its own: see mySlotFor). */
export function pairSlots(
  kLine: Uint8Array,
  fpPresenter: string,
  fpVoucher: string,
  fpViewer: string,
  rollNumber: number,
): { presenterSlot: Uint8Array; voucherSlot: Uint8Array } {
  const key = bytesOf('bad-line-key', 'K_line', kLine, 32);
  const P = fp('fpPresenter', fpPresenter);
  const V = fp('fpVoucher', fpVoucher);
  const viewer = hexToBytes(fp('fpViewer', fpViewer));
  const r = roll(rollNumber);
  const t = prf(key, LABEL_T, viewer, r);
  const k = prf(key, LABEL_K, viewer, r);
  return { presenterSlot: concatBytes(t, checkHalf(k, V)), voucherSlot: concatBytes(vouchHalf(t, P), k) };
}

/** Both ends' slots for a class-wide viewer set, without a viewer fingerprint or roll. This is the minimal v2 helper
 *  shared by the line-visibility builder; the v1 viewer/roll exports above are unchanged. */
export function classPairSlots(kRole: Uint8Array, fpPresenter: string, fpVoucher: string): { presenterSlot: Uint8Array; voucherSlot: Uint8Array } {
  const key = bytesOf('bad-line-key', 'kRole', kRole, 32);
  const P = fp('fpPresenter', fpPresenter);
  const V = fp('fpVoucher', fpVoucher);
  const t = hmac(sha256, key, LABEL_T).slice(0, PRF);
  const k = hmac(sha256, key, LABEL_K).slice(0, PRF);
  return { presenterSlot: concatBytes(t, checkHalf(k, V)), voucherSlot: concatBytes(vouchHalf(t, P), k) };
}

/**
 * The slot of role `role` I put in my frame to `viewerFp` for my bond with `peerFp`. Refuses a viewer who is one of the
 * pair (a line is never shown to its own ends) and a pair with myself. Which role(s) a viewer gets is the caller's rule.
 */
export function mySlotFor(p: {
  kBS: Uint8Array;
  myFp: string;
  peerFp: string;
  viewerFp: string;
  roll: number;
  role: TrustLineRole;
}): Uint8Array {
  const { presenter, voucher } = presenterOf(p.myFp, p.peerFp);
  if (p.viewerFp === p.myFp || p.viewerFp === p.peerFp) {
    throw new TrustLineError('viewer-in-pair', 'a line is never shown to either end of it');
  }
  const s = pairSlots(trustLineKey(p.kBS, p.myFp, p.peerFp, p.role), presenter, voucher, p.viewerFp, p.roll); // validates the viewer
  return p.myFp === presenter ? s.presenterSlot : s.voucherSlot;
}

/**
 * The viewer's lookup key for slot `a` from `fpSender`, taking that sender as the presenter: the binding part (first
 * TRUST_LINE_BIND_BYTES) a matching voucher's slot must carry. A matcher indexes every slot by its first
 * TRUST_LINE_BIND_BYTES, looks this up, then confirms with lineHolds.
 */
export function voucherKeyFor(a: Uint8Array, fpSender: string): Uint8Array {
  const slot = bytesOf('bad-slot', 'a', a, TRUST_LINE_SLOT_BYTES);
  return vouchHalf(slot.slice(0, PRF), fp('fpSender', fpSender));
}

/**
 * True only if slot `a` from `fpP` and slot `b` from `fpV` are the two halves of one real line P-V. False for any
 * non-matching pair; throws only on malformed input. Both halves are compared in constant time.
 */
export function lineHolds(a: Uint8Array, fpP: string, b: Uint8Array, fpV: string): boolean {
  const sa = bytesOf('bad-slot', 'a', a, TRUST_LINE_SLOT_BYTES);
  const sb = bytesOf('bad-slot', 'b', b, TRUST_LINE_SLOT_BYTES);
  const P = fp('fpP', fpP);
  const V = fp('fpV', fpV);
  const firstOk = ctEqual(sb.slice(0, BIND), vouchHalf(sa.slice(0, PRF), P));
  const secondOk = ctEqual(sa.slice(PRF), checkHalf(sb.slice(BIND), V));
  return firstOk && secondOk;
}
