// src/lib/trust/trust-line-slot.ts
/**
 * Trust-line slot primitives. Library only: nothing calls it yet. The slot table codec, the viewer matcher and the
 * builder are separate modules.
 *
 * A trust line Bob-Sally is shown to a viewer Alice in roll r only if BOTH of the pair put a slot for Alice in the
 * frames they send her that roll. For the pair, the LOWER fingerprint presents and the HIGHER vouches:
 *
 *   K_line = HKDF-SHA256(k_BS, salt = none, info = 'svrnty-trust-line-v1' || LP(fp_presenter) || LP(fp_voucher), 32)
 *   x      = HMAC-SHA256(K_line, fp_viewer(32 raw) || u64be(roll))              the presenter's slot for Alice
 *   z      = SHA-256(LP('svrnty-trust-line-vouch-v1') || LP(x) || LP(fp_presenter(32 raw)))    the voucher's slot
 *
 * Alice computes vouch(x, fp_sender) for each slot x from each sender and looks for it among the other senders'
 * slots: a hit lights the line between those two senders. Only the pair holds k_BS (crypto/mutual-trust.ts
 * deriveSharedSecret: X25519 of the two identity keys, then HKDF), so nobody else can produce x, and a viewer can't
 * compute x for any other viewer or roll. Every slot is 32 bytes; the table fills unused slots with random bytes.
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

export const TRUST_LINE_SLOT_BYTES = 32;

const LINE_INFO = 'svrnty-trust-line-v1';
const VOUCH_DOMAIN = 'svrnty-trust-line-vouch-v1';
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

/** The presenter's slot for one viewer in one roll. */
export function presentSlot(kLine: Uint8Array, fpViewer: string, rollNumber: number): Uint8Array {
  const key = bytes32('bad-line-key', 'K_line', kLine);
  const viewer = hexToBytes(fp('fpViewer', fpViewer));
  return hmac(sha256, key, concatBytes(viewer, u64be(roll(rollNumber))));
}

/** The voucher's slot: binds the presenter's slot to the presenter's fingerprint. */
export function vouchSlot(x: Uint8Array, fpPresenter: string): Uint8Array {
  const slot = bytes32('bad-slot', 'x', x);
  const presenter = hexToBytes(fp('fpPresenter', fpPresenter));
  return sha256(concatBytes(lpStr(VOUCH_DOMAIN), lpBin(slot), lpBin(presenter)));
}

/**
 * The slot I put in my frame to `viewerFp` for my bond with `peerFp`: x if I present, z if I vouch. Refuses a viewer
 * who is one of the pair (a line is never shown to its own ends) and a pair with myself.
 */
export function mySlotFor(p: { kBS: Uint8Array; myFp: string; peerFp: string; viewerFp: string; roll: number }): Uint8Array {
  const { presenter } = presenterOf(p.myFp, p.peerFp);
  if (p.viewerFp === p.myFp || p.viewerFp === p.peerFp) {
    throw new TrustLineError('viewer-in-pair', 'a line is never shown to either end of it');
  }
  const x = presentSlot(trustLineKey(p.kBS, p.myFp, p.peerFp), p.viewerFp, p.roll); // validates the viewer
  return p.myFp === presenter ? x : vouchSlot(x, presenter);
}
