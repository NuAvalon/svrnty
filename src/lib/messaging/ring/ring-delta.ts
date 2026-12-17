// src/lib/messaging/ring/ring-delta.ts
// Tier-1 pairwise PQ ring — `ring_delta_v1` construction and verification, per
// docs/pq-groups-ring-channels-spec-2026-12-08 §3.3.
//
// BOUNDARY: this module authors NO cryptography. Signature creation/verification is a
// port injected by the caller (wired to sign-envelope.ts's hybrid envelope in production);
// the only primitive used here is SHA-256 over canonical encodings for the epoch-set chain
// hash — the same digest composition roll-frame.ts already uses. ring_id_local NEVER leaves
// the device unsealed: deltas travel only inside pairwise-sealed control frames, and nothing
// here serializes a delta onto a wire by itself.

import { canonicalize } from '@/lib/format/canonical';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js';
import { lpStr } from '@/lib/crypto/lp-tlv';

export type RingDeltaOp = 'invite' | 'join_ack' | 'leave' | 'kick' | 'meta';
export type RingEdge = 'mutual' | 'vouched';

export interface RingDeltaWitness {
  card_epoch: number;
  edge: RingEdge;
  voucher_fp?: string;
}

/** The membership artifact of §3.3 — the ONLY membership object that may cross a wire,
 *  and only ever inside a pairwise-sealed envelope. */
export interface RingDeltaV1 {
  v: 1;
  /** base64(16B) CSPRNG, inside-seal only — never a wire-visible group id. */
  ring_id_local: string;
  epoch: number;
  /** base64(32B) — SHA-256 over the canonical encoding of the E-1 delta set the issuer holds (epochSetHash). */
  prev_epoch_hash: string;
  op: RingDeltaOp;
  /** 64-hex fingerprint of the member the delta is about ('meta' ⇒ subject = issuer). */
  subject_fp: string;
  issuer_fp: string;
  witness: RingDeltaWitness;
  /** Hybrid (Ed25519 ‖ ML-DSA-87) signature over SHA-256(LP(canonical fields)) — shape fixed by the
   *  spec, bytes produced by the injected signer (sign-envelope in production). */
  issuer_sig: string;
}

/** Canonical signing preimage — mirrors noteSigningInput's exclude pattern: everything bound
 *  except the signature attachment itself. A tampered field fails verification; the preimage is
 *  identical computed before signing or after receipt. */
export function ringDeltaPreimage(delta: RingDeltaV1): string {
  return canonicalize(delta, { exclude: ['issuer_sig'] });
}

/** The exact bytes the hybrid signature covers: SHA-256 over the length-prefixed canonical
 *  preimage — the digest-signing shape §5.3 Mode-B lifts from roll-frame.ts. Exported so both
 *  sides (and the conformance vectors) pin the same digest. */
export function ringDeltaDigest(delta: RingDeltaV1): Uint8Array {
  return sha256(lpStr(ringDeltaPreimage(delta)));
}

/** Deterministic hash of a delta SET: sort the unsigned canonical preimages byte-lexically,
 *  LP-concatenate, SHA-256. Set-encoding needs a canonical order — sort-then-concat is the
 *  natural construction; the byte layout is flagged for ember's framing review (open item 2
 *  class) but the convergence SEMANTICS pinned by the tests here hold under any fixed rule. */
export function epochSetHash(deltas: RingDeltaV1[]): string {
  const preimages = deltas
    .map((d) => ringDeltaPreimage(d))
    .sort();
  const parts = preimages.map((p) => lpStr(p));
  return bytesToHex(sha256(concatBytes(...parts)));
}

/** Port: verify a hybrid issuer signature. Production wiring binds this to verifyWithEnvelope
 *  over ringDeltaDigest; tests inject a deterministic fake. Returns false — never throws — on
 *  any mismatch, because a delta that fails verification is not witnessed at all. */
export type RingDeltaVerifier = (issuerFp: string, digest: Uint8Array, sig: string) => boolean;
export type RingDeltaSigner = (digest: Uint8Array) => string;

export function verifyRingDelta(delta: RingDeltaV1, verify: RingDeltaVerifier): boolean {
  if (delta.v !== 1) return false;
  if (typeof delta.issuer_sig !== 'string' || delta.issuer_sig.length === 0) return false;
  try {
    return verify(delta.issuer_fp, ringDeltaDigest(delta), delta.issuer_sig);
  } catch {
    return false;
  }
}

/** Mint a delta with all fields except the signature, then sign the digest through the injected
 *  port. `prevDeltaSet` is the issuer's held delta set for epoch-1 (empty at genesis). */
export function buildRingDelta(
  fields: Omit<RingDeltaV1, 'issuer_sig' | 'prev_epoch_hash'> & { prev_epoch_hash?: string },
  prevDeltaSet: RingDeltaV1[],
  sign: RingDeltaSigner,
): RingDeltaV1 {
  const withChain: Omit<RingDeltaV1, 'issuer_sig'> = {
    ...fields,
    prev_epoch_hash: fields.prev_epoch_hash ?? epochSetHash(prevDeltaSet),
  };
  // buildRingDelta is only ever called on a fully-formed object; the cast is the construction site.
  const digest = ringDeltaDigest(withChain as RingDeltaV1);
  return { ...withChain, issuer_sig: sign(digest) };
}
