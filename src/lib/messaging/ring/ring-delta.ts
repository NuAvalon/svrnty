// src/lib/messaging/ring/ring-delta.ts
// Tier-1 pairwise PQ ring — `ring_delta_v1` construction and verification, per
// docs/pq-groups-ring-channels-spec-2026-12-08 §3.3, review #836 round-2.
//
// ROUND-2 (the measured concurrency redesign): a delta names its PARENTS — the digests of the
// deltas the issuer held and depends on, Merkle-DAG style — and VALIDITY is a property of the
// delta plus its parents only: parents held, epoch follows from parents (0 parentless, else
// 1 + max parent epoch), form and signature check out. Nothing about the receiver's set beyond
// the parents themselves enters validity, so honest concurrent issuance at one epoch can never
// wedge a receiver. prev_epoch_hash is gone: the parents carry strictly more ordering truth.
//
// BOUNDARY: this module authors NO cryptography. Signature creation/verification is a port
// injected by the caller; the only primitive here is SHA-256 over canonical encodings.
// ring_id_local NEVER leaves the device unsealed.

import { canonicalize } from '@/lib/format/canonical';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { lpStr } from '@/lib/crypto/lp-tlv';
import { toBase64 } from '@/lib/crypto/kdf';

export type RingDeltaOp = 'invite' | 'join_ack' | 'leave' | 'kick' | 'meta' | 'grant_admin' | 'revoke_admin';
export type RingEdge = 'mutual' | 'vouched';

export interface RingDeltaWitness {
  card_epoch: number;
  edge: RingEdge;
  voucher_fp?: string;
  /** for join_ack, the hex digest of the invite this ack answers — bound so an invite cannot be
   *  re-used after a removal negates it. Must ALSO appear in parents. Absent only on the creator's
   *  genesis self-claim (the one parentless delta of a ring). */
  invite_digest?: string;
  /** genesis binding only: the human label and random value the ring id commits to. Carried in
   *  the first change so every receiver can verify hash(label, creator, random) locally. */
  ring_label?: string;
  ring_random?: string;
}

/** The membership artifact of §3.3 — the ONLY membership object that may cross a wire,
 *  and only ever inside a pairwise-sealed envelope. */
export interface RingDeltaV1 {
  v: 1;
  /** base64(16B) CSPRNG, inside-seal only — never a wire-visible group id. */
  ring_id_local: string;
  /** round-2: DERIVED from the parents — 0 when parentless (the genesis shape), else
   *  1 + max(parent epochs). Validity refuses anything else, so epoch games never reach effect. */
  epoch: number;
  /** round-2 Merkle-DAG: hex digests of the deltas this one depends on — everything the issuer
   *  held and built on when signing (in practice the issuer's current DAG tips). A delta is valid
   *  only once every digest here is itself held as a valid delta, whatever else the receiver holds. */
  parents: string[];
  op: RingDeltaOp;
  /** 64-hex fingerprint of the member the delta is about ('meta' ⇒ subject = issuer). */
  subject_fp: string;
  issuer_fp: string;
  witness: RingDeltaWitness;
  /** Hybrid (Ed25519 ‖ ML-DSA-87) signature over SHA-256(LP(canonical fields)). */
  issuer_sig: string;
}

export const RING_DELTA_DOMAIN = 'svrnty/ring_delta/v1';
export const RING_ID_DOMAIN = 'svrnty/ring_id/v1';
/** Genesis-carried size bounds. The random value is exactly 32 bytes, hex-encoded lowercase;
 * the human label is bounded so the first change cannot carry unbounded text. The label cap is
 * the round-5 local closing of Flint's review request and is deliberately conservative. */
export const RING_RANDOM_HEX_RE = /^[0-9a-f]{64}$/;
export const RING_LABEL_MAX_BYTES = 128;

/** round-4 item 1: the local ring id is a commitment to history — the label, the creator's full
 *  fingerprint, and the random value carried in the first change. The id remains base64(16 bytes),
 *  inside-seal only. The preimage uses the same canonical+LP discipline as delta digests. */
export function deriveRingIdLocal(label: string, creatorFp: string, random: string): string {
  return toBase64(sha256(lpStr(canonicalize({ domain: RING_ID_DOMAIN, label, creator_fp: creatorFp, random }))).slice(0, 16));
}

/** Canonical signing preimage — everything bound except the signature attachment itself. */
export function ringDeltaPreimage(delta: RingDeltaV1): string {
  const { issuer_sig: _sig, ...unsigned } = delta;
  return canonicalize({ domain: RING_DELTA_DOMAIN, delta: unsigned });
}

const digestBytesCache = new WeakMap<RingDeltaV1, Uint8Array>();
const digestHexCache = new WeakMap<RingDeltaV1, string>();

/** Hex digest of one delta's preimage — the delta's identity, the dedup key, and the only
 *  reference form parents and invite_digest ever use. Deltas are immutable after signing; the
 *  whole-set reducer asks this question repeatedly, so the result is memoized per object. */
export function ringDeltaDigestHex(delta: RingDeltaV1): string {
  const hit = digestHexCache.get(delta);
  if (hit) return hit;
  const out = bytesToHex(ringDeltaDigest(delta));
  digestHexCache.set(delta, out);
  return out;
}

/** The exact bytes the hybrid signature covers. */
export function ringDeltaDigest(delta: RingDeltaV1): Uint8Array {
  const hit = digestBytesCache.get(delta);
  if (hit) return hit;
  const out = sha256(lpStr(ringDeltaPreimage(delta)));
  digestBytesCache.set(delta, out);
  return out;
}

/** Port: verify a hybrid issuer signature. Returns false — never throws — on any mismatch. */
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

/** Mint a delta: parents are passed as the DELTAS themselves (the issuer holds them — that is
 *  what parenting means), and both their digests and this delta's epoch are DERIVED here — never
 *  caller-chosen, so an honest builder cannot mis-epoch, and validity elsewhere refuses a delta
 *  whose epoch does not follow from its parents. */
/** The real constructor: parents are passed as the DELTAS themselves (the issuer holds them —
 *  that is what parenting means), the digests and the epoch are both derived. */
export function buildRingDelta(
  fields: Omit<RingDeltaV1, 'issuer_sig' | 'epoch' | 'parents'> & { epoch?: number },
  parentDeltas: RingDeltaV1[],
  sign: RingDeltaSigner,
): RingDeltaV1 {
  const parents = parentDeltas.map((d) => ringDeltaDigestHex(d));
  const epoch = parentDeltas.length === 0 ? 0 : 1 + Math.max(...parentDeltas.map((d) => d.epoch));
  const unsigned: Omit<RingDeltaV1, 'issuer_sig'> = { ...fields, epoch, parents };
  const digest = ringDeltaDigest(unsigned as RingDeltaV1);
  return { ...unsigned, issuer_sig: sign(digest) } as RingDeltaV1;
}
