// src/lib/trust/know-scheme.ts
// KnowScheme: the ONE place the Know comparison touches the curve. The engine, the session rows and the carrier see only opaque 32-byte points and
// the version byte; a later scheme (a native post-quantum PSI) is one more implementation of this interface behind its own version, not a new path.
//
// v1 = DH-PSI over x25519 (classical math, only ever on the phone; on the wire it travels inside the pair's post-quantum seal):
//   initiator: A_i = x25519(a, E(x_i))                      for its candidates x_i, padded to the bucket, sent SORTED by value
//   responder: R_i = x25519(b, A_i)                          in the order received (the "reblinded" stream)
//              B_j = x25519(b, E(y_j))                       for its own candidates y_j, padded to its bucket, sorted (the "answer" stream)
//   initiator: x_i is shared  <=>  R_i is among { x25519(a, B_j) }
// Only the initiator learns the result; mutual Know is one run each way.
//
// E(x) is bound to the pair and to the run: HKDF(LP(tag v2) || LP(min fp) || LP(max fp) || LP(session id) || LP(x)), so points from one pair or one run
// say nothing in another. The tag is new (v2): no element here equals a roll-era element (know-producer's v1 tag).
import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { dummyPoint, isAcceptablePoint, SESSION_ID_BYTES, type Rng } from './psi-section';
import { KNOW_SCHEME_V1 } from './know-batch';

export const KNOW_ELEMENT_TAG_V2 = 'svrnty:know-element:v2';
const PSI_SALT = 'svrnty-psi-v1';
const PSI_POINT_INFO = 'svrnty-psi-point-derivation';
const CANONICAL = /^[0-9a-f]{64}$/;

export interface KnowScheme {
  readonly version: number;
  newSecret(rng: Rng): Uint8Array;
  /** Blind each candidate under the secret, in the given order. Throws on a non-canonical id or a refused point. */
  blind(secret: Uint8Array, owner: string, peer: string, sessionId: Uint8Array, candidates: readonly string[]): Uint8Array[];
  /** Raise received points by the secret, keeping their order. Throws on a refused point (the caller drops the run). */
  reblind(secret: Uint8Array, points: readonly Uint8Array[]): Uint8Array[];
  /** A filler point: the same distribution as a blinded one. */
  filler(rng: Rng): Uint8Array;
  /** The indexes i of `reblinded` (the responder's R_i, in my send order) that meet the responder's answer raised by my secret. */
  matches(secret: Uint8Array, reblinded: readonly Uint8Array[], answer: readonly Uint8Array[]): number[];
}

const lp = (b: Uint8Array) => {
  const n = new Uint8Array(4);
  new DataView(n.buffer).setUint32(0, b.length);
  return concatBytes(n, b);
};

export function knowElementV2Input(fpA: string, fpB: string, sessionId: Uint8Array, x: string): Uint8Array {
  const [lo, hi] = fpA < fpB ? [fpA, fpB] : [fpB, fpA];
  return concatBytes(lp(utf8ToBytes(KNOW_ELEMENT_TAG_V2)), lp(utf8ToBytes(lo)), lp(utf8ToBytes(hi)), lp(sessionId), lp(utf8ToBytes(x)));
}

function element(fpA: string, fpB: string, sessionId: Uint8Array, x: string): Uint8Array {
  return hkdf(sha256, knowElementV2Input(fpA, fpB, sessionId, x), utf8ToBytes(PSI_SALT), utf8ToBytes(PSI_POINT_INFO), 32);
}

/** A RECEIVED point must pass the point checks before it is raised; an element (a raw HKDF u, top bit masked by x25519) is checked on its output only. */
function raise(scalar: Uint8Array, point: Uint8Array, received = true): Uint8Array {
  if (received && !isAcceptablePoint(point)) throw new Error('know-scheme: a refused point');
  const out = x25519.getSharedSecret(scalar, point);
  if (!isAcceptablePoint(out)) throw new Error('know-scheme: a refused point');
  return out;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export const dhPsiX25519: KnowScheme = {
  version: KNOW_SCHEME_V1,
  newSecret: (rng) => rng(32),
  blind(secret, owner, peer, sessionId, candidates) {
    if (!CANONICAL.test(owner) || !CANONICAL.test(peer)) throw new Error('know-scheme: the pair is not canonical');
    if (!(sessionId instanceof Uint8Array) || sessionId.length !== SESSION_ID_BYTES) throw new Error('know-scheme: the session id is not 16 bytes');
    return candidates.map((x) => {
      if (!CANONICAL.test(x)) throw new Error('know-scheme: a candidate is not canonical');
      return raise(secret, element(owner, peer, sessionId, x), false);
    });
  },
  reblind: (secret, points) => points.map((p) => raise(secret, p)),
  filler: (rng) => dummyPoint(rng),
  matches(secret, reblinded, answer) {
    const theirs = new Set(answer.map((p) => hex(raise(secret, p))));
    const out: number[] = [];
    reblinded.forEach((r, i) => { if (theirs.has(hex(r))) out.push(i); });
    return out;
  },
};
