// src/lib/trust/know-scheme.ts
// KnowScheme: the ONE place the Know comparison touches the curve. The engine, the session rows and the carrier see only opaque 32-byte points and
// the version byte; a later scheme (a native post-quantum PSI) is one more implementation of this interface behind its own version, not a new path.
//
// v2 = DH-PSI over x25519 (classical math, only ever on the phone; on the wire it travels inside the pair's post-quantum seal):
//   initiator: A_i = x25519(a, E(x_i))                      for its candidates x_i, padded to the bucket, sent SORTED by value
//   responder: R_i = x25519(b, A_i)                          in the order received (the "reblinded" stream)
//              B_j = x25519(b, E(y_j))                       for its own candidates y_j, padded to its bucket, sorted (the "answer" stream)
//   initiator: x_i is shared  <=>  R_i is among { x25519(a, B_j) }
// Only the initiator learns the result; mutual Know is one run each way.
//
// E(x) is bound to the run and to each side's ROLE in it:
//   HKDF(LP(tag v3) || LP(initiator fp) || LP(responder fp) || LP(session id) || LP(x) || LP(V(x)))        LP = 4-byte big-endian length, then the bytes
// so points from one pair or one run say nothing in another, and a point blinded for a run I started is never an element of a run I answer (a peer
// that sends my own points back to me finds nothing). Both sides of ONE run hash the same order, so a shared x still meets.
// V(x) is the TOKEN: 32 bytes the calling phone holds from the person x, the LAST field. Two phones meet on x only when both hold the same token
// from x. There is no element without one: a candidate is an id AND a token, and a token of another length, or 32 zero bytes, is refused.
// The tag is new (v3) and so is the version byte (2): scheme version 1 (tag v2) hashed the pair sorted, the same in both roles, and a cell that
// carries it is refused as an unknown version. No element here equals a roll-era element (know-producer's v1 tag).
import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { dummyPoint, isAcceptablePoint, SESSION_ID_BYTES, type Rng } from './psi-section';
import { KNOW_SCHEME_V2 } from './know-batch';

export const KNOW_ELEMENT_TAG_V3 = 'svrnty:know-element:v3';
const PSI_SALT = 'svrnty-psi-v1';
const PSI_POINT_INFO = 'svrnty-psi-point-derivation';
const CANONICAL = /^[0-9a-f]{64}$/;
export const KNOW_TOKEN_BYTES = 32;

/** One entry a run may compare: a person's fingerprint and the token the calling phone holds from that person. Never one without the other. */
export interface KnowCandidate {
  id: string;
  token: Uint8Array;
}

export interface KnowScheme {
  readonly version: number;
  newSecret(rng: Rng): Uint8Array;
  /**
   * Blind each candidate under the secret, in the given order, for the run that `initiator` started toward `responder` (BOTH sides pass the
   * run's roles in this order, whoever is calling). Throws on a non-canonical id, a refused point, or a candidate whose token is not
   * KNOW_TOKEN_BYTES bytes or is all zero bytes.
   */
  blind(secret: Uint8Array, initiator: string, responder: string, sessionId: Uint8Array, candidates: readonly KnowCandidate[]): Uint8Array[];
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

/** A token is exactly KNOW_TOKEN_BYTES bytes and never all zero (every byte is read, whatever the value). */
function isUsableToken(token: unknown): token is Uint8Array {
  if (!(token instanceof Uint8Array) || token.length !== KNOW_TOKEN_BYTES) return false;
  let any = 0;
  for (const b of token) any |= b;
  return any !== 0;
}

/**
 * ROLE order, never sorted: swapping the two fingerprints gives another input. The token is the sixth and LAST field; this is the only place an
 * element's input is built, and it throws on a token that is not usable.
 */
export function knowElementV3Input(initiator: string, responder: string, sessionId: Uint8Array, x: string, token: Uint8Array): Uint8Array {
  if (!isUsableToken(token)) throw new Error('know-scheme: a candidate has no usable token');
  return concatBytes(lp(utf8ToBytes(KNOW_ELEMENT_TAG_V3)), lp(utf8ToBytes(initiator)), lp(utf8ToBytes(responder)), lp(sessionId), lp(utf8ToBytes(x)), lp(token));
}

function element(initiator: string, responder: string, sessionId: Uint8Array, x: KnowCandidate): Uint8Array {
  return hkdf(sha256, knowElementV3Input(initiator, responder, sessionId, x.id, x.token), utf8ToBytes(PSI_SALT), utf8ToBytes(PSI_POINT_INFO), 32);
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
  version: KNOW_SCHEME_V2,
  newSecret: (rng) => rng(32),
  blind(secret, initiator, responder, sessionId, candidates) {
    if (!CANONICAL.test(initiator) || !CANONICAL.test(responder)) throw new Error('know-scheme: the pair is not canonical');
    if (initiator === responder) throw new Error('know-scheme: a run needs two different ends');
    if (!(sessionId instanceof Uint8Array) || sessionId.length !== SESSION_ID_BYTES) throw new Error('know-scheme: the session id is not 16 bytes');
    return candidates.map((x) => {
      if (!CANONICAL.test(x.id)) throw new Error('know-scheme: a candidate is not canonical');
      return raise(secret, element(initiator, responder, sessionId, x), false);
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
