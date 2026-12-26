// Know slot v1. The caller supplies the connection key and authenticates the
// senders. P (lower fingerprint) sends t || c(k,V), V sends z(t,P) || k.
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { ctEqual } from '../crypto/ct-equal';
import { lpBin, lpStr } from '../crypto/lp-tlv';

// The secret part. Whoever holds ONE half can test a guessed other end offline by trying every value of this part, and people keep halves for
// years. 16 bytes: 2^128 tries, about 2^64 steps for a quantum search (the AES-128 level). 8 bytes would be 2^64 and 2^32: too little.
const PART = 16;
const BIND = 16;
export const KNOW_SLOT_BYTES = PART + BIND;

export type KnowSlotErrorCode = 'bad-key' | 'bad-fingerprint' | 'bad-slot' | 'self-pair' | 'viewer-in-pair';

export class KnowSlotError extends Error {
  constructor(readonly code: KnowSlotErrorCode) {
    super(`know-slot: ${code}`);
    this.name = 'KnowSlotError';
  }
}

function checkFp(value: string): void {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) throw new KnowSlotError('bad-fingerprint');
}

function orderedPair(a: string, b: string): [string, string] {
  checkFp(a);
  checkFp(b);
  if (a === b) throw new KnowSlotError('self-pair');
  return a < b ? [a, b] : [b, a];
}

function checkSlot(slot: Uint8Array): void {
  if (!(slot instanceof Uint8Array) || slot.length !== KNOW_SLOT_BYTES) throw new KnowSlotError('bad-slot');
}

/** Only the key derivation uses the hex text. All other fingerprint fields are raw bytes. */
export function knowSlotKey(K: Uint8Array, fpA: string, fpB: string): Uint8Array {
  if (!(K instanceof Uint8Array) || K.length !== 32) throw new KnowSlotError('bad-key');
  const [P, V] = orderedPair(fpA, fpB);
  const info = concatBytes(lpStr('svrnty:know-slot:v1'), lpStr(P), lpStr(V));
  return hkdf(sha256, K, undefined, info, 32);
}

function binding(kind: 'c' | 'z', part: Uint8Array, fp: string): Uint8Array {
  const domain = lpStr(`svrnty:know-slot-${kind}:v1`);
  return sha256(concatBytes(domain, lpBin(part), lpBin(hexToBytes(fp)))).slice(0, BIND);
}

export function myKnowSlot({ K, myFp, peerFp, viewerFp }: {
  K: Uint8Array;
  myFp: string;
  peerFp: string;
  viewerFp: string;
}): Uint8Array {
  checkFp(viewerFp);
  const key = knowSlotKey(K, myFp, peerFp);
  try {
    if (viewerFp === myFp || viewerFp === peerFp) throw new KnowSlotError('viewer-in-pair');
    const viewer = lpBin(hexToBytes(viewerFp));
    const t = hmac(sha256, key, concatBytes(lpStr('t'), viewer)).slice(0, PART);
    const k = hmac(sha256, key, concatBytes(lpStr('k'), viewer)).slice(0, PART);
    return myFp < peerFp
      ? concatBytes(t, binding('c', k, peerFp))
      : concatBytes(binding('z', t, peerFp), k);
  } finally {
    key.fill(0);
  }
}

/** A matching prefix only identifies a candidate. Confirm both bindings with knowTieHolds. */
export function knowLookupKey(slotOfP: Uint8Array, fpP: string): Uint8Array {
  checkSlot(slotOfP);
  checkFp(fpP);
  return binding('z', slotOfP.subarray(0, PART), fpP);
}

/** The reverse lookup: find candidate presenter slots by their last 16 bytes. */
export function knowPresenterLookupKey(slotOfV: Uint8Array, fpV: string): Uint8Array {
  checkSlot(slotOfV);
  checkFp(fpV);
  return binding('c', slotOfV.subarray(BIND), fpV);
}

/**
 * Both lookups for every slot of ONE sender's table: the fixed part of each hash input is laid out once, so a slot costs two hashes and nothing else.
 * Same values as knowLookupKey and knowPresenterLookupKey (pinned by a test).
 */
export function knowLookupsFor(fp: string): (slot: Uint8Array) => { asPresenter: Uint8Array; asVoucher: Uint8Array } {
  checkFp(fp);
  const layout = (kind: 'c' | 'z') => {
    const head = concatBytes(lpStr(`svrnty:know-slot-${kind}:v1`), lpBin(new Uint8Array(PART)));
    const input = concatBytes(head, lpBin(hexToBytes(fp)));
    return (part: Uint8Array) => {
      input.set(part, head.length - PART);
      return sha256(input).subarray(0, BIND);
    };
  };
  const z = layout('z');
  const c = layout('c');
  return slot => {
    checkSlot(slot);
    return { asPresenter: z(slot.subarray(0, PART)), asVoucher: c(slot.subarray(BIND)) };
  };
}

export function knowTieHolds(slotA: Uint8Array, fpA: string, slotB: Uint8Array, fpB: string): boolean {
  checkSlot(slotA);
  checkSlot(slotB);
  const [P, V] = orderedPair(fpA, fpB);
  const [p, v] = fpA === P ? [slotA, slotB] : [slotB, slotA];
  const zMatches = ctEqual(v.subarray(0, BIND), binding('z', p.subarray(0, PART), P));
  const cMatches = ctEqual(p.subarray(PART), binding('c', v.subarray(BIND), V));
  return zMatches && cMatches;
}
