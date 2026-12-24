// src/lib/carrier/update-seal.ts
/**
 * Update carrier — the SEAL for one pair-direction.
 *
 * Every small Know/Trust update between two admitted contacts is numbered, sealed and acked by the
 * receiving phone. This module is the cryptographic core only: keys, the inner payload, seal/open.
 * Sequencing, acks, resends and transport live above it.
 *
 * WHAT LEAVES THE DEVICE: a random 12-byte nonce followed by the AES-256-GCM ciphertext. The version,
 * type, break counter, sequence number and feature tag are all INSIDE the seal, so a relay sees a
 * length and random-looking bytes, never a counter it could use to count or link a pair's traffic.
 *
 * KEYS (one per direction, never shared):
 *   k_update = HKDF-SHA256(pairKey, info = "svrnty:carrier:update:v1" || fp_sender || fp_recipient || epoch)
 *   k_restore = HKDF-SHA256(pairKey, info = "svrnty:carrier:restore:v1" || fp_sender || fp_recipient)
 * The epoch is 16 bytes of fresh OS randomness drawn at every restore (never derived from stored state),
 * so one backup restored on two devices gives two different keys. k_restore seals only the restore
 * marker that carries a new epoch.
 *
 * NONCES: random 96-bit per blob from the platform CSPRNG. Random nonces under one AES-GCM key are safe
 * up to 2^32 seals (NIST SP 800-38D), so each key's seal count is persisted and checked BEFORE every seal;
 * at the cap the caller re-keys with a fresh epoch.
 *
 * Reuses LIVE primitives only, no new dependency:
 *   - HKDF-SHA256 .................. @noble/hashes/hkdf.js   (mailbox-envelope.ts)
 *   - AES-256-GCM ................. WebCrypto crypto.subtle  (kdf.ts aesGcmEncrypt/aesGcmDecrypt)
 */
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { aesGcmDecrypt, aesGcmEncrypt } from '../crypto/kdf';

const UPDATE_LABEL = 'svrnty:carrier:update:v1';
const RESTORE_LABEL = 'svrnty:carrier:restore:v1';
/** Bound into every seal as AAD, so a carrier blob can never be opened as any other kind of ciphertext. */
const BLOB_AAD = utf8ToBytes('svrnty:carrier:blob:v1');

export const BLOB_NONCE_LEN = 12;
const GCM_TAG_LEN = 16;
const KEY_LEN = 32;
export const RESTORE_EPOCH_LEN = 16;
/** Random-nonce AES-GCM limit per key; reaching it means draw a fresh epoch (a new key). */
export const MAX_SEALS_PER_KEY = BigInt(2) ** BigInt(32);

const INNER_VERSION = 1;
const HEADER_LEN = 15; // version 1 + type 1 + g 4 + seq 8 + feature length 1
const MAX_FEATURE_LEN = 32;
const U64_MAX = BigInt(2) ** BigInt(64) - BigInt(1);

export type InnerType = 'update' | 'ack' | 'restore';
const TYPE_CODE: Record<InnerType, number> = { update: 1, ack: 2, restore: 3 };
const CODE_TYPE: Record<number, InnerType> = { 1: 'update', 2: 'ack', 3: 'restore' };

/** The plaintext inside one sealed blob. */
export interface InnerPayload {
  type: InnerType;
  /** The pair's break counter. */
  g: number;
  /** Per pair, per direction; updates start at 1. */
  seq: bigint;
  /** Which feature this belongs to, e.g. 'know' or 'line'. */
  feature: string;
  body: Uint8Array;
}

/** Thrown when a key has reached its seal limit: draw a fresh epoch and seal under the new key. */
export class RekeyRequiredError extends Error {
  constructor() {
    super('seal limit reached for this key; re-key with a fresh epoch');
    this.name = 'RekeyRequiredError';
  }
}

/** Length-prefixed so two different (sender, recipient) splits can never produce the same info string. */
function fpBytes(fp: string): Uint8Array {
  const b = utf8ToBytes(fp);
  if (b.length === 0 || b.length > 0xffff) throw new Error('bad fingerprint');
  return concatBytes(new Uint8Array([b.length >> 8, b.length & 0xff]), b);
}

export function deriveUpdateKey(pairKey: Uint8Array, fpSender: string, fpRecipient: string, epoch: Uint8Array): Uint8Array {
  if (epoch.length !== RESTORE_EPOCH_LEN) throw new Error('bad restore epoch');
  const info = concatBytes(utf8ToBytes(UPDATE_LABEL), fpBytes(fpSender), fpBytes(fpRecipient), epoch);
  return hkdf(sha256, pairKey, undefined, info, KEY_LEN);
}

export function deriveRestoreKey(pairKey: Uint8Array, fpSender: string, fpRecipient: string): Uint8Array {
  const info = concatBytes(utf8ToBytes(RESTORE_LABEL), fpBytes(fpSender), fpBytes(fpRecipient));
  return hkdf(sha256, pairKey, undefined, info, KEY_LEN);
}

/** A fresh restore epoch: drawn from the OS RNG at every restore, never from stored state. */
export function newRestoreEpoch(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(RESTORE_EPOCH_LEN));
}

export function encodeInner(p: InnerPayload): Uint8Array {
  const feature = utf8ToBytes(p.feature);
  if (feature.length === 0 || feature.length > MAX_FEATURE_LEN) throw new Error('bad feature tag');
  if (!Number.isInteger(p.g) || p.g < 0 || p.g > 0xffffffff) throw new Error('bad break counter');
  if (p.seq < BigInt(0) || p.seq > U64_MAX) throw new Error('bad sequence number');
  // The feature field is a fixed 32 bytes (zero-padded), so every inner payload of one body size has one length.
  const out = new Uint8Array(HEADER_LEN + MAX_FEATURE_LEN + p.body.length);
  const view = new DataView(out.buffer);
  out[0] = INNER_VERSION;
  out[1] = TYPE_CODE[p.type];
  view.setUint32(2, p.g);
  view.setBigUint64(6, p.seq);
  out[14] = feature.length;
  out.set(feature, HEADER_LEN);
  out.set(p.body, HEADER_LEN + MAX_FEATURE_LEN);
  return out;
}

/** Null for anything malformed; never throws on hostile input. */
export function decodeInner(bytes: Uint8Array): InnerPayload | null {
  if (bytes.length < HEADER_LEN || bytes[0] !== INNER_VERSION) return null;
  const type = CODE_TYPE[bytes[1]];
  if (!type) return null;
  const featureLen = bytes[14];
  if (featureLen === 0 || featureLen > MAX_FEATURE_LEN || HEADER_LEN + MAX_FEATURE_LEN > bytes.length) return null;
  for (let i = HEADER_LEN + featureLen; i < HEADER_LEN + MAX_FEATURE_LEN; i++) if (bytes[i] !== 0) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let feature: string;
  try {
    feature = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(HEADER_LEN, HEADER_LEN + featureLen));
  } catch {
    return null;
  }
  return {
    type,
    g: view.getUint32(2),
    seq: view.getBigUint64(6),
    feature,
    body: bytes.slice(HEADER_LEN + MAX_FEATURE_LEN),
  };
}

/** nonce(12) || AES-256-GCM(key, nonce, plaintext, BLOB_AAD). Module-private: every caller goes through sealCounted. */
async function sealBlob(key: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(BLOB_NONCE_LEN));
  const ct = await aesGcmEncrypt(key, nonce, plaintext, BLOB_AAD);
  return concatBytes(nonce, ct);
}

/** Null if the blob is short, tampered or sealed under another key. */
export async function openBlob(key: Uint8Array, blob: Uint8Array): Promise<Uint8Array | null> {
  if (blob.length < BLOB_NONCE_LEN + GCM_TAG_LEN) return null;
  try {
    return await aesGcmDecrypt(key, blob.subarray(0, BLOB_NONCE_LEN), blob.subarray(BLOB_NONCE_LEN), BLOB_AAD);
  } catch {
    return null;
  }
}

/** Where each key's seal count is persisted (device-local; never in a backup). */
export interface SealCountStore {
  get(keyId: string): Promise<bigint>;
  set(keyId: string, count: bigint): Promise<void>;
}

export interface SealCounter {
  /** Reserves one seal for this key: checks the persisted count, then persists count + 1, one at a time per key. */
  reserve(keyId: string): Promise<void>;
}

/** The count's id comes from the key itself, so a fresh epoch always starts a fresh count. */
export function sealKeyId(key: Uint8Array): string {
  return bytesToHex(sha256(concatBytes(utf8ToBytes('svrnty:carrier:count:v1'), key))).slice(0, 32);
}

/** A contact key's id for carrier rows: a labelled, truncated hash, never the key itself. */
export function pairKeyId(key: Uint8Array): string {
  return bytesToHex(sha256(concatBytes(utf8ToBytes('svrnty:carrier:pair:v1'), key))).slice(0, 32);
}

export function createSealCounter(store: SealCountStore): SealCounter {
  const chains = new Map<string, Promise<void>>();
  return {
    reserve(keyId) {
      // Serialized per key: two concurrent seals can never both read n and both write n + 1.
      const run = (chains.get(keyId) ?? Promise.resolve()).then(async () => {
        const n = await store.get(keyId);
        if (n >= MAX_SEALS_PER_KEY) throw new RekeyRequiredError();
        await store.set(keyId, n + BigInt(1));
      });
      chains.set(keyId, run.catch(() => undefined));
      return run;
    },
  };
}

/** The only way to seal: the count is checked and persisted before any blob exists. */
export async function sealCounted(counter: SealCounter, key: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  await counter.reserve(sealKeyId(key));
  return sealBlob(key, plaintext);
}
