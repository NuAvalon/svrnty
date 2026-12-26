// src/lib/carrier/update-seal.ts
/**
 * Update carrier — the SEAL for one pair-direction.
 *
 * Every small Know/Trust update between two admitted contacts is numbered, sealed and acked by the
 * receiving phone. This module is the cryptographic core only: keys, the inner payload, seal/open.
 * Sequencing, acks, resends and transport live above it.
 *
 * WHAT LEAVES THE DEVICE: a random 12-byte nonce followed by the AES-256-GCM ciphertext. The version,
 * type, flags, break counter, sequence number, feature tag and the fixed 80-byte slot are all INSIDE the
 * seal, so a relay sees a length and random-looking bytes, never a counter it could use to count or link
 * a pair's traffic. Every cell of every kind carries the slot, so no cell's size says whether it is used.
 *
 * KEYS (one per direction, never shared):
 *   k_update = HKDF-SHA256(pairKey, info = "svrnty:carrier:update:v1" || fp_sender || fp_recipient || epoch)
 *   k_restore = HKDF-SHA256(pairKey, info = "svrnty:carrier:restore:v1" || fp_sender || fp_recipient)
 * The epoch is 16 bytes of fresh OS randomness drawn on the device when a carrier row first seals anything
 * (never derived from stored state, never in a backup), so one backup restored on two devices gives two
 * different keys. k_restore seals only the markers that announce an epoch.
 *
 * NONCES: random 96-bit per blob from the platform CSPRNG. Random nonces under one AES-GCM key are safe
 * up to 2^32 seals (NIST SP 800-38D), so each key's seal count is persisted and checked BEFORE every seal;
 * at the cap nothing more is sealed under that key (the caller flags the pair for a new pass exchange).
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
/** Random-nonce AES-GCM limit per key; at it nothing more is sealed under that key. */
export const MAX_SEALS_PER_KEY = BigInt(2) ** BigInt(32);

const INNER_VERSION = 2;
const HEADER_LEN = 16; // version 1 + type 1 + flags 1 + g 4 + seq 8 + feature length 1
const MAX_FEATURE_LEN = 32;
/** The slot every cell carries after the feature tag (two 32-byte points and a 16-byte tag for the feature that fills it). */
export const SLOT_BYTES = 80;
const FLAG_CUT = 1;
const BODY_AT = HEADER_LEN + MAX_FEATURE_LEN + SLOT_BYTES;
export const SEAL_OVERHEAD_BYTES = BLOB_NONCE_LEN + BODY_AT + GCM_TAG_LEN;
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
  /** An update that ends the pair (a remove-shaped cut): handed to its feature whatever its break counter. */
  cut?: boolean;
  /** Exactly SLOT_BYTES. */
  slot: Uint8Array;
  body: Uint8Array;
}

/** Thrown when a key has reached its seal limit (or its count cannot be used): nothing more is sealed under it. */
export class RekeyRequiredError extends Error {
  constructor() {
    super('seal limit reached for this key; the pair needs a new key');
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

/** A fresh epoch: drawn from the OS RNG, never from stored state. */
export function newRestoreEpoch(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(RESTORE_EPOCH_LEN));
}

export function encodeInner(p: InnerPayload): Uint8Array {
  const feature = utf8ToBytes(p.feature);
  if (feature.length === 0 || feature.length > MAX_FEATURE_LEN) throw new Error('bad feature tag');
  // A tag must come back as it went in: one with an unpaired surrogate would be encoded as a different string.
  if (new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(feature) !== p.feature) throw new Error('bad feature tag');
  if (!Number.isInteger(p.g) || p.g < 0 || p.g > 0xffffffff) throw new Error('bad break counter');
  if (p.seq < BigInt(0) || p.seq > U64_MAX) throw new Error('bad sequence number');
  if (!(p.slot instanceof Uint8Array) || p.slot.length !== SLOT_BYTES) throw new Error('bad slot');
  // The feature field is a fixed 32 bytes (zero-padded) and the slot a fixed 80, so every inner payload of one body size has one length.
  const out = new Uint8Array(BODY_AT + p.body.length);
  const view = new DataView(out.buffer);
  out[0] = INNER_VERSION;
  out[1] = TYPE_CODE[p.type];
  out[2] = p.cut ? FLAG_CUT : 0;
  view.setUint32(3, p.g);
  view.setBigUint64(7, p.seq);
  out[15] = feature.length;
  out.set(feature, HEADER_LEN);
  out.set(p.slot, HEADER_LEN + MAX_FEATURE_LEN);
  out.set(p.body, BODY_AT);
  return out;
}

/** Null for anything malformed; never throws on hostile input. */
export function decodeInner(bytes: Uint8Array): InnerPayload | null {
  if (bytes.length < HEADER_LEN || bytes[0] !== INNER_VERSION) return null;
  const type = CODE_TYPE[bytes[1]];
  if (!type) return null;
  if ((bytes[2] & ~FLAG_CUT) !== 0) return null; // an unknown flag is not skipped over
  const featureLen = bytes[15];
  if (featureLen === 0 || featureLen > MAX_FEATURE_LEN || BODY_AT > bytes.length) return null;
  for (let i = HEADER_LEN + featureLen; i < HEADER_LEN + MAX_FEATURE_LEN; i++) if (bytes[i] !== 0) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let feature: string;
  try {
    // ignoreBOM: a leading EF BB BF stays in the tag, so no two byte strings ever read as the same feature.
    feature = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(HEADER_LEN, HEADER_LEN + featureLen));
  } catch {
    return null;
  }
  return {
    type,
    g: view.getUint32(3),
    seq: view.getBigUint64(7),
    feature,
    cut: (bytes[2] & FLAG_CUT) !== 0,
    slot: bytes.slice(HEADER_LEN + MAX_FEATURE_LEN, BODY_AT),
    body: bytes.slice(BODY_AT),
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
