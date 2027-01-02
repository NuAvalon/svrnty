// src/lib/sync/vault-v5.ts
// .svrnty v5: the backup file of an identity whose keys come from the recovery words AND a second secret (crypto/vault-secret.ts). It holds NO key of the identity.
// Everybody else's file stays v4 (vault.ts), byte layout and all.
//
//   MAGIC (8): "SVRNTY\0\5"
//   HEADER_LEN (4, uint32 BE) | HEADER: JSON { format, version: 5, kdf, iv, pw: { iv, key } }
//   BODY_LEN (4) | BODY: AES-256-GCM under K, the header as authenticated data
//   ENVELOPE_LEN (4) | ENVELOPE: the recovery envelope, sealed under the words' secret. Here once, not in the body again: two copies could disagree.
//   LOCK (60, fixed): iv (12) | K sealed under the file key W (crypto/file-key.ts). It ends the file.
//
// K is a fresh random key for every file. It is sealed twice: under the password's key (in the header) and under W (the LOCK), each with a label of its own, so one
// can't stand in for the other. The LOCK's authenticated data is the SHA-256 of every byte before it: nothing in the file can change unseen.
//
// THE RULE for readers: the LOCK first, over the whole file, and the body only with the K that comes out of the LOCK. The password alone shows the body to
// somebody who has both, but this app never takes a list from a file whose LOCK it hasn't checked. Before the LOCK only the envelope may be used.

import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { equalBytes } from '@noble/curves/utils.js';
import {
  type Argon2Params, aesGcmDecrypt, aesGcmEncrypt, assertParamsWithinLimits, assertPassphraseStrength, defaultArgon2Params,
  fromBase64, IV_LENGTH, randomBytes, SALT_LENGTH, toBase64,
} from '../crypto/kdf';
import { deriveKeyArgon2idOffThread } from '../crypto/kdf-offthread';
import { RestoreThrow } from '../crypto/coded-error';
import { FILE_KEY_LEN } from '../crypto/file-key';
import { isKeyVaultLike } from '../crypto/recovery-envelope';
import type { KeyVault } from '../crypto/recovery';
import { BACKUP_FILE_MAX_BYTES_PLACEHOLDER } from './cloud/size-limits';
import { VaultCouldNotOpen } from './vault';

export const MAGIC_V5 = new Uint8Array([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0x00, 0x05]); // "SVRNTY\0\5"
export const FILE_PASSWORD_DOMAIN = 'svrnty:file-pw:v1';
export const FILE_LOCK_DOMAIN = 'svrnty:file-lock:v1';
const LEN = 4;
const K_LEN = 32;
const SEALED_K_LEN = K_LEN + 16; // with the GCM tag
export const LOCK_LEN = IV_LENGTH + SEALED_K_LEN;

interface HeaderV5 {
  format: 'svrnty-vault';
  version: 5;
  kdf: Argon2Params;
  iv: string;
  pw: { iv: string; key: string };
}

/** The LOCK doesn't fit: the file was changed, or it belongs to another identity. Not "wrong words" and not "wrong password". */
export class FileLockRefused extends Error {
  readonly code = 'file-lock-refused' as const;
  constructor() { super('The lock over this backup file does not fit'); this.name = 'FileLockRefused'; }
}

const truncated = () => new RestoreThrow('vault-truncated', 'Corrupted .svrnty file — a length does not fit the file');
const unreadable = () => new RestoreThrow('vault-not-a-vault', 'Not a valid .svrnty vault file — unreadable header');

function u32(n: number): Uint8Array {
  const out = new Uint8Array(LEN);
  new DataView(out.buffer).setUint32(0, n);
  return out;
}

function checkFileKey(fileKey: unknown): Uint8Array {
  if (!(fileKey instanceof Uint8Array) || fileKey.length !== FILE_KEY_LEN) throw new TypeError(`Expected a file key of exactly ${FILE_KEY_LEN} bytes`);
  return fileKey;
}

const passwordAad = (kdf: Argon2Params) => concatBytes(
  utf8ToBytes(FILE_PASSWORD_DOMAIN), MAGIC_V5,
  utf8ToBytes(JSON.stringify([kdf.algorithm, kdf.time_cost, kdf.memory_cost, kdf.parallelism, kdf.salt])),
);
const lockAad = (beforeLock: Uint8Array) => concatBytes(utf8ToBytes(FILE_LOCK_DOMAIN), sha256(beforeLock));

export const isV5File = (data: ArrayBuffer): boolean =>
  data.byteLength >= MAGIC_V5.length && equalBytes(new Uint8Array(data, 0, MAGIC_V5.length), MAGIC_V5);

/** Make the file. `body` is what the list in vault-v5-body.ts lets in. Without a file key or an envelope there is no file. */
export async function packV5(body: unknown, envelope: KeyVault, password: string, fileKey: Uint8Array): Promise<ArrayBuffer> {
  assertPassphraseStrength(password);
  checkFileKey(fileKey);
  if (!isKeyVaultLike(envelope)) throw new TypeError('Expected a recovery envelope');
  const kdf = defaultArgon2Params(randomBytes(SALT_LENGTH));
  const k = randomBytes(K_LEN);
  try {
    const passwordKey = await deriveKeyArgon2idOffThread(password, fromBase64(kdf.salt), kdf);
    const pwIv = randomBytes(IV_LENGTH);
    let sealedForPassword: Uint8Array;
    try { sealedForPassword = await aesGcmEncrypt(passwordKey, pwIv, k, passwordAad(kdf)); } finally { passwordKey.fill(0); }
    const iv = randomBytes(IV_LENGTH);
    const header: HeaderV5 = { format: 'svrnty-vault', version: 5, kdf, iv: toBase64(iv), pw: { iv: toBase64(pwIv), key: toBase64(sealedForPassword) } };
    const headerBytes = utf8ToBytes(JSON.stringify(header));
    const sealedBody = await aesGcmEncrypt(k, iv, utf8ToBytes(JSON.stringify(body)), concatBytes(MAGIC_V5, headerBytes));
    const envelopeBytes = utf8ToBytes(JSON.stringify(envelope));
    const beforeLock = concatBytes(
      MAGIC_V5, u32(headerBytes.length), headerBytes, u32(sealedBody.length), sealedBody, u32(envelopeBytes.length), envelopeBytes,
    );
    if (beforeLock.length + LOCK_LEN > BACKUP_FILE_MAX_BYTES_PLACEHOLDER) throw new Error('This backup would be larger than the app can read back');
    const lockIv = randomBytes(IV_LENGTH);
    const lock = concatBytes(lockIv, await aesGcmEncrypt(fileKey, lockIv, k, lockAad(beforeLock)));
    return concatBytes(beforeLock, lock).buffer as ArrayBuffer;
  } finally {
    k.fill(0);
  }
}

interface PartsV5 { headerBytes: Uint8Array; body: Uint8Array; envelope: Uint8Array; beforeLock: Uint8Array; lock: Uint8Array }

/** Cut the file into its parts. Every length is held against the bytes that are left before it is used, and the LOCK has to end the file exactly. */
function partsOf(data: ArrayBuffer): PartsV5 {
  if (data.byteLength > BACKUP_FILE_MAX_BYTES_PLACEHOLDER) throw truncated();
  if (!isV5File(data)) throw new RestoreThrow('vault-not-a-vault', 'Not a .svrnty v5 file');
  const bytes = new Uint8Array(data);
  const view = new DataView(data);
  const end = bytes.length - LOCK_LEN;
  let at = MAGIC_V5.length;
  const part = (): Uint8Array => {
    if (at + LEN > end) throw truncated();
    const length = view.getUint32(at);
    at += LEN;
    if (length > end - at) throw truncated();
    const out = bytes.subarray(at, at + length);
    at += length;
    return out;
  };
  const headerBytes = part();
  const body = part();
  const envelope = part();
  if (at !== end) throw truncated();
  return { headerBytes, body, envelope, beforeLock: bytes.subarray(0, end), lock: bytes.subarray(end) };
}

const isBytesField = (x: unknown, length: number): x is string => {
  try { return typeof x === 'string' && fromBase64(x).length === length; } catch { return false; }
};

/** The header, with its Argon2 settings held against the limits BEFORE any key is made from them. */
function readHeader(headerBytes: Uint8Array): HeaderV5 {
  let h: Partial<HeaderV5> | null;
  try { h = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(headerBytes)); } catch { throw unreadable(); }
  if (h?.format !== 'svrnty-vault' || h.version !== 5 || !h.kdf || typeof h.kdf !== 'object') throw unreadable();
  assertParamsWithinLimits(h.kdf);
  if (h.kdf.algorithm !== 'argon2id' || !isBytesField(h.kdf.salt, SALT_LENGTH) || !isBytesField(h.iv, IV_LENGTH)
    || !isBytesField(h.pw?.iv, IV_LENGTH) || !isBytesField(h.pw?.key, SEALED_K_LEN)) throw unreadable();
  return h as HeaderV5;
}

/** The recovery envelope. The ONE part that may be used before the LOCK is checked: it has a seal of its own, which only the recovery words open. */
export function envelopeOfV5(data: ArrayBuffer): KeyVault {
  let parsed: unknown;
  try { parsed = JSON.parse(new TextDecoder().decode(partsOf(data).envelope)); } catch (e) {
    if (e instanceof RestoreThrow) throw e;
    throw new RestoreThrow('vault-recovery-unreadable', 'The recovery envelope in this backup is unreadable.');
  }
  if (!isKeyVaultLike(parsed)) throw new RestoreThrow('vault-recovery-unreadable', 'The recovery envelope in this backup is malformed.');
  return parsed;
}

/**
 * Check the LOCK over the whole file with W, and only then open the body, with the K that came out of the LOCK. With a `password` its K has to be the same one.
 * FileLockRefused = changed, or another identity's file. VaultCouldNotOpen = the LOCK fits and the password doesn't.
 */
export async function openV5(data: ArrayBuffer, fileKey: Uint8Array, password?: string): Promise<unknown> {
  checkFileKey(fileKey);
  const { headerBytes, body, beforeLock, lock } = partsOf(data);
  let k: Uint8Array;
  try { k = await aesGcmDecrypt(fileKey, lock.slice(0, IV_LENGTH), lock.slice(IV_LENGTH), lockAad(beforeLock)); } catch { throw new FileLockRefused(); }
  try {
    if (k.length !== K_LEN) throw new FileLockRefused();
    const header = readHeader(headerBytes); // only now: before the LOCK nobody knows who wrote it
    if (password !== undefined) {
      const passwordKey = await deriveKeyArgon2idOffThread(password, fromBase64(header.kdf.salt), header.kdf);
      let fromPassword: Uint8Array;
      try { fromPassword = await aesGcmDecrypt(passwordKey, fromBase64(header.pw.iv), fromBase64(header.pw.key), passwordAad(header.kdf)); }
      catch { throw new VaultCouldNotOpen(); } finally { passwordKey.fill(0); }
      const same = equalBytes(fromPassword, k);
      fromPassword.fill(0);
      if (!same) throw new FileLockRefused();
    }
    try { return JSON.parse(new TextDecoder().decode(await aesGcmDecrypt(k, fromBase64(header.iv), body.slice(), concatBytes(MAGIC_V5, headerBytes)))); }
    catch { throw new FileLockRefused(); }
  } finally {
    k.fill(0);
  }
}
