// src/lib/crypto/file-key.ts
// W, the key that locks every backup file of one identity: 32 bytes made from the recovery words' secret AND the second secret (vault-secret.ts).
//
// It is a KEY, not only a check: it opens the body of every backup this identity ever made, without the password. So it is handled and wiped like the
// identity's other keys: sealed on the device, and never in a file, a card, a log or a message. Only a new second secret ends it.
//
// There is no W for an identity whose keys come from the words alone. Asking for one throws; it never falls back to a key made without the second secret.

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { checkVaultSecret } from './vault-secret';

export const FILE_KEY_DOMAIN_V1 = 'svrnty:file-key:v1';
export const FILE_KEY_LEN = 32;

/** W. The caller owns it and wipes it. */
export function fileKeyFromMasterSecret(masterSecret: Uint8Array, vaultSecret: Uint8Array): Uint8Array {
  if (!(masterSecret instanceof Uint8Array) || masterSecret.length !== 32) throw new TypeError('Expected a 32-byte master secret');
  return hkdf(sha256, masterSecret, checkVaultSecret(vaultSecret), utf8ToBytes(FILE_KEY_DOMAIN_V1), FILE_KEY_LEN);
}

/** Make W, hand it to `keep`, and wipe it, also when `keep` fails (its error goes on). */
export async function keepFileKey<T>(masterSecret: Uint8Array, vaultSecret: Uint8Array, keep: (fileKey: Uint8Array) => Promise<T>): Promise<T> {
  const fileKey = fileKeyFromMasterSecret(masterSecret, vaultSecret);
  try { return await keep(fileKey); } finally { fileKey.fill(0); }
}
