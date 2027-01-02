// src/lib/crypto/vault-secret.ts
// S, the second half of an identity's keys: 32 random bytes drawn at sign-up. The recovery words alone then make none of the keys; words + S make
// exactly the same ones again. S lies in the recovery envelope (crypto/recovery.ts) and nowhere else.
//
// S goes in as the SALT of the HKDF extract; the words' secret stays the input. Each derivation that takes S has a label of its own version.

import { RestoreThrow } from './coded-error';
import type { PrivateKeyBundle } from './recovery';

const VAULT_SECRET_LEN = 32;

/** S itself, or an error. Nothing here falls back to "no S": a broken S must never quietly make the keys of the words alone. */
export function checkVaultSecret(s: unknown): Uint8Array {
  if (!(s instanceof Uint8Array) || s.length !== VAULT_SECRET_LEN) throw new TypeError(`Expected a vault secret of exactly ${VAULT_SECRET_LEN} bytes`);
  // HKDF treats a salt of zeros like a missing one: with 32 zero bytes the words alone would be enough again to make the keys that should need S.
  let any = 0;
  for (const byte of s) any |= byte;
  if (any === 0) throw new TypeError('A vault secret of zeros protects nothing');
  return s;
}

/** What the HKDF extract gets as its salt: nothing when no S was handed in (`undefined`, and only that), else the checked S. */
export function saltFromVaultSecret(s: Uint8Array | undefined): Uint8Array | undefined {
  return s === undefined ? undefined : checkVaultSecret(s);
}

/** A new S. The caller owns it and wipes it wherever it wipes the words' secret. */
export function newVaultSecret(): Uint8Array {
  return checkVaultSecret(crypto.getRandomValues(new Uint8Array(VAULT_SECRET_LEN)));
}

/** The form in which S lies in the bundle. */
export const vaultSecretField = (s: Uint8Array): string => btoa(String.fromCharCode(...checkVaultSecret(s)));

/**
 * S out of an opened bundle; undefined when the bundle has none. A broken S is an error of its own, never read as "none": that would make other keys.
 * Only the one spelling vaultSecretField writes is taken. The caller wipes what it gets.
 */
export function vaultSecretOf(bundle: PrivateKeyBundle): Uint8Array | undefined {
  const field: unknown = bundle.vault_secret;
  if (field === undefined) return undefined;
  try {
    if (typeof field !== 'string') throw new TypeError('not text');
    const s = checkVaultSecret(Uint8Array.from(atob(field), (c) => c.charCodeAt(0)));
    if (vaultSecretField(s) !== field) throw new TypeError('another spelling');
    return s;
  } catch {
    throw new RestoreThrow('vault-recovery-unreadable', 'The second secret in the recovery envelope is broken.');
  }
}
