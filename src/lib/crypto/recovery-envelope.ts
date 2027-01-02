// src/lib/crypto/recovery-envelope.ts
// The recovery envelope (the "vault" row, and the end of a .svrnty file): what the recovery words open. For an identity whose keys come from the
// words AND a second secret it is the only place that holds the secret, so losing it leaves the words with no way back.
import type { KeyVault } from './recovery';

/**
 * Defensive shape check: a real KeyVault (recovery.ts) carries these string fields. Only decryptVault, with the words, says whether what is inside is
 * right; without the words the shape is all anybody can check.
 */
export function isKeyVaultLike(x: unknown): x is KeyVault {
  if (typeof x !== 'object' || x === null) return false;
  const v = x as Record<string, unknown>;
  return (
    typeof v.encrypted_keys === 'string' &&
    typeof v.iv === 'string' &&
    typeof v.auth_tag === 'string' &&
    typeof v.master_secret_hash === 'string'
  );
}

/** Refused before any file is made: the keys need the second secret, and the envelope that holds it is missing or damaged on this device. */
export class BackupWithoutEnvelope extends Error {
  readonly code = 'backup-without-envelope' as const;
  constructor() { super('No readable recovery envelope on this device for an identity that needs one'); this.name = 'BackupWithoutEnvelope'; }
}
