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

/** Refused: this identity's keys come from the recovery words and the second secret, and no file the app makes holds them. */
export class KeysInNoFile extends Error {
  readonly code = 'keys-in-no-file' as const;
  constructor() { super('The keys of this identity go into no file'); this.name = 'KeysInNoFile'; }
}

/** Refused before the first write: this identity comes back from its words and a v5 file (sync/vault-v5.ts), never from an older kind of file. */
export class OlderFileForThisIdentity extends Error {
  readonly code = 'older-file-for-this-identity' as const;
  constructor() { super('An older kind of file for an identity whose keys go into no file'); this.name = 'OlderFileForThisIdentity'; }
}

/** Refused before any file is made: the envelope is here, but the key that locks the backup (file-key.ts) is missing or damaged. The recovery words make it again. */
export class BackupWithoutFileKey extends Error {
  readonly code = 'backup-without-file-key' as const;
  constructor() { super('No readable file key on this device for an identity that needs one'); this.name = 'BackupWithoutFileKey'; }
}

/** Refused before any file is made: the keys need the second secret, and the envelope that holds it is missing or damaged on this device. */
export class BackupWithoutEnvelope extends Error {
  readonly code = 'backup-without-envelope' as const;
  constructor() { super('No readable recovery envelope on this device for an identity that needs one'); this.name = 'BackupWithoutEnvelope'; }
}
