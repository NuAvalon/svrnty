// Thin UI helper — CALLS fleet session APIs only. Does not derive keys or invent crypto.
// Pattern mirrors app/page.tsx unlock: initSessionKey → loadKey → lockSession on failure.
//
// ⚠️ Wrong passphrase REPLACES the in-memory session key, then lockSession() clears it.
// Caller must treat 'wrong' / 'no-keys' / 'unreadable' / 'fault' as "session may now be locked — send user to unlock".

import {
  hasEncryptedKeys,
  initSessionKey,
  loadKey,
  lockSession,
  readKeyRecordForm,
} from '@/lib/identity/client-store';
import { EXPORT_UNLOCK_FAULT_COPY, KEY_EPOCH_UNREADABLE_COPY } from '@/lib/identity/key-epoch-copy';
import { classifyUnlockFailure } from '@/lib/identity/unlock-failure';

/** 'unreadable' = the device's stored data cannot be used at all (the unlock was refused whatever was typed); it is NOT a wrong passphrase and must never read as one. */
export type UnlockVerifyResult = 'ok' | 'wrong' | 'no-keys' | 'skipped-plaintext' | 'unreadable' | 'fault';

/** The line the export confirmation shows for a result that is not a pass. The two older sentences are unchanged, word for word. */
export function exportUnlockErrorLine(result: Exclude<UnlockVerifyResult, 'ok' | 'skipped-plaintext'>): string {
  if (result === 'unreadable') return KEY_EPOCH_UNREADABLE_COPY;
  if (result === 'fault') return EXPORT_UNLOCK_FAULT_COPY;
  if (result === 'no-keys') return 'Could not decrypt keys with that passphrase.';
  return 'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.';
}

/**
 * Re-verify the unlock passphrase before a sensitive export.
 * If keys are not encrypted-at-rest (legacy), returns 'skipped-plaintext'.
 */
export async function verifyUnlockPassphrase(
  fingerprint: string,
  passphrase: string,
): Promise<UnlockVerifyResult> {
  const encrypted = await hasEncryptedKeys(fingerprint);
  if (!encrypted) return 'skipped-plaintext';

  if (!passphrase || passphrase.length < 1) return 'wrong';

  try {
    await initSessionKey(passphrase);
    const key = await loadKey(fingerprint);
    if (!key) {
      lockSession();
      return 'no-keys';
    }
    return 'ok';
  } catch (e) {
    lockSession();
    const cls = await classifyUnlockFailure(e, () => readKeyRecordForm(fingerprint));
    if (cls === 'epoch-unreadable') return 'unreadable';
    if (cls === 'fault') return 'fault';
    return 'wrong';
  }
}
