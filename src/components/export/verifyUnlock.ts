// Thin UI helper — CALLS fleet session APIs only. Does not derive keys or invent crypto.
// Pattern mirrors app/page.tsx unlock: initSessionKey → loadKey → lockSession on failure.
//
// ⚠️ Wrong passphrase REPLACES the in-memory session key, then lockSession() clears it.
// Caller must treat 'wrong' / 'no-keys' / 'unreadable' / 'fault' as "session may now be locked — send user to unlock".

import {
  deviceKeyState,
  initSessionKey,
  loadKey,
  lockSession,
  proveUnlockFor,
  readKeyRecordForm,
} from '@/lib/identity/client-store';
import { LEGACY_DEVICE_COPY } from '@/components/legacy-device-copy';
import { KEY_REFUSAL_LINES, EXPORT_UNLOCK_FAULT_COPY, KEY_EPOCH_UNREADABLE_COPY, UNLOCK_NOTHING_TO_CHECK_COPY, UNLOCK_UNREADABLE_RECORD_COPY } from '@/lib/identity/key-epoch-copy';
import { classifyUnlockFailure } from '@/lib/identity/unlock-failure';

/** 'unreadable' = the device's stored data cannot be used at all (the unlock was refused whatever was typed); it is NOT a wrong passphrase and must never read as one. */
/** 'needs-passphrase' = the key record is the old plaintext form and nothing of the owner is under a passphrase: nothing can be checked, so the export waits for the set step (377f).
 *  'skipped-plaintext' = there is NO key record at all (deviceKeyState 'none'): unchanged here (the missing-key-row lines are a separate fix).
 *  'unreadable-record' = the device holds a record svrnty can't read: never 'wrong' (nothing typed was checked).
 *  'nothing-to-check' = the device holds nothing a passphrase could be checked against: never 'wrong' (nothing typed was judged).
 *  'does-not-bind' = a key row this device holds does not belong to the identity (the store refused it): never 'wrong'.
 *  'key-not-checkable' = a key row this device holds can't be checked against the identity (refused too): never 'wrong', never said not to belong. */
export type UnlockVerifyResult = 'ok' | 'wrong' | 'no-keys' | 'skipped-plaintext' | 'needs-passphrase' | 'unreadable-record' | 'nothing-to-check' | 'unreadable' | 'fault' | 'does-not-bind' | 'key-not-checkable';

/** The line the export confirmation shows for a result that is not a pass. The two older sentences are unchanged, word for word. */
export function exportUnlockErrorLine(result: Exclude<UnlockVerifyResult, 'ok' | 'skipped-plaintext'>): string {
  if (result === 'unreadable') return KEY_EPOCH_UNREADABLE_COPY;
  if (result === 'does-not-bind') return KEY_REFUSAL_LINES.export.proven;
  if (result === 'key-not-checkable') return KEY_REFUSAL_LINES.export.unchecked;
  if (result === 'needs-passphrase') return LEGACY_DEVICE_COPY.exportNeedsPassphrase;
  if (result === 'unreadable-record') return UNLOCK_UNREADABLE_RECORD_COPY;
  if (result === 'nothing-to-check') return UNLOCK_NOTHING_TO_CHECK_COPY;
  if (result === 'fault') return EXPORT_UNLOCK_FAULT_COPY;
  if (result === 'no-keys') return 'Could not decrypt keys with that passphrase.';
  return 'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.';
}

/**
 * Re-verify the unlock passphrase before a sensitive export. What the device holds decides the check (the store's one rule, proveUnlockFor): a plaintext key never
 * passes by itself. 'legacy-only' -> 'needs-passphrase' (nothing typed is checked or kept); a key row that is missing -> 'skipped-plaintext', as before.
 */
export async function verifyUnlockPassphrase(
  fingerprint: string,
  passphrase: string,
): Promise<UnlockVerifyResult> {
  const state = await deviceKeyState(fingerprint);
  if (state === 'legacy-only') return 'needs-passphrase';
  if (state === 'none') return 'skipped-plaintext';

  if (!passphrase || passphrase.length < 1) return 'wrong';

  try {
    await initSessionKey(passphrase);
    if ((await proveUnlockFor(fingerprint)) === 'needs-set-step') return 'needs-passphrase'; // it became legacy-only meanwhile; the session is locked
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
    if (cls === 'does-not-bind' || cls === 'key-not-checkable') return cls;
    if (cls === 'unreadable-record') return 'unreadable-record';
    if (cls === 'nothing-to-check') return 'nothing-to-check';
    if (cls === 'fault') return 'fault';
    return 'wrong';
  }
}
