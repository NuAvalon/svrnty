// Thin UI helper — CALLS fleet session APIs only. Does not derive keys or invent crypto.
// It never calls initSessionKey: a check must not replace the open session's key.
//
// ⚠️ Anything but a pass locks the session.
// Caller must treat 'wrong' / 'no-keys' / 'unreadable' / 'fault' as "session may now be locked — send user to unlock".

import {
  deviceKeyState,
  checkPassphraseFor,
  loadKey,
  lockSession,
  openSessionStamp,
  readKeyRecordForm,
  sessionOpensOwner,
} from '@/lib/identity/client-store';
import { LEGACY_DEVICE_COPY } from '@/components/legacy-device-copy';
import { KEY_REFUSAL_LINES, EXPORT_SESSION_ENDED_COPY, EXPORT_UNLOCK_FAULT_COPY, KEY_EPOCH_UNREADABLE_COPY, UNLOCK_NOTHING_TO_CHECK_COPY, UNLOCK_UNREADABLE_RECORD_COPY } from '@/lib/identity/key-epoch-copy';
import { classifyUnlockFailure } from '@/lib/identity/unlock-failure';

/** 'unreadable' = the device's stored data cannot be used at all (the unlock was refused whatever was typed); it is NOT a wrong passphrase and must never read as one. */
/** 'needs-passphrase' = the key record is the old plaintext form and nothing of the owner is under a passphrase: nothing can be checked, so the export waits for the set step (377f).
 *  'skipped-plaintext' = there is NO key record at all (deviceKeyState 'none'): unchanged here (the missing-key-row lines are a separate fix).
 *  'unreadable-record' = the device holds a record svrnty can't read: never 'wrong' (nothing typed was checked).
 *  'nothing-to-check' = the device holds nothing a passphrase could be checked against: never 'wrong' (nothing typed was judged).
 *  'does-not-bind' = a key row this device holds does not belong to the identity (the store refused it): never 'wrong'.
 *  'session-ended' = the app was already locked, or another unlock replaced the session, or the open session can't open this key although the passphrase is right: never 'wrong'.
 *  'key-not-checkable' = a key row this device holds can't be checked against the identity (refused too): never 'wrong', never said not to belong. */
export type UnlockVerifyResult = 'ok' | 'wrong' | 'no-keys' | 'skipped-plaintext' | 'needs-passphrase' | 'unreadable-record' | 'nothing-to-check' | 'unreadable' | 'fault' | 'does-not-bind' | 'key-not-checkable' | 'session-ended';

/** The line the export confirmation shows for a result that is not a pass. The two older sentences are unchanged, word for word. */
export function exportUnlockErrorLine(result: Exclude<UnlockVerifyResult, 'ok' | 'skipped-plaintext'>): string {
  if (result === 'unreadable') return KEY_EPOCH_UNREADABLE_COPY;
  if (result === 'does-not-bind') return KEY_REFUSAL_LINES.export.proven;
  if (result === 'key-not-checkable') return KEY_REFUSAL_LINES.export.unchecked;
  if (result === 'needs-passphrase') return LEGACY_DEVICE_COPY.exportNeedsPassphrase;
  if (result === 'unreadable-record') return UNLOCK_UNREADABLE_RECORD_COPY;
  if (result === 'nothing-to-check') return UNLOCK_NOTHING_TO_CHECK_COPY;
  if (result === 'fault') return EXPORT_UNLOCK_FAULT_COPY;
  if (result === 'session-ended') return EXPORT_SESSION_ENDED_COPY;
  if (result === 'no-keys') return 'Could not decrypt keys with that passphrase.';
  return 'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.';
}

/**
 * Re-verify the unlock passphrase before a sensitive export. The typed passphrase is checked on the side (checkPassphraseFor) and never becomes the live key. Only then is the key
 * read, under the session that was already open. Whatever isn't a pass leaves the app locked, and a check never unlocks: no open session -> 'session-ended'.
 * 'legacy-only' -> 'needs-passphrase' (nothing typed is checked or kept); a key row that is missing -> 'skipped-plaintext', as before.
 */
export async function verifyUnlockPassphrase(
  fingerprint: string,
  passphrase: string,
): Promise<UnlockVerifyResult> {
  const state = await deviceKeyState(fingerprint);
  if (state === 'legacy-only') return 'needs-passphrase';
  if (state === 'none') return 'skipped-plaintext';

  if (!passphrase || passphrase.length < 1) return 'wrong';
  const session = openSessionStamp();
  if (!session) return 'session-ended';
  // Another session than the one this check began in: not ours to lock, and nothing about the passphrase can be said to it.
  const replaced = () => openSessionStamp() !== session;

  const found = await checkPassphraseFor(fingerprint, passphrase);
  if (replaced()) return 'session-ended';
  if (found !== 'ok') {
    lockSession();
    // The key row was there a moment ago (state above) and is gone now: nothing typed was checked, so it is never the pass that "no key here" is for the gate.
    return found === 'skipped-plaintext' ? 'fault' : found;
  }
  try {
    // A sealed key record decides alone: loadKey opens it under the open session or throws, and another record that doesn't open never stops an export. A plaintext key
    // opens under any session, so there the sealed records beside it have to show that the open session is this owner's, before the key is read.
    const opens = (await deviceKeyState(fingerprint)) === 'sealed' || (await sessionOpensOwner(fingerprint)); // asked again: the form may have changed during the check
    const key = opens ? await loadKey(fingerprint) : null;
    if (replaced()) return 'session-ended';
    if (key) return 'ok';
    lockSession();
    return opens ? 'no-keys' : 'session-ended';
  } catch (e) {
    if (replaced()) return 'session-ended';
    lockSession();
    const cls = await classifyUnlockFailure(e, () => readKeyRecordForm(fingerprint));
    if (cls === 'epoch-unreadable') return 'unreadable';
    if (cls === 'wrong-passphrase') return 'session-ended'; // the typed passphrase is right; it is the open session that can't open this key
    if (cls === 'no-sealed-record') return 'fault';
    return cls;
  }
}
