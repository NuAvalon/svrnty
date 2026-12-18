// src/lib/identity/unlock-failure.ts: which sentence an unlock screen shows after a failed unlock.
// An unlock screen used to show its wrong-passphrase sentence for EVERY failure, so a person who typed the right passphrase was told it was wrong whenever the cause was a storage or
// engine fault. Here the failure is classified, and only a REAL passphrase failure keeps the screen's existing sentence. Pure: the key-record reader is injected, nothing here imports the
// store or React.

import { isKeyEpochUnreadable, isKeyRecordWrongPassphrase, KEY_EPOCH_UNREADABLE_COPY, KEY_REFUSAL_LINES, keyRefusalKind, NO_KEY_ON_DEVICE_COPY, UNLOCK_FAULT_COPY, UNLOCK_NOTHING_TO_CHECK_COPY, UNLOCK_UNREADABLE_RECORD_COPY } from './key-epoch-copy';

/** The form of the stored key row, as the store's label reader reports it. */
export type KeyRecordFormLabel = 'encrypted' | 'legacy' | 'malformed' | 'missing';

export type UnlockFailureClass =
  | 'epoch-unreadable' // the device's key_epoch row cannot be used (its own neutral line)
  | 'does-not-bind' // a key row this device holds does not belong to the identity (row 381 (a)); that says nothing about the passphrase, so never the wrong-passphrase class
  | 'key-not-checkable' // a key row this device holds can't be checked against the identity, so it is refused; it is never said not to belong
  | 'unreadable-record' // a held record svrnty can't read (its own line, 380a): the unlock refused without checking any passphrase, so never the wrong-passphrase class
  | 'nothing-to-check' // the device holds nothing a passphrase could be checked against (its own line): no passphrase was judged, so never the wrong-passphrase class
  | 'wrong-passphrase' // the key record's integrity check rejected the key: the passphrase really failed (the screen's existing sentence)
  | 'no-sealed-record' // an untyped throw on a device whose key row is not a sealed record: today's behaviour, the screen's existing sentence, unchanged
  | 'fault'; // an untyped throw on a device that holds a sealed key record: not the passphrase (a retry can help)

/**
 * The typed signals that mean "the passphrase really failed". Today two. A new way to learn it (a different typed refusal) is added HERE and nowhere else in this module; the members are
 * pinned by name, so an addition is a visible diff in review.
 */
export const TYPED_WRONG_PASSPHRASE_SIGNALS: ReadonlyArray<{ name: string; matches: (e: unknown) => boolean }> = [
  { name: 'key-record-wrong-passphrase', matches: isKeyRecordWrongPassphrase },
  // The unlock of a device whose key row is still plaintext beside sealed records (client-store openMixedDevice): the open session did not decrypt every sealed record
  // the owner holds. Recognised by its code and reason, so this module still does not import the store. Its other reasons (a race, a locked session) are not this class.
  { name: 'legacy-device-does-not-open', matches: isLegacyDeviceDoesNotOpen },
];

/** The unlock of a device holding nothing the session could open (client-store openMixedDevice): recognised by code and reason, like the signal above. */
function isLegacyDeviceNothingToCheck(e: unknown): boolean {
  if (typeof e !== 'object' || e === null) return false;
  const r = e as { code?: unknown; reason?: unknown };
  return r.code === 'legacy-device-refused' && r.reason === 'nothing-to-check';
}

/** The unlock of a device holding a record svrnty can't read (client-store openMixedDevice): recognised by code and reason, like the two above. */
function isLegacyDeviceUnreadableRecord(e: unknown): boolean {
  if (typeof e !== 'object' || e === null) return false;
  const r = e as { code?: unknown; reason?: unknown };
  return r.code === 'legacy-device-refused' && r.reason === 'unreadable-record';
}

function isLegacyDeviceDoesNotOpen(e: unknown): boolean {
  if (typeof e !== 'object' || e === null) return false;
  const r = e as { code?: unknown; reason?: unknown };
  return r.code === 'legacy-device-refused' && r.reason === 'does-not-open';
}

/**
 * Classify the error an unlock threw.
 *   1. the key_epoch refusal is its own class, and nothing is read; so are the refusal that found a record it can't read and the one that found nothing to check a passphrase against;
 *   2. a typed wrong-passphrase signal is the wrong-passphrase class; the typed error is only ever thrown for an ENCRYPTED record, so the form is already proven and is not read again;
 *   3. anything else reads the form of the key row ONCE: a read that throws is a fault; a row that is not sealed (missing, legacy, malformed) keeps today's behaviour; a sealed row is a fault.
 * BOUND: step 3 is a second read. A fault whose form read races a delete of the key row shows today's wrong line; only the typed error reaches the wrong-passphrase class.
 */
export async function classifyUnlockFailure(e: unknown, readForm: () => Promise<KeyRecordFormLabel>): Promise<UnlockFailureClass> {
  if (isKeyEpochUnreadable(e)) return 'epoch-unreadable';
  const keyRefusal = keyRefusalKind(e);
  if (keyRefusal !== null) return keyRefusal === 'proven' ? 'does-not-bind' : 'key-not-checkable';
  if (isLegacyDeviceUnreadableRecord(e)) return 'unreadable-record';
  if (isLegacyDeviceNothingToCheck(e)) return 'nothing-to-check';
  if (TYPED_WRONG_PASSPHRASE_SIGNALS.some((s) => s.matches(e))) return 'wrong-passphrase';
  let form: KeyRecordFormLabel;
  try {
    form = await readForm();
  } catch {
    return 'fault';
  }
  return form === 'encrypted' ? 'fault' : 'no-sealed-record';
}

/**
 * The sentence for a key read that found NO row (loadKey answered null). The main lock screen showed its wrong-passphrase sentence for it, but nothing was decrypted and every typed passphrase
 * ends here (the session key is derived without checking anything), so that sentence was false. The missing-key sentence is shown ONLY while the key row's form still reads 'missing': today a
 * null read means exactly that, and this read keeps a future second null return from making the sentence untrue. Any other form, or a form read that throws, keeps the screen's own sentence unchanged.
 */
export async function missingKeyLine(readForm: () => Promise<KeyRecordFormLabel>, existing: string): Promise<string> {
  try {
    return (await readForm()) === 'missing' ? NO_KEY_ON_DEVICE_COPY : existing;
  } catch {
    return existing;
  }
}

/** The sentence for a class: the epoch line, the unreadable-record line, the nothing-to-check line, the fault line, or (for the other two) the screen's OWN existing sentence, unchanged. */
export function unlockFailureLineFor(cls: UnlockFailureClass, wrongLine: string): string {
  if (cls === 'epoch-unreadable') return KEY_EPOCH_UNREADABLE_COPY;
  if (cls === 'does-not-bind') return KEY_REFUSAL_LINES.unlock.proven;
  if (cls === 'key-not-checkable') return KEY_REFUSAL_LINES.unlock.unchecked;
  if (cls === 'unreadable-record') return UNLOCK_UNREADABLE_RECORD_COPY;
  if (cls === 'nothing-to-check') return UNLOCK_NOTHING_TO_CHECK_COPY;
  if (cls === 'fault') return UNLOCK_FAULT_COPY;
  return wrongLine;
}
