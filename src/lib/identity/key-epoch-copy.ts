// src/lib/identity/key-epoch-copy.ts: what a person reads on the lock screen when the device's key_epoch row cannot be used.
// The line is device-wide: it names no identity, it does not read as a wrong passphrase (the refusal happens whatever was typed), and it gives no "try again"
// (retrying cannot fix it). Every other unlock failure reads exactly as it did before.

export const KEY_EPOCH_UNREADABLE_COPY =
  "svrnty can't unlock on this device because some of its stored data isn't in a form it can use. This isn't about your passphrase, and nothing was changed.";

/** The line the create-identity screen shows for the same refusal. It is for CREATING, not unlocking: it does not say "unlock", does not blame the new passphrase, and gives no "try again" or "reload" (neither can help). */
export const KEY_EPOCH_UNREADABLE_CREATE_COPY =
  "svrnty can't create an identity on this device because some of its stored data isn't in a form it can use. This isn't about the passphrase you chose, and nothing was changed.";

export const INCORRECT_PASSPHRASE_COPY = 'Incorrect passphrase';

/** The typed refusal, recognised by its code so this module does not import the store (the store imports this module for the message). */
export function isKeyEpochUnreadable(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === 'key-epoch-unreadable';
}

/** The line a lock screen shows when initSessionKey threw. Only the typed refusal gets the neutral line; every other failure shows the screen's own existing text (`fallback`). */
export function unlockFailureLine(e: unknown, fallback: string = INCORRECT_PASSPHRASE_COPY): string {
  return isKeyEpochUnreadable(e) ? KEY_EPOCH_UNREADABLE_COPY : fallback;
}

/** What an unlock screen shows when the unlock failed but NOT because the passphrase was wrong (a storage or engine fault). It says what is known, blames nothing, and a retry is real. */
export const UNLOCK_FAULT_COPY = "svrnty couldn't unlock. That doesn't mean your passphrase is wrong. Try again.";

/** What the main lock screen shows when this device holds NO key for the identity (the key read found no row and the row's form reads 'missing'). It says only what that proves: the key is not here. It does not mention the passphrase (no passphrase was checked against a key that is not there), names no other identity, and promises no restore. */
export const NO_KEY_ON_DEVICE_COPY = "This device doesn't have this identity's key, so svrnty can't unlock it here.";

/**
 * What an unlock screen shows when the device holds nothing for this identity that a passphrase could be checked against (every record the unlock can open is still in the
 * old unprotected form; what is under a passphrase is somewhere the unlock cannot check, or the browser cannot list its databases). It is never "wrong passphrase":
 * no passphrase could be judged. No "try again": retrying cannot change it. 379a; the export confirmation shows the same line.
 */
export const UNLOCK_NOTHING_TO_CHECK_COPY = "svrnty can't check a passphrase for this identity on this device, so it can't unlock it here. That doesn't mean your passphrase is wrong.";

/**
 * What an unlock screen shows when a record the device holds for this identity cannot be read (a held record svrnty can't open: damaged, or written by another version; a key,
 * contact, settings or beacon record). The unlock is refused whatever is typed and no passphrase was checked against anything; a restore on this device is refused too (the
 * restore guard opens every held record), while another browser holds nothing, so the pointer is to another browser. It says neither "damaged" nor "key" and no "try
 * again". 380a v2; checked BEFORE the nothing-to-check line; the export confirmation shows the same line.
 */
export const UNLOCK_UNREADABLE_RECORD_COPY = "svrnty can't read some of what this device stores for this identity, so it can't unlock it here. That doesn't mean your passphrase is wrong. If you have a copy, restore it in another browser.";

/** The same for the export confirmation, which re-checks a passphrase on a device that is usually already unlocked; its session is locked by the time this shows. */
export const EXPORT_UNLOCK_FAULT_COPY = "svrnty couldn't check your passphrase. That doesn't mean it's wrong. Your session was locked, so unlock again to continue.";

/** The typed refusal of the key record's integrity check, recognised by its code so this module does not import the store (the store throws it). */
export function isKeyRecordWrongPassphrase(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === 'key-record-wrong-passphrase';
}
