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
/** The export confirmation when the app was locked, or unlocked again, during the check, or the open session is not this identity's: it claims only the lock and that nothing was exported. */
export const EXPORT_SESSION_ENDED_COPY = "svrnty locked before anything was exported. Unlock again to continue.";

/**
 * FROZEN (206 B 75e7813ed2a4): what an unlock screen shows when a key row this device holds for the identity does not belong to it
 * (the store refused it: KeyRecordDoesNotBind). The identity does not open. Never "wrong passphrase", no "try again".
 */
export const UNLOCK_KEY_DOES_NOT_BIND_COPY = "Something this device stores for this identity doesn't belong to it, so svrnty won't use it and can't unlock this identity here. That doesn't mean your passphrase is wrong. If you have a backup, restore it.";

/** deferred line for export, FROZEN (148 B 7a4be9c34e90): the export confirmation's refusal for the same cause. True because the check runs before any export. */
export const EXPORT_KEY_DOES_NOT_BIND_COPY = "Nothing was exported: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.";

/**
 * deferred lines for send and open, FROZEN (144 B 48cb60ca3911; 158 B 2ad490d79197): the identity is open and the key's secret leg refuses at its first use.
 * "This wasn't sent" is true because the refusal comes before any signature, seal or post. Shown in the action's own error slot; no "try again".
 */
export const SEND_KEY_DOES_NOT_BIND_COPY = "This wasn't sent: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.";
export const OPEN_KEY_DOES_NOT_BIND_COPY = "svrnty can't open this message: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.";

/** The store's typed refusal of a key row that does not bind to its owner, recognised by its code so this module does not import the store. */
export function isKeyRecordDoesNotBind(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === 'key-record-does-not-bind';
}

/** The store couldn't check a key row YET (the other half is sealed and the session is locked): nothing is proven. A screen shows its own existing locked sentence, never a refusal line. */
export function isKeyRecordNotYetCheckable(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === 'key-record-not-yet-checkable';
}

/**
 * Rows 381 + 386, FROZEN: the line each screen shows for a refused key row, by the refusal's REASON, never by its class alone. 'proven' ("doesn't belong to it")
 * is said only for a reason that proves it; 'unchecked' ("can't be checked") for every other one. Shown in the action's own error slot; no "try again".
 */
export const KEY_REFUSAL_LINES = Object.freeze({
  unlock: {
    proven: UNLOCK_KEY_DOES_NOT_BIND_COPY,
    unchecked: "Something this device stores for this identity can't be checked, so svrnty won't use it and can't unlock this identity here. That doesn't mean your passphrase is wrong. If you have a backup, restore it.",
  },
  send: {
    proven: SEND_KEY_DOES_NOT_BIND_COPY,
    unchecked: "This wasn't sent: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
  open: {
    proven: OPEN_KEY_DOES_NOT_BIND_COPY,
    unchecked: "svrnty can't open this message: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
  export: {
    proven: EXPORT_KEY_DOES_NOT_BIND_COPY,
    unchecked: "Nothing was exported: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
  // The notice above the notes inbox (copy row 392). Nobody has tried to send, so it claims only that messages can't be sent.
  inbox: {
    proven: "Messages can't be sent: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.",
    unchecked: "Messages can't be sent: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
  invite: {
    proven: "The invite couldn't be prepared: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.",
    unchecked: "The invite couldn't be prepared: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
  share: {
    proven: "Your card couldn't be prepared for sharing: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.",
    unchecked: "Your card couldn't be prepared for sharing: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
  // The joiner's screen, at the write: the identity IS open, so these never say "unlock". "Nothing was added or sent" is true on both roads (a new person, a giver already known)
  // because the key read sits before the first write.
  join: {
    proven: "Nothing was added or sent: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it.",
    unchecked: "Nothing was added or sent: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it.",
  },
});
export type KeyRefusalSite = keyof typeof KEY_REFUSAL_LINES;

/** Whether a refusal's reason PROVES that something stored for the identity isn't its own. Only these two do; any other, known or not, proves nothing. The one definition: the screens' lines and the store's flag both follow it. */
export function keyRefusalReasonProves(reason: unknown): boolean {
  return reason === 'other-identity' || reason === 'secret-mismatch';
}

/** What a refusal proves: 'proven', or 'unchecked' (it claims less). null: not a key refusal. */
export function keyRefusalKind(e: unknown): 'proven' | 'unchecked' | null {
  if (!isKeyRecordDoesNotBind(e)) return null;
  return keyRefusalReasonProves((e as { reason?: unknown }).reason) ? 'proven' : 'unchecked';
}

/** The frozen line for a refused key row at `site`, or null when `e` is anything else (the screen then keeps its own line). */
export function keyRefusalLine(e: unknown, site: KeyRefusalSite): string | null {
  const kind = keyRefusalKind(e);
  return kind === null ? null : KEY_REFUSAL_LINES[site][kind];
}

/** The typed refusal of the key record's integrity check, recognised by its code so this module does not import the store (the store throws it). */
export function isKeyRecordWrongPassphrase(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === 'key-record-wrong-passphrase';
}
