// src/lib/messaging/settings-row-keys.ts
// #720: which keys may be written as encrypted rows in the notes DB's existing 'settings' store. Pure, so the rule is testable without
// IndexedDB. The store also holds ONE plaintext row, 'notes_encryption_salt' (the PBKDF2 salt, not a secret); nothing written through
// the encrypted-row API may be able to overwrite or delete it, so only these exact prefixes are allowed.

// 'notice_seen:' (#731): when the user last dismissed an inbox notice. One ISO time per notice, nothing from any message.
// 'adopt_floor:' (L-318a): per contact, the newest signed sent_at of a first frame the current session started from. A fingerprint and a time.
// 'thread_alias:' (thread membership): per sender, the newest few (claimed thread id -> local thread id) pairs, so a sender who names a thread they are not in keeps ONE fresh thread. Local only.
// 'held_counts:' (Freeze keep): the ONE row that says how many held notes each frozen sender has, so the per-arrival cap check does not decrypt the whole store (held-counts.ts). It is in this DB, not
// the identity DB, because only here can it change in the SAME transaction as the note rows. Sealed with the notes key, padded to a fixed size; no backup carries this DB.
// 'note_outbox:' (pq-groups §6.3): ONE durable encrypted sender-outbox row per client-envelope-ID — the exact sealed
// deposit bytes + their delivery state, so a retry carries identical bytes (never re-sealed). Encrypted under the notes key.
export const SETTINGS_ROW_PREFIXES = ['dead_letter:', 'reset_flag:', 'notice_seen:', 'adopt_floor:', 'thread_alias:', 'held_counts:', 'note_outbox:'] as const;

const MAX_KEY_LENGTH = 200;
// A plain charset: a key is built from validated parts, never from raw wire text.
const KEY_CHARS = /^[A-Za-z0-9._:-]+$/;

function plainKey(key: unknown): key is string {
  return typeof key === 'string' && key.length > 0 && key.length <= MAX_KEY_LENGTH && KEY_CHARS.test(key);
}

/** A key for ONE row: an allowed prefix followed by at least one more character. */
export function isAllowedSettingsRowKey(key: unknown): key is string {
  return plainKey(key) && SETTINGS_ROW_PREFIXES.some((p) => key.startsWith(p) && key.length > p.length);
}

/** A prefix to LIST by: exactly one of the allowed prefixes (so a list can never reach 'notes_encryption_salt'). */
export function isAllowedSettingsPrefix(prefix: unknown): prefix is string {
  return plainKey(prefix) && (SETTINGS_ROW_PREFIXES as readonly string[]).includes(prefix);
}
