// src/lib/identity/restore-domain.ts
// One rule for every path that restores an owner onto this device: never write an owner's records under a different passphrase than
// that owner's existing records use. Records aren't tagged with the passphrase that wrote them, so a row either decrypts under the
// current passphrase or fails. A restore that re-keyed the session left the old rows intact and unreadable: the contact book showed
// All (0), the old passphrase stopped working, and nothing said why.
//
// A restore proceeds only when it stays in the owner's existing domain, or when the device has never held this owner. Everything else
// refuses before any key is derived or any record is written. Which passphrase should win when the two differ is a separate product
// decision; this rule doesn't make it, so it is safe under either answer.
//
// The two uses differ in which key the path then writes under:
//  - keeps-open-session: an open session is kept (vault restore, key-file import, plain-backup import). If a session is open, it is
//    the key that will be used, so it must be the owner's. If not, the incoming passphrase becomes the key, so it must open the rows.
//  - always-derives: the session is always re-derived from the typed passphrase (recovery-code restore), so only that passphrase counts.

export const RESTORE_DOMAIN_CODE = 'restore-domain';

export type RestoreKeyUse = 'keeps-open-session' | 'always-derives';

export interface RestoreDomainFacts {
  /** The device holds at least one record for this owner. */
  held: boolean;
  /** A session key is in memory. */
  unlocked: boolean;
  /** The open session decrypts this owner's key record. */
  sessionOpens: boolean;
  /** The incoming passphrase decrypts this owner's key record. */
  passphraseOpens: boolean;
}

export function restoreDomainDecision(use: RestoreKeyUse, facts: RestoreDomainFacts): 'proceed' | 'refuse' {
  if (!facts.held) return 'proceed';
  if (use === 'always-derives') return facts.passphraseOpens ? 'proceed' : 'refuse';
  if (facts.unlocked) return facts.sessionOpens ? 'proceed' : 'refuse';
  return facts.passphraseOpens ? 'proceed' : 'refuse';
}

/** Which key was tested when the identity's own key record opened and another held record did not: the passphrase just typed, or the open session's key. */
export type RestorePartial = 'typed' | 'session';

/**
 * For a REFUSED restore only: did the key this path would write under open the identity's own key record, although it did not open everything held? Then "a different
 * passphrase" would be untrue, and "use this device's passphrase" would send the person in a circle. undefined = not shown to be the case, so the older sentence stands.
 * It never takes part in the decision. The branches are the decision's own: the open session counts only where the path keeps it.
 */
export function restoreDomainPartial(use: RestoreKeyUse, unlocked: boolean, keyRowOpens: { session: boolean; passphrase: boolean }): RestorePartial | undefined {
  if (use === 'keeps-open-session' && unlocked) return keyRowOpens.session ? 'session' : undefined;
  return keyRowOpens.passphrase ? 'typed' : undefined;
}

/**
 * Does this AES key decrypt this stored key record? Fail-closed: a missing, legacy-unencrypted or malformed record is false, and so is
 * any decrypt failure (a GCM tag failure is what "the wrong key" looks like). Reads only.
 */
export async function keyRecordOpens(record: unknown, key: CryptoKey, encVersion: number): Promise<boolean> {
  const r = record as { enc_version?: unknown; iv?: unknown; ciphertext?: unknown } | null | undefined;
  if (!r || r.enc_version !== encVersion || typeof r.iv !== 'string' || typeof r.ciphertext !== 'string') return false;
  try {
    const bytes = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(r.iv) }, key, bytes(r.ciphertext));
    return true;
  } catch {
    return false;
  }
}

const LEAD = 'This device already has this identity, protected by a different passphrase than the one this restore would use. Restoring would hide the contacts already here, so nothing was changed.';
const WAY_FORWARD: Record<RestoreKeyUse, string> = {
  'keeps-open-session': "Unlock with this device's passphrase first, or restore in a new browser profile. Your current profile is left as it is.",
  'always-derives': "Use this device's current passphrase here instead, or restore in a new browser profile. Your current profile is left as it is.",
};

// The tested key opens the identity's own key record, but not everything held. It says no cause: two passphrases on one device and one damaged record look the same from here.
const PARTIAL: Record<RestorePartial, string> = {
  typed: "The passphrase you entered opens this identity's key on this device, but not every other record stored here for it. A restore goes ahead only when one passphrase opens them all, so nothing was changed.",
  session: "The passphrase this device is unlocked with opens this identity's key, but not every other record stored here for it. A restore goes ahead only when one passphrase opens them all, so nothing was changed.",
};
const PARTIAL_WAY = 'To restore now, use a new browser profile. Your current profile is left as it is.';

function refusalSentence(use: unknown, partial: unknown): string {
  if (use !== 'keeps-open-session' && use !== 'always-derives') return LEAD;
  if (partial === 'typed' || (partial === 'session' && use === 'keeps-open-session')) return `${PARTIAL[partial]} ${PARTIAL_WAY}`;
  return `${LEAD} ${WAY_FORWARD[use]}`;
}

export class RestoreDomainRefused extends Error {
  readonly code = RESTORE_DOMAIN_CODE;
  readonly use: RestoreKeyUse;
  readonly partial: RestorePartial | undefined;

  constructor(use: RestoreKeyUse, partial?: RestorePartial) {
    super(refusalSentence(use, partial));
    this.name = 'RestoreDomainRefused';
    this.use = use;
    this.partial = partial;
  }
}

/**
 * The sentence a screen shows for a restore-domain refusal, built from the constants above and the refusal's own `use` and `partial`: never from the error's text. Read by code and field, not
 * instanceof (the restore paths load through dynamic imports). A refusal with no valid `use` gets the lead sentence alone, and a missing or unknown `partial` the older sentence. Call it only after isRestoreDomainRefusal.
 */
export function restoreDomainRefusalMessage(err: unknown): string {
  const { use, partial } = typeof err === 'object' && err !== null ? (err as { use?: unknown; partial?: unknown }) : { use: undefined, partial: undefined };
  return refusalSentence(use, partial);
}

/** By code, not instanceof: the restore paths load through dynamic imports. */
export function isRestoreDomainRefusal(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: unknown }).code === RESTORE_DOMAIN_CODE;
}
