// src/lib/identity/contact-identity.ts
// #724: a contact row's fingerprint is its identity, so an update may never REPLACE it. Trust, open visibility and every
// grant hang off the row, so a fingerprint swapped onto a trusted row would hand that trust (and what it lets the peer see)
// to a different key. Linking a key-less contact (no fingerprint yet) to its first SVRNTY identity is allowed: that is
// "Link to SVRNTY" (ContactManagement, offered only when the contact is not linked, and it resets trust to unverified).
// A real key change is a new contact, or a verified rotation through its own path (none exists yet, #723).
// Pure, so the rule is testable without IndexedDB; client-store.updateContact calls it before writing.

import { normalizeFingerprintHex } from './fingerprint';

/**
 * updateContact REFUSED this change on purpose, before writing anything. Typed, with a reason, so a screen can tell a refusal from a write that FAILED and say
 * why. It is not ContactRefused: client-store's restore loop skips and counts a ContactRefused from addContact, and an update refusal must still stop it.
 */
export type ContactUpdateRefusalReason = 'binding' | 'verify-before-trust' | 'identity-immutable' | 'owner-stamp' | 'hand-not-linked';
export class ContactUpdateRefused extends Error {
  readonly code = 'contact-update-refused' as const;
  constructor(public readonly reason: ContactUpdateRefusalReason, message: string) { super(message); this.name = 'ContactUpdateRefused'; }
}

export function assertFingerprintUnchanged(existingFingerprint: unknown, nextFingerprint: unknown): void {
  const before = typeof existingFingerprint === 'string' ? existingFingerprint.trim().toLowerCase() : '';
  if (!before) return; // key-less row: linking it to a first identity is allowed
  const after = typeof nextFingerprint === 'string' ? nextFingerprint.trim().toLowerCase() : '';
  if (after !== before) {
    throw new ContactUpdateRefused('identity-immutable', "contact identity is immutable: refusing to change this contact's fingerprint (a new key is a new contact)");
  }
}

interface KeyedRow { fingerprint?: string; public_key?: string; pq_kem_public_key?: string; pq_sig_public_key?: string }

/**
 * The keys of a row never become somebody else's. The binding check alone does not say that: it accepts the first 16 characters of an id, so on a row stored under a short spelling other
 * keys could fit too. So the PERSON the new keys give is compared with the person the row stands for: the id its own keys give, or, when they give none (post-quantum keys missing), its
 * stored id if that is a full one. A row that names nobody in full takes no other keys. A row with no key and no fingerprint takes its first keys and is filed under the id they give. A row with a key and no fingerprint is filed under the id its own keys give, and takes no others.
 * `next` is already bound to its own fingerprint; `idOf` is person-lookup's idFromKeys.
 * If `idOf` THROWS (a fault, not "these keys give no id"), the error goes to the caller and nothing is written: a fault never passes.
 */
export async function keepSamePerson<T extends KeyedRow>(existing: KeyedRow, next: T, idOf: (row: KeyedRow) => Promise<string | null>): Promise<T> {
  const held = normalizeFingerprintHex(existing.fingerprint || '');
  const touched = (['public_key', 'pq_kem_public_key', 'pq_sig_public_key'] as const).some((k) => (existing[k] || '') !== (next[k] || ''));
  if (!held) {
    const keyed = [existing.public_key, existing.pq_kem_public_key, existing.pq_sig_public_key].some((k) => (k || '').trim());
    const person = keyed && touched ? null : await idOf(next);
    // A key without a fingerprint: only its own keys, byte for byte, can say whose row it is. It takes no others.
    if (keyed && person === null) {
      throw new ContactUpdateRefused('identity-immutable', 'contact identity is immutable: refusing to put keys on a contact that has a key but no fingerprint (a new key is a new contact)');
    }
    return { ...next, fingerprint: person ?? next.fingerprint };
  }
  if (!touched) return next; // the same bytes are the same person
  const person = (await idOf(existing)) ?? (held.length === 64 ? held : null);
  if (person === null || (await idOf(next)) !== person) {
    throw new ContactUpdateRefused('identity-immutable', "contact identity is immutable: refusing to put another person's keys on this contact (a new key is a new contact)");
  }
  return next;
}
