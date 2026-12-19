// src/lib/contacts/known-card-backfill.ts
// What a VALID card from somebody already in the book may add to their record. One rule for both screens that take cards (Contacts and the join screen).
// Pure: the caller runs it on the record the write is applied to, so a second tab can't slip a value in between.
//
// EACH VALUE STANDS ON ITS OWN: it is written only if the record lacks THAT value. The screens used to write the keys and the mailbox block whenever any
// one of the three was missing, so a contact who only lacked the pin had a stored block replaced.
//   keys  only if the record holds no encryption key. A different key is never put in their place here.
//   pin   only if the record holds none (first write wins; a DIFFERENT pin is refused before this, loudly).
//   block see mailboxToStore: first write, or a marked block in the place of an unmarked one. Never a marked one in the place of a marked one.
import { mailboxToStore, type StoredMailbox } from '../identity/device-mailbox';

export interface CardValues {
  pq: { pq_kem_public_key: string; pq_sig_public_key: string } | null;
  deviceMailbox: StoredMailbox | null;
  authorityPin: string | null;
}

export interface HeldValues {
  pq_kem_public_key?: string;
  device_mailbox?: unknown;
  next_authority_commitment?: string;
}

export interface CardBackfill {
  pq_kem_public_key?: string;
  pq_sig_public_key?: string;
  device_mailbox?: StoredMailbox;
  next_authority_commitment?: string;
}

/** The fields to write, or null when the record lacks nothing this card has. */
export function knownCardBackfill(held: HeldValues, card: CardValues): CardBackfill | null {
  const out: CardBackfill = {};
  if (card.pq && !held.pq_kem_public_key) {
    out.pq_kem_public_key = card.pq.pq_kem_public_key;
    out.pq_sig_public_key = card.pq.pq_sig_public_key;
  }
  const mailbox = mailboxToStore(held.device_mailbox, card.deviceMailbox);
  if (mailbox) out.device_mailbox = mailbox;
  if (card.authorityPin && !held.next_authority_commitment) out.next_authority_commitment = card.authorityPin;
  return Object.keys(out).length > 0 ? out : null;
}
