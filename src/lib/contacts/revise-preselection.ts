// src/lib/contacts/revise-preselection.ts
// Who is already ticked when the "Revise a contact method" dialog opens.
//
// Each ticked person gets one deposit at the relay, addressed by an id anyone can compute from their fingerprint. So the ticked set is something the server sees,
// and it must never be built from a private mark: this module takes no trust field, and must not grow one.
//   - the owner tapped "Send update" on one person: that person;
//   - a changed method: the people the owner's own history says were told the old value, if they can still be sent to;
//   - a new method, or a history that can't say: nobody.
// A block is decided by the callers (admitContact): only a person in `contacts` can ever come out of here.
import { cleanMethodValue } from './method-send-delta';

/** The history note of a revision that went to people. A "restore previous" draft copies the recipient list but sends nothing, and carries another note. */
export const SENT_UPDATE_NOTE = 'Sent update to selected contacts';

export interface PreselectionInput {
  kind: string;
  /** The method's value before this change; '' for a new method. */
  oldValue: string;
  /** The people the dialog lists: blocked people are already left out. */
  contacts: ReadonlyArray<{ fingerprint: string; public_key?: string; pq_kem_public_key?: string }>;
  /** The owner's method history; [] when it is not open. */
  history: ReadonlyArray<{ kind: string; value: string; recipientFingerprints: string[]; note?: string }>;
  /** People the owner picked before the dialog opened (the card they tapped "Send update" on). */
  asked?: readonly string[];
}

/** One spelling to compare by: the Contacts screen hands over the tapped person's id without the colons a row may be stored with. */
const idOf = (fingerprint: string): string => (fingerprint || '').replace(/[\s:-]/g, '').toLowerCase();

export function preselectedRecipients({ kind, oldValue, contacts, history, asked }: PreselectionInput): Set<string> {
  const picked = new Set((asked ?? []).map(idOf).filter(Boolean));
  if (picked.size > 0) {
    return new Set(contacts.filter((c) => picked.has(idOf(c.fingerprint))).map((c) => c.fingerprint.trim()));
  }

  const old = cleanMethodValue(kind, oldValue);
  if (!old) return new Set();
  const told = new Set<string>();
  for (const r of history) {
    if (r.kind !== kind || r.note !== SENT_UPDATE_NOTE || cleanMethodValue(kind, r.value) !== old) continue;
    for (const fp of r.recipientFingerprints) told.add(idOf(fp));
  }
  told.delete('');
  // Both keys, as the send needs them: it skips anyone without either.
  return new Set(contacts.filter((c) => told.has(idOf(c.fingerprint)) && c.public_key && c.pq_kem_public_key).map((c) => c.fingerprint.trim()));
}
