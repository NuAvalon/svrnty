// The binding of contact-visibility.ts to the real contact book. Six lines on purpose: every rule lives in the module and is tested there.
// Read = getContactByFingerprint (rejects when the book is locked); write = updateContactIf (the compare-and-swap: `decide` runs on the record held NOW,
// again on a newer one after a conflict, and must be pure and synchronous, which the module's decide is).
import { getContactByFingerprint, updateContactIf, type ContactRecord } from '../identity/client-store';
import { contactVisibility, type ContactVisibility, type ContactVisibilityDeps } from './contact-visibility';

export const contactBookDeps: ContactVisibilityDeps = {
  read: (ownerFingerprint, fingerprint) => getContactByFingerprint(ownerFingerprint, fingerprint),
  update: (id, decide) => updateContactIf(id, (existing) => decide(existing) as Partial<ContactRecord> | null),
};

/** The six calls bound to one owner's book: getVisible, setVisible, xShowsMe, xShowsMeKnown, shownByMe, canSignIntroduction. Bind once per owner. */
export const contactVisibilityFor = (ownerFingerprint: string): ContactVisibility => contactVisibility(ownerFingerprint, contactBookDeps);
