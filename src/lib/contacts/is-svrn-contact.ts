/**
 * Classical (VCF / keyless gray) vs SVRN network contact.
 * Import path stores grays without a key (and often without a fingerprint).
 * A peer who joined / exchanged a card has fingerprint + public_key.
 */

export function isSvrnNetworkContact(c: {
  fingerprint?: string | null;
  public_key?: string | null;
}): boolean {
  const fp = (c.fingerprint || '').trim();
  const pk = (c.public_key || '').trim();
  return fp.length >= 16 && pk.length > 0;
}

export function isClassicalAddressBookContact(c: {
  fingerprint?: string | null;
  public_key?: string | null;
}): boolean {
  return !isSvrnNetworkContact(c);
}

/** The one form of a contact's id the visibility switch can save. For any other form the switch could never save, so the card doesn't offer it. */
export const SAVABLE_CONTACT_ID = /^[0-9a-f]{64}$/;

/** Whether a contact's card shows the visibility switch: the same test the card applies (a network contact, with a savable id). A sentence may send the owner to that switch only when this is true. */
export function cardOffersVisibilitySwitch(c: { fingerprint?: string | null; public_key?: string | null }): boolean {
  return isSvrnNetworkContact(c) && SAVABLE_CONTACT_ID.test(c.fingerprint || '');
}
