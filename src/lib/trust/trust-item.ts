// src/lib/trust/trust-item.ts
// Which people get a Trust item on a card, for BOTH screens (the address book card and the Galaxy card), decided in one place: an already trusted contact keeps its item (Remove trust), and anyone else
// gets it only when they are not blocked AND the owner holds a pass from them and has issued one to them (the two facts that make a mutual contact). A contact who has not added the owner back has no
// Trust item at all; the call that would grant trust refuses them anyway (applyTrustTransition), this only decides what the screen shows. The Verify item is separate and always reachable.
// The fingerprint a row carries is kept as it was stored (capitals, colons, spaced groups), so it is cleaned by the one person-id rule before the mirror is asked; anything that is not a person id
// gets no item. The mirror answers false for anything not loaded (before the first load, after a lock, logout or identity switch), so a locked or unread mirror can only HIDE the item.
import { canonicalPersonId } from './person-id';
import { trustOffered } from './effective-trust';

export function trustItemShown(owner: string | null | undefined, peerFingerprint: unknown, flags: { trusted: boolean; blocked: boolean }): boolean {
  if (flags.trusted) return true;
  if (flags.blocked) return false;
  const peer = canonicalPersonId(peerFingerprint);
  return peer !== null && trustOffered(typeof owner === 'string' ? owner : '', peer);
}
