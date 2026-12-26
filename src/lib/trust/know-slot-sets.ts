// src/lib/trust/know-slot-sets.ts
// Which of a contact's key sets get a Know place in one viewer's table, and the place each one takes. PURE: the caller passes the
// contact's key sets as the carrier's key list gives them (carrier-keys.ts) and keeps K4's rules (latch, reveal set, hides) itself.
//
// RULES:
//  - The CURRENT set gets the 'know' place. Every LIVE leaving set gets a 'know-leaving-N' place as well, so a third person keeps seeing the
//    tie while the two ends move to a new set in any order: while the old set lives, both ends' OLD slots still match there. A WAITING set
//    gets none (the carrier sends nothing at all under one); a re-link started by the joiner stays lit because the giver's old set is
//    leaving and the joiner's current set is still the old one until its own set completes.
//  - No clock: a leaving set's place goes when the set leaves the list, in the commit that retires it (leavingSetRetireRows, the carrier's
//    cap, or a Block taking its pass). Remove, Block and a hide empty the whole list, so the current place and every leaving one go in one
//    letter together.
//  - The lane is the set's rank among the leaving sets, OLDEST first: a new leaving set takes the next lane and no other place moves. Only
//    the carrier's cap (which drops the oldest) shifts lanes. More leaving sets than lanes is refused, never cut (the carrier refuses a
//    longer list too).
//  - A set that ends because its key may be known to somebody else must not stay here for a smooth picture. No road ends a set for that
//    reason today: sets end by a newer admitted set, the cap, a frame under my current pass, or a Block taking the pass, and the defence
//    against a stolen backup (a new pass exchange) leaves an ordinary leaving set. A road added for that reason must DELETE the set with
//    its pass, never mark it leaving, so its slot is never sent again.
//  - BOUND: "never dark" holds only if both ends' new tables reach the third person before the old set goes. If one doesn't, the line is
//    dark until it does. Dark, never wrong.
import type { CarrierKeySets } from '@/lib/carrier/update-carrier';
import { myKnowSlot } from './know-slot';
import { knowPlaceKey, type KnowPlaceKind } from './know-tables';

export const KNOW_LEAVING_KINDS = ['know-leaving-1', 'know-leaving-2', 'know-leaving-3', 'know-leaving-4'] as const satisfies readonly KnowPlaceKind[];

/** Place key -> 32-byte slot for one contact toward one viewer. Empty when the contact has no current or leaving set. */
export function knowSlotsFor({ sets, myFp, peerFp, viewerFp }: {
  sets: CarrierKeySets | null;
  myFp: string;
  peerFp: string;
  viewerFp: string;
}): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  if (sets === null) return out;
  // others is newest first; lanes go oldest first.
  const leaving = sets.others.filter((s) => s.state === 'leaving').reverse();
  if (leaving.length > KNOW_LEAVING_KINDS.length) throw new Error('know-slot-sets: more leaving sets than places; nothing was chosen');
  const slot = (K: Uint8Array) => myKnowSlot({ K, myFp, peerFp, viewerFp });
  if (sets.current !== null) out.set(knowPlaceKey('know', peerFp), slot(sets.current.key));
  leaving.forEach((s, i) => out.set(knowPlaceKey(KNOW_LEAVING_KINDS[i], peerFp), slot(s.key)));
  return out;
}
