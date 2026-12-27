// src/lib/trust/know-slot-sets.ts
// Which of a contact's key sets get a Know place in one viewer's table, and the place each one takes. PURE: the caller passes each
// contact's key sets as the carrier's key list gives them (carrier-keys.ts) and keeps K4's rules (latch, reveal set, hides) itself.
//
// RULES:
//  - The CURRENT set gets the 'know' place. A LIVE leaving set may get a 'know-leaving-N' place as well, so a third person keeps seeing the
//    tie while the two ends move to a new set in any order: while the old set lives, both ends' OLD slots still match there. A WAITING set
//    gets none (the carrier sends nothing at all under one); a re-link started by the joiner stays lit because the giver's old set is
//    leaving and the joiner's current set is still the old one until its own set completes.
//  - SIZE: the table's step is chosen from the current places alone, as without leaving sets. Leaving places only fill places that are
//    free in that step, each contact's newest leaving set first; a new contact who needs a place takes it back from a leaving one. So a
//    re-link never changes the table's step and never makes a table too big to build.
//  - No clock: a leaving set's place goes when the set leaves the list, in the commit that retires it (the store's retire when a frame comes
//    under my current pass, the carrier's cap, or a Block taking its pass). Remove, Block and a hide empty the contact, so the current place and every leaving one go in one
//    letter together, without reading the key list.
//  - A key list that can't be read is never "no sets": that contact keeps the places it had, and every other contact's changes still go.
//  - The lane is the set's rank among the leaving sets, OLDEST first: a new leaving set takes the next lane and no other place moves. Only
//    the carrier's cap (which drops the oldest) shifts lanes. More leaving sets than lanes is refused, never cut (the carrier refuses a
//    longer list too).
//  - The app does not know why a person re-links; after a stolen backup the old key's slot stays until that set retires. Whoever holds the
//    old key can see from ONE table alone that this pair is still linked, also when the other end hides it; the pair itself they knew from
//    the backup. A road that KNOWS a set ends because its key may be known to somebody else must DELETE the set with its pass, never mark
//    it leaving, so its slot is never sent again.
//  - BOUND: "never dark" holds only if both ends' new tables reach the third person before the old set goes, and only while the step has
//    free places for the leaving slots. Otherwise the line is dark until it does. Dark, never wrong.
import type { CarrierKeySets } from '@/lib/carrier/update-carrier';
import { myKnowSlot } from './know-slot';
import { KNOW_TABLE_SIZES, knowPlaceKey, knowTableSizeFor, type KnowPlaceKind } from './know-tables';

export const KNOW_LEAVING_KINDS = ['know-leaving-1', 'know-leaving-2', 'know-leaving-3', 'know-leaving-4'] as const satisfies readonly KnowPlaceKind[];

/** Place key -> 32-byte slot for one contact toward one viewer: the current set's and every live leaving set's. Empty without sets. */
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

/** One contact as the table's caller read it: its key list, a list that could not be read, or emptied (Remove, Block, a hide). */
export type KnowContactSets =
  | { peer: string; kind: 'sets'; sets: CarrierKeySets | null }
  | { peer: string; kind: 'unreadable' }
  | { peer: string; kind: 'emptied' };

/**
 * What one viewer's table should hold: the step and place key -> slot. `before` is what it held last (place key -> slot); only an
 * unreadable contact's places are taken from it.
 */
export function knowTableSlots({ contacts, before, myFp, viewerFp }: {
  contacts: readonly KnowContactSets[];
  before: ReadonlyMap<string, Uint8Array>;
  myFp: string;
  viewerFp: string;
}): { size: number; slots: Map<string, Uint8Array> } {
  const current = new Map<string, Uint8Array>();
  const leaving: Array<Array<[string, Uint8Array]>> = []; // per contact, newest lane first
  for (const c of [...contacts].sort((a, b) => (a.peer < b.peer ? -1 : a.peer > b.peer ? 1 : 0))) {
    let own: Map<string, Uint8Array>;
    if (c.kind === 'emptied') continue;
    if (c.kind === 'unreadable') {
      own = new Map([...before].filter(([k]) => k.endsWith(`:${c.peer}`)));
    } else {
      own = knowSlotsFor({ sets: c.sets, myFp, peerFp: c.peer, viewerFp });
    }
    const now = own.get(knowPlaceKey('know', c.peer));
    if (now !== undefined) current.set(knowPlaceKey('know', c.peer), now);
    const lanes = KNOW_LEAVING_KINDS.map((kind) => knowPlaceKey(kind, c.peer)).filter((k) => own.has(k)).reverse();
    leaving.push(lanes.map((k) => [k, own.get(k)!]));
  }
  // Above the largest step every current slot is still returned (no room for a leaving one), so slots can outnumber places: the CALLER cuts, at random per
  // edition (know-viewer-plan.ts), and buildKnowFull refuses a slot without a place.
  const size = knowTableSizeFor(Math.min(current.size, KNOW_TABLE_SIZES[KNOW_TABLE_SIZES.length - 1]));
  const slots = new Map(current);
  // Free places go to every contact's newest leaving set first, then the next newest, until the step is full.
  for (let depth = 0; depth < KNOW_LEAVING_KINDS.length; depth++) {
    for (const lanes of leaving) {
      if (slots.size >= size) return { size, slots };
      if (depth < lanes.length) slots.set(lanes[depth][0], lanes[depth][1]);
    }
  }
  return { size, slots };
}
