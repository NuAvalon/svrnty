// src/lib/identity/sealed-walk.ts
// Joins the table of stored things with a caller's own ordered list of how each entry is opened. Pure: it reads no store.
//
// The table says WHICH rows an owner has. The list says HOW, and in which ORDER: the order can be seen, because a password check answers with the reason of the first row that fails.
// A gap between the two is a fault in the app, so it throws. Nothing is ever skipped or put at the end: a row that a walk leaves out in silence is a row that a new seal would lose.

import type { HeldThing, StoredThing } from './sealed-stores';

export class StoredThingsMismatch extends Error {
  constructor(detail: string) {
    super(`The table of stored things and the walk over them don't fit: ${detail}`);
    this.name = 'StoredThingsMismatch';
  }
}

const isHeld = (thing: StoredThing): thing is HeldThing => thing.held !== undefined;

/** Every entry marked `held`, each with its line, in the order of the lines. Throws unless both sides name the same entries, each exactly once. */
export function heldInOrder<L extends { readonly name: string }>(things: readonly StoredThing[], lines: readonly L[]): Array<{ thing: HeldThing; line: L }> {
  const held = new Map<string, HeldThing>();
  for (const t of things) {
    if (!isHeld(t)) continue;
    if (held.has(t.name)) throw new StoredThingsMismatch(`'${t.name}' stands twice in the table`);
    held.set(t.name, t);
  }
  const out = lines.map((line) => {
    const thing = held.get(line.name);
    if (!thing) throw new StoredThingsMismatch(`'${line.name}' is opened twice, or isn't marked as held`);
    held.delete(line.name);
    return { thing, line };
  });
  if (held.size > 0) throw new StoredThingsMismatch(`nothing says how to open ${[...held.keys()].map((n) => `'${n}'`).join(', ')}`);
  return out;
}

/** The name of an entry's place in the picture taken before and after a restore, where it isn't the table's own. */
const placeOf = (thing: StoredThing): string => (thing.name === 'meet-answer-rows' ? 'meet-answer-waiting-rows' : thing.at.in === 'setting' && thing.held !== undefined ? `sealed:${thing.name}` : thing.name);

/**
 * Every entry marked `snapshot`, with its place in the picture. Throws when two would share one: the later would take the place of the earlier in both pictures, and a change there would
 * read as "nothing was saved".
 */
export function snapshotPlaces(things: readonly StoredThing[]): Array<{ thing: StoredThing; place: string }> {
  const taken = new Set<string>();
  return things.filter((thing) => thing.snapshot === true).map((thing) => {
    const place = placeOf(thing);
    if (taken.has(place)) throw new StoredThingsMismatch(`two entries of the picture are called '${place}'`);
    taken.add(place);
    return { thing, place };
  });
}
