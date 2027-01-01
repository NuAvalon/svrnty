// src/lib/trust/know-owed.ts
// "Everybody is owed a Know run", as a stored mark: a hide, a Block or a Remove is told to Know once, in memory; when that try fails, the
// app closes, or it happened in another tab, this mark still says so. Pure: the shape of the two rows and the ONE list of what a viewer's
// list is worked out from. client-store.ts writes the mark (sealedCommit, one place) and holds the ports; the filler's walk reads it.
//
// TWO ROWS per owner, both sealed under their own AADs, on this device only (no export, vault, backup, held set or import):
//  - THE MARK know_owed:<owner>: owed or nothing owed, and 16 random bytes that make every write another value. Always the same length, so
//    the stored row doesn't show which. Written blind by the act's own commit. Missing or unreadable = OWED. Cleared by writing "nothing
//    owed" over the value that was read, never by a delete.
//  - THE LAP know_lap:<owner>: the mark's value when the walk's lap began, the id the lap began at and the last id done. It names people, so
//    it is sealed too, and its length never changes.
// LIMIT: a tab still open on an app version from before this file writes no mark: a hide made there waits for the next unlock's walk.

export const KNOW_OWED_FAMILY = 'know_owed:';
export const KNOW_LAP_FAMILY = 'know_lap:';
export const KNOW_OWED_AAD = 'know-owed:';
export const KNOW_LAP_AAD = 'know-lap:';

/**
 * Every settings family a viewer's list is worked out from (know-fill.ts readPeople, linkedOrThrow, the plan's key sets). A commit that
 * writes or deletes a row of one of these marks. The contact rows are the other input: there the four answers are compared (knowAnswerOf).
 * identity/know-owed-mark.test.ts (KO9) records what is really read and is red for a family that is neither here nor named there with a reason.
 */
export const KNOW_INPUT_FAMILIES: readonly string[] = [
  'beacon_latch:', // latched, by the owner or by them
  'carrier_relink:', // the pair can't reach each other on their current keys: not linked
  'gate_passes:', 'gate_outbound:', // linked: the pass I issued, the pass I hold
  'pair_keys:', 'second_sets:', // the key sets a table is made under
  'identity_hold:', 'identity_hold_index:', // whose key is unsettled
  'proven_identities:', // the DID a contact is joined with, by which the hold is asked
];

/** The owner of an input row, from its settings key, or null when the key is of no input family. */
export function knowInputOwner(key: string): string | null {
  const family = KNOW_INPUT_FAMILIES.find((f) => key.startsWith(f));
  return family === undefined ? null : key.slice(family.length).split(':', 1)[0];
}

export interface KnowOwed { owed: boolean; mark: string }
export interface KnowLap { mark: string; start: string; last: string }

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** "Nobody yet", in the length of an id. */
const NOBODY = '0'.repeat(64);
const id = (v: string): string => (v === '' ? NOBODY : v);

const only = (v: unknown, names: readonly string[]): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === names.length && names.every((n) => Object.hasOwn(v, n));

export function owedBody(o: KnowOwed): { v: 1; s: 0 | 1; mark: string } {
  if (!HEX32.test(o.mark)) throw new Error('know owed: a malformed mark');
  return { v: 1, s: o.owed ? 1 : 0, mark: o.mark };
}

/** null = not a mark this code wrote: the caller takes it as owed, without a value. */
export function parseOwed(v: unknown): KnowOwed | null {
  if (!only(v, ['v', 's', 'mark']) || v.v !== 1 || (v.s !== 0 && v.s !== 1) || typeof v.mark !== 'string' || !HEX32.test(v.mark)) return null;
  return { owed: v.s === 1, mark: v.mark };
}

export function lapBody(l: KnowLap): { v: 1; mark: string; start: string; last: string } {
  if (!HEX32.test(l.mark) || !HEX64.test(id(l.start)) || !HEX64.test(id(l.last))) throw new Error('know lap: a malformed place');
  return { v: 1, mark: l.mark, start: id(l.start), last: id(l.last) };
}

/** null = no place this code wrote: the walk begins at the lowest id. '' = nobody yet. */
export function parseLap(v: unknown): KnowLap | null {
  if (!only(v, ['v', 'mark', 'start', 'last']) || v.v !== 1 || typeof v.mark !== 'string' || !HEX32.test(v.mark)) return null;
  if (typeof v.start !== 'string' || !HEX64.test(v.start) || typeof v.last !== 'string' || !HEX64.test(v.last)) return null;
  return { mark: v.mark, start: v.start === NOBODY ? '' : v.start, last: v.last === NOBODY ? '' : v.last };
}
