// src/lib/contacts/visibility-default.ts
//
// The GLOBAL visibility default: whether a person added from now on starts out shown or private. Per contact the choice is the field `know_choice`
// ('shown' | 'private'); this default is only what the Gate start rule copies into that field in the SAME write that creates the contact. Changing it
// never rewrites a contact that already exists.
//   global default = a sealed per-owner record (client-store.ts: `visibility_default:<owner>`), values on | off | unknown
// Pure: no storage, no clock. The record itself is read and written in client-store.ts, mirrored on the delivery-receipt default.
//
// Fail-closed: only a record that reads exactly 'on' starts a contact shown. Off starts private; ABSENT, 'unknown' (nothing chosen yet) and UNREADABLE start PENDING, which reads private. Nothing migrates absent to 'on' and no
// restore or import writes the record, so a restored device needs no mark. Its only writers are the owner's own tap and (if a new identity is meant to start 'on') generateIdentity.

export type VisibilityValue = 'on' | 'off';
export type VisibilityDefaultValue = VisibilityValue | 'unknown';
export interface VisibilityDefault {
  v: 1;
  value: VisibilityDefaultValue;
}
export type VisibilityDefaultRead =
  | { state: 'ok'; rec: VisibilityDefault }
  | { state: 'absent' }
  | { state: 'unreadable' };
/** 'pending' = a contact added while NO default is chosen yet: it reads PRIVATE everywhere, and is told apart from a contact that pre-dates the feature (no know_choice) and from an explicit 'private'. Only the owner's own answer about THIS person turns it into one; picking a default never does. */
export type KnowChoice = 'shown' | 'private' | 'pending';

const VALUES: ReadonlySet<unknown> = new Set(['on', 'off', 'unknown']);

/** Exact shape or nothing: a wrong version or a value outside the three is unreadable. Fields beyond {v, value} are dropped, not carried. */
export function parseVisibilityDefault(raw: unknown): VisibilityDefaultRead {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return { state: 'unreadable' };
  const r = raw as Record<string, unknown>;
  if (r.v !== 1 || !VALUES.has(r.value)) return { state: 'unreadable' };
  return { state: 'ok', rec: { v: 1, value: r.value as VisibilityDefaultValue } };
}

/** The start rule: the know_choice a NEW contact is saved with, never absent. 'on' => shown; 'off' => private; nothing chosen yet (no record, or 'unknown') => pending; a record that cannot be read =>
 *  pending too (an unreadable default is a FAULT, not a policy, and 'private' would turn it into a permanent answer the owner never gave). Anything that is not
 *  a read of the default at all (junk, null) => private: fail-closed, and nothing here ever promotes pending to shown. */
export function startKnowChoice(global: VisibilityDefaultRead): KnowChoice {
  if (global?.state === 'ok') return global.rec.value === 'on' ? 'shown' : global.rec.value === 'off' ? 'private' : global.rec.value === 'unknown' ? 'pending' : 'private';
  return global?.state === 'absent' || global?.state === 'unreadable' ? 'pending' : 'private';
}

/** What the owner's saved choices (made at the Gate) say about ONE person: their own 'off' or 'on', 'none' (no entry, and nothing was lost), 'lost' (no entry, but choices were lost lately and one could have been theirs), 'unreadable' (the record won't open). */
export type SavedChoiceFor = 'on' | 'off' | 'none' | 'lost' | 'unreadable';

/**
 * The start rule with the owner's saved choices in it. A saved No wins over any default: the person starts as a CHOSEN 'private' (they said No, so "kept private" is true; 'pending' would say they had not chosen).
 * Saved choices that are lost or unreadable are no answer: a default that would show the person starts them 'pending' instead (hidden), never 'shown'. A saved Yes or no entry changes nothing: the default decides.
 */
export function startKnowChoiceWithSaved(global: VisibilityDefaultRead, saved: SavedChoiceFor): KnowChoice {
  if (saved === 'off') return 'private';
  const byDefault = startKnowChoice(global);
  return (saved === 'lost' || saved === 'unreadable') && byDefault === 'shown' ? 'pending' : byDefault;
}

export type VisibilityDefaultLabel = 'on' | 'off' | 'not-set' | 'unreadable';

/** What the start rule saves for a person who takes the default of this state: on => shown, off => private, not set or unreadable => pending (a fault is no answer). The same table as startKnowChoice, by label. */
export function knowChoiceFor(state: VisibilityDefaultLabel): KnowChoice {
  return state === 'on' ? 'shown' : state === 'off' ? 'private' : 'pending';
}

/** What settings shows for the default. ABSENT and 'unknown' read 'not-set', never 'off': the owner sees WHY new people are hidden, not a switch that looks turned off by them. */
export function describeVisibilityDefault(global: VisibilityDefaultRead): VisibilityDefaultLabel {
  if (global?.state === 'ok') return global.rec.value === 'on' ? 'on' : global.rec.value === 'off' ? 'off' : 'not-set';
  return global?.state === 'absent' ? 'not-set' : 'unreadable';
}

/** The default read inside a hand-add's commit is not the one the dialog showed. Nothing was written. `now` is what was read, so the dialog can show it. */
export class VisibilityDefaultChanged extends Error {
  readonly code = 'default-changed' as const;
  constructor(public readonly now: VisibilityDefaultLabel) { super('visibility-default: the default changed after it was shown; nothing was written'); this.name = 'VisibilityDefaultChanged'; }
}

/**
 * What the hand-add dialog hands the add. Untouched: the default the dialog read when it opened and showed the switch at; the commit compares it. Touched: the owner's own answer, saved as
 * it is and never compared with the default. A dialog that could not read the default carries 'unreadable': its switch shows the pending start, and an untouched add starts the person
 * pending (the start rule's answer for a fault), so a default with no screen to re-set it never blocks the add.
 */
export type HandAddChoice = { touched: false; carried: VisibilityDefaultLabel } | { touched: true; on: boolean };
