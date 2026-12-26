// src/components/joiner-sheet.ts
// The joiner's sheet: which row the card screen shows, which buttons it has, and which line the done screen says. Pure: the screen reads the
// store and the send, and asks these functions what is true to say. Words: the approved row for a new person; the copy of record's row 1 for someone
// already in the book; its done lines. Every line here is a claim, and each has a test in joiner-sheet.test.ts.
import type { GiverBlockedState } from './joiner-known-giver';
import type { PassExchangeState } from '@/lib/trust/pass-exchange-state';

/**
 * 'unknown' = the book could not be read yet (the session is locked, as after the /c/ navigation): the screen can't know whether this person is already a contact, so it
 * says neither row's first sentence and asks for the unlock first. 'blocked' covers a read that failed too: like the known-giver tail, nothing is sent then.
 */
export type SheetRow = 'unknown' | 'new' | 'known-mutual' | 'known-waiting' | 'blocked';

/** The row for what the store says now. `existing` = this person is a contact (by the card's verified fingerprint); `giver` = the blocked read for the person (every row of theirs). */
export function sheetRow(read: { unlocked: false } | { unlocked: true; existing: boolean; giver: GiverBlockedState; passes: PassExchangeState }): SheetRow {
  if (!read.unlocked) return 'unknown';
  if (!read.existing) return 'new';
  if (read.giver !== 'not-blocked') return 'blocked';
  return read.passes === 'mutual' ? 'known-mutual' : 'known-waiting';
}

/** The first button keeps what is there: defaults for a new person; for someone already in the book, their permissions as they are (defaults would overwrite a choice). */
export type FirstChoice = 'defaults' | 'keep';
export const firstChoiceOf = (row: SheetRow): FirstChoice | null =>
  row === 'new' ? 'defaults' : row === 'known-mutual' || row === 'known-waiting' ? 'keep' : null;

export const JOINER_SHEET_COPY = {
  newLead: (name: string) => `${name} has invited you to join them. Accepting lets ${name} in at your side too.`,
  knownMutualLead: (name: string, lens: string) => `${name} is already in your contacts. They see: ${lens}.`,
  knownWaitingLead: (name: string, lens: string) => `${name} is already in your contacts. They'll see ${lens} once you're connected both ways.`,
  // Both rows, when the owner has given this person no lens: the owner's choice is the one fact true on both ("extra methods" is the shipped lens copy's term).
  knownNoLensLead: (name: string) => `${name} is already in your contacts. You haven't chosen any extra methods for them yet.`,
  linkAnew: (name: string) => `Accepting makes a new link with ${name}. If you had verified or trusted them, you'll need to do that again.`,
  applyDefaults: 'Apply defaults',
  keepAsItIs: 'Keep as it is',
  change: 'Change what they see',
  notNow: 'Not now',
  accept: 'Accept',
  willSee: (name: string, lens: string) => `${name} will see: ${lens}.`,
  doneNew: (name: string) => `${name} is in your contacts. Your answer was sent.`,
  doneKnown: (name: string) => `${name} was already in your contacts. Your answer was sent.`,
  // After the done screen's cap a late success is possible, so it says what is known (not confirmed), never that it failed.
  doneSendFailed: (name: string) => `${name} is in your contacts, but we couldn't confirm your answer reached them. Open their link again to send it again.`,
  // The copy of record, byte for byte. APPLIED reuses willSee.
  defaultLensUnreadable: (name: string) => `Your default for what people see couldn't be read, so nothing was shared with ${name}.`,
  defaultLensChanged: 'Meanwhile, your default for what people see changed. Check what they\'ll see, then tap Accept.',
  // The sheet was drawn again because what it showed changed before Accept; the button for a blocked giver's own lines.
  sheetChanged: 'Meanwhile, something about this person changed. Check what they\'ll see, then tap Accept.',
  blockedContinue: 'Continue',
} as const;

/** The card screen's first sentence, or null for a row that has its own screen (unknown = the unlock comes first; blocked = the known-giver tail's own lines). `lens` null = no lens given to them. */
export function sheetLead(row: SheetRow, name: string, lens: string | null): string | null {
  if (row === 'new') return JOINER_SHEET_COPY.newLead(name);
  if (row !== 'known-mutual' && row !== 'known-waiting') return null;
  if (lens === null) return JOINER_SHEET_COPY.knownNoLensLead(name);
  return row === 'known-mutual' ? JOINER_SHEET_COPY.knownMutualLead(name, lens) : JOINER_SHEET_COPY.knownWaitingLead(name, lens);
}

/**
 * The second sentence for somebody I am already linked with: accepting makes the link anew, and Verify and Trust end when it is done. Null when it isn't true (nobody is linked yet, or pass
 * exchange is off and no set is made). The Accept keeps "it was said" from this same answer, so Verify and Trust never end for somebody who wasn't told.
 */
export const anewLine = (row: SheetRow, live: boolean, name: string): string | null => (live && row === 'known-mutual' ? JOINER_SHEET_COPY.linkAnew(name) : null);

/** What the send of the answer returned (JoinerCeremony depositJoinerResponse). Only 'sent' is "the send returned ok". */
export type AnswerOutcome = 'sent' | 'not-delivered' | 'no-key' | 'skipped';

/**
 * The done screen's line after the ONE commit went through. 'sent' = the send returned ok, which promises neither delivery nor a Gate row on their side. Any other outcome: the
 * person IS in the contacts and the answer did not go; opening the same link again finishes it (the store gives back the set already waiting for this person, so the same set is sent again).
 * `changedTo` = the lens words when the owner changed what an existing contact sees: the sheet's own confirm line is added.
 */
export function doneLines(row: 'new' | 'known-mutual' | 'known-waiting', name: string, outcome: AnswerOutcome, changedTo: string | null): string[] {
  if (outcome !== 'sent') return [JOINER_SHEET_COPY.doneSendFailed(name)];
  if (row === 'new') return [JOINER_SHEET_COPY.doneNew(name)];
  const lines: string[] = [JOINER_SHEET_COPY.doneKnown(name)];
  if (changedTo !== null) lines.push(JOINER_SHEET_COPY.willSee(name, changedTo));
  return lines;
}

/**
 * The lens on the joiner's sheet. What the owner's choice did to the lens, for the done
 * screen: 'applied' = a lens was given (its display name), 'none' = no default lens is set (nothing to give, R2: zero methods go), 'unreadable' = the default or
 * the lens book couldn't be read (R2a: no lens given).
 */
export type LensOutcome = { kind: 'applied'; lens: string } | { kind: 'none' } | { kind: 'unreadable' };

/** The lens line that comes BEFORE the done line on the new-person road. */
export function lensLines(outcome: LensOutcome, name: string): string[] {
  if (outcome.kind === 'applied') return [JOINER_SHEET_COPY.willSee(name, outcome.lens)];
  if (outcome.kind === 'unreadable') return [JOINER_SHEET_COPY.defaultLensUnreadable(name)];
  return [];
}

/** The new-person road's done screen: the lens line (if any), then the done line ("is in your contacts", or the re-send line when the answer didn't go). */
export function doneLinesNew(name: string, answer: AnswerOutcome, lens: LensOutcome): string[] {
  return [...lensLines(lens, name), answer === 'sent' ? JOINER_SHEET_COPY.doneNew(name) : JOINER_SHEET_COPY.doneSendFailed(name)];
}

/** R3 on the sheet: ONE warning per method that widens, in the plan's order, each lens-copy's contract string. `label` names a method kind. */
export function wideningWarnings(added: ReadonlyArray<{ id: string; kind: string }>, name: string, warn: (name: string, method: string) => string, label: (kind: string) => string): Array<{ id: string; text: string }> {
  return added.map((m) => ({ id: m.id, text: warn(name, label(m.kind)) }));
}

/** Accept is enabled only when EVERY widening method was confirmed on its own (no batch, no remembered "don't ask"). An empty plan needs nothing. */
export function acceptEnabled(added: ReadonlyArray<{ id: string }>, confirmed: ReadonlySet<string>): boolean {
  return added.every((m) => confirmed.has(m.id));
}
