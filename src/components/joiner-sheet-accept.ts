// src/components/joiner-sheet-accept.ts
// The joiner's sheet: what ONE tap on Accept writes about visibility, and the read-commit rounds around it. Pure apart from the injected calls, so a test can plant each
// answer. The commit itself (the contact, the visibility, the set and the lens in one transaction) is the screen's, passed in as `commit`.
//
// The sheet never reads a saved switch entry as its start (joinerVisibilityStart): one is only ever left over from an older build. Each commit carries the saved-choices
// record exactly as read at this tap, so a leftover is dropped only as it was when the owner tapped (AdmitAnswer.discardSaved, where its bound is written down).
import type { AdmitAnswer, ExpectedVisibility } from '@/lib/contacts/pending-visibility';
import type { VisibilityStart } from '@/lib/contacts/visibility-start';
import type { StoredRow } from '@/lib/identity/contact-cas';
import type { SheetRow } from './joiner-sheet';

/** The owner's pick: "Apply defaults" (somebody new), the switch as tapped (somebody new, after "Change what they see"), or "Keep as it is" (somebody in the book; "Change what they see" there moves the lens only, so it keeps the visibility too). */
export type SheetPick = { kind: 'defaults' } | { kind: 'switch'; on: boolean } | { kind: 'keep' };

/** What the commit is called with: admitWithVisibility's visible, expected and answer. */
export interface SheetGo {
  on: boolean;
  expected: ExpectedVisibility;
  answer: AdmitAnswer;
}

/** A joiner start says "not a contact" with expected 'none' only: it never reads a saved entry, so 'none' is the only non-contact answer it gives. */
const isContact = (s: VisibilityStart): boolean => s.expected !== 'none';

/**
 * The visibility half of one tap. `drawn` = the start the sheet was drawn from; `now` = the start read at the tap; `savedRow` = the saved-choices record read at the tap.
 * 'redraw' = what is true now is not what the screen showed (added or removed meanwhile, or the owner's default moved): nothing is written and the sheet shows `now`.
 * Throws for a pick the row doesn't offer: a screen fault, never a person's choice.
 */
export function sheetGo(pick: SheetPick, row: SheetRow, drawn: VisibilityStart, now: VisibilityStart, savedRow: StoredRow): SheetGo | 'redraw' {
  const discardSaved = { savedRow };
  const known = row === 'known-mutual' || row === 'known-waiting';
  if (row === 'new' && pick.kind !== 'keep') {
    if (isContact(now)) return 'redraw';
    if (pick.kind === 'switch') return { on: pick.on, expected: 'none', answer: { answered: true, discardSaved } };
    // "Apply defaults": the default on the screen must be the default now (the commit compares it once more in every attempt).
    if (drawn.defaultState === undefined || now.defaultState !== drawn.defaultState) return 'redraw';
    return { on: now.visible, expected: 'none', answer: { answered: false, defaultState: now.defaultState, discardSaved } };
  }
  if (known && pick.kind === 'keep') {
    if (!isContact(now)) return 'redraw';
    // Nothing about visibility is written: the commit finds the same contact (the same kind, the same shown or private) or writes nothing.
    return { on: now.visible, expected: now.expected, answer: { answered: false, ...(now.held ? { kind: now.held } : {}), discardSaved } };
  }
  throw new Error(`joiner-sheet-accept: pick '${pick.kind}' is not for this row ('${row}')`);
}

export interface SheetAcceptDeps<T> {
  /** joinerVisibilityStart for this owner and this person. */
  read(): Promise<VisibilityStart>;
  /** savedChoicesRow for this owner. */
  savedRow(): Promise<StoredRow>;
  /** Asked after every read: is this still the same screen for the same owner? False = stop, nothing written. */
  still(): Promise<boolean>;
  /** The ONE commit with these arguments. Rejects when nothing was written. */
  commit(go: SheetGo): Promise<T>;
}

export type SheetAccepted<T> =
  | { step: 'done'; result: T }
  | { step: 'redraw'; start: VisibilityStart }
  | { step: 'stopped' }
  | { step: 'unread'; error: unknown }
  | { step: 'unsaved'; error: unknown };

const ROUNDS = 3;
const codeOf = (e: unknown): unknown => (typeof e === 'object' && e !== null ? (e as { code?: unknown }).code : undefined);

/**
 * One tap, from the read to the commit. When the commit answers that the stored choices changed in between, nothing was written, and the same rule is applied to a fresh
 * read: usually that commits (another person's entry changed) or redraws. After the last round it is a save that failed.
 */
export async function acceptSheet<T>(pick: SheetPick, row: SheetRow, drawn: VisibilityStart, deps: SheetAcceptDeps<T>): Promise<SheetAccepted<T>> {
  for (let round = 1; ; round += 1) {
    let now: VisibilityStart;
    let savedRow: StoredRow;
    try {
      now = await deps.read();
      savedRow = await deps.savedRow();
      if (!(await deps.still())) return { step: 'stopped' };
    } catch (error) {
      return { step: 'unread', error };
    }
    // Outside the try: a pick the row doesn't offer is a screen fault and throws, never 'unread'.
    const go = sheetGo(pick, row, drawn, now, savedRow);
    if (go === 'redraw') return { step: 'redraw', start: now };
    try {
      return { step: 'done', result: await deps.commit(go) };
    } catch (error) {
      if (codeOf(error) !== 'choice-changed' || round >= ROUNDS) return { step: 'unsaved', error };
    }
  }
}
