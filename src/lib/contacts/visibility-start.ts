// src/lib/contacts/visibility-start.ts
// Where the switch starts for somebody who is being let in (the Gate) or added (the joiner's step): one rule for both screens.
//   - already a contact: what is stored for them
//   - not yet: the choice saved earlier for this person, or the owner's DEFAULT when there is proven to be none (on = shown; off, not set yet or unreadable = off)
// Anything that can't be read REJECTS. A failed read is "unknown", and unknown must never show or save ON. One failed read has a way out: saved choices that won't open.
import { getContactByFingerprint, isSessionUnlocked, readVisibilityDefault } from '../identity/client-store';
import { readHeldKind, readVisibility, type HeldKind } from './contact-visibility';
import { describeVisibilityDefault, type VisibilityDefaultLabel } from './visibility-default';
import { isSvrnNetworkContact } from './is-svrn-contact';
import { pendingVisibilityFor, type ExpectedVisibility, type PendingVisibility } from './pending-visibility';

export interface VisibilityStart {
  visible: boolean;
  /** True when this is a choice that is already stored. If the owner doesn't touch the switch, there is nothing to write. */
  stored: boolean;
  /**
   * What the store answered, as it is. The write compares it, so that "shown" can't land on something else. Two answers are private without being a choice: 'damaged' (the
   * saved choices won't open, and one of them may have been "private" for this person) and 'off-default' (earlier choices were lost, so there may have been one).
   */
  expected: ExpectedVisibility;
  /**
   * Only for somebody nobody has an answer for (expected 'none'): the state of the owner's default the switch was filled from. The tap compares it with the default at the tap,
   * and the add compares it again in every attempt. Never on a person who is a contact, nor on a saved or damaged choice: those are not the default.
   */
  defaultState?: VisibilityDefaultLabel;
  /**
   * Set when this person already is a contact and is private. These screens may only make a contact more private, so the switch can't be moved here: their card can.
   * The card has a switch only for somebody with a fingerprint and a key, so this also says whether the owner can be sent there.
   */
  onlyOnCard?: 'has-switch' | 'no-switch';
  /** Only with `onlyOnCard`: which kind of "not shown" this contact is. 'private' = the owner said so; 'no-choice' = the owner never answered, so the screen must not say "kept private". */
  held?: HeldKind;
  /**
   * Only with `held: 'no-choice'`: a "private" was saved for this person at the Gate. The contact has no answer on it yet, but the OWNER chose, so the line says "kept private". It
   * never changes `held` (what the contact is). It travels with the tap to the write, which reads the saved choice again inside its commit and compares it.
   */
  savedNo?: true;
}

export interface VisibilityStartDeps {
  contact(ownerFp: string, contactFp: string): Promise<{ metadata?: unknown; fingerprint?: string; public_key?: string } | null>;
  saved(person: unknown): Promise<PendingVisibility>;
  /** The state of the owner's default. Rejects when the book is locked; a record that cannot be read is the state 'unreadable', not a rejection. */
  defaultState(ownerFp: string): Promise<VisibilityDefaultLabel>;
}

/** Errors are told apart by their code, never by their text. */
const codeOf = (e: unknown): unknown => (typeof e === 'object' && e !== null ? (e as { code?: unknown }).code : undefined);

const needsOpenBook = (): void => {
  if (!isSessionUnlocked()) throw new Error('visibility-start: the book is locked');
};
const realDeps: VisibilityStartDeps = {
  // A locked book finds nobody: it answers "no such contact" for somebody who is in it, and that would be shown as ON. Checked after the read too.
  contact: async (ownerFp, contactFp) => {
    needsOpenBook();
    const found = await getContactByFingerprint(ownerFp, contactFp);
    needsOpenBook();
    return found;
  },
  saved: pendingVisibilityFor,
  // Asked AFTER the saved choices, which reject a locked book first. A read never writes.
  defaultState: async (ownerFp) => {
    needsOpenBook();
    const label = describeVisibilityDefault(await readVisibilityDefault(ownerFp));
    needsOpenBook();
    return label;
  },
};

/** Whether a "private" is saved for this person. Anything but 'unreadable' that fails (locked, a card that doesn't match its keys) still rejects. */
async function savedNoFor(deps: VisibilityStartDeps, person: { fingerprint?: string }): Promise<boolean> {
  try {
    return (await deps.saved(person)) === 'off';
  } catch (e) {
    if (codeOf(e) !== 'pending-unreadable') throw e;
    return false;
  }
}

export async function visibilityStart(
  ownerFp: string,
  person: { fingerprint?: string },
  deps: VisibilityStartDeps = realDeps,
): Promise<VisibilityStart> {
  const existing = person.fingerprint ? await deps.contact(ownerFp, person.fingerprint) : null;
  if (existing) {
    const value = readVisibility(existing.metadata);
    if (value === 'unreadable') throw new Error('visibility-start: the stored value cannot be read');
    if (value === 'visible') return { visible: true, stored: true, expected: 'on' };
    const held = readHeldKind(existing.metadata);
    const onlyOnCard = isSvrnNetworkContact(existing) ? 'has-switch' : 'no-switch';
    // Only somebody with no answer on the contact can have one saved elsewhere. Saved choices that won't open are not read as a No: the line then says what the contact is.
    return { visible: false, stored: true, expected: 'off', onlyOnCard, held, ...(held === 'no-choice' && (await savedNoFor(deps, person)) ? { savedNo: true as const } : {}) };
  }
  let saved: PendingVisibility;
  try {
    saved = await deps.saved(person);
  } catch (e) {
    if (codeOf(e) !== 'pending-unreadable') throw e;
    return { visible: false, stored: false, expected: 'damaged' };
  }
  if (saved === 'on' || saved === 'off') return { visible: saved === 'on', stored: true, expected: saved };
  if (saved === 'none') {
    const defaultState = await deps.defaultState(ownerFp);
    return { visible: defaultState === 'on', stored: false, expected: saved, defaultState };
  }
  if (saved === 'off-default') return { visible: false, stored: false, expected: saved }; // not a choice yet: the owner's tap makes it one
  throw new Error('visibility-start: unknown saved value');
}

/**
 * The joiner's sheet: the same start, except that a saved switch entry is never read. Nothing writes those entries any more, so one is only ever left over from an
 * older build; the sheet starts from the contact or the owner's default, and its commit deletes the entry without applying it (see AdmitAnswer in pending-visibility.ts).
 */
export function joinerVisibilityStart(ownerFp: string, person: { fingerprint?: string }, deps: VisibilityStartDeps = realDeps): Promise<VisibilityStart> {
  return visibilityStart(ownerFp, person, { ...deps, saved: async () => 'none' });
}

/** What the joiner's switch shows. Not known = nothing has been read yet, or the read failed: off and unchangeable. */
export interface ShownVisibility {
  known: boolean;
  on: boolean;
  touched: boolean;
  /** The answer the switch was filled from. A tap is a decision against this answer, not against one stored later. */
  from: VisibilityStart | null;
}
export const VISIBILITY_UNKNOWN: ShownVisibility = Object.freeze({ known: false, on: false, touched: false, from: null });
export const shownFrom = (start: VisibilityStart): ShownVisibility => ({ known: true, on: start.visible, touched: false, from: start });
/**
 * Whether the person on the screen would start PENDING if the owner adds them without a tap: nobody has an answer for them, and the owner's default is not set (or can't be read), so the
 * start rule saves 'pending'. The switch then says so instead of "Private:". A tap is the owner's answer, so a touched switch is never pending.
 */
export const isPendingStart = (shown: ShownVisibility): boolean =>
  shown.known && !shown.touched && shown.from?.expected === 'none' && (shown.from.defaultState === 'not-set' || shown.from.defaultState === 'unreadable');
/** Whether the owner can move the switch: not while nothing could be read, and not for a private contact. */
export const canMove = (shown: ShownVisibility): boolean => shown.known && !shown.from?.onlyOnCard;

/** The sentence that belongs to the value itself, for as long as it is on the screen. It stands alone: the two below are never shown with it. */
export type StandingLine = 'PRIVATE_CONTACT' | 'PRIVATE_CONTACT_SHORT' | 'NO_CHOICE_CONTACT' | 'NO_CHOICE_CONTACT_SHORT' | 'CHOICES_UNREADABLE';
export function standingLine({ from }: ShownVisibility): StandingLine | null {
  if (from?.onlyOnCard) {
    const card = from.onlyOnCard === 'has-switch';
    if (from.held === 'no-choice' && !from.savedNo) return card ? 'NO_CHOICE_CONTACT' : 'NO_CHOICE_CONTACT_SHORT';
    return card ? 'PRIVATE_CONTACT' : 'PRIVATE_CONTACT_SHORT';
  }
  return from?.expected === 'damaged' ? 'CHOICES_UNREADABLE' : null;
}

/** Which sentence belongs under the switch while the screen waits for another tap. */
export type VisibilityLine = 'UNLOCKED_CHECK' | 'CHOICE_CHANGED' | 'CONTACT_REMOVED';

/**
 * 'show' = put this answer on the screen and wait for the owner's tap. 'go' = carry on, saving the value first if `save` is set. `expected` is the store's
 * answer this was decided on. `answered` = the owner has answered for this person (a tap, a choice saved earlier, damaged or lost choices that were on the screen): the value is
 * theirs and is written as it is. Not answered = nothing stored and never tapped: NO answer is written, and the add takes the owner's default (`defaultState`, the one the screen
 * showed) in the same commit.
 */
/**
 * `kind` (on a 'go'): the screen was filled from somebody who already is a contact and is not shown, and this is which kind ('private' = the owner said so; 'no-choice' = never answered). The write
 * refuses, and writes nothing, if that contact is not the same kind by then (gone, shown, or the other kind).
 */
export type ConfirmVisibility =
  | { step: 'show'; start: VisibilityStart; line: VisibilityLine | null }
  | { step: 'go'; on: boolean; save: boolean; answered: boolean; expected: ExpectedVisibility; defaultState?: VisibilityDefaultLabel; kind?: HeldKind; savedNo?: true };
export type GoVisibility = Extract<ConfirmVisibility, { step: 'go' }>;

export interface ConfirmOptions {
  /** For a screen whose own tap lets people see this person (the Gate's Admit). There a stored "shown" that wasn't on the screen is put on it first. */
  visibleAtOnce?: boolean;
}

/**
 * What Confirm does with the switch. It always reads again, because the wait before the tap can be long. Nothing is saved that the owner hasn't seen, and when the
 * screen and the store disagree, private wins:
 *   - the screen says private, by the owner's own choice (set here, or stored earlier and shown here): private is saved. It is what they see.
 *   - the screen says shown and private is stored by now: the stored choice stands and is put on the screen. A tap that didn't know about it can't undo it.
 *   - the screen says shown, and by now this person is a private contact, or the saved choices were lost or won't open: that is put on the screen first, tapped or not.
 * A switch that is off because nothing could be read is not a choice, and is never saved as one.
 */
export async function confirmVisibility(shown: ShownVisibility, read: () => Promise<VisibilityStart>, opts: ConfirmOptions = {}): Promise<ConfirmVisibility> {
  const start = await read();
  const out = await decideVisibility(shown, async () => start, opts);
  // The kind comes from the read this decision stands on, whenever the owner did not tap: whatever the screen held, the write must find the same kind of contact (or nobody) that was decided on.
  const kind = shown.touched ? undefined : start.held;
  // A saved No the screen was filled from travels with the kind: the write compares it again inside its commit (untouched only: a tap is its own answer).
  return out.step === 'go' && kind ? { ...out, kind, ...(start.savedNo && kind === 'no-choice' ? { savedNo: true as const } : {}) } : out;
}

async function decideVisibility(shown: ShownVisibility, read: () => Promise<VisibilityStart>, opts: ConfirmOptions): Promise<ConfirmVisibility> {
  const start = await read();
  const { expected } = start;
  const show = (line: VisibilityLine | null): ConfirmVisibility => ({ step: 'show', start, line: standingLine(shownFrom(start)) ? null : line });
  // Somebody who already is a contact and was never answered for: nothing the screen holds is the owner's answer unless they TAPPED it. The switch can't be moved for them, so an untouched
  // screen writes nothing on the contact (at the Gate the arrival still leaves); a tap to off saves private; what showed ON is put on the screen again.
  const noChoice = start.held === 'no-choice';
  if (!shown.known) {
    const goesOn = start.stored && !(opts.visibleAtOnce && start.visible);
    return goesOn ? { step: 'go', on: start.visible, save: false, answered: !noChoice, expected } : show('UNLOCKED_CHECK');
  }
  // The screen was filled from somebody who already is a contact, and nobody could tap (the switch is locked for them). If they are not the same kind of contact now (gone, shown, or the other kind),
  // the sentence on the screen is no longer true and nothing the owner did is an answer: nothing is saved and the screen is drawn again.
  // Which sentence is true: they are shown now ('on': a different choice was saved), or they are gone (nothing was saved: removed). The other kind has its standing line, and show() leaves the message out under it.
  if (shown.from?.onlyOnCard && !(start.onlyOnCard && start.held === shown.from.held)) return show(start.onlyOnCard ? null : start.expected === 'on' ? 'CHOICE_CHANGED' : 'CONTACT_REMOVED');
  // Same kind of contact, but a saved No appeared or went since the screen was drawn: the line under the switch (kept private / haven't chosen yet) is no longer true, so it is drawn again. An owner who tapped has answered.
  if (shown.from?.onlyOnCard && !shown.touched && !!shown.from.savedNo !== !!start.savedNo) return show(null);
  if (noChoice) {
    if (shown.on) return show('CHOICE_CHANGED');
    return { step: 'go', on: false, save: shown.touched, answered: shown.touched, expected };
  }
  // THE DEFAULT is taken only by somebody nothing was ever answered for: never tapped, nothing stored when the screen was filled AND nothing stored now (a private choice whose 30 days
  // ended between the screen and the tap was still an answer on the screen), and the same default on the screen and now. A default that moved is put on the screen first.
  if (!shown.touched && shown.from?.expected === 'none' && shown.from.defaultState !== undefined && expected === 'none' && start.defaultState !== undefined) {
    if (shown.from.defaultState !== start.defaultState) return show(null);
    return { step: 'go', on: start.visible, save: false, answered: false, expected, defaultState: start.defaultState };
  }
  // Saved choices that won't open since the screen was filled, for somebody the screen held NO answer for (nothing stored, or choices lost earlier), and the owner has not tapped: they were never
  // told ("can't be read"), so nothing is saved and the screen is drawn again with that line. A saved private choice that was on the screen is the owner's answer and still goes on.
  const heldNoAnswer = !shown.from || shown.from.expected === 'none' || shown.from.expected === 'off-default';
  if (expected === 'damaged' && heldNoAnswer && !shown.touched) return show(null);
  if (shown.on === start.visible) return { step: 'go', on: shown.on, save: !start.stored, answered: true, expected };
  // Off because nothing was ever answered, and nobody tapped: that is not the owner's No, so it never overwrites an answer that was saved meanwhile.
  if (!shown.on && !shown.touched && heldNoAnswer && start.stored) return show('CHOICE_CHANGED');
  if (!shown.on) return { step: 'go', on: false, save: true, answered: true, expected };
  const unseen = !!start.onlyOnCard || (!start.stored && shown.from?.expected !== expected);
  const tappedAgainstThis = shown.from?.stored === true && shown.from.visible === start.visible;
  if (!unseen && shown.touched && (!start.stored || tappedAgainstThis)) return { step: 'go', on: true, save: true, answered: true, expected };
  return show(start.stored ? 'CHOICE_CHANGED' : null);
}

export interface SettleSteps extends ConfirmOptions {
  read(): Promise<VisibilityStart>;
  /** Asked after every read: is this still the same screen, for the same owner? False = stop, and nothing is written. */
  still(): Promise<boolean>;
  /** Everything this tap writes about the switch. It rejects when nothing was written. */
  write(go: GoVisibility): Promise<unknown>;
}

/** 'unread' = nothing could be read, so the value on the screen may be wrong. 'unsaved' = read, but not written. 'stopped' = `still` said no. */
export type SettledVisibility =
  | { step: 'show'; start: VisibilityStart; line: VisibilityLine | null }
  | { step: 'done' }
  | { step: 'stopped' }
  | { step: 'unread'; error: unknown }
  | { step: 'unsaved'; error: unknown };

const ROUNDS = 3;

/**
 * One tap, from the read to the write. When the write answers that the stored choice changed in between, nothing was written, and the same rule is applied to what is stored
 * now. That usually ends in 'show'. It can't go on for ever: after the last round it is a save that failed.
 */
export async function settleVisibility(shown: ShownVisibility, steps: SettleSteps): Promise<SettledVisibility> {
  for (let round = 1; ; round += 1) {
    let next: ConfirmVisibility;
    try {
      next = await confirmVisibility(shown, () => steps.read(), steps);
      if (!(await steps.still())) return { step: 'stopped' };
    } catch (error) {
      return { step: 'unread', error };
    }
    if (next.step === 'show') return next;
    try {
      await steps.write(next);
      return { step: 'done' };
    } catch (error) {
      if (codeOf(error) !== 'choice-changed' || round >= ROUNDS) return { step: 'unsaved', error };
    }
  }
}

/** This device's keys changed since this tab unlocked. Nothing was written, and no retry in this tab can work: it has to lock and start again. */
export const isStaleTab = (e: unknown): boolean => codeOf(e) === 'key-epoch-moved';
