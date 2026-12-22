// src/lib/contacts/visibility-start.ts
// Where the switch starts for somebody who is being let in (the Gate) or added (the joiner's step): one rule for both screens.
//   - already a contact: what is stored for them
//   - not yet: the choice saved earlier for this person, or ON when there is proven to be none
// Anything that can't be read REJECTS. A failed read is "unknown", and unknown must never show or save ON. One failed read has a way out: saved choices that won't open.
import { getContactByFingerprint, isSessionUnlocked } from '../identity/client-store';
import { DEFAULT_VISIBLE, readVisibility } from './contact-visibility';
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
   * Set when this person already is a contact and is private. These screens may only make a contact more private, so the switch can't be moved here: their card can.
   * The card has a switch only for somebody with a fingerprint and a key, so this also says whether the owner can be sent there.
   */
  onlyOnCard?: 'has-switch' | 'no-switch';
}

export interface VisibilityStartDeps {
  contact(ownerFp: string, contactFp: string): Promise<{ metadata?: unknown; fingerprint?: string; public_key?: string } | null>;
  saved(person: unknown): Promise<PendingVisibility>;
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
};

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
    return { visible: false, stored: true, expected: 'off', onlyOnCard: isSvrnNetworkContact(existing) ? 'has-switch' : 'no-switch' };
  }
  let saved: PendingVisibility;
  try {
    saved = await deps.saved(person);
  } catch (e) {
    if (codeOf(e) !== 'pending-unreadable') throw e;
    return { visible: false, stored: false, expected: 'damaged' };
  }
  if (saved === 'on' || saved === 'off') return { visible: saved === 'on', stored: true, expected: saved };
  if (saved === 'none') return { visible: DEFAULT_VISIBLE, stored: false, expected: saved };
  if (saved === 'off-default') return { visible: false, stored: false, expected: saved }; // not a choice yet: the owner's tap makes it one
  throw new Error('visibility-start: unknown saved value');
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
/** Whether the owner can move the switch: not while nothing could be read, and not for a private contact. */
export const canMove = (shown: ShownVisibility): boolean => shown.known && !shown.from?.onlyOnCard;

/** The sentence that belongs to the value itself, for as long as it is on the screen. It stands alone: the two below are never shown with it. */
export type StandingLine = 'PRIVATE_CONTACT' | 'PRIVATE_CONTACT_SHORT' | 'CHOICES_UNREADABLE';
export function standingLine({ from }: ShownVisibility): StandingLine | null {
  if (from?.onlyOnCard) return from.onlyOnCard === 'has-switch' ? 'PRIVATE_CONTACT' : 'PRIVATE_CONTACT_SHORT';
  return from?.expected === 'damaged' ? 'CHOICES_UNREADABLE' : null;
}

/** Which sentence belongs under the switch while the screen waits for another tap. */
export type VisibilityLine = 'UNLOCKED_CHECK' | 'CHOICE_CHANGED';

/**
 * 'show' = put this answer on the screen and wait for the owner's tap. 'go' = carry on, saving the value first if `save` is set. `expected` is the store's
 * answer this was decided on.
 */
export type ConfirmVisibility =
  | { step: 'show'; start: VisibilityStart; line: VisibilityLine | null }
  | { step: 'go'; on: boolean; save: boolean; expected: ExpectedVisibility };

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
  const { expected } = start;
  const show = (line: VisibilityLine | null): ConfirmVisibility => ({ step: 'show', start, line: standingLine(shownFrom(start)) ? null : line });
  if (!shown.known) {
    const goesOn = start.stored && !(opts.visibleAtOnce && start.visible);
    return goesOn ? { step: 'go', on: start.visible, save: false, expected } : show('UNLOCKED_CHECK');
  }
  if (shown.on === start.visible) return { step: 'go', on: shown.on, save: !start.stored, expected };
  if (!shown.on) return { step: 'go', on: false, save: true, expected };
  const unseen = !!start.onlyOnCard || (!start.stored && shown.from?.expected !== expected);
  const tappedAgainstThis = shown.from?.stored === true && shown.from.visible === start.visible;
  if (!unseen && shown.touched && (!start.stored || tappedAgainstThis)) return { step: 'go', on: true, save: true, expected };
  return show(start.stored ? 'CHOICE_CHANGED' : null);
}

export interface SettleSteps extends ConfirmOptions {
  read(): Promise<VisibilityStart>;
  /** Asked after every read: is this still the same screen, for the same owner? False = stop, and nothing is written. */
  still(): Promise<boolean>;
  /** Everything this tap writes about the switch. It rejects when nothing was written. */
  write(go: { on: boolean; save: boolean; expected: ExpectedVisibility }): Promise<void>;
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
