// Copy for the owner's own sealed data (card, drafts, method history). The words are the copy owner's; tests pin them (owner-data-wiring.test.ts W7).
import type { OwnerRowState } from '@/lib/identity/owner-data';

export const OWNER_DATA_COPY = {
  /** The card while its sealed copy is being opened, right after unlock. Editing is off. */
  opening: 'Opening your card…',
  /** A sealed copy this session can't open (or can't prove is this owner's). Editing is off; nothing is written; the old copy is kept (M4: true only while nothing is written). */
  cantOpen: "Your card can't be opened on this device right now. Nothing has been changed or lost.",
  /** Home, Share and Grow, in the place of the lens picker, when the card can't be opened here. */
  lensesCantOpen: "Your card can't be opened on this device, so you can't choose a lens here.",
  /** The sheet for a new person, before Accept, when the card can't be opened here: they are added and get no lens. */
  acceptNoLens: (name: string): string => `Your card can't be opened on this device. You can still add ${name}, without a lens.`,
  /** The Signal / site drafts, not the card: refused because they aren't open, or can't be opened here. The typed text stays in the field. */
  draftNotSavedOpening: "Not saved yet. Your Signal and site drafts aren't open right now, so your changes are kept here.",
  draftNotSavedCantOpen: "Not saved. Your Signal and site drafts can't be opened on this device, so nothing was written. Your changes are still here.",
  /** Its own line after a SAVE that landed, when the change history can't be opened here and so holds no entry for it. */
  changeNotRecorded: "svrnty couldn't add this change to your change history.",
  /** A save refused while the card isn't open: still opening, or locked (the two can't be told apart here, so no "in a moment"). The typed text stays in the field. */
  notSavedOpening: "Not saved yet. Your card isn't open right now, so your changes are kept here.",
  /** A save refused because the card can't be opened here. The typed text stays in the field. */
  notSavedCantOpen: "Not saved. Your card can't be opened on this device right now, so nothing was written. Your changes are still here.",
  /** A sealed write that COMMITTED (shown only after it does). "Unlock svrnty", not "passphrase": device unlock (face or fingerprint) also opens it. */
  savedLocked: 'Saved on this device and locked. It opens only when you unlock svrnty.',
  /** M7: a card change decided on an older card than the one stored (another window saved first): refused, and the card reloads. */
  cardChangedElsewhere: 'Not saved: your card changed in another window. Reload to see the latest, then make your change again.',
  /** Any other card write that didn't land (a lock, a failed write). Names no cause; true because a write that doesn't commit leaves the stored card as it was. */
  cardNotSaved: "Not saved. Your stored card wasn't changed.",
  /** The history panel and the restore, when the history isn't open (still opening or locked) or can't be opened here. Never "none yet": that is only for an open, empty history. */
  historyNotOpen: "Your change history isn't open right now.",
  historyCantOpen: "Your change history can't be opened on this device right now.",
  restoreNotOpen: "Not restored. Your change history isn't open right now, so nothing was changed.",
  restoreCantOpen: "Not restored. Your change history can't be opened on this device right now, so nothing was changed.",
  /** Its own line under the result of a send that really went out, when the history can't be opened here and so holds no entry for it. */
  recordNotKept: "svrnty couldn't keep the record of who was told.",
  /** A send refused because the HISTORY is locked or still loading. (When the signal / site drafts are what is not open, the card lines fit.) */
  sendNotOpen: "Not sent. Your change history isn't open right now.",
  forgetAction: 'Forget who I told',
  forgetConfirm: "This removes the list of people you told about this change. The change itself stays. Your contacts aren't told anything.",
  told: (n: number): string => `told ${n} ${n === 1 ? 'person' : 'people'}`,
  forgotten: 'who you told: forgotten',
} as const;

/** The panel's line for a history that is not 'ok'. */
export function historyClosedLine(state: OwnerRowState): string {
  return state === 'unreadable' || state === 'unverified' ? OWNER_DATA_COPY.historyCantOpen : OWNER_DATA_COPY.historyNotOpen;
}
/** The restore's line for a history that is not 'ok'. */
export function restoreClosedLine(state: OwnerRowState): string {
  return state === 'unreadable' || state === 'unverified' ? OWNER_DATA_COPY.restoreCantOpen : OWNER_DATA_COPY.restoreNotOpen;
}

/** The refused line for the Signal / site drafts. */
export function refusedDraftLine(state: OwnerRowState): string {
  return state === 'not-loaded' ? OWNER_DATA_COPY.draftNotSavedOpening : OWNER_DATA_COPY.draftNotSavedCantOpen;
}

/** The refused-save line for a row that is not open: still opening or locked, or can't be opened here (unreadable, or not proven to be this owner's). */
export function refusedSaveLine(state: OwnerRowState): string {
  return state === 'not-loaded' ? OWNER_DATA_COPY.notSavedOpening : OWNER_DATA_COPY.notSavedCantOpen;
}
