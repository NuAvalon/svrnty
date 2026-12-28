// Copy for the owner's own sealed data (card, drafts, method history). The words are the copy owner's; tests pin them (owner-data-wiring.test.ts W7).
import type { OwnerRowState } from '@/lib/identity/owner-data';
import type { SetAsideRow } from '@/lib/identity/owner-data-rows';

export const OWNER_DATA_COPY = {
  /** The card while its sealed copy is being opened, right after unlock. Editing is off. */
  opening: 'Opening your card…',
  /** A sealed copy this session can't open (or can't prove is this owner's). Editing is off; nothing is written; the old copy is kept (M4: true only while nothing is written). */
  cantOpen: "Your card can't be opened on this device right now. Nothing has been changed or lost.",
  /** Home, Share and Grow, in the place of the lens picker, when the card can't be opened here. */
  lensesCantOpen: "Your card can't be opened on this device, so you can't choose a lens here.",
  /** The same on the home card when a new card can be started: only then, because the button is what it points to. */
  lensesCantOpenStartOver: "Your card can't be opened on this device, so you can't choose a lens here. You can start a new card under Lenses & vault.",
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

/**
 * Starting over with a record that can't be opened. The words never say "damaged": it could be another passphrase. The cost stands before the tap. "Starts empty" is not said,
 * because an old readable copy on the device goes into the new record.
 */
export const START_OVER_COPY: Record<SetAsideRow, Record<'offer' | 'action' | 'done' | 'kept' | 'remove' | 'removeConfirm' | 'removed' | 'cantRead', string>> = {
  'method-history': {
    offer: "Your change history can't be opened with this passphrase. You can start a new one. The old one stays on this device, but its entries won't be in the new one.",
    action: 'Start a new history',
    done: 'Started. New changes are kept from now on.',
    kept: "An older change history is kept on this device. It can't be opened with this passphrase.",
    remove: 'Delete the older history',
    removeConfirm: "It might still open with an earlier passphrase. Once it's deleted, it can't be brought back.",
    removed: 'The older history is deleted.',
    cantRead: "This version of the app can't read your change history.",
  },
  'local-methods': {
    offer: "Your Signal and site drafts can't be opened with this passphrase. You can start new ones. The old ones stay on this device, but what's in them won't be in the new ones.",
    action: 'Start new drafts',
    done: 'Started. You can save your details again.',
    kept: "Older Signal and site drafts are kept on this device. They can't be opened with this passphrase.",
    remove: 'Delete the older drafts',
    removeConfirm: "They might still open with an earlier passphrase. Once they're deleted, they can't be brought back.",
    removed: 'The older drafts are deleted.',
    cantRead: "This version of the app can't read your Signal and site drafts.",
  },
  'owner-card': {
    offer: "Your card can't be opened with this passphrase. You can start a new one. The old one stays on this device. Your email comes back by itself, and so do your drafts if they open; other methods and your lenses may not. The people you gave a lens to won't have one until you give it to them again, and what you sent them before stays with them.",
    action: 'Start a new card',
    done: 'Started. Check your methods and lenses, then give your people a lens again.',
    kept: "An older card is kept on this device. It can't be opened with this passphrase.",
    remove: 'Delete the older card',
    removeConfirm: "It might still open with an earlier passphrase. Once it's deleted, it can't be brought back.",
    removed: 'The older card is deleted.',
    cantRead: "This version of the app can't read your card.",
  },
};
export const START_OVER_KEYS_CHANGED = 'Nothing was changed. Your keys changed in another window. Reload svrnty, then try again.';
export const START_OVER_ALREADY = 'Nothing was changed. An older one is still kept here. Delete it first.';
export const START_OVER_NOTHING = 'Nothing was changed. Try again.';
export const START_OVER_NOT_REMOVED = 'Not deleted. Try again.';
/** One more sentence in the "Forget who I told" question while an older history is kept: nobody can take one entry out of a record that doesn't open. */
export const FORGET_ALSO_OLDER = "It also deletes the older change history kept on this device, with all its entries, because it may hold the same names. That can't be undone.";

/** What the "Forget who I told" question adds. It promises to delete an older history only when one was seen: only that record goes. */
export function forgetAlso(older: unknown): string {
  return older ? ` ${FORGET_ALSO_OLDER}` : '';
}
/** The names are gone from the history, but a later write of the same Forget failed. Trying again ends it. */
export const FORGET_NOT_FINISHED = "Forgetting didn't finish. Try again.";
/** The list was emptied, and an older history is still kept. */
export const FORGET_OLDER_KEPT = "Who you told: forgotten here. The older change history wasn't deleted, and it may hold the same names.";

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
