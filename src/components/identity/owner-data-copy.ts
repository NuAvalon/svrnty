// #1081 copy for the owner's own sealed data (card, drafts, method history). The words are the copy owner's; tests pin them (owner-data-wiring.test.ts W7).
import type { OwnerRowState } from '@/lib/identity/owner-data';

export const OWNER_DATA_COPY = {
  /** The card while its sealed copy is being opened, right after unlock. Editing is off. */
  opening: 'Opening your card…',
  /** A sealed copy this session can't open (or can't prove is this owner's). Editing is off; nothing is written; the old copy is kept (M4: true only while nothing is written). */
  cantOpen: "Your card can't be opened on this device right now. Nothing has been changed or lost.",
  /** A save refused while the card is still opening. The typed text stays in the field. */
  notSavedOpening: 'Not saved yet. Your card is still opening, so your changes are kept here. Save again in a moment.',
  /** A save refused because the card can't be opened here. The typed text stays in the field. */
  notSavedCantOpen: "Not saved. Your card can't be opened on this device right now, so nothing was written. Your changes are still here.",
  /** A sealed write that COMMITTED (shown only after it does). "Unlock svrnty", not "passphrase": device unlock (face or fingerprint) also opens it. */
  savedLocked: 'Saved on this device and locked. It opens only when you unlock svrnty.',
  /** M7: a card change decided on an older card than the one stored (another window saved first): refused, and the card reloads. */
  cardChangedElsewhere: 'Not saved: your card changed in another window. Reload to see the latest, then make your change again.',
  forgetAction: 'Forget who I told',
  forgetConfirm: "This removes the list of people you told about this change. The change itself stays. Your contacts aren't told anything.",
  told: (n: number): string => `told ${n} ${n === 1 ? 'person' : 'people'}`,
  forgotten: 'who you told: forgotten',
} as const;

/** The refused-save line for a row that is not open: still opening, or can't be opened here (unreadable, or not proven to be this owner's). */
export function refusedSaveLine(state: OwnerRowState): string {
  return state === 'not-loaded' ? OWNER_DATA_COPY.notSavedOpening : OWNER_DATA_COPY.notSavedCantOpen;
}
