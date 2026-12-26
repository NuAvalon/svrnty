export class BlockListUnreadableError extends Error {
  readonly code = 'block-list-unreadable' as const;
  constructor() { super('Cannot preserve the block because the list is unreadable'); }
}

/** A Remove of a blocked entry that holds only the start of an id: the list can't name it, so the block would be gone with the entry. */
export class BlockNotListableError extends Error {
  readonly code = 'block-not-listable' as const;
  constructor() { super('Cannot preserve the block because the entry has no full id'); }
}

/** An Admit refused because of the owner's block list. Nothing was written. 'cannot-tell': the person was blocked or removed before, and this device can't check which. */
export class AdmitBlockedError extends Error {
  readonly code = 'admit-blocked' as const;
  constructor(readonly standing: 'on-list' | 'cannot-tell' | 'no-list') { super(`the admit was refused by the block list (${standing}); nothing was written`); this.name = 'AdmitBlockedError'; }
}
/** An add by hand or from a card refused because of the owner's block list. Nothing was written. `person` is the id the card's keys give: the Unblock beside the refusal is for them. */
export class AddBlockedError extends Error {
  readonly code = 'add-blocked' as const;
  constructor(readonly standing: 'on-list' | 'cannot-tell' | 'no-list', readonly person: string) { super(`the add was refused by the block list (${standing}); nothing was written`); this.name = 'AddBlockedError'; }
}

/** How an Unblock ended. 'done': off the list (or there is none) and the flag is gone. 'unchecked': the flag is gone, but the list doesn't open, so they may still be on it. 'unchanged': the list write
 *  didn't land, so the flag was left alone. 'still-blocked': the flag write didn't land, and the flag still blocks. */
export type UnblockEnd = 'done' | 'unchecked' | 'unchanged' | 'still-blocked';
/** Thrown by a screen AFTER it has refreshed, when an Unblock did not end as 'done'. */
export class UnblockUnfinishedError extends Error {
  readonly code = 'unblock-unfinished' as const;
  constructor(readonly end: Exclude<UnblockEnd, 'done'>) { super(`unblock unfinished (${end})`); this.name = 'UnblockUnfinishedError'; }
}

export const ADD_BLOCK_COPY = {
  onList: "You can't add this person. They were blocked previously. Unblock them before you add them again.",
  cannotTell: "svrnty can't check your block list on this phone, so it can't tell whether this person is on it. They can't be added until it can check.",
  noList: "svrnty has no block list on this phone, so it can't tell whether you blocked this person before or only removed them. To be safe, they can't be added.",
  /** Added, although the list couldn't be asked: nothing here says they were ever blocked or removed. */
  addedUnchecked: "Added. svrnty couldn't check your block list on this phone, so if you blocked this person before, it couldn't see that.",
  addedNoList: "Added. svrnty has no block list on this phone, so if you blocked this person before, it couldn't see that.",
  unblock: 'Unblock',
  /** Each names the button its own screen has. */
  unblockedTyped: 'Unblocked. Tap Add as Known to add them.',
  unblockedCard: 'Unblocked. Tap Verify & Import to add them.',
  unblockedNowAccept: 'Unblocked. Tap Accept to add them.',
  unblockedAlreadyHere: "Unblocked. They're in your contacts already.",
  /** The block sits on an old entry that names somebody else as well: only the contact screen shows whose it is. */
  otherEntry: "Unblocking didn't finish. An older entry in your contacts is filed under someone else as well, so it wasn't changed here. Open your contacts to check it.",
} as const;
const UNBLOCK_COPY: Record<Exclude<UnblockEnd, 'done'>, string> = {
  unchecked: "Unblocked on this contact. svrnty can't check your block list on this phone, so they may still be refused until it can check.",
  unchanged: "Unblocking didn't finish, and nothing was changed. Try Unblock again.",
  'still-blocked': "Unblocking didn't finish, so they're still blocked. Try Unblock again.",
};
export const addBlockedMessage = (e: unknown): string | null => (e instanceof AddBlockedError ? ({ 'on-list': ADD_BLOCK_COPY.onList, 'cannot-tell': ADD_BLOCK_COPY.cannotTell, 'no-list': ADD_BLOCK_COPY.noList }[e.standing]) : null);
export const unblockUnfinishedMessage = (e: unknown): string | null => (e instanceof UnblockUnfinishedError ? UNBLOCK_COPY[e.end] : null);
/** The invite screen's Accept: the owner adds the person who invited them, so a refusal by the list has the add's words, not the Gate's. */
export const acceptBlockedMessage = (e: unknown): string | null => (e instanceof AdmitBlockedError ? ({ 'on-list': ADD_BLOCK_COPY.onList, 'cannot-tell': ADD_BLOCK_COPY.cannotTell, 'no-list': ADD_BLOCK_COPY.noList }[e.standing]) : null);
export const ADMIT_BLOCK_COPY = {
  onList: "This person is on your block list, so they can't be admitted.",
  cannotTell: "svrnty can't check your block list on this phone, so it can't tell whether this person is on it. They can't be admitted until it can check.",
  /** The same refusal where there is no list at all: an identity from before it existed, or a restore with the recovery words alone. */
  noList: "svrnty has no block list on this phone, so it can't tell whether you blocked this person before or only removed them. To be safe, they can't be admitted.",
  /** Before the tap, for somebody who can be let in although the list can't be asked. */
  beforeTap: "svrnty can't check your block list on this phone. If you blocked this person before, it can't see that now.",
  beforeTapNoList: "svrnty has no block list on this phone. If you blocked this person before, it can't see that now.",
} as const;
export const admitBlockedMessage = (e: unknown): string | null => (e instanceof AdmitBlockedError ? ({ 'on-list': ADMIT_BLOCK_COPY.onList, 'cannot-tell': ADMIT_BLOCK_COPY.cannotTell, 'no-list': ADMIT_BLOCK_COPY.noList }[e.standing]) : null);
