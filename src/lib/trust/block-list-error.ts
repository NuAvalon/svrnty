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
