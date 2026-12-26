export class BlockListUnreadableError extends Error {
  readonly code = 'block-list-unreadable' as const;
  constructor() { super('Cannot preserve the block because the list is unreadable'); }
}

/** A Remove of a blocked entry that holds only the start of an id: the list can't name it, so the block would be gone with the entry. */
export class BlockNotListableError extends Error {
  readonly code = 'block-not-listable' as const;
  constructor() { super('Cannot preserve the block because the entry has no full id'); }
}
