// src/lib/contacts/unreadable-rows.ts
// The refusal a book screen's write gets while a row of the owner's book does not open (it could be a blocked person's row).
// A leaf module, so the shared error-to-words mappers (contact-io-errors, safety-write) can recognise it without importing the
// store, which imports them. The words are the owner's refusal line; contact-management-copy pins that they stay equal.
export const UNREADABLE_REFUSAL_WORDS = "This can't be done while some contacts can't be opened.";

export class UnreadableContactRows extends Error {
  constructor() { super(UNREADABLE_REFUSAL_WORDS); this.name = 'UnreadableContactRows'; }
}
