// The label of a contact in the address book: in the list, on the card, in the details and in messages about them.
// A name that is empty or only spaces is no name.
export const UNNAMED = 'Unnamed';
export const contactLabel = (name?: string | null): string => name?.trim() || UNNAMED;
