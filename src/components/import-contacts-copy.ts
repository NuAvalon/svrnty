// src/components/import-contacts-copy.ts
// What the "import contacts from a .vcf file" dialog says when it fails (copy ledger rows 232c and 256). The rule is the code-only rule: a screen sentence is chosen by the SITE, and an error's own
// text is never shown. An unknown error is logged by its class name and code only (error-tag), never its message. A blocked database upgrade (another tab holds the database) keeps its own sentence.
//   - Reading the file: the file is read and parsed. Nothing is written.
//   - Reading the book to compare with: the contacts already in the book are read. Nothing is written, so "nothing was imported" is true; the usual cause is a locked session, which "try again" alone would not fix.
//   - Importing: several writes in a row, so some contacts may already be in the book. This is the contact book's own import sentence, imported and not retyped.
// What can reach each catch (checked against the code): reading the file = the browser's file read; reading the book = the book read; importing = a locked session, a store conflict (that contact is not written), a storage
// error. A vCard never carries a public key, so the typed binding refusal of addContact cannot happen here; the test pins that, so a future change that parses a key must map it first.
// Run: npx tsx --test src/components/import-contacts-copy.test.ts
import { errorTag } from '@/lib/error-tag';
import { dbUpgradeBlockedMessage } from '@/lib/db-upgrade-blocked';
import { CONTACT_IO_MESSAGES } from '@/lib/contacts/contact-io-errors';
import { FILE_TOO_LARGE_MESSAGE, FileTooLarge } from '@/lib/sync/cloud/within';

export const VCF_READ_FAILED = "That file couldn't be read. Make sure it's a .vcf contacts file and try again.";
export const VCF_BOOK_READ_FAILED = "Your contacts couldn't be read to compare with this file, so nothing was imported. Check that your identity is unlocked, then try again.";

/** The sentence for a file that could not be read: the blocked-upgrade sentence for that coded stop, else the fixed one (the real error is logged by tag only). */
export function vcfReadFailureMessage(err: unknown): string {
  if (err instanceof FileTooLarge) return FILE_TOO_LARGE_MESSAGE;
  const blocked = dbUpgradeBlockedMessage(err);
  if (blocked !== null) return blocked;
  console.error('Contacts file read failed:', errorTag(err));
  return VCF_READ_FAILED;
}

/** The sentence for the book that could not be read to compare with: the blocked-upgrade sentence for that coded stop, else the fixed one (the real error is logged by tag only). */
export function vcfBookReadFailureMessage(err: unknown): string {
  const blocked = dbUpgradeBlockedMessage(err);
  if (blocked !== null) return blocked;
  console.error('Contacts book read failed:', errorTag(err));
  return VCF_BOOK_READ_FAILED;
}

/** How far the adding of new contacts got: `done` are written and stay, `total` were to be added. */
export interface AddProgress { done: number; total: number }

/**
 * The sentence for an import that stopped part-way: the blocked-upgrade sentence for that coded stop; the count when it stopped between two groups of new contacts, because then the count is known;
 * else the contact book's own import sentence (the real error is logged by tag only).
 */
export function vcfImportFailureMessage(err: unknown, at?: AddProgress): string {
  const blocked = dbUpgradeBlockedMessage(err);
  if (blocked !== null) return blocked;
  console.error('Contacts import failed:', errorTag(err));
  if (at && at.done > 0 && at.done < at.total) {
    return `Stopped after ${at.done} of ${at.total}. ${at.done === 1 ? 'The one added is' : `The ${at.done} added are`} kept. Import the file again to add the rest; any added as separate contacts will be added again.`;
  }
  return CONTACT_IO_MESSAGES.importUnknown;
}

/** While new contacts are written: only what is written counts. */
export const vcfProgressLine = (at: AddProgress): string => `Adding contacts: ${at.done} of ${at.total}`;

/** What an import did, one line for each thing that happened to somebody. `separate` = kept apart from the people they might be. */
export function vcfDoneLines(n: { added: number; merged: number; separate: number }): string[] {
  const lines: string[] = [];
  if (n.added > 0) lines.push(`Added ${n.added} new contact${n.added === 1 ? '' : 's'}.`);
  if (n.merged > 0) lines.push(`${n.merged} ${n.merged === 1 ? 'was' : 'were'} already in your book.`);
  if (n.separate === 1) lines.push("1 was added as a separate contact, because it matched more than one person or would add a new number, email or handle to a trusted contact. Importing this file again adds it again.");
  if (n.separate > 1) lines.push(`${n.separate} were added as separate contacts, because each matched more than one person or would add a new number, email or handle to a trusted contact. Importing this file again adds them again.`);
  return lines;
}

/** How many rows of a long list are drawn. Everybody is imported, drawn or not. */
export const VCF_ROWS_SHOWN = 100;

/** The line under a list that is longer than what is drawn, or null. A row of the first list is merged into somebody; a row of the second is added. */
export function vcfMoreLine(shown: number, total: number, list: 'merge' | 'review'): string | null {
  if (total <= shown) return null;
  return `Showing ${shown} of ${total}. Import ${list === 'merge' ? 'updates' : 'takes'} all ${total}.`;
}

/** The rows that are drawn: every row to warn about, however many, and then others up to the limit. The order is otherwise the file's. */
export function vcfRowsShown<T>(rows: readonly T[], warn: (row: T) => boolean): T[] {
  if (rows.length <= VCF_ROWS_SHOWN) return [...rows];
  const warned = rows.filter(warn);
  return [...warned, ...rows.filter((r) => !warn(r)).slice(0, Math.max(0, VCF_ROWS_SHOWN - warned.length))];
}
