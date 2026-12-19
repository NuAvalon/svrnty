// src/lib/contacts/own-file-blocks.ts
// The blocked contacts of a password-protected contact file, on their way back in. Everything else in that file goes through book-import.ts unchanged, and so does a plain pasted file:
// there nothing about blocking is read, because anyone can hand you one.
//
//   - Somebody who is NOT in the book is stored blocked in the same write that creates them, so there is no moment in which they are an open contact. Then the Block is finished the way a tap
//     on Block finishes it (latch, flag, suppression record). If that second half does not finish, they are still refused, and the repair at the next unlock completes it.
//   - Somebody who IS in the book is left exactly as they are, open or blocked. The owner the file names proves nothing, so a file could otherwise block the owner's friends. Only the owner's
//     full backup may tighten an entry that is here. Who is here is asked the way the gate asks it (personRows: every saved row of the person, also an old one whose keys can't be read any
//     more), and BEFORE anything is added: a second, blocked row would shut a friend out.
//   - One mark is enough for the PERSON: every entry of theirs in the file comes this way, also one without a mark, and also when the marked one has no keys. So an entry that fails never
//     leaves them open through another one.
//
// What stays: a file from somebody else can still bring in a person who is not here yet, blocked. So the screen says how many came in blocked, and they stand in the list of blocked contacts.
// Pure: the store is handed in (own-file-blocks-wiring.ts binds the real one).
// Run: npx tsx --test src/lib/contacts/own-file-blocks.test.ts

import { isContactBlocked } from '@/components/trust-actions/trust-actions';
import { admitPerson, blockedPersonIndex, personRows } from '@/lib/trust/admit-person';
import { importContactBook, MAX_CONTACTS_PER_FILE, type ImportedContact, type ImportSummary } from './book-import';

type Row = { id: string; blocked?: boolean; metadata?: { blocked?: boolean } };

/** Does this entry of the file carry the mark? Any value but an absent, false or null one counts: a doubt never opens a door. */
const marked = (entry: unknown): boolean => {
  const mark = typeof entry === 'object' && entry !== null ? (entry as { blocked?: unknown }).blocked : undefined;
  return mark !== undefined && mark !== null && mark !== false;
};

/** The id an entry names, as it stands there; '' when it names none. */
const idOf = (entry: unknown): string => {
  const id = typeof entry === 'object' && entry !== null ? (entry as { fingerprint?: unknown }).fingerprint : undefined;
  return typeof id === 'string' ? id : '';
};

/** Does an entry belong to somebody these entries mark? The app's own rule for "the same person" (any spelling, or the start of the id). */
function markedPeople(file: readonly unknown[]): (entry: unknown) => boolean {
  const shut = blockedPersonIndex(file.filter(marked).map((e) => ({ fingerprint: idOf(e), blocked: true })));
  return (entry) => marked(entry) || shut({ fingerprint: idOf(entry) });
}

/** How many people the file marks, also those that can never be brought in. Somebody marked twice counts once; an entry that names nobody counts by itself. */
export function countBlocked(entries: readonly unknown[]): number {
  const ids = entries.filter(marked).map(idOf);
  return new Set(ids.filter((id) => id !== '')).size + ids.filter((id) => id === '').length;
}

/**
 * The entries to import in two lists: everybody the FILE marks, and the rest. `file` is the whole file, because a marked entry without keys is not among the ones to import and its mark
 * still counts. A file over the import's cap is not split, so the import refuses it whole.
 */
export function splitBlocked(entries: unknown[], file: readonly unknown[] = entries): { blocked: unknown[]; open: unknown[] } {
  if (entries.length > MAX_CONTACTS_PER_FILE) return { blocked: [], open: entries };
  const isMarked = markedPeople(file);
  return { blocked: entries.filter(isMarked), open: entries.filter((e) => !isMarked(e)) };
}

export interface BlockedPorts {
  /** Every saved row of the owner's book. Read once, before anything is added. */
  book(): Promise<readonly unknown[]>;
  find(fingerprint: string): Promise<Row | null>;
  /** Creates the contact ALREADY blocked, or returns the entry the book holds for this person, unchanged. */
  addBlocked(contact: ImportedContact): Promise<Row>;
  /** The rest of a Block for a row that is stored blocked. Says whether it finished; may throw. */
  finishBlock(row: Row, fingerprint: string): Promise<boolean>;
}

export interface BlockedImport {
  summary: ImportSummary;
  /** New contacts that came in blocked. */
  cameIn: number;
  /** Of those, the ones whose Block did not finish (they are refused, and the repair completes it). */
  unfinished: number;
  /** Blocked in the file, an open contact here: left as they are. */
  leftOpen: number;
  /** Blocked in the file and not brought in at all (no keys, or refused by the store). */
  notBrought: number;
}

/** `total` is how many people the file marks (countBlocked), also those the caller did not hand over because they carry no keys. */
export async function importBlocked(entries: unknown[], total: number, ports: BlockedPorts): Promise<BlockedImport> {
  let cameIn = 0, unfinished = 0, leftOpen = 0;
  const book = entries.length === 0 ? [] : await ports.book();
  const settled = new Set<string>(); // the people this file has been answered for
  const summary = await importContactBook(entries, async (contact) => {
    const id = contact.fingerprint;
    if (settled.has(id)) return 'existing';
    if (personRows(book, id).length > 0) { // here, by any saved row: nothing is added
      settled.add(id);
      if (admitPerson(book, id)) leftOpen += 1;
      return 'existing';
    }
    const before = await ports.find(id);
    const row = await ports.addBlocked(contact); // checks the binding first, so a mismatch still throws
    settled.add(id);
    if (before || !isContactBlocked(row)) { // the second half: somebody else's add of the same person won, and that entry is theirs
      if (!isContactBlocked(row)) leftOpen += 1;
      return 'existing';
    }
    cameIn += 1;
    const finished = await ports.finishBlock(row, id).catch(() => false);
    if (!finished) unfinished += 1;
    return 'added';
  });
  return { summary, cameIn, unfinished, leftOpen, notBrought: Math.max(0, total - settled.size) };
}

/** The two halves of one file as one summary, for the line the dialog already shows. */
export function joinSummaries(a: ImportSummary, b: ImportSummary): ImportSummary {
  return { total: a.total + b.total, added: a.added + b.added, existing: a.existing + b.existing, failed: [...a.failed, ...b.failed], ...(a.refused || b.refused ? { refused: a.refused ?? b.refused } : {}) };
}

/** What the import says about the blocked contacts: numbers only, one sentence for each that is not zero, or null. */
export function blockedImportNote({ cameIn, unfinished, leftOpen, notBrought }: Omit<BlockedImport, 'summary'>): string | null {
  const lines = [
    cameIn === 0 ? null : cameIn === 1
      ? "1 contact came in blocked. They're in your blocked list, where you can unblock them. If you didn't block them yourself, check that this file is yours."
      : `${cameIn} contacts came in blocked. They're in your blocked list, where you can unblock them. If you didn't block them yourself, check that this file is yours.`,
    unfinished === 0 ? null : `${unfinished === 1 ? 'A Block' : `${unfinished} Blocks`} didn't finish. The app tries again the next time you unlock it.`,
    leftOpen === 0 ? null : leftOpen === 1
      ? '1 contact is marked blocked in this file but is already in your contacts here. They stay as they are, not blocked. To block them, open their card.'
      : `${leftOpen} contacts are marked blocked in this file but are already in your contacts here. They stay as they are, not blocked. To block one, open their card.`,
    notBrought === 0 ? null : notBrought === 1 ? "1 blocked contact couldn't be added, so they aren't blocked here." : `${notBrought} blocked contacts couldn't be added, so they aren't blocked here.`,
  ].filter((l): l is string => l !== null);
  return lines.length === 0 ? null : lines.join(' ');
}
