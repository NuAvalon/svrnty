// Who answers for a person in one address book.
//
// A person is the id their OWN KEYS give (64 hex characters). The string a row was stored under is only a spelling of it: capitals, colons, or the first characters.
// Older builds could store one person twice, under two spellings, and rows whose keys give no id at all. So a look-up goes by the person, and these are its rules:
//   - a row whose keys give her id answers; among several a blocked one first, then the lowest row id;
//   - a row whose keys give no id stands under its stored spelling. It answers only when no row with her keys does; beside one it can only make the answer BLOCKED;
//   - somebody is also found by the exact spelling she was stored under, but never by a mere beginning of it;
//   - the answer is blocked while ANY row of the person is.
// The store reads and opens the rows, this says whose they are and decides. It is a LOOK-UP rule: a grant, a latch or a suppression entry is keyed by canonicalPersonId, never by a spelling.

import { derivedIdIfKeyMatches, normalizeFingerprintHex } from '@/lib/identity/fingerprint';
import { admitContact } from '@/lib/trust/admit-contact';

export interface PersonRow {
  /** the row's id in the book */
  id: string;
  /** the full id its keys give, or, when they give none, its stored spelling (cleaned); '' names nobody */
  person: string;
  /** true when `person` comes from the keys */
  binds: boolean;
  /** its stored spelling, lower-case hex only */
  spelled: string;
  blocked: boolean;
}

interface RowIdentity { fingerprint?: unknown; public_key?: unknown; pq_kem_public_key?: unknown; pq_sig_public_key?: unknown }

/** A stored spelling as it is compared: lower-case hex only. '' names nobody. */
export function spellingOf(fingerprint: unknown): string {
  return typeof fingerprint === 'string' ? normalizeFingerprintHex(fingerprint) : '';
}
/** The full id a row's own keys give, when they fit the spelling it carries; else null. */
export async function idFromKeys(row: RowIdentity): Promise<string | null> {
  const text = (v: unknown) => (typeof v === 'string' ? v : '');
  const spelled = spellingOf(row.fingerprint);
  return spelled ? derivedIdIfKeyMatches(spelled, text(row.public_key), { kem_public_key: text(row.pq_kem_public_key), sig_public_key: text(row.pq_sig_public_key) }) : null;
}
/** Whose row is this? `row` = the opened record. */
export async function personRowOf(id: string, row: RowIdentity): Promise<PersonRow> {
  const spelled = spellingOf(row.fingerprint);
  const derived = await idFromKeys(row);
  return { id, person: derived ?? spelled, binds: derived !== null, spelled, blocked: !admitContact(row) };
}

/** The order in which rows of one person answer (and in which they keep an index value that two of them would have). */
export function answersBefore(a: PersonRow, b: PersonRow): number {
  if (a.binds !== b.binds) return a.binds ? -1 : 1;
  if (a.blocked !== b.blocked) return a.blocked ? -1 : 1;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/** Every row of the person `asked` names (a full id or a stored spelling, cleaned), the one that answers first. Empty = nobody. */
function rowsOfPerson(rows: readonly PersonRow[], asked: string): PersonRow[] {
  if (!asked) return [];
  const people = new Set(rows.filter((r) => r.person && (r.person === asked || r.spelled === asked)).map((r) => r.person));
  const hers = rows.filter((r) => people.has(r.person));
  const spellings = new Set(hers.map((r) => r.spelled));
  return rows.filter((r) => hers.includes(r) || (!r.binds && r.spelled !== '' && spellings.has(r.spelled))).sort(answersBefore);
}

export interface PersonAnswer { id: string; blocked: boolean }

/** The row that answers for the person, and whether she is blocked. null = nobody in this book. */
export function whoAnswers(rows: readonly PersonRow[], asked: string): PersonAnswer | null {
  const hers = rowsOfPerson(rows, asked);
  return hers.length > 0 ? { id: hers[0].id, blocked: hers.some((r) => r.blocked) } : null;
}

/**
 * Before an add: is she here already? `person` is the id the new keys give, `spelled` the spelling about to be stored. Only a row with her keys counts as having her
 * (`existing`). A row with unreadable keys doesn't: the add stores her keys in a row of its own, and it starts blocked if such a row is.
 */
export function beforeAdd(rows: readonly PersonRow[], person: string, spelled: string): { existing: PersonAnswer | null; blocked: boolean } {
  const hers = rowsOfPerson(rows, person);
  if (hers[0]?.binds) return { existing: { id: hers[0].id, blocked: hers.some((r) => r.blocked) }, blocked: false };
  return { existing: null, blocked: hers.some((r) => r.blocked) || rows.some((r) => !r.binds && r.blocked && r.spelled !== '' && r.spelled === spelled) };
}
