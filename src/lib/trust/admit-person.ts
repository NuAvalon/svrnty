// src/lib/trust/admit-person.ts
// INBOUND admission for the PERSON, not the row. A Block lives on a row (admit-contact.ts reads one row's flag), but one person can be held in
// more than one row: a colon-form or re-cased row next to the canonical one, or a row that stores a 16+ hex prefix (older builds made such twins by
// accident). Admitting per row let a blocked person in through their unflagged twin, and the SENDER picks the twin: verifyNoteSender accepts any
// spelling of the key-derived id (canonicalClaimMatches), and the old lookup matched the stored spelling exactly.
//
// So admission keys on the DERIVED id (recomputed from the verified keys), never the claimed string, and reads EVERY row of that person:
//   - admitPerson: the person has at least one row and NONE of their rows is blocked.
//   - isFrozenPerson: the person has at least one row and ANY of them is blocked (held, not lost). A stranger is neither.
//   - isBlockedPerson (display): a row reads blocked if any row of its person is blocked, so the book never shows a blocked person's twin as open.
// No new state: the flag stays on the rows, and the blocked-ness of one row is still decided only by admitContact (both places a block can live).
// Pure: callers pass the owner's rows; the grouping is here so every store (browser, headless) groups the same way.
import { admitContact } from './admit-contact';
import { idFromKeys } from '@/lib/contacts/person-lookup';
import { canonicalClaimMatches, canonicalPubsFromArmoredPublicKey, normalizeFingerprintHex } from '@/lib/identity/fingerprint';

const storedIdOf = (row: unknown): string => {
  if (row == null || typeof row !== 'object') return '';
  const r = row as { fingerprint?: unknown; peer_fingerprint?: unknown }; // a book row, or a trust edge (peer_fingerprint)
  const fp = typeof r.fingerprint === 'string' && r.fingerprint !== '' ? r.fingerprint : r.peer_fingerprint;
  return typeof fp === 'string' ? fp : '';
};

/** The rows of the person whose DERIVED id is `derivedId` (64 hex; separators and case ignored). A row whose stored id matches no 64-hex id is nobody's. */
export function personRows<T>(rows: readonly T[], derivedId: string): T[] {
  const derived = normalizeFingerprintHex(derivedId);
  if (derived.length !== 64) return []; // only a full key-derived id names a person; a claimed prefix never does
  return rows.filter((r) => {
    const stored = storedIdOf(r);
    return stored !== '' && canonicalClaimMatches(stored, derived);
  });
}

export function admitPerson(rows: readonly unknown[], derivedId: string): boolean {
  const mine = personRows(rows, derivedId);
  return mine.length > 0 && mine.every((r) => admitContact(r));
}

export function isFrozenPerson(rows: readonly unknown[], derivedId: string): boolean {
  const mine = personRows(rows, derivedId);
  return mine.length > 0 && mine.some((r) => !admitContact(r));
}

/**
 * Display: does this row belong to a blocked person? Its own flag, or the flag of any row that names the same id (both 16-64 hex after normalising, and
 * the longer starts with the shorter: the same full id, or a prefix of it). Two different people whose ids share 16+ leading hex would be grouped here;
 * at 64 bits that is not a real case, and the error is toward showing blocked, never toward showing open.
 */
/** True when two stored ids name the same person by the display rule below: both 16-64 hex after normalising, and the longer starts with the shorter. */
function sameIds(a: string, b: string): boolean {
  if (a.length < 16 || a.length > 64 || b.length < 16 || b.length > 64) return false;
  return a.length >= b.length ? a.startsWith(b) : b.startsWith(a);
}

/** Every row of the person `row` belongs to (the row itself included), by the rule isBlockedPerson uses. A row with no usable id is its own person. Unblock clears all of them. */
export function samePersonRows<T>(rows: readonly T[], row: unknown): T[] {
  const a = normalizeFingerprintHex(storedIdOf(row));
  return rows.filter((r) => (r as unknown) === row || sameIds(a, normalizeFingerprintHex(storedIdOf(r))));
}

export function isBlockedPerson(rows: readonly unknown[], row: unknown): boolean {
  return blockedPersonIndex(rows)(row);
}

/**
 * isBlockedPerson for many rows of one book: the blocked ids are collected ONCE (O(blocked) per question instead of O(rows)), so a chord build or a
 * book render over n rows costs n x blocked, not n squared. Same rule as isBlockedPerson.
 */
export function blockedPersonIndex(rows: readonly unknown[]): (row: unknown) => boolean {
  const blocked = rows.filter((r) => !admitContact(r)).map((r) => normalizeFingerprintHex(storedIdOf(r))).filter((b) => b.length >= 16 && b.length <= 64);
  return (row) => {
    if (!admitContact(row)) return true;
    const a = normalizeFingerprintHex(storedIdOf(row));
    return blocked.some((b) => sameIds(a, b));
  };
}

/** The rows without anyone who is blocked: a blocked person leaves with ALL their rows. Ask it of the whole list. A list the flagged rows were already
 *  taken out of has forgotten the block, and the person's other row would read as open. */
export function withoutBlockedPeople<T>(rows: readonly T[]): T[] {
  const blockedOf = blockedPersonIndex(rows);
  return rows.filter((r) => !blockedOf(r));
}

/**
 * The person a STORED row belongs to, for a site that looks a row up before anything is verified (a contact update is verified against the
 * looked-up row's own keys, so the row's keys ARE the sender): the 64-hex id derived from the row's stored keys. If they cannot be read, the row's
 * stored id when it is a full 64-hex id; else null (the caller then judges the row alone, as before). Never throws.
 */
export async function derivedIdOfStoredRow(row: unknown): Promise<string | null> {
  if (row == null || typeof row !== 'object') return null;
  const r = row as { public_key?: unknown; pq_kem_public_key?: unknown; pq_sig_public_key?: unknown };
  if (typeof r.public_key === 'string' && typeof r.pq_kem_public_key === 'string' && typeof r.pq_sig_public_key === 'string') {
    try {
      return (await canonicalPubsFromArmoredPublicKey(r.public_key, r.pq_kem_public_key, r.pq_sig_public_key)).fingerprint;
    } catch {
      /* fall through to the stored id */
    }
  }
  // The fallback stays loose so that Block, Unblock and the admission check still reach the person's id when the stored keys can't be read.
  const stored = normalizeFingerprintHex(storedIdOf(row));
  return stored.length === 64 ? stored : null;
}

/**
 * Admission for a looked-up STORED row: its person (derivedIdOfStoredRow) over the whole book. A row with neither readable keys nor a full stored id
 * (a keyless prefix row) falls back to the display rule (blockedPersonIndex), which errs toward blocked.
 */
export async function admitsPersonOfRow(rows: readonly unknown[], row: unknown): Promise<boolean> {
  if (!admitContact(row)) return false;
  const id = await derivedIdOfStoredRow(row);
  return id ? admitPerson(rows, id) : !blockedPersonIndex(rows)(row);
}

/**
 * The rows a Block/Unblock click writes the flag on. Block: the clicked row only (admission reads every row of the person, so one
 * flag is enough). Unblock: EVERY row of the person, the clicked one first, so no twin row is left flagged (an unblock that does not unblock).
 */
export function blockFlagRowIds(rows: ReadonlyArray<{ id: string }>, clicked: { id: string; fingerprint?: string }, blocked: boolean): string[] {
  if (blocked) return [clicked.id];
  const ids = samePersonRows(rows, clicked).map((r) => r.id).filter((id) => id !== clicked.id);
  return [clicked.id, ...ids];
}

/**
 * Whose row an Unblock takes it for: the id its keys give when they fit the id it carries, else the full id it is filed under, else whatever its keys say (null = nothing readable).
 * The filed text is read loosely, so an Unblock clears the flag on every saved row of the person the owner unblocks (ids compared by the loose cleaner, a prefix of 16 hex or more counts).
 * A row filed under the person's full id is cleared whatever its keys say; a row filed under a shorter id is left alone when its keys name somebody else.
 */
async function whoseRow(row: unknown): Promise<string | null> {
  const fits = row != null && typeof row === 'object' ? await idFromKeys(row) : null;
  const filed = normalizeFingerprintHex(storedIdOf(row));
  return fits ?? (filed.length === 64 ? filed : derivedIdOfStoredRow(row));
}

/**
 * Does this row carry a Block of `person` (a full 64-hex id)? The row's own flag, and the person by any reading a Block or an Unblock uses: the id its keys give, the full id it is filed
 * under, or, when neither can be read, a saved text that names them. For whoever asks "is this person blocked in the book" with a proven id. One flag on any row is enough.
 */
export async function rowBlocksPerson(row: unknown, person: string): Promise<boolean> {
  if (admitContact(row)) return false;
  const ids = await personIdsOfRow(row);
  return ids.length > 0 ? ids.includes(person) : personRows([row], person).length > 0;
}

/** Every full id this row stands for: the one its keys give and the one it is filed under. Nearly always one; two when the keys and the filed id name different people; none when only a part of an id is left. */
export async function personIdsOfRow(row: unknown): Promise<string[]> {
  return [...new Set([await derivedIdOfStoredRow(row), await whoseRow(row)])].filter((id): id is string => id !== null);
}

/**
 * The blocked entries that keep `person` out, told apart by WHOSE entry an Unblock takes each for: `own` is one of theirs (its Unblock opens this person). `others`: an old entry that also names somebody
 * else counts as that other person's, so its Unblock would open them, and the owner didn't ask for that.
 */
export async function blockedEntriesOf<T extends { id: string }>(rows: readonly T[], person: string): Promise<{ own: T | null; others: boolean }> {
  let own: T | null = null;
  let others = false;
  for (const r of rows) {
    if (!(await rowBlocksPerson(r, person))) continue;
    const whose = await whoseRow(r);
    if (whose === null || whose === person) own ??= r;
    else others = true;
  }
  return { own, others };
}

/** True for a blocked row that keeps people out only by the START of an id: no block list can hold it, because a list names full ids. */
export async function blocksByPrefixOnly(row: unknown): Promise<boolean> {
  return !admitContact(row) && normalizeFingerprintHex(storedIdOf(row)).length >= 16 && (await personIdsOfRow(row)).length === 0;
}

/**
 * The rows an Unblock click clears: every row of the person by the display rule (blockFlagRowIds), but a row whose KEYS name a
 * different person than the clicked row's keys is left alone, so a legacy short row that only shares a prefix can never have its Block lifted by
 * someone else's Unblock. A row filed under a person's FULL id whose keys don't fit that id (unreadable, or somebody else's) is that person's: it keeps them blocked, and it can't
 * authenticate anything. A row without readable keys stays in for the same reason. The clicked row always stays first.
 */
export async function unblockRowIds(rows: ReadonlyArray<{ id: string }>, clicked: { id: string; fingerprint?: string }): Promise<string[]> {
  const ids = blockFlagRowIds(rows, clicked, false);
  const byId = new Map(rows.map((r) => [r.id, r] as const));
  const mine = await whoseRow(byId.get(clicked.id) ?? clicked);
  const out: string[] = [];
  for (const id of ids) {
    if (id === clicked.id || mine === null) { out.push(id); continue; }
    const theirs = await whoseRow(byId.get(id));
    if (theirs === null || theirs === mine) out.push(id);
  }
  return out;
}
