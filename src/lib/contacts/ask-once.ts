// The ask-once question for contacts from before the visibility setting existed. PURE: the owner's rows in, the patches to write and typed results out. Nothing here reads or writes a store;
// the write that applies the patches (every one or none) lives in the store, and the screen only draws what these results say.
//   - Who is asked: a PERSON (all their rows) with no answer on any row, no old private mark on any row, no "private" saved for them at the Gate, and not blocked. 'pending' is a stored value, not
//     "never asked": those people are never in it.
//   - The set is fixed when the question is drawn. At the save every person is read fresh: anybody who has an answer now keeps it, and a blocked person is never written (shown least of all).
//   - Afterwards the answer is judged from what is STORED, exceptions included: SAVED only when every person in the set holds the answer just given.
import { admitContact } from '@/lib/trust/admit-contact';
import { blockedPersonIndex, samePersonRows } from '@/lib/trust/admit-person';
import { applyVisibility, readKnowChoice, readsLegacyPrivate, readVisibility } from './contact-visibility';

/** A contact row as far as this question reads it. */
export interface AskOnceRow {
  id: string;
  fingerprint?: unknown;
  peer_fingerprint?: unknown;
  metadata?: unknown;
  blocked?: unknown;
}

/** One person in the set: the key the screen uses for the exceptions list, and the ids of the rows the person had when it was drawn. */
export interface AskOncePerson {
  readonly key: string;
  readonly rowIds: readonly string[];
}
export type AskOnceSet = readonly AskOncePerson[];
export type AskOnceAnswer = 'yes' | 'no';

/** Whether a "private" is saved for the person this row belongs to (the saved choices of the Gate). The store reads that record; a record that will not open is the caller's to refuse, never "no". */
export type HasSavedNo = (row: AskOnceRow) => boolean;
const noSavedNo: HasSavedNo = () => false;

/** After "Not now" the question waits this long. */
export const NOT_NOW_WAIT_MS = 72 * 3_600_000;

/** Never answered: no know_choice, no old private mark, and nothing unreadable. The ONE test of "from before the setting". */
const neverAnswered = (r: AskOnceRow): boolean => {
  const md = r.metadata;
  const off = readVisibility(md) === 'hidden';
  return readKnowChoice(md) === 'unasked' && !readsLegacyPrivate(md) && off;
};

/** The people to ask: every row of the person qualifies, and none of them is blocked. Book order; a person is listed once. */
export function drawAskOnce(rows: readonly AskOnceRow[], hasSavedNo: HasSavedNo = noSavedNo): AskOncePerson[] {
  const seen = new Set<string>();
  const out: AskOncePerson[] = [];
  const blocked = blockedPersonIndex(rows);
  for (const r of rows) {
    if (seen.has(r.id)) continue;
    const group = samePersonRows(rows, r);
    group.forEach((g) => seen.add(g.id));
    if (group.some((g) => blocked(g) || !admitContact(g) || !neverAnswered(g) || hasSavedNo(g))) continue;
    out.push({ key: group[0].id, rowIds: group.map((g) => g.id) });
  }
  return out;
}

/** The rows of a person NOW (the rows it had at the draw that still exist, and any twin of theirs), in book order. */
function personNow(rows: readonly AskOnceRow[], person: AskOncePerson): AskOnceRow[] {
  const first = rows.find((r) => person.rowIds.includes(r.id));
  return first ? samePersonRows(rows, first) : [];
}

export interface AskOncePatches {
  /** row id -> the whole new metadata. Every row of a person gets the same value. */
  patches: Map<string, unknown>;
  /** Persons who have an answer now: they keep it. */
  answeredSince: string[];
  /** Persons blocked now: never written. In neither count of the result. */
  blocked: string[];
}

/** What a Yes or a No writes, decided on rows read FRESH. The exceptions get the opposite value. Pure: the store runs it once per attempt. */
export function answerAskOnce(fresh: readonly AskOnceRow[], set: AskOnceSet, answer: AskOnceAnswer, exceptions: readonly string[], hasSavedNo: HasSavedNo = noSavedNo): AskOncePatches {
  const out: AskOncePatches = { patches: new Map(), answeredSince: [], blocked: [] };
  const blocked = blockedPersonIndex(fresh);
  const except = new Set(exceptions);
  for (const person of set) {
    const group = personNow(fresh, person);
    if (group.length === 0) continue; // gone since the draw
    if (group.some((g) => blocked(g) || !admitContact(g))) { out.blocked.push(person.key); continue; }
    if (!group.every(neverAnswered) || group.some(hasSavedNo)) { out.answeredSince.push(person.key); continue; } // a No saved since the draw is an answer: it is kept, never turned into 'shown'
    const visible = (answer === 'yes') !== except.has(person.key);
    for (const g of group) out.patches.set(g.id, applyVisibility(g.metadata, visible));
  }
  return out;
}

export type AskOnceResult =
  | { kind: 'SAVED'; saved: number }
  /** Some people already held another readable answer: they kept it. */
  | { kind: 'ASK_PARTIAL'; saved: number; others: number }
  /** What is stored cannot be read, or somebody still has no answer after the write. */
  | { kind: 'ASK_CHECK_ERROR' }
  /** Everybody in the set is blocked or gone: nothing was there to save. */
  | { kind: 'NOTHING_LEFT' };

/** The result the owner is told, from what is STORED after the write. */
export function judgeAskOnce(stored: readonly AskOnceRow[], set: AskOnceSet, answer: AskOnceAnswer, exceptions: readonly string[], hasSavedNo: HasSavedNo = noSavedNo): AskOnceResult {
  const blocked = blockedPersonIndex(stored);
  const except = new Set(exceptions);
  let saved = 0; let others = 0; let check = false;
  for (const person of set) {
    const group = personNow(stored, person);
    if (group.length === 0 || group.some((g) => blocked(g) || !admitContact(g))) continue; // gone or blocked: in neither count
    const visible = (answer === 'yes') !== except.has(person.key);
    const want = visible ? 'shown' : 'private';
    if (group.every((g) => readKnowChoice(g.metadata) === 'unasked') && group.some(hasSavedNo)) { others += 1; continue; } // their No, saved since the draw, was kept
    const holds = group.map((g) => readKnowChoice(g.metadata));
    if (holds.every((h, i) => h === want && readVisibility(group[i].metadata) === (visible ? 'visible' : 'hidden'))) { saved += 1; continue; }
    if (holds.some((h) => h !== 'shown' && h !== 'private')) { check = true; continue; } // no answer, pending or unreadable after the write
    others += 1;
  }
  if (check) return { kind: 'ASK_CHECK_ERROR' };
  if (saved + others === 0) return { kind: 'NOTHING_LEFT' };
  return others > 0 ? { kind: 'ASK_PARTIAL', saved, others } : { kind: 'SAVED', saved };
}

/** Whether the question is asked now. `lastNotNow` = the time of the last "Not now" (ms), null = never, or what could not be read. A time in the FUTURE (the clock was set back) means ask now. */
export function askOnceDue(lastNotNow: number | null | 'unreadable', now: number): boolean {
  if (lastNotNow === null || lastNotNow === 'unreadable' || !Number.isFinite(lastNotNow)) return true;
  if (lastNotNow > now) return true;
  return now - lastNotNow >= NOT_NOW_WAIT_MS;
}
