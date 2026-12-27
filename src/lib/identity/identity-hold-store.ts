// The friend's phone's record of one person's key-change line (identity-hold.ts reads it): ONE sealed row per person and ONE sealed index per owner.
// Rows `identity_hold:<owner>:<rowId>`, rowId = hex(HMAC(the owner's hold row-id key, DID)), so no settings key names a DID, a number or a fingerprint; each row is
// sealed under the AAD its own key gives (holdRowAad). The index is an owner-sealed settings record: which row ids exist, how many unchecked copies each holds, and
// `names`, the HMAC of a fixed text under the same row-id key (a row-id key that changed without the rows reads as unreadable, never as "nobody has a record").
// ABSENT IS NEVER "no changes": only an index that is missing together with every row, or one that opens and names neither the person nor a row of his, is absent.
// The rows and the index are device records: never in exportAll or a plain backup. No caller yet.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { readChange, readFirst } from './identity-chain';
import { claimsAmong, holdView, type HoldEntry, type HoldInput, type HoldWhy } from './identity-hold';

type Bytes = Uint8Array;

export const HOLD_ROW_FAMILY = 'identity_hold:';
export const HOLD_INDEX_FAMILY = 'identity_hold_index:';
const ROW_AAD = 'identity-hold:';
/** The input of the index's `names`. Its own label and a NUL, which no DID holds (rowIdOf refuses one), so it can never be a person's row id. */
export const HOLD_NAMES_INPUT = 'identity-hold-names\u0000';

/** Checked entries per person (at most 64, about 270 KB). */
export const HOLD_ENTRIES_MAX = 64;
/** Unchecked copies per person: 16 outside the line + a line of 64. */
export const HOLD_UNCHECKED_MAX = 16 + 64;
/** Left-out hashes per person; past that only `leftOutMore`. */
export const HOLD_LEFT_OUT_MAX = 64;

/** What the store keeps for one person: every field of the function's input, and what the store adds. */
export type HoldRecord = { did: string; input: HoldInput; owesAsk: boolean; leftOut: Bytes[]; leftOutMore: boolean };

type StoredEntry = { hash: string; number: number; before: string; keys: string | null; kind: HoldEntry['kind']; answers: { hash: string; verb: 1 | 2 }[]; unproven?: true };
export type StoredRow = {
  v: 1; did: string;
  first: string; firstKeys: string | null; present: string; root: string; entries: StoredEntry[]; unchecked: string[];
  settled: string[]; over: string[]; against: string[]; mark: boolean;
  owesAsk: boolean; leftOut: string[]; leftOutMore: boolean;
};
/** The fields of the stored row that are the store's own, not the function's input (T47 compares the rest with HoldInput). */
export type StoreOnlyField = 'v' | 'did' | 'owesAsk' | 'leftOut' | 'leftOutMore';
const ROW_NAMES: (keyof StoredRow)[] = ['v', 'did', 'first', 'firstKeys', 'present', 'root', 'entries', 'unchecked', 'settled', 'over', 'against', 'mark', 'owesAsk', 'leftOut', 'leftOutMore'];

export class HoldStoreError extends Error {
  constructor(readonly why: 'storage' | 'unreadable' | 'limit' | 'bad-row-id' | 'bad-copy') { super(`identity hold store: ${why}`); this.name = 'HoldStoreError'; }
}
class Unreadable extends Error {}

const ID = /^[0-9a-f]{64}$/;
const isHex = (v: unknown): v is string => typeof v === 'string' && v.length % 2 === 0 && /^[0-9a-f]*$/.test(v);
const isHash = (v: unknown): v is string => typeof v === 'string' && ID.test(v);
const exact = (v: unknown, names: readonly string[]): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === names.length && names.every((n) => Object.hasOwn(v, n));
const whole = (v: unknown, max: number): v is number => Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= max;
const hashes = (v: unknown, max: number): string[] => {
  if (!Array.isArray(v) || v.length > max || !v.every(isHash)) throw new Unreadable();
  return v as string[];
};
const toBytes = (h: string) => hexToBytes(h);

// Adapter errors may carry settings keys or sealed values.
async function storage<T>(work: () => Promise<T>): Promise<T> {
  try { return await work(); } catch { throw new HoldStoreError('storage'); }
}

/** The settings key of an owner's index. */
export const holdIndexKey = (owner: string) => `${HOLD_INDEX_FAMILY}${owner}`;
/** The key prefix of one owner's rows. */
export const holdRowPrefix = (owner: string) => `${HOLD_ROW_FAMILY}${owner}:`;

/** The AAD a stored row is sealed under, from its settings key; null for anything but one of THIS owner's rows in the shape written here. */
export function holdRowAad(owner: string, key: string): string | null {
  if (typeof owner !== 'string' || owner.length === 0 || owner.includes(':') || typeof key !== 'string') return null;
  const prefix = holdRowPrefix(owner);
  if (!key.startsWith(prefix)) return null;
  const id = key.slice(prefix.length);
  return ID.test(id) ? `${ROW_AAD}${owner}:${id}` : null;
}

export interface HoldSealer {
  seal(aad: string, value: unknown): Promise<string>;
  /** Throws on a bad tag, a wrong AAD, a malformed blob or a locked session. Never returns a partial value. */
  open(aad: string, blob: string): Promise<unknown>;
}

/** The index is an owner-sealed settings record: client-store seals it under its reserved id, the value stays an object. */
export interface HoldIndexSealer {
  seal(value: unknown): Promise<unknown>;
  open(stored: unknown): Promise<unknown>;
}

export interface HoldDeps {
  owner: string;
  /** hex(HMAC(the owner's hold row-id key, input)). */
  rowIdOf(input: string): Promise<string>;
  get(key: string): Promise<{ value: unknown } | undefined>;
  keys(prefix: string): Promise<string[]>;
  sealer: HoldSealer;
  index: HoldIndexSealer;
  /** False once the session locks: a row that fails to open then is not "unreadable", and nothing is decided. */
  unlocked(): boolean;
}

export type HoldPin = { key: string; row: { value: unknown } | null };
export type HoldWrite = { key: string; value: unknown | undefined };

// ---- the row ----------------------------------------------------------------------------------------------------------------

export function encodeHoldRow(rec: HoldRecord): StoredRow {
  const i = rec.input;
  return {
    v: 1, did: rec.did,
    first: bytesToHex(i.first), firstKeys: i.firstKeys ? bytesToHex(i.firstKeys) : null, present: bytesToHex(i.present), root: bytesToHex(i.root),
    entries: i.entries.map((e) => ({
      hash: bytesToHex(e.hash), number: e.number, before: bytesToHex(e.before), keys: e.keys ? bytesToHex(e.keys) : null, kind: e.kind,
      answers: e.answers.map((a) => ({ hash: bytesToHex(a.hash), verb: a.verb })), ...(e.unproven ? { unproven: true as const } : {}),
    })),
    unchecked: i.unchecked.map(bytesToHex), settled: i.settled.map(bytesToHex), over: i.over.map(bytesToHex), against: i.against.map(bytesToHex), mark: i.mark,
    owesAsk: rec.owesAsk, leftOut: rec.leftOut.map(bytesToHex), leftOutMore: rec.leftOutMore,
  };
}

function decodeEntry(e: unknown): HoldEntry {
  const base = ['hash', 'number', 'before', 'keys', 'kind', 'answers'];
  const unproven = !!e && typeof e === 'object' && Object.hasOwn(e, 'unproven');
  if (!exact(e, unproven ? [...base, 'unproven'] : base)) throw new Unreadable();
  if (unproven && e.unproven !== true) throw new Unreadable();
  if (!isHash(e.hash) || !isHash(e.before) || !Number.isSafeInteger(e.number) || (e.number as number) < 0) throw new Unreadable();
  if (e.keys !== null && (!isHex(e.keys) || e.keys.length === 0)) throw new Unreadable();
  if (e.kind !== 'first' && e.kind !== 'both' && e.kind !== 'words') throw new Unreadable();
  if (!Array.isArray(e.answers)) throw new Unreadable();
  const answers = e.answers.map((a: unknown) => {
    if (!exact(a, ['hash', 'verb']) || !isHash(a.hash) || (a.verb !== 1 && a.verb !== 2)) throw new Unreadable();
    return { hash: toBytes(a.hash), verb: a.verb as 1 | 2 };
  });
  return {
    hash: toBytes(e.hash), number: e.number as number, before: toBytes(e.before), keys: e.keys === null ? null : toBytes(e.keys as string),
    kind: e.kind, answers, ...(unproven ? { unproven: true as const } : {}),
  };
}

/** The stored row back as a record, or Unreadable: an unknown, missing or extra field, a bad value, or a row over its limits (a row is never cut). */
export function decodeHoldRow(value: unknown): HoldRecord {
  try {
    if (!exact(value, ROW_NAMES) || value.v !== 1 || typeof value.did !== 'string' || value.did.length === 0) throw new Unreadable();
    if (!isHex(value.first) || value.first.length === 0 || !isHash(value.present) || !isHash(value.root)) throw new Unreadable();
    if (value.firstKeys !== null && (!isHex(value.firstKeys) || value.firstKeys.length === 0)) throw new Unreadable();
    if (!Array.isArray(value.entries) || value.entries.length > HOLD_ENTRIES_MAX) throw new Unreadable();
    if (!Array.isArray(value.unchecked) || value.unchecked.length > HOLD_UNCHECKED_MAX || !value.unchecked.every((u) => isHex(u) && u.length > 0)) throw new Unreadable();
    if (typeof value.mark !== 'boolean' || typeof value.owesAsk !== 'boolean' || typeof value.leftOutMore !== 'boolean') throw new Unreadable();
    const entries = value.entries.map(decodeEntry);
    const input: HoldInput = {
      first: toBytes(value.first), firstKeys: value.firstKeys === null ? null : toBytes(value.firstKeys as string), present: toBytes(value.present), entries,
      unchecked: (value.unchecked as string[]).map(toBytes), root: toBytes(value.root),
      settled: hashes(value.settled, Infinity).map(toBytes), over: hashes(value.over, Infinity).map(toBytes), against: hashes(value.against, Infinity).map(toBytes),
      mark: value.mark,
    };
    return { did: value.did, input, owesAsk: value.owesAsk, leftOut: hashes(value.leftOut, HOLD_LEFT_OUT_MAX).map(toBytes), leftOutMore: value.leftOutMore };
  } catch {
    throw new Unreadable();
  }
}

// ---- one person's copies and their limits ------------------------------------------------------------

/** Outside the line, per person. */
export const HOLD_OUTSIDE_MAX = 16;
/** The line, the root's own bytes included. */
export const HOLD_LINE_MAX = 64;

type Copy = { bytes: Bytes; hash: string; before: string };

/**
 * A person's unchecked copies, sorted: the root's own bytes (only while the root is unproven), THE LINE (every copy the root's `before` leads to, one after the
 * other, nearest first) and the rest OUTSIDE it, in the order they came. A copy that can't be read is Unreadable: the record is inconsistent.
 */
export function sortHoldCopies(input: HoldInput): { root: Copy | null; line: Copy[]; outside: Copy[] } {
  const first = readFirst(input.first);
  if (!first.ok) throw new Unreadable();
  const copies: Copy[] = input.unchecked.map((bytes) => {
    const r = readChange(bytes, { first: first.value, beforeKeys: null });
    if (!r.ok) throw new Unreadable();
    return { bytes, hash: bytesToHex(r.value.stateHash), before: bytesToHex(r.value.before) };
  });
  const rootHex = bytesToHex(input.root);
  const used = new Set<Copy>();
  const take = (hash: string) => {
    const c = copies.find((x) => !used.has(x) && x.hash === hash);
    if (c) used.add(c);
    return c ?? null;
  };
  const root = take(rootHex);
  const line: Copy[] = [];
  for (let at = root; at; ) {
    const next = take(at.before);
    if (next) line.push(next);
    at = next;
  }
  return { root, line, outside: copies.filter((c) => !used.has(c)) };
}

/** The record's counted copies, the number the index keeps for it: the line and what is outside it, never the root's own bytes. Worked out from the
 *  record at each write, never added to or taken from. */
export function holdCopies(rec: HoldRecord): number {
  const { line, outside } = sortHoldCopies(rec.input);
  return line.length + outside.length;
}

function leaveOut(rec: HoldRecord, copy: Copy): HoldRecord {
  const settled = rec.input.settled.some((h) => bytesToHex(h) === copy.hash);
  const unchecked = rec.input.unchecked.filter((b) => b !== copy.bytes);
  const input = { ...rec.input, unchecked };
  if (settled || rec.leftOut.some((h) => bytesToHex(h) === copy.hash)) return { ...rec, input };
  // A claim that goes still counts as a claim: its hash stays, past 64 only the bare fact.
  if (rec.leftOut.length >= HOLD_LEFT_OUT_MAX) return { ...rec, input, leftOutMore: true };
  return { ...rec, input, leftOut: [...rec.leftOut, toBytes(copy.hash)] };
}

/** The copy this person gives up first: a settled copy, then the oldest claim, then the far end of the line. Never the root's own bytes. null = none. */
export function holdGiveUpOne(rec: HoldRecord): HoldRecord | null {
  const { line, outside } = sortHoldCopies(rec.input);
  const settled = new Set(rec.input.settled.map(bytesToHex));
  const pick = outside.find((c) => settled.has(c.hash)) ?? outside[0] ?? line[line.length - 1];
  return pick ? leaveOut(rec, pick) : null;
}

/** One person's record with a new copy in it, inside his own limits: the line at most 64 (the far end goes), at most 16 outside it (settled first, then the oldest claim). */
export function fitHoldCopy(rec: HoldRecord, copy: Bytes): HoldRecord {
  let next: HoldRecord = { ...rec, input: { ...rec.input, unchecked: [...rec.input.unchecked, copy] } };
  for (;;) {
    const { root, line, outside } = sortHoldCopies(next.input);
    if (line.length + (root ? 1 : 0) > HOLD_LINE_MAX) { next = leaveOut(next, line[line.length - 1]); continue; }
    if (outside.length > HOLD_OUTSIDE_MAX) {
      const settled = new Set(next.input.settled.map(bytesToHex));
      next = leaveOut(next, outside.find((c) => settled.has(c.hash)) ?? outside[0]);
      continue;
    }
    return next;
  }
}

/** The record as it stays when the new copy is NOT stored: what it held before, the copy's hash among the left-out ones, and it owes an ask.
 *  null when the copy is the root's own bytes: those never go. */
function notStored(rec: HoldRecord, copy: Bytes): HoldRecord | null {
  const withIt: HoldRecord = { ...rec, input: { ...rec.input, unchecked: [...rec.input.unchecked, copy] } };
  const { root, line, outside } = sortHoldCopies(withIt.input);
  if (root?.bytes === copy) return null;
  const it = [...line, ...outside].find((c) => c.bytes === copy);
  return it ? { ...leaveOut(withIt, it), owesAsk: true } : null;
}

// ---- how a left-out hash ends, and the ONE reader of "is something unsettled for this person" ------------------------

/** The record after an arrival was folded into its input: a left-out hash goes only when the record now HOLDS that state as a checked entry, or knows it as over:
 *  from then on the view itself judges it (on the path, a dispute, a claim). Every other end (an answer that names it, the mark) only stops it COUNTING, in holdWaits,
 *  and can come back: an answer or a mark counts only while its line stands. A copy that is back but unchecked, or spoiled, ends nothing. The bare fact stays. */
export function holdAfterArrival(rec: HoldRecord): HoldRecord {
  const held = new Set([...holdView(rec.input).entries.filter((e) => !e.unproven).map((e) => bytesToHex(e.hash)), ...rec.input.over.map(bytesToHex)]);
  const still = rec.leftOut.filter((h) => !held.has(bytesToHex(h)));
  return still.length === rec.leftOut.length ? rec : { ...rec, leftOut: still };
}

/** The record after a Verify (compare's answer already in its input): the ONLY place left-out hashes are cleared for good. They are WRITTEN into `settled`, so an
 *  older backup can't bring them back, and the bare fact ends with them. */
export function holdAfterVerify(rec: HoldRecord): HoldRecord {
  const known = new Set(rec.input.settled.map(bytesToHex));
  const settled = [...rec.input.settled, ...rec.leftOut.filter((h) => !known.has(bytesToHex(h)))];
  return { ...rec, input: { ...rec.input, settled }, leftOut: [], leftOutMore: false };
}

/** Is something unsettled for this person? The view's answer, OR a left-out hash that is still a claim, OR the bare fact: both count as a claim does, so not while
 *  the VIEW's mark is true (the mark as the line gives it now, never the stored one alone). What follows from it (a mark on the screen, a question before sending) is
 *  the caller's. The name is older than that rule: `wait` means unsettled. Callers read THIS, never holdView(...).wait: the view can't see what was left out. */
export function holdWaits(rec: HoldRecord): { wait: boolean; why: HoldWhy } {
  const view = holdView(rec.input);
  if (view.wait) return { wait: true, why: view.why };
  if (!view.mark && (rec.leftOutMore || claimsAmong(rec.input, rec.leftOut).length > 0)) return { wait: true, why: 'claim' };
  return { wait: false, why: null };
}

function overLimit(rec: HoldRecord): boolean {
  return rec.input.entries.length > HOLD_ENTRIES_MAX || rec.input.unchecked.length > HOLD_UNCHECKED_MAX || rec.leftOut.length > HOLD_LEFT_OUT_MAX;
}

// ---- the index --------------------------------------------------------------------------------------------------------------

/** The index: a map without a prototype, every name 64 lowercase hex, every count a whole number from 0 to a row's limit. */
export type HoldIndex = { names: string; rows: Record<string, { copies: number }> };

function decodeIndex(value: unknown, names: string): HoldIndex {
  if (!exact(value, ['v', 'names', 'rows']) || value.v !== 1 || !isHash(value.names) || value.names !== names) throw new Unreadable();
  const raw = value.rows;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Unreadable();
  const rows: Record<string, { copies: number }> = Object.create(null);
  for (const id of Object.keys(raw)) {
    const r = (raw as Record<string, unknown>)[id];
    if (!ID.test(id) || !exact(r, ['copies']) || !whole(r.copies, HOLD_UNCHECKED_MAX)) throw new Unreadable();
    rows[id] = { copies: r.copies };
  }
  return { names, rows };
}

const encodeIndex = (index: HoldIndex) => ({ v: 1 as const, names: index.names, rows: Object.fromEntries(Object.entries(index.rows).map(([id, r]) => [id, { copies: r.copies }])) });

// ---- reading ----------------------------------------------------------------------------------------------------------------

async function rowIdOf(d: Pick<HoldDeps, 'rowIdOf'>, input: string): Promise<string> {
  const id = await storage(() => d.rowIdOf(input));
  if (typeof id !== 'string' || !ID.test(id) || id === input) throw new HoldStoreError('bad-row-id');
  return id;
}

async function rowKeyOf(d: Pick<HoldDeps, 'owner' | 'rowIdOf'>, did: string): Promise<{ id: string; key: string; aad: string }> {
  if (typeof did !== 'string' || did.length === 0 || did.includes('\u0000')) throw new HoldStoreError('bad-row-id');
  const id = await rowIdOf(d, did);
  const key = holdRowPrefix(d.owner) + id;
  return { id, key, aad: holdRowAad(d.owner, key)! };
}

/** The owner's index as found: its row (to pin), and what it says. `absent` only when no row of the owner exists either. */
export type HoldIndexRead = { pin: HoldPin } & ({ state: 'absent' } | { state: 'unreadable' } | { state: 'read'; index: HoldIndex });

export async function readHoldIndex(d: HoldDeps): Promise<HoldIndexRead> {
  const key = holdIndexKey(d.owner);
  const got = await storage(() => d.get(key));
  const pin: HoldPin = { key, row: got ?? null };
  if (got === undefined) {
    const prefix = holdRowPrefix(d.owner);
    const any = (await storage(() => d.keys(prefix))).some((k) => k.startsWith(prefix));
    return any ? { pin, state: 'unreadable' } : { pin, state: 'absent' };
  }
  let value: unknown;
  try { value = await d.index.open(got.value); } catch {
    if (!d.unlocked()) throw new HoldStoreError('storage');
    return { pin, state: 'unreadable' };
  }
  const names = await rowIdOf(d, HOLD_NAMES_INPUT);
  try { return { pin, state: 'read', index: decodeIndex(value, names) }; } catch { return { pin, state: 'unreadable' }; }
}

/** One person, read with the index it was read against: both rows as found, so a caller's commit pins exactly what was read. */
export type HoldRead = { index: HoldIndexRead; row: HoldPin; id: string } & ({ state: 'absent' } | { state: 'unreadable' } | { state: 'read'; record: HoldRecord });

/** One person's record. A locked session THROWS before anything is decided. */
export async function readHold(d: HoldDeps, did: string, index?: HoldIndexRead): Promise<HoldRead> {
  const idx = index ?? (await readHoldIndex(d));
  const { id, key, aad } = await rowKeyOf(d, did);
  const got = await storage(() => d.get(key));
  const row: HoldPin = { key, row: got ?? null };
  if (idx.state === 'absent') return { index: idx, row, id, state: got === undefined ? 'absent' : 'unreadable' };
  if (idx.state === 'unreadable') return { index: idx, row, id, state: 'unreadable' };
  const named = Object.hasOwn(idx.index.rows, id);
  if (!named) return { index: idx, row, id, state: got === undefined ? 'absent' : 'unreadable' };
  if (got === undefined || typeof got.value !== 'string') return { index: idx, row, id, state: 'unreadable' };
  let value: unknown;
  try { value = await d.sealer.open(aad, got.value); } catch {
    if (!d.unlocked()) throw new HoldStoreError('storage');
    return { index: idx, row, id, state: 'unreadable' };
  }
  let record: HoldRecord;
  try { record = decodeHoldRow(value); } catch { return { index: idx, row, id, state: 'unreadable' }; }
  if (record.did !== did) return { index: idx, row, id, state: 'unreadable' }; // a row whose DID doesn't give its own id
  return { index: idx, row, id, state: 'read', record };
}

// ---- writing ----------------------------------------------------------------------------------------------------------------

/** One commit's worth of rows: every row read is pinned as read (null = absent), every write is a sealed value or a delete (undefined). */
export interface HoldWritePlan { pins: HoldPin[]; writes: HoldWrite[] }

/**
 * The rows and index for writing these people's records, in ONE commit the caller makes (2c puts it beside the contact row). Each `read` is the person as read
 * against ONE index read. REFUSES, writing nothing (HoldStoreError 'unreadable'), when the index or the row of a person written here is unreadable: only the
 * owner's own tap sets an index aside. Each written person's index count is worked out from his record. A record over its limits is never written ('limit').
 */
export async function planHoldWrite(d: HoldDeps, index: HoldIndexRead, writes: { read: HoldRead; record: HoldRecord }[], mended: HoldMend[] = []): Promise<HoldWritePlan> {
  if (index.state === 'unreadable') throw new HoldStoreError('unreadable');
  const names = await rowIdOf(d, HOLD_NAMES_INPUT);
  const rows: Record<string, { copies: number }> = Object.create(null);
  if (index.state === 'read') for (const [id, r] of Object.entries(index.index.rows)) rows[id] = { copies: r.copies };
  const plan: HoldWritePlan = { pins: [index.pin], writes: [] };
  // A count mended from a row that was opened: the index entry only, his row pinned as it was read. One who is also written here gets his count from that record.
  for (const m of mended) {
    if (!Object.hasOwn(rows, m.id) || m.row.key !== holdRowPrefix(d.owner) + m.id || !whole(m.copies, HOLD_UNCHECKED_MAX)) throw new HoldStoreError('bad-row-id');
    if (writes.some((w) => w.read.id === m.id)) continue;
    rows[m.id] = { copies: m.copies };
    plan.pins.push(m.row);
  }
  const seen = new Set<string>();
  for (const { read, record } of writes) {
    if (read.index !== index) throw new HoldStoreError('unreadable'); // read against another index read: its answer may not hold for this one
    if (read.state === 'unreadable') throw new HoldStoreError('unreadable');
    if (seen.has(read.id)) throw new HoldStoreError('bad-row-id');
    seen.add(read.id);
    const { id, key, aad } = await rowKeyOf(d, record.did);
    if (id !== read.id || key !== read.row.key) throw new HoldStoreError('bad-row-id');
    if (overLimit(record)) throw new HoldStoreError('limit');
    let copies: number;
    try { copies = holdCopies(record); } catch { throw new HoldStoreError('unreadable'); } // a copy in it that can't be read: never written
    plan.pins.push(read.row);
    plan.writes.push({ key, value: await storage(() => d.sealer.seal(aad, encodeHoldRow(record))) });
    rows[id] = { copies };
  }
  plan.writes.push({ key: index.pin.key, value: await storage(() => d.index.seal(encodeIndex({ names, rows }))) });
  return plan;
}

// ---- the limit over all people ------------------------------------------------------------------------------

/** Unchecked copies held over ALL people, the line and what is outside it together. The roots' own bytes are not counted. */
export const HOLD_ALL_MAX = 64;

/** A person whose index count differed from his row when it was opened: the entry is mended in the same commit. */
export type HoldMend = { id: string; row: HoldPin; copies: number };
/** What one new copy costs: the records to write (his own, and whoever gave a copy up), the counts to mend, and whether the copy was stored. */
export interface HoldFit { writes: { read: HoldRead; record: HoldRecord }[]; mended: HoldMend[]; stored: boolean }

// Another person's row, by its id: the index names ids, never DIDs. null = it doesn't open, or its sealed DID doesn't give this id.
async function openRow(d: HoldDeps, id: string): Promise<{ row: HoldPin; record: HoldRecord; copies: number } | { row: HoldPin; record: null }> {
  const key = holdRowPrefix(d.owner) + id;
  const got = await storage(() => d.get(key));
  const row: HoldPin = { key, row: got ?? null };
  if (got === undefined || typeof got.value !== 'string') return { row, record: null };
  let value: unknown;
  try { value = await d.sealer.open(holdRowAad(d.owner, key)!, got.value); } catch {
    if (!d.unlocked()) throw new HoldStoreError('storage');
    return { row, record: null };
  }
  try {
    const record = decodeHoldRow(value);
    if (record.did.includes('\u0000') || (await rowIdOf(d, record.did)) !== id) return { row, record: null };
    return { row, record, copies: holdCopies(record) }; // a copy in it that can't be read: not a row to count or to take from
  } catch (e) {
    if (e instanceof HoldStoreError && e.why === 'storage') throw e;
    return { row, record: null };
  }
}

/**
 * One new unchecked copy for this person, inside his own limits AND the 64 over all people, counted from the index. Past 64 the person who holds MOST gives one
 * up, never somebody else. The one the index names is OPENED first: a count that differs from his row is mended and the choice is made again, each person at
 * most once; a row that doesn't open is passed over, his copies don't count toward the 64 and his row and entry stay as they are. FULL: when nobody holds more
 * than this person would, the copy is NOT stored: its hash stays as left out and the record owes an ask. `record` is the person's record WITHOUT the copy.
 * Bytes that don't read as a change at all are refused first ('bad-copy'): they are no document, and a record that held them could never be written again.
 * The answer goes to planHoldWrite, which pins every row named here.
 */
export async function fitHoldOverAll(d: HoldDeps, index: HoldIndexRead, read: HoldRead, record: HoldRecord, copy: Bytes): Promise<HoldFit> {
  if (index.state === 'unreadable' || read.index !== index || read.state === 'unreadable') throw new HoldStoreError('unreadable');
  const first = readFirst(record.input.first);
  if (first.ok && !readChange(copy, { first: first.value, beforeKeys: null }).ok) throw new HoldStoreError('bad-copy');
  let mine: HoldRecord;
  let mineCopies: number;
  try { mine = fitHoldCopy(record, copy); mineCopies = holdCopies(mine); } catch { throw new HoldStoreError('unreadable'); }
  let stored = mine.input.unchecked.includes(copy); // a line already 64 long leaves its far end out, and that may be the new copy
  const counts = new Map<string, number>();
  if (index.state === 'read') for (const [id, r] of Object.entries(index.index.rows)) if (id !== read.id) counts.set(id, r.copies);
  const opened = new Map<string, { row: HoldPin; was: HoldRecord; now: HoldRecord }>();
  const mended = new Map<string, HoldMend>();
  const gave = new Set<string>();
  for (;;) {
    let total = mineCopies;
    for (const n of counts.values()) total += n;
    if (total <= HOLD_ALL_MAX) break;
    let most: string | null = null;
    for (const id of [...counts.keys()].sort()) if (most === null || counts.get(id)! > counts.get(most)!) most = id;
    if (most === null || counts.get(most)! <= mineCopies) {
      // FULL: nobody holds more than he would. With the copy already out there is nothing more of his to take here.
      const without = stored ? notStored(record, copy) : null;
      if (!without) break;
      mine = without; mineCopies = holdCopies(mine); stored = false;
      continue;
    }
    let other = opened.get(most);
    if (!other) {
      const got = await openRow(d, most);
      if (!got.record) { counts.delete(most); continue; }
      other = { row: got.row, was: got.record, now: got.record };
      opened.set(most, other);
      if (got.copies !== counts.get(most)) {
        counts.set(most, got.copies);
        mended.set(most, { id: most, row: got.row, copies: got.copies });
        continue;
      }
    }
    const less = holdGiveUpOne(other.now);
    if (!less) break;
    other.now = less;
    counts.set(most, holdCopies(less));
    gave.add(most);
  }
  const writes = [{ read, record: mine }];
  for (const id of gave) {
    const o = opened.get(id)!;
    writes.push({ read: { index, row: o.row, id, state: 'read', record: o.was }, record: o.now });
  }
  return { writes, mended: [...mended.values()], stored };
}

/**
 * A Remove of this person's record, for the Remove's own commit. The row goes BY KEY and is never opened (a damaged row never stops a Remove). The index is
 * rewritten without him only when it opens; one that doesn't is left as it is, unpinned.
 */
export async function planHoldRemove(d: HoldDeps, did: string): Promise<HoldWritePlan> {
  const { id, key } = await rowKeyOf(d, did);
  const got = await storage(() => d.get(key));
  const plan: HoldWritePlan = { pins: [{ key, row: got ?? null }], writes: got === undefined ? [] : [{ key, value: undefined }] };
  const index = await readHoldIndex(d);
  if (index.state === 'read' && Object.hasOwn(index.index.rows, id)) {
    const rows: Record<string, { copies: number }> = Object.create(null);
    for (const [other, r] of Object.entries(index.index.rows)) if (other !== id) rows[other] = { copies: r.copies };
    plan.pins.push(index.pin);
    plan.writes.push({ key: index.pin.key, value: await storage(() => d.index.seal(encodeIndex({ names: index.index.names, rows }))) });
  }
  return plan;
}
