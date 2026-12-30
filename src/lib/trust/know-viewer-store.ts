// Device-only sender rows, one per viewer: what that viewer last got (know-viewer-plan.ts). The owner supplies a keyed,
// opaque row id per viewer. No row is part of a contact export, the vault or a backup: it holds the owner's choices of
// who is shown to whom, and a new phone starts every viewer with a new FULL instead.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import type { KnowKV, KnowSealer } from './know-session-store';
import { checkTableFp, KnowTableError } from './know-table';
import { KNOW_PAD_KEY_BYTES, decodeKnowTable, decodeKnowViewerState, encodeKnowViewerState } from './know-tables';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { cleanKnowRow, clearKnowPending, type KnowPending, type KnowViewerRow } from './know-viewer-plan';

export const KNOW_VIEWER_KEY_FAMILY = 'know_viewer:';
// One row per owner: a number n and the people removed since every viewer row was last cleaned (`gone`, each with the n its
// Remove made). A Remove or Block raises n, adds the person and deletes only that person's own viewer row: it opens no other
// row, so our own letters can never make a Block fail. A send reads it FIRST and pins it with the viewer row: a send that read the
// contacts before a Remove must not put the person back. Its own family, so no viewer-row scan reads it.
// LIMIT: a removed person's id stays in this one sealed, device-only row until the clearing pass has seen every viewer row clean.
export const KNOW_VIEWER_COUNT_FAMILY = 'know_viewer_count:';
const COUNT_AAD = 'know-viewer-count:';
const ROW_AAD = 'know-viewer:';
const MAX_SWAP_ATTEMPTS = 8;

export interface SealedKnowViewerStoreDeps {
  owner: string;
  rowIdOf(viewer: string): Promise<string>;
  kv: KnowKV;
  sealer: KnowSealer;
}

/** A row that can't be opened or read is reported as unreadable: the caller plans as if there were none (a FULL under a new key and edition). */
export type KnowViewerRead = { state: 'absent' } | { state: 'unreadable' } | { state: 'read'; row: KnowViewerRow; clean: number };

/**
 * The roads that write a viewer row without the counter. Step 1 of a send is NOT here: it is knowViewerSendRows, committed by
 * the caller with the counter pinned, so no plan can be stored that skips the people removed since (one road).
 */
export interface KnowViewerStore {
  read(viewer: string): Promise<KnowViewerRead>;
  /** Step 3: clears the ONE pending letter with this batch id from the row as it is now; the row keeps its `clean`. */
  clear(viewer: string, batchId: string): Promise<void>;
  /** Deletes a viewer's own row, pending letters included. */
  forget(viewer: string): Promise<void>;
  /** Every viewer row of this owner, for the wipe. */
  wipeAll(): Promise<void>;
}

/** One removed person in the counter row: `at` is the n their Remove made. A row whose `clean` is below it may still name them. */
export interface KnowGone { person: string; at: number }

type Stored = {
  v: 3; state: string; table: string; padKey: string; field: string; keyMark: string;
  pending: { batchId: string; carrierClass: 'letter' | 'bulk'; bytes: string; breakKind: boolean }[];
  askAnswers: number[]; askOwed: boolean; fullOwed: boolean;
  /** The counter's n when this row was last made or cleaned. */
  clean: number;
};
const NAMES = ['v', 'state', 'table', 'padKey', 'field', 'keyMark', 'pending', 'askAnswers', 'askOwed', 'fullOwed', 'clean']; // v 3: a v 2 row (no keyMark) reads as none, so the viewer gets one FULL

class Unreadable extends Error {}

function fields(value: unknown, names: string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name));
}
const hex = (v: unknown): v is string => typeof v === 'string' && v.length % 2 === 0 && /^[0-9a-f]*$/.test(v);
const fp64 = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const count = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

function toStored(row: KnowViewerRow, clean: number): Stored {
  return {
    v: 3, state: bytesToHex(encodeKnowViewerState(row.state)), table: bytesToHex(row.table), padKey: bytesToHex(row.padKey), field: bytesToHex(row.field), keyMark: row.keyMark ?? '',
    pending: row.pending.map((p) => ({ batchId: p.batchId, carrierClass: p.carrierClass, bytes: bytesToHex(p.bytes), breakKind: p.breakKind })),
    askAnswers: row.askAnswers.slice(), askOwed: row.askOwed, fullOwed: row.fullOwed, clean,
  };
}

function fromStored(value: unknown): { row: KnowViewerRow; clean: number } {
  if (!fields(value, NAMES) || value.v !== 3 || typeof value.keyMark !== 'string' || !hex(value.state) || !hex(value.table) || !hex(value.padKey) || !hex(value.field) || !count(value.clean)) throw new Unreadable();
  if (!Array.isArray(value.pending) || !Array.isArray(value.askAnswers) || typeof value.askOwed !== 'boolean' || typeof value.fullOwed !== 'boolean') throw new Unreadable();
  try {
    const state = decodeKnowViewerState(hexToBytes(value.state));
    const table = hexToBytes(value.table);
    const t = decodeKnowTable(table);
    if (t.places.length / 32 !== state.size || bytesToHex(t.edition) !== bytesToHex(state.edition)) throw new Unreadable();
    const padKey = hexToBytes(value.padKey);
    const field = hexToBytes(value.field);
    if (padKey.length !== KNOW_PAD_KEY_BYTES || field.length !== KNOW_LETTER_FIELD_BYTES) throw new Unreadable();
    const pending: KnowPending[] = value.pending.map((p: unknown) => {
      if (!fields(p, ['batchId', 'carrierClass', 'bytes', 'breakKind']) || !hex(p.batchId) || !hex(p.bytes)
        || (p.carrierClass !== 'letter' && p.carrierClass !== 'bulk') || typeof p.breakKind !== 'boolean') throw new Unreadable();
      return { batchId: p.batchId, carrierClass: p.carrierClass, bytes: hexToBytes(p.bytes), breakKind: p.breakKind };
    });
    if (!value.askAnswers.every((t) => typeof t === 'number' && Number.isSafeInteger(t))) throw new Unreadable();
    const row = { state, table, padKey, field, pending, askAnswers: value.askAnswers as number[], askOwed: value.askOwed, fullOwed: value.fullOwed, ...(value.keyMark ? { keyMark: value.keyMark } : {}) };
    return { row, clean: value.clean };
  } catch {
    throw new Unreadable();
  }
}

// Adapter errors may include settings keys, sealed values or contact identifiers.
async function storage<T>(work: () => Promise<T>): Promise<T> {
  try { return await work(); } catch { throw new KnowTableError('storage'); }
}

export interface KnowViewerLeaveDeps {
  owner: string;
  rowIdOf(viewer: string): Promise<string>;
  keys(prefix: string): Promise<string[]>;
  /** The stored row's value as found (any type), or undefined when there is no row. */
  get(key: string): Promise<{ value: unknown } | undefined>;
  sealer: KnowSealer;
  /** False once the session locks: a row that fails to open then is not "unreadable", and nothing is decided. */
  unlocked(): boolean;
}

type Pin = { key: string; row: { value: unknown } | null };
type Write = { key: string; blob: string | undefined };

/** One Remove or Block, as rows for the caller's own commit: every row read is pinned as read (null = absent), every write is a reseal or a delete (undefined). */
export interface KnowViewerLeave {
  pins: Pin[];
  writes: Write[];
  /** Records reset because the counter was lost (counterLost). */
  reset: number;
  /** The owner's counter: pinned as read, always rewritten (n + 1 and the person in `gone`, a fresh seal), so a send that pinned it before this Remove loses its commit. */
  count: { key: string; row: { value: unknown } | null; blob: string } | null;
}

export interface KnowViewerCount extends Pin { state: 'absent' | 'read' | 'unreadable'; n: number; gone: KnowGone[] }

function goneOf(v: unknown, n: number): KnowGone[] | null {
  if (!Array.isArray(v)) return null;
  const out: KnowGone[] = [];
  for (const e of v) {
    if (!fields(e, ['person', 'at']) || !fp64(e.person) || !count(e.at) || e.at < 1 || e.at > n) return null;
    out.push({ person: e.person, at: e.at });
  }
  return out;
}

/** The counter as found: its row (to pin), n and `gone`. Absent = 0 and nobody; unreadable says so (never read as 0). A locked session throws. */
export async function knowViewerCount(d: Pick<KnowViewerLeaveDeps, 'owner' | 'get' | 'sealer' | 'unlocked'>): Promise<KnowViewerCount> {
  checkTableFp(d.owner);
  const key = KNOW_VIEWER_COUNT_FAMILY + d.owner;
  const got = await storage(() => d.get(key));
  if (got === undefined) return { key, row: null, state: 'absent', n: 0, gone: [] };
  if (typeof got.value === 'string') {
    let v: unknown;
    try { v = await d.sealer.open(COUNT_AAD + d.owner, got.value); } catch { if (!d.unlocked()) throw new KnowTableError('storage'); }
    if (fields(v, ['v', 'n', 'gone']) && v.v === 2 && count(v.n)) {
      const gone = goneOf(v.gone, v.n);
      if (gone) return { key, row: got, state: 'read', n: v.n, gone };
    }
  }
  return { key, row: got, state: 'unreadable', n: 0, gone: [] };
}

const sealCount = (d: Pick<KnowViewerLeaveDeps, 'owner' | 'sealer'>, n: number, gone: KnowGone[]) =>
  storage(() => d.sealer.seal(COUNT_AAD + d.owner, { v: 2, n, gone }));

async function rowKey(d: Pick<KnowViewerLeaveDeps, 'owner' | 'rowIdOf'>, viewer: string): Promise<{ key: string; aad: string }> {
  const id = await storage(() => d.rowIdOf(viewer));
  if (typeof id !== 'string' || !fp64(id) || id === viewer) throw new KnowTableError('bad-row-id');
  return { key: KNOW_VIEWER_KEY_FAMILY + d.owner + ':' + id, aad: ROW_AAD + d.owner + ':' + id };
}

// Every viewer row of the owner, deleted BY KEY and never opened, each pinned as found (none of them can be trusted to have dropped anyone).
async function deleteEveryRow(d: KnowViewerLeaveDeps, out: { pins: Pin[]; writes: Write[] }): Promise<void> {
  const prefix = KNOW_VIEWER_KEY_FAMILY + d.owner + ':';
  for (const key of (await storage(() => d.keys(prefix))).filter((k) => k.startsWith(prefix))) { // even a wider listing cannot widen it
    const got = await storage(() => d.get(key));
    out.pins.push({ key, row: got ?? null });
    if (got !== undefined) out.writes.push({ key, blob: undefined });
  }
}

/**
 * The counter is LOST when it can't be read, when it is absent while any viewer row of the owner exists (a key listing, nothing
 * opened: a send that makes a row writes the counter in the same commit, so on a healthy phone that can't happen), or when an opened
 * row was cleaned at a higher n than the counter's (an older counter put back: its `gone` lacks people too, so no row can be trusted).
 * This is the first two; callers that open a row check the third. Lost = lostWipe: one rule for the send, the Remove and the pass.
 */
async function counterLost(d: KnowViewerLeaveDeps, c: KnowViewerCount): Promise<boolean> {
  return c.state === 'unreadable' || (c.state === 'absent' && (await knowViewerRowKeys(d)).length > 0);
}

// Lost: every viewer row goes by key, unopened, and the counter starts again at `n` with nobody in it, in ONE commit with the counter
// pinned as found (rows are never deleted ahead of that commit; a Remove meanwhile makes it lose).
async function lostWipe(d: KnowViewerLeaveDeps, c: KnowViewerCount, n: number): Promise<{ pins: Pin[]; writes: Write[] }> {
  const out: { pins: Pin[]; writes: Write[] } = { pins: [{ key: c.key, row: c.row }], writes: [] };
  await deleteEveryRow(d, out);
  out.writes.push({ key: c.key, blob: await sealCount(d, n, []) });
  return out;
}

/**
 * What a Remove or Block of `person` does, in ONE commit with the rest of the Remove: the counter goes to n + 1 with the person in
 * `gone` at that n, and the person's own viewer row goes (pinned absent when there is none). No other viewer row is opened or pinned:
 * each is cleaned at its next send, or by the clearing pass. A lost counter can't say who was removed: every viewer row goes by
 * key, and the counter starts again (counterLost). Never a refusal from our own rows. A locked session THROWS before anything is decided.
 */
export async function knowViewerLeave(d: KnowViewerLeaveDeps, person: string): Promise<KnowViewerLeave> {
  if (!fp64(d.owner)) return { pins: [], writes: [], reset: 0, count: null }; // the store refuses such an owner, so no row of theirs exists
  checkTableFp(person);
  const own = await rowKey(d, person);
  const c = await knowViewerCount(d);
  const out: KnowViewerLeave = { pins: [], writes: [], reset: 0, count: null };
  if (await counterLost(d, c)) {
    await deleteEveryRow(d, out);
    if (!out.pins.some((p) => p.key === own.key)) out.pins.push({ key: own.key, row: null });
    out.reset = 1;
    out.count = { key: c.key, row: c.row, blob: await sealCount(d, 1, []) };
    return out;
  }
  const got = await storage(() => d.get(own.key));
  out.pins.push({ key: own.key, row: got ?? null });
  if (got !== undefined) out.writes.push({ key: own.key, blob: undefined });
  const n = c.n + 1;
  out.count = { key: c.key, row: c.row, blob: await sealCount(d, n, [...c.gone.filter((e) => e.person !== person), { person, at: n }]) };
  return out;
}

/** Step 1 of a send, as rows for the caller's commit. Commit `pins` and `writes` together; any pin that moved = read everything again, contacts included. */
export interface KnowViewerSend {
  pins: Pin[];
  writes: Write[];
  /** The counter was lost (counterLost, or this row cleaned past it): every viewer row goes by key and the counter starts again. Commit it, then send again. */
  wiped: boolean;
  /** The row this commit stores (null when none). */
  row: KnowViewerRow | null;
}

/**
 * Reads the counter FIRST (pinned), then the viewer's row (pinned), makes it clean of every person in `gone` removed after the row was
 * last cleaned (cleanKnowRow: waiting letters that could carry them go too), and hands that row to `decide` (the plan), which reads the
 * contacts only then. A lost counter (counterLost, or this row cleaned at a higher n) is committed as a wipe, and the caller sends again.
 * Storing a row while the counter is absent writes the counter (n 0) in the same commit. The row it returns is stored with
 * clean = n. Because the counter is pinned, a Remove between this read and the commit makes the commit lose. A locked session throws.
 */
export async function knowViewerSendRows(d: KnowViewerLeaveDeps, viewer: string, decide: (row: KnowViewerRow | null) => KnowViewerRow | null | Promise<KnowViewerRow | null>): Promise<KnowViewerSend> {
  checkTableFp(d.owner);
  checkTableFp(viewer);
  const c = await knowViewerCount(d);
  if (await counterLost(d, c)) return { ...(await lostWipe(d, c, 0)), wiped: true, row: null };
  const out: KnowViewerSend = { pins: [{ key: c.key, row: c.row }], writes: [], wiped: false, row: null };
  const { key, aad } = await rowKey(d, viewer);
  const got = await storage(() => d.get(key));
  out.pins.push({ key, row: got ?? null });
  let row: KnowViewerRow | null = null;
  let clean = c.n;
  if (got !== undefined && typeof got.value === 'string') { // anything else is unreadable: planned as none, so the viewer gets a FULL
    try { ({ row, clean } = fromStored(await d.sealer.open(aad, got.value))); } catch { if (!d.unlocked()) throw new KnowTableError('storage'); }
  }
  if (row && clean > c.n) return { ...(await lostWipe(d, c, 0)), wiped: true, row: null }; // an older counter put back: lost
  if (row) row = cleanKnowRow(row, c.gone, clean).row;
  const next = await decide(row); // reads the contacts NOW, after the counter: a Remove before this read is in `gone`, one after it moves the pin
  out.row = next;
  if (next !== null) out.writes.push({ key, blob: await storage(() => d.sealer.seal(aad, toStored(next, c.n))) });
  else if (got !== undefined) out.writes.push({ key, blob: undefined });
  if (next !== null && c.state === 'absent') out.writes.push({ key: c.key, blob: await sealCount(d, 0, []) }); // the first row brings the counter with it
  return out;
}

/**
 * The first read of a clearing pass: the counter alone. 'empty' when it reads and nobody is in `gone` (then the pass lists no row and
 * commits nothing); 'go' otherwise (an absent or unreadable counter goes on to step 2, which decides whether it is lost). Locked throws.
 */
export async function knowViewerPassStart(d: Pick<KnowViewerLeaveDeps, 'owner' | 'get' | 'sealer' | 'unlocked'>): Promise<'empty' | 'go'> {
  if (!fp64(d.owner)) return 'empty';
  const c = await knowViewerCount(d);
  return c.state === 'read' && c.gone.length === 0 ? 'empty' : 'go';
}

/** The keys of every viewer row of the owner (a wider listing can't widen it). */
export async function knowViewerRowKeys(d: Pick<KnowViewerLeaveDeps, 'owner' | 'keys'>): Promise<string[]> {
  const prefix = KNOW_VIEWER_KEY_FAMILY + d.owner + ':';
  return fp64(d.owner) ? (await storage(() => d.keys(prefix))).filter((k) => k.startsWith(prefix)) : [];
}

/**
 * Step 1 of the clearing pass for ONE viewer row, as rows for that row's OWN commit, the counter and the row pinned as read: the row is
 * made clean with the send's own cleaning (cleanKnowRow) and stored with clean = n, so the removed people leave quiet viewers' rows too.
 * The table's bytes stay as sent: the next plan still finds the slot and hides it (breakKind). A row cleaned at a higher n than the
 * counter's means the counter is lost: every row goes (lostWipe). Null when there is nothing to do: `gone` is empty, the row is
 * absent or can't be read (its next send plans it as none), or it is clean already. A lost commit is skipped: the next pass takes it.
 */
export async function knowViewerCleanRow(d: KnowViewerLeaveDeps, key: string): Promise<{ pins: Pin[]; writes: Write[] } | null> {
  const prefix = KNOW_VIEWER_KEY_FAMILY + d.owner + ':';
  if (!fp64(d.owner) || !key.startsWith(prefix)) return null;
  const c = await knowViewerCount(d);
  if (c.state !== 'read' || c.gone.length === 0) return null; // a lost counter is step 2's to wipe
  const got = await storage(() => d.get(key));
  if (got === undefined || typeof got.value !== 'string') return null;
  const aad = ROW_AAD + d.owner + ':' + key.slice(prefix.length);
  let read: { row: KnowViewerRow; clean: number };
  try { read = fromStored(await d.sealer.open(aad, got.value)); } catch { if (!d.unlocked()) throw new KnowTableError('storage'); return null; }
  const pins: Pin[] = [{ key: c.key, row: c.row }, { key, row: got }];
  if (read.clean > c.n) return lostWipe(d, c, 0); // an older counter put back: lost, decided under the counter's pin
  if (read.clean === c.n) return null;
  const row = cleanKnowRow(read.row, c.gone, read.clean).row;
  return { pins, writes: [{ key, blob: await storage(() => d.sealer.seal(aad, toStored(row, c.n))) }] };
}

/**
 * Step 2 of the clearing pass: drops every `gone` entry that every viewer row is clean of (clean >= at), after step 1 has cleaned them.
 * A lost counter (counterLost) is committed as a wipe. With `gone` empty it reads the counter and stops, opening no row. Pins ONLY the counter, and decides under that pin: a Remove
 * meanwhile moves it and the pass loses, so a newer entry is never dropped. A row that can't be read never holds an entry back (its next
 * send plans it as none: a FULL from the contacts as they are). Null when there is nothing to drop. Locked throws.
 */
export async function knowViewerClearPass(d: KnowViewerLeaveDeps, pause?: () => Promise<void>): Promise<{ pins: Pin[]; writes: Write[] } | null> {
  if (!fp64(d.owner)) return null;
  const c = await knowViewerCount(d);
  if (c.state !== 'read') return (await counterLost(d, c)) ? lostWipe(d, c, 0) : null; // absent with no row: nothing to write
  if (c.gone.length === 0) return null;
  const prefix = KNOW_VIEWER_KEY_FAMILY + d.owner + ':';
  let least = Infinity;
  for (const key of (await storage(() => d.keys(prefix))).filter((k) => k.startsWith(prefix))) {
    if (pause) await pause(); // one row at a time, so a tap is never held up behind the pass
    const got = await storage(() => d.get(key));
    if (got === undefined || typeof got.value !== 'string') continue;
    try { least = Math.min(least, fromStored(await d.sealer.open(ROW_AAD + d.owner + ':' + key.slice(prefix.length), got.value)).clean); } catch {
      if (!d.unlocked()) throw new KnowTableError('storage');
    }
  }
  const keep = c.gone.filter((e) => e.at > least);
  if (keep.length === c.gone.length) return null;
  return { pins: [{ key: c.key, row: c.row }], writes: [{ key: c.key, blob: await sealCount(d, c.n, keep) }] };
}

export function createSealedKnowViewerStore(d: SealedKnowViewerStoreDeps): KnowViewerStore {
  const { owner, kv, sealer, rowIdOf } = d;
  checkTableFp(owner);
  if (!kv || !sealer || typeof rowIdOf !== 'function') throw new KnowTableError('storage');
  const prefix = KNOW_VIEWER_KEY_FAMILY + owner + ':';

  async function where(viewer: string): Promise<{ key: string; aad: string }> {
    checkTableFp(viewer);
    return rowKey({ owner, rowIdOf }, viewer);
  }

  async function open(aad: string, blob: string): Promise<{ row: KnowViewerRow; clean: number } | null> {
    try { return fromStored(await sealer.open(aad, blob)); } catch { return null; }
  }

  // `decide` returns the next row (kept at the same `clean`), null to delete, or undefined to leave the row as it is.
  async function change(viewer: string, decide: (row: KnowViewerRow | null, unreadable: boolean) => KnowViewerRow | null | undefined): Promise<void> {
    const { key, aad } = await where(viewer);
    for (let i = 0; i < MAX_SWAP_ATTEMPTS; i++) {
      const blob = await storage(() => kv.get(key));
      const found = blob === undefined ? null : await open(aad, blob);
      const next = decide(found?.row ?? null, blob !== undefined && found === null);
      if (next === undefined) return; // nothing to write
      if (next !== null && !found) return; // never a new row by this road: that is a send's, with the counter pinned
      const sealed = next === null ? undefined : await storage(() => sealer.seal(aad, toStored(next, (found as { clean: number }).clean)));
      if (await storage(() => kv.swap(key, blob, sealed))) return;
    }
    throw new KnowTableError('contention');
  }

  return {
    async read(viewer) {
      const { key, aad } = await where(viewer);
      const blob = await storage(() => kv.get(key));
      if (blob === undefined) return { state: 'absent' };
      const found = await open(aad, blob);
      return found ? { state: 'read', row: found.row, clean: found.clean } : { state: 'unreadable' };
    },
    async clear(viewer, batchId) {
      await change(viewer, (row) => (row && row.pending.some((p) => p.batchId === batchId) ? clearKnowPending(row, batchId) : undefined));
    },
    async forget(viewer) {
      await change(viewer, (row, unreadable) => (row === null && !unreadable ? undefined : null));
    },
    async wipeAll() {
      for (const key of await storage(() => kv.keys(prefix))) {
        if (!key.startsWith(prefix)) continue; // even a wider listing cannot widen a wipe
        for (let i = 0; i < MAX_SWAP_ATTEMPTS; i++) {
          const blob = await storage(() => kv.get(key));
          if (blob === undefined || await storage(() => kv.swap(key, blob, undefined))) break;
        }
      }
    },
  };
}
