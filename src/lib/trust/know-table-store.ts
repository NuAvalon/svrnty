// Device-only received tables. The owner supplies a keyed, opaque row id per
// contact. No row, position or table is part of a contact export or backup.
//
// A row is made only by open(): at linking and in the unlock repair, for a contact who is in the book and not latched. A take or a drop
// on a contact without a row writes nothing, so a letter that is still on its way can't bring a removed person's table back.
// Three verbs, three meanings: open() = an empty row; drop() = the table goes, the row and the position stay (a letter that can't be
// used); forget() = the row goes (Remove, Block, wipe).
// The table is kept in its one byte form (know-tables.ts: edition | size | places), because a SMALL is applied to that form.
// A locked session is not a damaged row: a row that can't be opened while unlocked() is false fails the call with 'storage', so a
// handler throws and the carrier hands the letter over again. Only a row that can't be opened while unlocked is unreadable.
// Two things this store leaves to the carrier's one-writer rule (one carrier per owner and device, handlers one at a time):
//  - a take of the old order that lands after a reset is stored at its old position, and the new order's first table is then ignored;
//  - a SMALL is applied by the caller to a row it read in an earlier call.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import type { KnowKV, KnowSealer } from './know-session-store';
import { checkTable, checkTableFp, KnowTableError, validTableLength } from './know-table';
import { decodeKnowTable, KNOW_EDITION_BYTES } from './know-tables';

export { KnowTableError } from './know-table';
export const KNOW_TABLE_KEY_FAMILY = 'know_table:';
const MAX_SWAP_ATTEMPTS = 8;

export class KnowTableUnreadableError extends Error {
  constructor() {
    super('know-table: unreadable');
    this.name = 'KnowTableUnreadableError';
  }
}

export interface SealedKnowTableStoreDeps {
  owner: string;
  rowIdOf(contact: string): Promise<string>;
  kv: KnowKV;
  sealer: KnowSealer;
  /** Whether the session is unlocked now. A row that can't be opened while it is locked is not a damaged row: the call fails with 'storage'. */
  unlocked(): boolean;
}

/** Where a letter stood in the carrier's order for its contact: the pair never goes back while that contact's carrier rows live. */
export interface KnowTablePosition {
  era: number;
  seq: bigint;
}

export type KnowTableTake = 'stored' | 'same' | 'again' | 'ignored';

export interface KnowTableStore {
  /** An empty row for a contact who has none; a row that exists is left as it is. The only road that makes a row. */
  open(contact: string): Promise<'opened' | 'present'>;
  /** Without a row: 'ignored', nothing written. `table` is the one byte form (edition | size | places). */
  take(contact: string, table: Uint8Array, at: KnowTablePosition): Promise<KnowTableTake>;
  /**
   * The letter at `at` could not be used: the table goes, the row stays and keeps `at`, so nothing at or below it is taken later.
   * 'ignored' (nothing written) without a row, or when the row already stands at or above `at`.
   */
  drop(contact: string, at: KnowTablePosition): Promise<'dropped' | 'ignored'>;
  /** The carrier's order for this contact starts over: the table and the position go in one write, the row stays. */
  reset(contact: string): Promise<void>;
  /** The row as it stands: null without a row; `table` null for an empty one; `at` null before the first letter and after a reset. */
  rowOf(contact: string): Promise<{ table: Uint8Array | null; at: KnowTablePosition | null } | null>;
  /** The table in its one byte form; null without a row and for an empty one. */
  tableOf(contact: string): Promise<Uint8Array | null>;
  /** One independent result per input, in order, including null for absent and empty rows. */
  all(contacts: readonly string[]): Promise<(Uint8Array | null)[]>;
  forgetOrder(contact: string): Promise<void>;
  forget(contact: string): Promise<void>;
  wipeAll(): Promise<void>;
}

type Position = { era: number; seq: string };
type Row = { v: 1; table: string; at: Position | null };
type Address = { key: string; aad: string };

function fields(value: unknown, names: string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}

function era(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

const EMPTY = '';
/** The head of the one byte form: the edition and two bytes of size. */
const KNOW_TABLE_HEAD_BYTES = KNOW_EDITION_BYTES + 2;

/** The places of a table in its one byte form, checked; throws KnowTableError('bad-table') for anything else. */
function placesOf(table: Uint8Array): Uint8Array {
  let places: Uint8Array;
  try { places = decodeKnowTable(table).places; } catch { throw new KnowTableError('bad-table'); }
  checkTable(places);
  return places;
}

function parse(value: unknown): Row {
  if (!fields(value, ['v', 'table', 'at']) || value.v !== 1 || typeof value.table !== 'string' || !/^[0-9a-f]*$/.test(value.table)) throw new KnowTableUnreadableError();
  // Our own sealed row: the length is checked, the places were checked when they were taken.
  if (value.table !== EMPTY && !validTableLength(value.table.length / 2 - KNOW_TABLE_HEAD_BYTES)) throw new KnowTableUnreadableError();
  const at = value.at;
  if (at === null) return { v: 1, table: value.table, at };
  if (!fields(at, ['era', 'seq']) || !era(at.era) || typeof at.seq !== 'string' || !/^(0|[1-9][0-9]*)$/.test(at.seq)) {
    throw new KnowTableUnreadableError();
  }
  return { v: 1, table: value.table, at: { era: at.era, seq: at.seq } };
}

// Adapter errors may include settings keys, sealed values or contact identifiers.
async function storage<T>(work: () => Promise<T>): Promise<T> {
  try { return await work(); } catch { throw new KnowTableError('storage'); }
}

function checkPosition(at: KnowTablePosition): void {
  if (!at || !era(at.era) || typeof at.seq !== 'bigint' || at.seq < BigInt(0)) throw new KnowTableError('bad-position');
}

export function createSealedKnowTableStore(d: SealedKnowTableStoreDeps): KnowTableStore {
  const { owner, kv, sealer, rowIdOf, unlocked } = d;
  checkTableFp(owner);
  if (!kv || !sealer || typeof rowIdOf !== 'function' || typeof unlocked !== 'function') throw new KnowTableError('storage');
  const prefix = KNOW_TABLE_KEY_FAMILY + owner + ':';

  async function where(contact: string): Promise<Address> {
    checkTableFp(contact);
    const id = await storage(() => rowIdOf(contact));
    if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id) || id === contact) throw new KnowTableError('bad-row-id');
    return { key: prefix + id, aad: 'know-table:' + owner + ':' + id };
  }

  async function open(aad: string, blob: string): Promise<Row> {
    // The sealer also throws on a locked session. That row is whole: say 'storage', so a caller tries again and never forgets it.
    // Looked at before and after: a session that unlocks while the sealer is refusing must not turn a whole row into a damaged one.
    const before = unlocked();
    try { return parse(await sealer.open(aad, blob)); }
    catch {
      if (!before || !unlocked()) throw new KnowTableError('storage');
      throw new KnowTableUnreadableError();
    }
  }

  async function tableOf(contact: string): Promise<Uint8Array | null> {
    const { key, aad } = await where(contact);
    const blob = await storage(() => kv.get(key));
    if (blob === undefined) return null;
    const { table } = await open(aad, blob);
    return table === EMPTY ? null : hexToBytes(table);
  }

  // A lost swap invalidates the entire decision, including any order comparison.
  async function update<T>(address: Address, decide: (row: Row | null) => { result: T; next?: Row }): Promise<T> {
    const { key, aad } = address;
    for (let i = 0; i < MAX_SWAP_ATTEMPTS; i++) {
      const blob = await storage(() => kv.get(key));
      const { result, next } = decide(blob === undefined ? null : await open(aad, blob));
      if (!next) return result;
      const sealed = await storage(() => sealer.seal(aad, next));
      if (await storage(() => kv.swap(key, blob, sealed))) return result;
    }
    throw new KnowTableError('contention');
  }

  async function remove(key: string): Promise<void> {
    for (let i = 0; i < MAX_SWAP_ATTEMPTS; i++) {
      const blob = await storage(() => kv.get(key));
      if (blob === undefined || await storage(() => kv.swap(key, blob, undefined))) return;
    }
    throw new KnowTableError('contention');
  }

  return {
    async open(contact) {
      return update<'opened' | 'present'>(await where(contact), row => (row
        ? { result: 'present' }
        : { result: 'opened', next: { v: 1, table: EMPTY, at: null } }));
    },
    async take(contact, table, at) {
      placesOf(table);
      checkPosition(at);
      // Snapshot caller-owned inputs before the first await.
      const { era: incoming, seq } = at;
      const encoded = bytesToHex(table);
      return update<KnowTableTake>(await where(contact), row => {
        if (!row) return { result: 'ignored' };
        const same = row.table === encoded;
        const kept = row.at;
        if (kept) {
          if (incoming < kept.era) return { result: 'ignored' };
          if (incoming === kept.era) {
            const previous = BigInt(kept.seq);
            if (seq < previous) return { result: 'ignored' };
            if (seq === previous) return { result: same ? 'again' : 'ignored' };
          }
        }
        const next: Row = { v: 1, table: encoded, at: { era: incoming, seq: seq.toString() } };
        return { result: same ? 'same' : 'stored', next };
      });
    },
    async drop(contact, at) {
      checkPosition(at);
      const { era: incoming, seq } = at;
      return update<'dropped' | 'ignored'>(await where(contact), row => {
        if (!row) return { result: 'ignored' };
        const kept = row.at;
        if (kept && (incoming < kept.era || (incoming === kept.era && seq <= BigInt(kept.seq)))) return { result: 'ignored' };
        return { result: 'dropped', next: { v: 1, table: EMPTY, at: { era: incoming, seq: seq.toString() } } };
      });
    },
    async reset(contact) {
      await update(await where(contact), row => ({
        result: undefined, next: row && (row.table !== EMPTY || row.at) ? { v: 1, table: EMPTY, at: null } : undefined,
      }));
    },
    async rowOf(contact) {
      const { key, aad } = await where(contact);
      const blob = await storage(() => kv.get(key));
      if (blob === undefined) return null;
      const row = await open(aad, blob);
      return { table: row.table === EMPTY ? null : hexToBytes(row.table), at: row.at ? { era: row.at.era, seq: BigInt(row.at.seq) } : null };
    },
    tableOf,
    async all(contacts) { return Promise.all(contacts.map(tableOf)); },
    async forgetOrder(contact) {
      await update(await where(contact), row => ({
        result: undefined, next: row?.at ? { ...row, at: null } : undefined,
      }));
    },
    async forget(contact) { await remove((await where(contact)).key); },
    async wipeAll() {
      for (const key of await storage(() => kv.keys(prefix))) if (key.startsWith(prefix)) await remove(key);
    },
  };
}
