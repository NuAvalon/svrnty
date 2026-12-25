// Device-only received tables. The owner supplies a keyed, opaque row id per
// contact. No row, position or table is part of a contact export or backup.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import type { KnowKV, KnowSealer } from './know-session-store';
import type { KnowCellPosition } from './know-held-store';
import { checkTable, checkTableFp, KnowTableError, validTableLength } from './know-table';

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
}

export type KnowTableTake = 'stored' | 'same' | 'again' | 'ignored';

export interface KnowTableStore {
  take(contact: string, table: Uint8Array, at: KnowCellPosition): Promise<KnowTableTake>;
  tableOf(contact: string): Promise<Uint8Array | null>;
  /** One independent result per input, in order, including null for absent rows. */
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

function parse(value: unknown): Row {
  if (!fields(value, ['v', 'table', 'at']) || value.v !== 1 || typeof value.table !== 'string'
    || !validTableLength(value.table.length / 2) || !/^[0-9a-f]+$/.test(value.table)) throw new KnowTableUnreadableError();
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

export function createSealedKnowTableStore(d: SealedKnowTableStoreDeps): KnowTableStore {
  const { owner, kv, sealer, rowIdOf } = d;
  checkTableFp(owner);
  if (!kv || !sealer || typeof rowIdOf !== 'function') throw new KnowTableError('storage');
  const prefix = KNOW_TABLE_KEY_FAMILY + owner + ':';

  async function where(contact: string): Promise<Address> {
    checkTableFp(contact);
    const id = await storage(() => rowIdOf(contact));
    if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id) || id === contact) throw new KnowTableError('bad-row-id');
    return { key: prefix + id, aad: 'know-table:' + owner + ':' + id };
  }

  async function open(aad: string, blob: string): Promise<Row> {
    try { return parse(await sealer.open(aad, blob)); }
    catch { throw new KnowTableUnreadableError(); }
  }

  async function tableOf(contact: string): Promise<Uint8Array | null> {
    const { key, aad } = await where(contact);
    const blob = await storage(() => kv.get(key));
    return blob === undefined ? null : hexToBytes((await open(aad, blob)).table);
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
    async take(contact, table, at) {
      checkTable(table);
      if (!at || !era(at.era) || typeof at.seq !== 'bigint' || at.seq < BigInt(0)) throw new KnowTableError('bad-position');
      // Snapshot caller-owned inputs before the first await.
      const { era: incoming, seq } = at;
      const encoded = bytesToHex(table);
      return update<KnowTableTake>(await where(contact), row => {
        const same = row?.table === encoded;
        const kept = row?.at;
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
