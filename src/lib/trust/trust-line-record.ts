// src/lib/trust/trust-line-record.ts
/**
 * The at-rest form of the trust-line matcher's state, and the one change the matcher itself doesn't make: dropping a
 * sender the owner removed or blocked. Pure: the sealed storage that holds this record is in identity/client-store.ts.
 *
 * Record (JSON, inside the owner-sealed payload):
 *   { v: 1, tables: [ { sender, roll, rollSeq, version, slots: [hex, ...] }, ... ] }
 * - sender: 64 lowercase hex, each sender at most once, listed in ascending order;
 * - roll, rollSeq: integers in 0..2^32-1; version: the table derivation version the matcher accepted (always v1 today);
 * - slots: each 2 * TRUST_LINE_SLOT_BYTES lowercase hex (24 bytes), at most SLOTS_MAX per table.
 * The parser is strict: any other field, width, case, order, repeat or type makes the whole record unreadable (null),
 * never partly used.
 */
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { TRUST_LINE_TABLE_VERSION, type HeldTable, type MatcherState } from './trust-line-matcher';
import { TRUST_LINE_SLOT_BYTES } from './trust-line-slot';

export const TRUST_LINE_RECORD_VERSION = 1;
const SLOTS_MAX = 65_535;
const U32_MAX = 2 ** 32 - 1;
const FP = /^[0-9a-f]{64}$/;
const SLOT_HEX = new RegExp(`^[0-9a-f]{${2 * TRUST_LINE_SLOT_BYTES}}$`);

export interface TrustLineTablesRecord {
  v: number;
  tables: { sender: string; roll: number; rollSeq: number; version: number; slots: string[] }[];
}

const isU32 = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= U32_MAX;
const exactKeys = (r: Record<string, unknown>, keys: string[]) =>
  Object.keys(r).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(r, k));

/** The record for a state: senders in ascending order, slots as lowercase hex. */
export function serializeTables(state: MatcherState): TrustLineTablesRecord {
  const senders = [...state.keys()].sort();
  return {
    v: TRUST_LINE_RECORD_VERSION,
    tables: senders.map((sender) => {
      const t = state.get(sender)!;
      return { sender, roll: t.roll, rollSeq: t.rollSeq, version: t.version, slots: t.slots.map((s) => bytesToHex(s)) };
    }),
  };
}

/** The state of a stored record, or null if the record is anything but exactly the form above. */
export function parseTables(x: unknown): MatcherState | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (!exactKeys(r, ['v', 'tables']) || r.v !== TRUST_LINE_RECORD_VERSION || !Array.isArray(r.tables)) return null;
  const out = new Map<string, HeldTable>();
  let last = '';
  for (const e of r.tables as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const t = e as Record<string, unknown>;
    if (!exactKeys(t, ['sender', 'roll', 'rollSeq', 'version', 'slots'])) return null;
    const { sender, roll, rollSeq, version, slots } = t;
    if (typeof sender !== 'string' || !FP.test(sender) || !(sender > last)) return null; // ascending: also refuses a repeat
    if (!isU32(roll) || !isU32(rollSeq) || version !== TRUST_LINE_TABLE_VERSION) return null;
    if (!Array.isArray(slots) || slots.length > SLOTS_MAX || slots.some((s) => typeof s !== 'string' || !SLOT_HEX.test(s))) return null;
    out.set(sender, { roll, rollSeq, version, slots: (slots as string[]).map((s) => hexToBytes(s)) });
    last = sender;
  }
  return out;
}

/** Drop `sender`'s held table (the owner removed or blocked them). Returns the new state and whether one was held.
 *  The input state is never changed. */
export function dropSender(state: MatcherState, sender: string): { state: MatcherState; dropped: boolean } {
  if (typeof sender !== 'string' || !FP.test(sender)) throw new Error('trust-line-record: sender must be 64 lowercase hex');
  if (!state.has(sender)) return { state, dropped: false };
  const next = new Map(state);
  next.delete(sender);
  return { state: next, dropped: true };
}
