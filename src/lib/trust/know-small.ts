import { sha256 } from '@noble/hashes/sha2.js';
import { ctEqual } from '../crypto/ct-equal';
import { KNOW_SLOT_BYTES } from './know-slot';
import { checkTable, validTableLength } from './know-table';
import { decodeKnowTable, encodeKnowTable, KNOW_EDITION_BYTES, KNOW_TABLE_SIZES } from './know-tables';

const MAX_CHANGES = 24;
const HEADER = KNOW_EDITION_BYTES + 1;
const ENTRY = 2 + KNOW_SLOT_BYTES;
const lengthFor = (count: number) => HEADER + count * ENTRY + sha256.outputLen;
export const KNOW_SMALL_MAX_BYTES = lengthFor(MAX_CHANGES);

export type KnowChange = readonly [place: number, bytes: Uint8Array];

export function buildSmall(before: Uint8Array, changes: readonly KnowChange[]): {
  bytes: Uint8Array;
  after: Uint8Array;
} {
  const { edition, places } = decodeKnowTable(before);
  const size = places.length / KNOW_SLOT_BYTES;
  if (!KNOW_TABLE_SIZES.some(step => step === size)) throw new Error('know-small: invalid sender size');
  if (changes.length < 1 || changes.length > MAX_CHANGES) throw new Error('know-small: invalid count');

  // Decoding a Buffer can leave places sharing the caller's memory.
  const next = new Uint8Array(places);
  const bytes = new Uint8Array(lengthFor(changes.length));
  bytes.set(edition);
  bytes[KNOW_EDITION_BYTES] = changes.length;
  const view = new DataView(bytes.buffer);
  let offset = HEADER;
  let previous = -1;
  for (const [place, value] of [...changes].sort(([a], [b]) => a - b)) {
    if (!Number.isInteger(place) || place <= previous || place >= size) throw new Error('know-small: invalid place');
    if (!(value instanceof Uint8Array) || value.length !== KNOW_SLOT_BYTES) throw new Error('know-small: invalid slot');
    view.setUint16(offset, place, false);
    bytes.set(value, offset + 2);
    next.set(value, place * KNOW_SLOT_BYTES);
    previous = place;
    offset += ENTRY;
  }
  checkTable(next);
  const after = encodeKnowTable({ edition, places: next });
  bytes.set(sha256(after), offset);
  return { bytes, after };
}

export type SmallResult =
  | { state: 'applied'; table: Uint8Array }
  | { state: 'other-edition' }
  | { state: 'hash-differs' }
  | { state: 'refused' };

export function applySmall(held: Uint8Array, bytes: unknown): SmallResult {
  // A damaged local table is a caller error, even if the incoming message is bad.
  if (!(held instanceof Uint8Array) || !validTableLength(held.length - KNOW_EDITION_BYTES - 2)) {
    throw new Error('know-small: invalid held length');
  }
  const { edition, places } = decodeKnowTable(held);
  if (!(bytes instanceof Uint8Array) || bytes.length < HEADER) return { state: 'refused' };
  const count = bytes[KNOW_EDITION_BYTES];
  if (count < 1 || count > MAX_CHANGES || bytes.length !== lengthFor(count)) return { state: 'refused' };
  if (!ctEqual(edition, bytes.subarray(0, KNOW_EDITION_BYTES))) return { state: 'other-edition' };

  const next = new Uint8Array(places);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = HEADER;
  let previous = -1;
  for (let i = 0; i < count; i++) {
    const place = view.getUint16(offset, false);
    if (place <= previous || place >= places.length / KNOW_SLOT_BYTES) return { state: 'refused' };
    next.set(bytes.subarray(offset + 2, offset + ENTRY), place * KNOW_SLOT_BYTES);
    previous = place;
    offset += ENTRY;
  }
  try {
    checkTable(next);
  } catch {
    return { state: 'refused' };
  }
  const table = encodeKnowTable({ edition, places: next });
  if (!ctEqual(sha256(table), bytes.subarray(offset))) return { state: 'hash-differs' };
  return { state: 'applied', table };
}
