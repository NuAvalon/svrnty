// src/lib/trust/trust-line-table.ts
/**
 * Trust-line slot table codec. Library only: nothing calls it yet.
 *
 * A sender's table for one viewer in one roll is `capacity` slots of TRUST_LINE_SLOT_BYTES (24) bytes. The real
 * slots (one per trust line the sender shows that viewer, from trust-line-slot.ts) go at uniformly random positions,
 * and every other position is filled from the CSPRNG. Each encode draws fresh positions and fresh filler, so neither
 * the positions nor the filler carry over between viewers or rolls.
 *
 * WHY RANDOM FILLER IS RIGHT HERE: every real slot is made of uniform hash/HMAC output, so a random slot can't be
 * told from a real one, and the table never shows how many lines it carries. This does NOT carry over to sections
 * that hold curve points (the roll frame's PSI section and its trust sub-record): there, random bytes are not a valid
 * cover, and cover must be built with the same functions as the real thing.
 *
 * Decoding returns every slot; the viewer can't tell real from filler and doesn't need to: the matcher looks each one
 * up, and filler matches nothing.
 *
 * The roll frame fixes the capacity (its table section size); the caller passes it. The slot size is
 * trust-line-slot.ts's, imported, so the codec and the slots can't disagree; the frame v1 table PR pins the frame's
 * table region to the same constant.
 */
import { randomBytes } from '@noble/hashes/utils.js';
import { TRUST_LINE_SLOT_BYTES } from './trust-line-slot';

const TABLE_SLOT_BYTES = TRUST_LINE_SLOT_BYTES;
const CAPACITY_MAX = 65_535;
const U32 = 0x1_0000_0000;

export type TrustLineTableErrorCode = 'bad-capacity' | 'bad-slot' | 'duplicate-slot' | 'over-capacity' | 'bad-table' | 'bad-random';

export class TrustLineTableError extends Error {
  constructor(readonly code: TrustLineTableErrorCode, detail: string) {
    super(`trust-line-table: ${code}: ${detail}`);
    this.name = 'TrustLineTableError';
  }
}

/** A source of n random bytes. Defaults to the CSPRNG; tests pass a deterministic one. */
export type RandomSource = (n: number) => Uint8Array;

function draw(rand: RandomSource, n: number): Uint8Array {
  const b = rand(n);
  if (!(b instanceof Uint8Array) || b.length !== n) throw new TrustLineTableError('bad-random', `the random source must return ${n} bytes`);
  return b.slice();
}

function capacityOf(v: unknown): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > CAPACITY_MAX) {
    throw new TrustLineTableError('bad-capacity', `capacity must be an integer in 1..${CAPACITY_MAX}`);
  }
  return v;
}

/** Unbiased integer in [0, n), by rejection sampling on 32-bit draws (n <= CAPACITY_MAX, so a draw rarely repeats). */
export function uniformIndex(n: number, rand: RandomSource): number {
  const limit = Math.floor(U32 / n) * n;
  for (;;) {
    const b = draw(rand, 4);
    const x = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
    if (x < limit) return x % n;
  }
}

/**
 * The table bytes for one viewer: `capacity` x TRUST_LINE_SLOT_BYTES, the real slots at uniformly random positions,
 * the rest random filler. Refuses a slot of any other length, a repeated slot, more slots than capacity, or a bad
 * capacity.
 * The result shares no memory with the inputs.
 */
export function encodeSlotTable(realSlots: readonly Uint8Array[], capacity: number, rand: RandomSource = randomBytes): Uint8Array {
  const cap = capacityOf(capacity);
  if (!Array.isArray(realSlots)) throw new TrustLineTableError('bad-slot', 'realSlots must be an array');
  if (realSlots.length > cap) {
    throw new TrustLineTableError('over-capacity', `${realSlots.length} slots for a table of ${cap}`);
  }
  const seen = new Set<string>();
  const entries: Uint8Array[] = [];
  for (const s of realSlots) {
    if (!(s instanceof Uint8Array) || s.length !== TABLE_SLOT_BYTES) {
      throw new TrustLineTableError('bad-slot', `each slot must be ${TABLE_SLOT_BYTES} bytes`);
    }
    const key = Array.from(s, (x) => x.toString(16).padStart(2, '0')).join('');
    if (seen.has(key)) throw new TrustLineTableError('duplicate-slot', 'the same slot appears twice');
    seen.add(key);
    entries.push(s); // copied into the fresh output below
  }
  while (entries.length < cap) entries.push(draw(rand, TABLE_SLOT_BYTES));
  // Fisher-Yates over every position, real and filler alike.
  for (let i = cap - 1; i > 0; i--) {
    const j = uniformIndex(i + 1, rand);
    [entries[i], entries[j]] = [entries[j]!, entries[i]!];
  }
  const out = new Uint8Array(cap * TABLE_SLOT_BYTES);
  entries.forEach((e, i) => out.set(e, i * TABLE_SLOT_BYTES));
  return out;
}

/** Every slot of a table received for `capacity` slots, as fresh slot-size arrays. Refuses any other length. */
export function decodeSlotTable(table: Uint8Array, capacity: number): Uint8Array[] {
  const cap = capacityOf(capacity);
  if (!(table instanceof Uint8Array) || table.length !== cap * TABLE_SLOT_BYTES) {
    throw new TrustLineTableError('bad-table', `a table of ${cap} slots is ${cap * TABLE_SLOT_BYTES} bytes`);
  }
  const out: Uint8Array[] = [];
  for (let i = 0; i < cap; i++) out.push(table.slice(i * TABLE_SLOT_BYTES, (i + 1) * TABLE_SLOT_BYTES));
  return out;
}
