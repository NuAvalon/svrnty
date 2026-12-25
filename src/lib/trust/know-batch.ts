// src/lib/trust/know-batch.ts
// The Know BATCH codec: one Know cell's payload, carried in a 'bulk' carrier cell end to end through the relay mailboxes (sealed under the pair key).
//
//   payload (KNOW_CELL_HEADER_BYTES + count * 32)
//     version u8: the comparison scheme (KNOW_SCHEME_V2 = DH-PSI over x25519, elements bound to each side's role in the run). FIRST, so a later
//                 scheme swaps in behind it; an unknown version is refused, and so is the retired version 1 (its elements were the same in both roles)
//     stream u8:  1 initiate (the initiator's blinded points) | 2 reblinded (the initiator's points raised by the responder, in the order received)
//                 | 3 answer (the responder's own blinded points) | 4 nudge ("my book or choices changed: drop what you learned from me and run
//                 again"; one filler point, no reason field, so an addition, a widening and a narrowing look the same; its session id is the nudge id)
//     session id (16): fresh random bytes per run, never derived from the pair or the time
//     index u16:  this cell's place in its stream, 0-based
//     total u16:  how many cells the stream has (1..KNOW_MAX_STREAM_CELLS)
//     count u16:  points in this cell (1..KNOW_POINTS_PER_CELL)
//     flags u32:  no bit is allowed yet; any set bit refuses the cell
//     points:     count * 32-byte x25519 outputs
//
// This file is a PURE codec: it knows nothing about contacts, sessions, the carrier or the network. DECODE IS TOTAL: a payload that is wrong in ANY
// way (length, version, stream, index past total, a refused or duplicate point, a set flag) decodes to { kind: 'refused', reason } and never throws.
// ENCODE throws on bad input, because the sender controls its own inputs.
import { isAcceptablePoint, POINT_BYTES, SESSION_ID_BYTES } from './psi-section';

/** RETIRED, never sent and never accepted: kept so the number is not given to another scheme. */
export const KNOW_SCHEME_V1 = 1;
export const KNOW_SCHEME_V2 = 2;
export const KNOWN_SCHEMES: ReadonlySet<number> = new Set([KNOW_SCHEME_V2]);
export type KnowStream = 'initiate' | 'reblinded' | 'answer' | 'nudge';
const STREAM_CODE: Record<KnowStream, number> = { initiate: 1, reblinded: 2, answer: 3, nudge: 4 };
const CODE_STREAM: Record<number, KnowStream> = { 1: 'initiate', 2: 'reblinded', 3: 'answer', 4: 'nudge' };

export const KNOW_CELL_HEADER_BYTES = 1 + 1 + SESSION_ID_BYTES + 2 + 2 + 2 + 4;
/** The 'bulk' carrier class's payload limit (body-frame.ts maxPayload('bulk') = 8,192 - 4). */
export const KNOW_CELL_PAYLOAD_MAX = 8188;
export const KNOW_POINTS_PER_CELL = Math.floor((KNOW_CELL_PAYLOAD_MAX - KNOW_CELL_HEADER_BYTES) / POINT_BYTES);
/** The largest bucket (2,048 points) in the largest stream (reblinded or answer) fits in this many cells. */
export const KNOW_MAX_STREAM_CELLS = Math.ceil(2048 / KNOW_POINTS_PER_CELL);
export const KNOW_ALLOWED_FLAGS = 0;

export interface KnowCell {
  version: number;
  stream: KnowStream;
  sessionId: Uint8Array;
  index: number;
  total: number;
  points: Uint8Array[];
}

export type KnowCellDecoded = ({ kind: 'cell' } & KnowCell) | { kind: 'refused'; reason: string };

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function encodeKnowCell(c: KnowCell): Uint8Array {
  if (!KNOWN_SCHEMES.has(c.version)) throw new Error('know-batch: unknown scheme version');
  if (!(c.stream in STREAM_CODE)) throw new Error('know-batch: unknown stream');
  if (!(c.sessionId instanceof Uint8Array) || c.sessionId.length !== SESSION_ID_BYTES) throw new Error('know-batch: the session id is not 16 bytes');
  if (!Number.isInteger(c.total) || c.total < 1 || c.total > KNOW_MAX_STREAM_CELLS) throw new Error('know-batch: total out of range');
  if (!Number.isInteger(c.index) || c.index < 0 || c.index >= c.total) throw new Error('know-batch: index out of range');
  if (!Array.isArray(c.points) || c.points.length < 1 || c.points.length > KNOW_POINTS_PER_CELL) throw new Error('know-batch: point count out of range');
  const seen = new Set<string>();
  for (const p of c.points) {
    if (!isAcceptablePoint(p)) throw new Error('know-batch: a refused point');
    const k = hex(p);
    if (seen.has(k)) throw new Error('know-batch: duplicate point');
    seen.add(k);
  }
  const out = new Uint8Array(KNOW_CELL_HEADER_BYTES + c.points.length * POINT_BYTES);
  const v = new DataView(out.buffer);
  out[0] = c.version;
  out[1] = STREAM_CODE[c.stream];
  out.set(c.sessionId, 2);
  let o = 2 + SESSION_ID_BYTES;
  v.setUint16(o, c.index);
  v.setUint16(o + 2, c.total);
  v.setUint16(o + 4, c.points.length);
  v.setUint32(o + 6, 0);
  o = KNOW_CELL_HEADER_BYTES;
  for (const p of c.points) {
    out.set(p, o);
    o += POINT_BYTES;
  }
  return out;
}

export function decodeKnowCell(bytes: unknown): KnowCellDecoded {
  const refuse = (reason: string): KnowCellDecoded => ({ kind: 'refused', reason });
  if (!(bytes instanceof Uint8Array)) return refuse('not-bytes');
  if (bytes.length < KNOW_CELL_HEADER_BYTES + POINT_BYTES || bytes.length > KNOW_CELL_PAYLOAD_MAX) return refuse('length');
  const version = bytes[0];
  if (!KNOWN_SCHEMES.has(version)) return refuse('version');
  const stream = CODE_STREAM[bytes[1]];
  if (!stream) return refuse('stream');
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const o = 2 + SESSION_ID_BYTES;
  const index = v.getUint16(o);
  const total = v.getUint16(o + 2);
  const count = v.getUint16(o + 4);
  const flags = v.getUint32(o + 6);
  if ((flags & ~KNOW_ALLOWED_FLAGS) !== 0) return refuse('flags');
  if (total < 1 || total > KNOW_MAX_STREAM_CELLS || index >= total) return refuse('index');
  if (count < 1 || count > KNOW_POINTS_PER_CELL || bytes.length !== KNOW_CELL_HEADER_BYTES + count * POINT_BYTES) return refuse('count');
  const points: Uint8Array[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < count; i++) {
    const p = bytes.slice(KNOW_CELL_HEADER_BYTES + i * POINT_BYTES, KNOW_CELL_HEADER_BYTES + (i + 1) * POINT_BYTES);
    if (!isAcceptablePoint(p)) return refuse('point');
    const k = hex(p);
    if (seen.has(k)) return refuse('duplicate');
    seen.add(k);
    points.push(p);
  }
  return { kind: 'cell', version, stream, sessionId: bytes.slice(2, 2 + SESSION_ID_BYTES), index, total, points };
}

/** Split a stream's points into cells of at most KNOW_POINTS_PER_CELL, in order (the caller has already sorted or kept the order it needs). */
export function chunkStream(points: Uint8Array[]): Uint8Array[][] {
  if (points.length < 1) throw new Error('know-batch: an empty stream');
  const out: Uint8Array[][] = [];
  for (let i = 0; i < points.length; i += KNOW_POINTS_PER_CELL) out.push(points.slice(i, i + KNOW_POINTS_PER_CELL));
  if (out.length > KNOW_MAX_STREAM_CELLS) throw new Error('know-batch: stream larger than the largest bucket');
  return out;
}
