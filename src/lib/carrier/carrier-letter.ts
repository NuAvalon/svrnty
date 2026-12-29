// src/lib/carrier/carrier-letter.ts
// The CARRIER'S LETTER: how one sealed carrier cell travels inside a v2 mailbox envelope. The sender's binding writes it and the receiving seam reads it. Pure:
// no I/O, no store, no key. It only carries the cell: the cell's own seal (key, direction, tag) is the carrier's to check, and who sent it is the pass's to say,
// never the letter's.
//
// SHAPE (inside the mailbox seal; the relay sees only the envelope). Exactly, as UTF-8, two keys in this order, no spaces, nothing after the brace:
//   {"type":"svrnty-carrier-letter-v1","cell":"<the sealed cell, base64>"}
// Base64 is RFC 4648 section 4: the standard alphabet (+ and /), padded with =, no line breaks; a third smaller than hex. It has one spelling only: the
// bits a padded last character carries beyond the cell must be zero, which a lenient decoder would not check.
// `type` comes first and is what the gate reads to decide whose letter it is (typeOfBody in the mailbox transport). The cell is one of exactly three lengths,
// one per size class (class body + seal overhead), so a body is one of three lengths too: the class shows to whoever opens the mailbox seal, as the cell's own
// length already does.
//
// THE READER has three answers. Not ours (not a JSON object, no string type, another type): null, by the same test the gate uses, so the two never disagree on
// whose letter it is. Ours but not byte for byte what the writer produces, or a cell no seal has: { cell: null }. Otherwise the cell, as a fresh copy. It never
// throws.
// "Byte for byte" is about the TEXT. Over bytes, the one second spelling is a UTF-8 byte order mark in front: the decoder drops it before any reader (the
// gate's included) sees the text, so such a body reads as ours, with the same cell. Only the sender can write it, inside the seal.

import { CLASS_BODY_SIZE } from './body-frame';
import { SEAL_OVERHEAD_BYTES } from './update-seal';

/** The letter's type inside the opened body. */
export const CARRIER_LETTER_V1_TYPE = 'svrnty-carrier-letter-v1';
/** The only lengths a sealed carrier cell has: each class body plus the seal overhead. */
export const CARRIER_SEALED_SIZES: readonly number[] = Object.freeze(Object.values(CLASS_BODY_SIZE).map((c) => c + SEAL_OVERHEAD_BYTES));

const PREFIX = `{"type":"${CARRIER_LETTER_V1_TYPE}","cell":"`;
const SUFFIX = '"}';
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;
/** The base64 length of each sealed size: the only cell lengths a letter can have. */
const SEALED_B64_LENGTHS: readonly number[] = CARRIER_SEALED_SIZES.map((n) => 4 * Math.ceil(n / 3));

function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromBase64(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/** A letter that can't be written. The message names the reason only, never a byte. */
export class CarrierLetterBuildError extends Error {
  constructor(reason: 'size') {
    super(reason);
    this.name = 'CarrierLetterBuildError';
  }
}

/** The letter for one sealed cell, as the bytes of the body. Throws CarrierLetterBuildError('size') unless the cell is one of the three sealed sizes. */
export function encodeCarrierLetter(sealed: Uint8Array): Uint8Array {
  if (!(sealed instanceof Uint8Array) || !CARRIER_SEALED_SIZES.includes(sealed.length)) throw new CarrierLetterBuildError('size');
  return new TextEncoder().encode(PREFIX + toBase64(sealed) + SUFFIX);
}

/**
 * The reader over the opened body as text (the poll's opener decodes before any reader sees it). null: not ours. { cell: null }: ours, but not exactly what
 * encodeCarrierLetter writes, at any length. { cell }: the sealed cell, a copy. Never throws.
 */
export function parseCarrierLetterWire(innerUtf8: string): { cell: Uint8Array } | { cell: null } | null {
  if (typeof innerUtf8 !== 'string') return null;
  try {
    const wire = JSON.parse(innerUtf8) as { type?: unknown; cell?: unknown } | null;
    if (!wire || typeof wire !== 'object' || wire.type !== CARRIER_LETTER_V1_TYPE) return null;
    const cellB64 = wire.cell;
    // The length is checked before anything is decoded, so a letter of no sealed size costs no decode.
    if (typeof cellB64 !== 'string' || !SEALED_B64_LENGTHS.includes(cellB64.length) || !B64.test(cellB64)) return { cell: null };
    const cell = fromBase64(cellB64);
    if (!CARRIER_SEALED_SIZES.includes(cell.length)) return { cell: null };
    // THE ONE RULE for everything else: byte for byte what the writer produces from this cell. So the keys, their order, the spacing, the end and the cell's own
    // spelling (padding, spare bits) are each exactly one value; anything else differs here and is refused.
    if (PREFIX + toBase64(cell) + SUFFIX !== innerUtf8) return { cell: null };
    return { cell };
  } catch {
    return null; // not JSON (the gate's typeOfBody finds no type either); a bad cell is refused above before atob, which would throw
  }
}

/** The same reader over the opened bytes, decoded as the opener decodes them (not strict: broken UTF-8 becomes replacement characters, then fails the rule). */
export function parseCarrierLetter(inner: Uint8Array): { cell: Uint8Array } | { cell: null } | null {
  if (!(inner instanceof Uint8Array)) return null;
  return parseCarrierLetterWire(new TextDecoder().decode(inner));
}

/** The form the seam takes: the type the gate asks about, and the reader. */
export const carrierLetter = { type: CARRIER_LETTER_V1_TYPE, parse: parseCarrierLetterWire } as const;
