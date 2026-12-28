import { KNOW_SMALL_MAX_BYTES } from './know-small';

export const KNOW_LETTER_FIELD_BYTES = 100;
const LENGTH_OFFSET = 1 + KNOW_LETTER_FIELD_BYTES;
const HEADER = LENGTH_OFFSET + 2;
export const KNOW_LETTER_MAX = 1022;
/** The digest of a table, as a kind 4 letter carries it. */
export const KNOW_LETTER_DIGEST_BYTES = 32;

/**
 * Kind 1 = a SMALL, 2 = an ask, 3 = the Trust field alone, 4 = the Trust field and the digest of the table the reader should hold
 * (the periodic check). The digest sits where a SMALL sits, with its length, so a kind 4 letter is a letter like any other.
 */
export function packKnowLetter({ kind, field, small, digest }: {
  kind: 1 | 2 | 3 | 4;
  field: Uint8Array;
  small?: Uint8Array;
  digest?: Uint8Array;
}): Uint8Array {
  if (!(field instanceof Uint8Array) || field.length !== KNOW_LETTER_FIELD_BYTES) {
    throw new Error('know-letter: invalid field');
  }
  if (kind === 1) {
    if (!(small instanceof Uint8Array) || small.length === 0 || small.length > KNOW_SMALL_MAX_BYTES || digest !== undefined) {
      throw new Error('know-letter: invalid small');
    }
  } else if (kind === 4) {
    if (!(digest instanceof Uint8Array) || digest.length !== KNOW_LETTER_DIGEST_BYTES || small !== undefined) {
      throw new Error('know-letter: invalid digest');
    }
  } else if ((kind !== 2 && kind !== 3) || small !== undefined || digest !== undefined) {
    throw new Error('know-letter: invalid kind or unexpected part');
  }
  const part = small ?? digest;
  const out = new Uint8Array(HEADER + (part?.length ?? 0));
  out[0] = kind;
  out.set(field, 1);
  if (part) {
    new DataView(out.buffer).setUint16(LENGTH_OFFSET, part.length, false);
    out.set(part, HEADER);
  }
  return out;
}

type Part =
  | { kind: 'small'; bytes: Uint8Array }
  | { kind: 'ask' }
  | { kind: 'field-only' }
  | { kind: 'digest'; digest: Uint8Array }
  | { kind: 'unusable' };

function readPart(bytes: Uint8Array): Part {
  if (bytes.length < HEADER) return { kind: 'unusable' };
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(LENGTH_OFFSET, false);
  if (length > KNOW_SMALL_MAX_BYTES) return { kind: 'unusable' };
  const end = HEADER + length;
  if (bytes.length !== end) return { kind: 'unusable' };
  if (bytes[0] === 1 && length > 0) return { kind: 'small', bytes: new Uint8Array(bytes.subarray(HEADER, end)) };
  if (bytes[0] === 4 && length === KNOW_LETTER_DIGEST_BYTES) return { kind: 'digest', digest: new Uint8Array(bytes.subarray(HEADER, end)) };
  if (length !== 0) return { kind: 'unusable' };
  if (bytes[0] === 2) return { kind: 'ask' };
  if (bytes[0] === 3) return { kind: 'field-only' };
  return { kind: 'unusable' };
}

export function readKnowLetter(bytes: unknown):
  | { state: 'refused' }
  | { state: 'read'; field: Uint8Array; part: Part } {
  if (!(bytes instanceof Uint8Array) || bytes.length < LENGTH_OFFSET || bytes.length > KNOW_LETTER_MAX) return { state: 'refused' };
  // A broken table part must never hide a change in the Trust field.
  const field = new Uint8Array(bytes.subarray(1, LENGTH_OFFSET));
  return { state: 'read', field, part: readPart(bytes) };
}
