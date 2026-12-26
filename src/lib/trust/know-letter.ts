import { KNOW_SMALL_MAX_BYTES } from './know-small';

export const KNOW_LETTER_FIELD_BYTES = 100;
const LENGTH_OFFSET = 1 + KNOW_LETTER_FIELD_BYTES;
const HEADER = LENGTH_OFFSET + 2;
export const KNOW_LETTER_MAX = 1022;

export function packKnowLetter({ kind, field, small }: {
  kind: 1 | 2 | 3;
  field: Uint8Array;
  small?: Uint8Array;
}): Uint8Array {
  if (!(field instanceof Uint8Array) || field.length !== KNOW_LETTER_FIELD_BYTES) {
    throw new Error('know-letter: invalid field');
  }
  if (kind === 1) {
    if (!(small instanceof Uint8Array) || small.length === 0 || small.length > KNOW_SMALL_MAX_BYTES) {
      throw new Error('know-letter: invalid small');
    }
  } else if ((kind !== 2 && kind !== 3) || small !== undefined) {
    throw new Error('know-letter: invalid kind or unexpected part');
  }
  const out = new Uint8Array(HEADER + (small?.length ?? 0));
  out[0] = kind;
  out.set(field, 1);
  if (small) {
    new DataView(out.buffer).setUint16(LENGTH_OFFSET, small.length, false);
    out.set(small, HEADER);
  }
  return out;
}

type Part =
  | { kind: 'small'; bytes: Uint8Array }
  | { kind: 'ask' }
  | { kind: 'field-only' }
  | { kind: 'unusable' };

function readPart(bytes: Uint8Array): Part {
  if (bytes.length < HEADER) return { kind: 'unusable' };
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(LENGTH_OFFSET, false);
  if (length > KNOW_SMALL_MAX_BYTES) return { kind: 'unusable' };
  const end = HEADER + length;
  if (bytes.length !== end) return { kind: 'unusable' };
  if (bytes[0] === 1 && length > 0) return { kind: 'small', bytes: new Uint8Array(bytes.subarray(HEADER, end)) };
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
