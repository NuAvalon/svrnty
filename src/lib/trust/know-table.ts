// Shared input rules for received tables and the in-memory matcher.
import { KNOW_SLOT_BYTES, KnowSlotError } from './know-slot';

const BIND = 16;

export class KnowTableError extends Error {
  constructor(readonly code: 'bad-table' | 'bad-position' | 'bad-row-id' | 'storage' | 'contention') {
    super(`know-table: ${code}`);
    this.name = 'KnowTableError';
  }
}

export function checkTableFp(fp: string): void {
  if (typeof fp !== 'string' || !/^[0-9a-f]{64}$/.test(fp)) throw new KnowSlotError('bad-fingerprint');
}

/**
 * 240 places are 7,680 bytes: they fill one large carrier cell and leave room for the letter's head.
 * A reader takes 3,840 places too, so that a sender may use that step later without older phones going dark.
 */
export function validTableLength(bytes: number): boolean {
  return [240, 480, 960, 1920, 3840].includes(bytes / KNOW_SLOT_BYTES);
}

/** Lossless binary string of the 16 bytes at `offset`, one code unit per byte: a map key, never shown. */
export function bindingKey(bytes: Uint8Array, offset = 0): string {
  let s = '';
  for (let i = offset; i < offset + BIND; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

/**
 * Size, and no two places with the same first or the same last 16 bytes. Halves and random padding never repeat them, so only a made-up table does:
 * two people working together could otherwise fill their tables with near matches and make the matcher check every place against every place.
 */
export function checkTable(table: Uint8Array): void {
  if (!(table instanceof Uint8Array) || !validTableLength(table.length)) throw new KnowTableError('bad-table');
  const places = table.length / KNOW_SLOT_BYTES;
  const heads = new Set<string>();
  const tails = new Set<string>();
  for (let offset = 0; offset < table.length; offset += KNOW_SLOT_BYTES) {
    heads.add(bindingKey(table, offset));
    tails.add(bindingKey(table, offset + KNOW_SLOT_BYTES - BIND));
  }
  if (heads.size !== places || tails.size !== places) throw new KnowTableError('bad-table');
}
