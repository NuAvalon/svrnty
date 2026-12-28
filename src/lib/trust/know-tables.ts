// Know tables, the sender's side: the one byte form of a table, its padding, and the FULL table one viewer gets.
//
// A viewer's table is: edition (16 bytes) | size (2 bytes, big endian, the number of places) | the places.
// The edition is drawn new for every FULL table; it is an identity, never compared for older or newer.
// A sender's size is one of its steps (240, 480, 960 or 1,920 places of 32 bytes). A reader also takes 3,840,
// the next step, so that a later sender can use it without older phones going dark.
// Each place holds either a contact's slot for this viewer or padding. The places are drawn at random for each
// edition and kept for it (contact -> place), so two viewers' places never line up and a change of one contact
// moves no other place. The padding comes from a key that never leaves the phone, so the same place under the
// same edition and write count always gets the same value, and a place written again gets a new one.
//
// Pure: no store, no clock, no randomness of its own. The caller passes the edition, the pad key and the random
// source; nothing here stores anything. The viewer state has a byte form so that the caller stores it in one write.

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { lpBin, lpStr } from '../crypto/lp-tlv';
import { KNOW_SLOT_BYTES } from './know-slot';
import { checkTable, checkTableFp, validTableLength } from './know-table';

export const KNOW_EDITION_BYTES = 16;
export const KNOW_PAD_KEY_BYTES = 32;
/** The sender's size steps. */
export const KNOW_TABLE_SIZES = [240, 480, 960, 1920] as const;
/** The sizes a reader takes: the sender's steps and the next one. */
export const KNOW_READ_TABLE_SIZES = [...KNOW_TABLE_SIZES, 3840] as const;
const HEAD = KNOW_EDITION_BYTES + 2;
const PAD_DOMAIN = 'svrnty:know-pad:v1';

export interface KnowTable {
  edition: Uint8Array;
  /** The places, size x 32 bytes, in order. */
  places: Uint8Array;
}

function checkEdition(edition: Uint8Array): void {
  if (!(edition instanceof Uint8Array) || edition.length !== KNOW_EDITION_BYTES) throw new Error('know-tables: an edition is 16 bytes');
}

function checkSize(size: number): void {
  if (!KNOW_TABLE_SIZES.includes(size as (typeof KNOW_TABLE_SIZES)[number])) throw new Error('know-tables: not a table size');
}

function checkReadSize(size: number): void {
  if (!KNOW_READ_TABLE_SIZES.includes(size as (typeof KNOW_READ_TABLE_SIZES)[number])) throw new Error('know-tables: not a table size');
}

/** The table's one byte form: edition | size (2 bytes, big endian) | places. */
export function encodeKnowTable({ edition, places }: KnowTable): Uint8Array {
  checkEdition(edition);
  if (!(places instanceof Uint8Array) || !validTableLength(places.length)) throw new Error('know-tables: not a table length');
  const size = places.length / KNOW_SLOT_BYTES;
  checkReadSize(size);
  const out = new Uint8Array(HEAD + places.length);
  out.set(edition, 0);
  new DataView(out.buffer).setUint16(KNOW_EDITION_BYTES, size, false);
  out.set(places, HEAD);
  return out;
}

/** Reads the byte form back. Throws on a wrong length or size; never reads past the end. The parts are copies. */
export function decodeKnowTable(bytes: Uint8Array): KnowTable {
  if (!(bytes instanceof Uint8Array) || bytes.length < HEAD) throw new Error('know-tables: too short');
  const size = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(KNOW_EDITION_BYTES, false);
  checkReadSize(size);
  if (bytes.length !== HEAD + size * KNOW_SLOT_BYTES) throw new Error('know-tables: length does not fit the size');
  return { edition: bytes.slice(0, KNOW_EDITION_BYTES), places: bytes.slice(HEAD) };
}

const DIGEST_DOMAIN = 'svrnty:know-digest:v1';
/**
 * The digest of one viewer's table for the periodic check: SHA-256(domain | the table's whole byte form), 32 bytes. The byte form
 * begins with the edition, so the digest binds the places AND which table they are. It is worked out from the table as that viewer
 * gets it, so two viewers' digests say nothing about each other.
 */
export function knowTableDigest(table: Uint8Array): Uint8Array {
  decodeKnowTable(table); // not a table: throws, never a digest of something else
  return sha256(concatBytes(lpStr(DIGEST_DOMAIN), lpBin(table)));
}

/** The periodic check's period: each viewer is due once in it. */
export const KNOW_DIGEST_PERIOD_MS = 14 * 24 * 60 * 60 * 1000;
const OFFSET_DOMAIN = 'svrnty:know-digest-offset:v1';

/**
 * Where in each period viewer `viewerFp` is due: a keyed hash under the pair key with that viewer, so nobody who holds only the two
 * fingerprints can work out the instants (a relay could otherwise test who gets letters at whose instants). A new pair key moves the
 * offset: one digest early or one missed, nothing worse.
 */
export function knowDigestOffset(pairKey: Uint8Array, myFp: string, viewerFp: string): number {
  if (!(pairKey instanceof Uint8Array) || pairKey.length === 0) throw new Error('know-tables: a digest offset needs the pair key');
  const h = hmac(sha256, pairKey, concatBytes(lpStr(OFFSET_DOMAIN), lpBin(hexToBytes(myFp)), lpBin(hexToBytes(viewerFp))));
  // 48 bits are enough and stay exact in a number.
  let n = 0;
  for (let i = 0; i < 6; i++) n = n * 256 + h[i];
  return n % KNOW_DIGEST_PERIOD_MS;
}

/** True when one of the instants k x period + offset lies after `since` and not after `now`. However many lie there, it is one answer. */
export function knowDigestDue(offset: number, since: number, now: number): boolean {
  if (!(now > since)) return false;
  return Math.floor((now - offset) / KNOW_DIGEST_PERIOD_MS) > Math.floor((since - offset) / KNOW_DIGEST_PERIOD_MS);
}

/** The padding of one place: HMAC-SHA256(pad key, domain | viewer | edition | place | writes), 32 bytes. */
export function knowPadding({ padKey, viewerFp, edition, place, writes }: {
  padKey: Uint8Array;
  viewerFp: string;
  edition: Uint8Array;
  place: number;
  writes: number;
}): Uint8Array {
  if (!(padKey instanceof Uint8Array) || padKey.length !== KNOW_PAD_KEY_BYTES) throw new Error('know-tables: a pad key is 32 bytes');
  checkTableFp(viewerFp);
  checkEdition(edition);
  if (!Number.isInteger(place) || place < 0 || place >= KNOW_TABLE_SIZES[KNOW_TABLE_SIZES.length - 1]) throw new Error('know-tables: not a place');
  if (!Number.isInteger(writes) || writes < 0 || writes > 0xffffffff) throw new Error('know-tables: not a write count');
  const tail = new Uint8Array(6);
  const view = new DataView(tail.buffer);
  view.setUint16(0, place, false);
  view.setUint32(2, writes, false);
  return hmac(sha256, padKey, concatBytes(lpStr(PAD_DOMAIN), lpBin(hexToBytes(viewerFp)), lpBin(edition), tail));
}

/** The smallest size step that holds n places in use (every kind counts, not people). Throws above the largest. */
export function knowTableSizeFor(n: number): number {
  if (!Number.isInteger(n) || n < 0) throw new Error('know-tables: not a count');
  const size = KNOW_TABLE_SIZES.find((s) => s >= n);
  if (size === undefined) throw new Error('know-tables: more contacts than the largest table holds');
  return size;
}

/**
 * A place for each contact, drawn at random for a new edition: `randomIndex(k)` returns an integer in [0, k).
 * Every contact gets a different place. The map is the caller's to keep for the whole edition.
 */
export function drawKnowPlaces(contacts: readonly string[], size: number, randomIndex: (k: number) => number): Map<string, number> {
  // `contacts` are map keys: knowPlaceKey(kind, contact) when the map goes into a viewer state.
  checkSize(size);
  if (new Set(contacts).size !== contacts.length) throw new Error('know-tables: a contact named twice');
  if (contacts.length > size) throw new Error('know-tables: more contacts than places');
  const free = Array.from({ length: size }, (_, i) => i);
  const map = new Map<string, number>();
  for (const c of contacts) {
    const k = randomIndex(free.length);
    if (!Number.isInteger(k) || k < 0 || k >= free.length) throw new Error('know-tables: random index out of range');
    map.set(c, free[k]);
    free[k] = free[free.length - 1];
    free.pop();
  }
  return map;
}

/**
 * A FULL table for one viewer: each contact's slot at its place, padding everywhere else (write count from
 * `writes`, 0 for a place never written). Checked with checkTable before it is returned, so a table this
 * returns is one know-table.ts takes.
 */
export function buildKnowFull({ padKey, viewerFp, edition, size, slots, places, writes }: {
  padKey: Uint8Array;
  viewerFp: string;
  edition: Uint8Array;
  size: number;
  /** contact -> its 32-byte slot for this viewer. */
  slots: ReadonlyMap<string, Uint8Array>;
  /** contact -> place, from drawKnowPlaces for this edition. */
  places: ReadonlyMap<string, number>;
  writes: (place: number) => number;
}): Uint8Array {
  checkSize(size);
  checkEdition(edition);
  const table = new Uint8Array(size * KNOW_SLOT_BYTES);
  const used = new Set<number>();
  for (const [contact, slot] of slots) {
    const at = places.get(contact);
    if (at === undefined || !Number.isInteger(at) || at < 0 || at >= size) throw new Error('know-tables: a slot without a place');
    if (used.has(at)) throw new Error('know-tables: two slots at one place');
    if (!(slot instanceof Uint8Array) || slot.length !== KNOW_SLOT_BYTES) throw new Error('know-tables: a slot is 32 bytes');
    used.add(at);
    table.set(slot, at * KNOW_SLOT_BYTES);
  }
  for (let p = 0; p < size; p++) {
    if (!used.has(p)) table.set(knowPadding({ padKey, viewerFp, edition, place: p, writes: writes(p) }), p * KNOW_SLOT_BYTES);
  }
  checkTable(table);
  return encodeKnowTable({ edition, places: table });
}

/**
 * What the sender keeps for one viewer during an edition: the place map and how often each place was written.
 * The FULL table is write 0 for every place; every later overwrite of a place, slot or padding, raises its count
 * first. The count and the map are one record (encodeKnowViewerState), so they are always stored in the same
 * write: a count kept apart could come back older than the place and give a padding the viewer saw before.
 */
export interface KnowViewerState {
  edition: Uint8Array;
  size: number;
  /** knowPlaceKey(kind, contact) -> place for this edition. A hidden contact keeps its place. */
  places: Map<string, number>;
  /** How often each place was written since the FULL, one entry per place. */
  writes: Uint32Array;
}

const STATE_VERSION = 1;
const FP_BYTES = 32;
const ENTRY_BYTES = 1 + FP_BYTES + 2;

/**
 * What a place stands for. 'know' is the contact's slot under the current key set; 'know-leaving-1' to '-4' hold
 * its slots under the sets it is leaving, while they live (know-slot-sets.ts). A later kind (a Trust line others
 * see) is one more place in the same table, so the map is keyed by kind and contact from the start and the record
 * never changes its form.
 */
export const KNOW_PLACE_KINDS = ['know', 'know-leaving-1', 'know-leaving-2', 'know-leaving-3', 'know-leaving-4'] as const;
export type KnowPlaceKind = (typeof KNOW_PLACE_KINDS)[number];
// Bytes 2-5 are the leaving places. The next kind (a Trust line others see) takes 6, so no two kinds share a byte.
const KIND_BYTE: Record<KnowPlaceKind, number> = { know: 1, 'know-leaving-1': 2, 'know-leaving-2': 3, 'know-leaving-3': 4, 'know-leaving-4': 5 };

/** The map key of one place: kind and contact fingerprint. */
export function knowPlaceKey(kind: KnowPlaceKind, contact: string): string {
  if (!KNOW_PLACE_KINDS.includes(kind)) throw new Error('know-tables: not a place kind');
  checkTableFp(contact);
  return `${kind}:${contact}`;
}

function splitPlaceKey(key: string): { kind: KnowPlaceKind; contact: string } {
  const at = key.indexOf(':');
  const kind = key.slice(0, at) as KnowPlaceKind;
  const contact = key.slice(at + 1);
  if (at < 0 || knowPlaceKey(kind, contact) !== key) throw new Error('know-tables: not a place key');
  return { kind, contact };
}

/** The state right after a FULL under `edition`: the places from drawKnowPlaces, every count 0. */
export function newKnowViewerState(edition: Uint8Array, size: number, places: ReadonlyMap<string, number>): KnowViewerState {
  checkEdition(edition);
  checkSize(size);
  const used = new Set<number>();
  for (const [key, at] of places) {
    splitPlaceKey(key);
    if (!Number.isInteger(at) || at < 0 || at >= size || used.has(at)) throw new Error('know-tables: not a place map');
    used.add(at);
  }
  return { edition: edition.slice(), size, places: new Map(places), writes: new Uint32Array(size) };
}

/**
 * One overwrite of `place`: a contact's slot, or padding when `slot` is null. Returns the new state and the 32
 * bytes for the SMALL; the state passed in is not changed. The count is raised before the padding is made, so a
 * place hidden, shown and hidden again gets a new padding each time. At the largest count it throws: the caller
 * sends a FULL under a new edition, which starts every count at 0 again.
 */
export function writeKnowPlace({ state, padKey, viewerFp, place, slot }: {
  state: KnowViewerState;
  padKey: Uint8Array;
  viewerFp: string;
  place: number;
  slot: Uint8Array | null;
}): { state: KnowViewerState; bytes: Uint8Array } {
  if (!Number.isInteger(place) || place < 0 || place >= state.size) throw new Error('know-tables: not a place');
  if (slot !== null && (!(slot instanceof Uint8Array) || slot.length !== KNOW_SLOT_BYTES)) throw new Error('know-tables: a slot is 32 bytes');
  if (state.writes[place] === 0xffffffff) throw new Error('know-tables: write count used up, send a FULL');
  const writes = state.writes.slice();
  writes[place] += 1;
  const bytes = slot === null
    ? knowPadding({ padKey, viewerFp, edition: state.edition, place, writes: writes[place] })
    : slot.slice();
  return { state: { edition: state.edition.slice(), size: state.size, places: new Map(state.places), writes }, bytes };
}

/**
 * The state's one byte form, for one store write:
 * version (1) | edition (16) | size (2) | n (2) | n x (kind 1 | contact fingerprint 32 | place 2) | size x count (4).
 * Numbers are big endian; kind 1 is 'know', 2 to 5 are 'know-leaving-1' to '-4'.
 */
export function encodeKnowViewerState(state: KnowViewerState): Uint8Array {
  checkEdition(state.edition);
  checkSize(state.size);
  if (!(state.writes instanceof Uint32Array) || state.writes.length !== state.size) throw new Error('know-tables: counts do not fit the size');
  const n = state.places.size;
  const out = new Uint8Array(1 + KNOW_EDITION_BYTES + 4 + n * ENTRY_BYTES + state.size * 4);
  const view = new DataView(out.buffer);
  out[0] = STATE_VERSION;
  out.set(state.edition, 1);
  let at = 1 + KNOW_EDITION_BYTES;
  view.setUint16(at, state.size, false);
  view.setUint16(at + 2, n, false);
  at += 4;
  for (const [key, place] of state.places) {
    const { kind, contact } = splitPlaceKey(key);
    if (!Number.isInteger(place) || place < 0 || place >= state.size) throw new Error('know-tables: not a place map');
    out[at] = KIND_BYTE[kind];
    out.set(hexToBytes(contact), at + 1);
    view.setUint16(at + 1 + FP_BYTES, place, false);
    at += ENTRY_BYTES;
  }
  for (let p = 0; p < state.size; p++, at += 4) view.setUint32(at, state.writes[p], false);
  return out;
}

/** Reads the byte form back. It is our own record, so anything that doesn't fit throws. */
export function decodeKnowViewerState(bytes: Uint8Array): KnowViewerState {
  const head = 1 + KNOW_EDITION_BYTES + 4;
  if (!(bytes instanceof Uint8Array) || bytes.length < head || bytes[0] !== STATE_VERSION) throw new Error('know-tables: not a viewer state');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const size = view.getUint16(1 + KNOW_EDITION_BYTES, false);
  checkSize(size);
  const n = view.getUint16(1 + KNOW_EDITION_BYTES + 2, false);
  if (n > size || bytes.length !== head + n * ENTRY_BYTES + size * 4) throw new Error('know-tables: viewer state length does not fit');
  const places = new Map<string, number>();
  let at = head;
  for (let i = 0; i < n; i++, at += ENTRY_BYTES) {
    const kind = KNOW_PLACE_KINDS.find((k) => KIND_BYTE[k] === bytes[at]);
    if (kind === undefined) throw new Error('know-tables: not a place kind');
    places.set(knowPlaceKey(kind, bytesToHex(bytes.subarray(at + 1, at + 1 + FP_BYTES))), view.getUint16(at + 1 + FP_BYTES, false));
  }
  if (places.size !== n) throw new Error('know-tables: a place key named twice');
  const writes = new Uint32Array(size);
  for (let p = 0; p < size; p++, at += 4) writes[p] = view.getUint32(at, false);
  const state = newKnowViewerState(bytes.slice(1, 1 + KNOW_EDITION_BYTES), size, places);
  state.writes = writes;
  return state;
}
