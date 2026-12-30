// src/lib/trust/know-viewer-plan.ts
// The sender's plan for ONE viewer: from what the viewer last got (the row) and what it should see now, the next row
// and the letters to send. Pure: no store, no clock, no randomness of its own; the caller passes `now` and `random`.
// DARK: nothing ships that calls it.
//
// The row keeps the LAST TABLE sent, not only the place map: a hidden contact keeps its place, and after a key change
// a slot has other bytes at the same place, so a change is found by comparing bytes, never the map. Whether a place
// holds a slot or padding is not stored: padding is HMAC(pad key, place, write count), so it is recomputed.
//
// A letter is never built over a pending one: the caller sends the pending letters (each with its batch id) and
// clears them one batch id at a time; until then this returns the row unchanged and no letter.

import { bytesToHex } from '@noble/hashes/utils.js';
import { KNOW_SLOT_BYTES } from './know-slot';
import { knowTableSlots, type KnowContactSets } from './know-slot-sets';
import { buildSmall, type KnowChange } from './know-small';
import { packKnowLetter, readKnowLetter, KNOW_LETTER_FIELD_BYTES } from './know-letter';
import {
  KNOW_EDITION_BYTES,
  KNOW_PAD_KEY_BYTES,
  KNOW_TABLE_SIZES,
  buildKnowFull,
  decodeKnowTable,
  drawKnowPlaces,
  knowPadding,
  knowTableSizeFor,
  newKnowViewerState,
  writeKnowPlace,
  type KnowViewerState,
} from './know-tables';

/** At most this many changed places go in one SMALL; more is a FULL. */
export const KNOW_SMALL_MAX_CHANGES = 24;
/** Answers to a viewer's ASK per day. Ours, not a person's number; beyond it the ask stays owed. */
export const KNOW_ASK_ANSWERS_PER_DAY = 3;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_WRITES = 0xffffffff;
const LARGEST = KNOW_TABLE_SIZES[KNOW_TABLE_SIZES.length - 1];

export interface KnowPending {
  batchId: string;
  /** 'letter' = a 1,024 cell (SMALL or field-only); 'bulk' = a FULL table. */
  carrierClass: 'letter' | 'bulk';
  bytes: Uint8Array;
  breakKind: boolean;
}

export interface KnowViewerRow {
  state: KnowViewerState;
  /** The last table sent, in encodeKnowTable's form: always stored with `state`. */
  table: Uint8Array;
  /** This viewer's pad key, new with every FULL. */
  padKey: Uint8Array;
  /** The Trust field last sent. */
  field: Uint8Array;
  pending: KnowPending[];
  /** When an ASK was last answered (ms), at most KNOW_ASK_ANSWERS_PER_DAY kept. */
  askAnswers: number[];
  /** An ASK beyond the cap, answered when the day allows. */
  askOwed: boolean;
  /** A FULL is owed (a write count would run out). */
  fullOwed: boolean;
  /** The carrier's name (pairKeyId) of the viewer's pair key this row was sent under; none before the first plan that knew it. */
  keyMark?: string;
}

export interface KnowRandom {
  bytes: (n: number) => Uint8Array;
  /** An integer in [0, k). */
  index: (k: number) => number;
}

export interface KnowPlanInput {
  /** The viewer's pair key is another one: a field letter may have died with the old key, so the field goes again. */
  fieldUnknown?: boolean;
  row: KnowViewerRow | null;
  myFp: string;
  viewerFp: string;
  /** The contacts this viewer may see (who is shown to whom is decided before this). */
  contacts: readonly KnowContactSets[];
  trustField: Uint8Array;
  /** The new Trust field is a break (W4 decides; carried as given). */
  trustBreak: boolean;
  ask: boolean;
  now: number;
  random: KnowRandom;
}

export interface KnowPlan {
  row: KnowViewerRow;
  letters: KnowPending[];
  /** Contacts left out of a full step this edition, so the owner's app can say so. */
  cut: string[];
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function placeBytes(places: Uint8Array, p: number): Uint8Array {
  return places.subarray(p * KNOW_SLOT_BYTES, (p + 1) * KNOW_SLOT_BYTES);
}

function contactOf(key: string): string {
  return key.slice(key.indexOf(':') + 1);
}

/** Answers kept for the cap: inside the last day; a time in the future counts as expired. */
function liveAnswers(times: readonly number[], now: number): number[] {
  return times.filter((t) => t <= now && now - t < DAY_MS);
}

/** The keys a FULL can hold, in this edition's drawn order: every 'know' before any leaving place, the rest cut. */
function fitKeys(keys: string[], random: KnowRandom): { kept: string[]; cut: string[] } {
  const shuffled = keys.slice();
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = random.index(i + 1);
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }
  const know = shuffled.filter((k) => k.startsWith('know:'));
  const leaving = shuffled.filter((k) => !k.startsWith('know:'));
  const ordered = [...know, ...leaving];
  const kept = ordered.slice(0, LARGEST);
  // Only a cut 'know' place hides a contact; a leaving place left out hides nobody.
  return { kept, cut: ordered.slice(LARGEST).filter((k) => k.startsWith('know:')).map(contactOf) };
}

function full(input: KnowPlanInput, slots: Map<string, Uint8Array>, row: KnowViewerRow | null): { row: KnowViewerRow; letter: KnowPending; cut: string[] } {
  const { kept, cut } = fitKeys([...slots.keys()], input.random);
  const size = knowTableSizeFor(kept.length);
  const edition = input.random.bytes(KNOW_EDITION_BYTES);
  const padKey = input.random.bytes(KNOW_PAD_KEY_BYTES);
  const places = drawKnowPlaces(kept, size, input.random.index);
  const keptSlots = new Map(kept.map((k) => [k, slots.get(k) as Uint8Array]));
  const table = buildKnowFull({ padKey, viewerFp: input.viewerFp, edition, size, slots: keptSlots, places, writes: () => 0 });
  const state = newKnowViewerState(edition, size, places);
  const next: KnowViewerRow = {
    state, table, padKey, field: row?.field ?? new Uint8Array(KNOW_LETTER_FIELD_BYTES),
    pending: [], askAnswers: row?.askAnswers ?? [], askOwed: row?.askOwed ?? false, fullOwed: false,
  };
  return { row: next, letter: { batchId: bytesToHex(input.random.bytes(16)), carrierClass: 'bulk', bytes: table, breakKind: false }, cut };
}

export function planKnowViewer(input: KnowPlanInput): KnowPlan {
  let { row } = input;
  const { viewerFp, now, random } = input;
  if (!(input.trustField instanceof Uint8Array) || input.trustField.length !== KNOW_LETTER_FIELD_BYTES) throw new Error('know-viewer-plan: a Trust field is 100 bytes');
  // What the viewer holds now at each mapped place: a slot (bytes differ from that place's padding) or padding.
  const held = new Map<string, Uint8Array>();
  let places: Uint8Array | null = null;
  if (row) {
    places = decodeKnowTable(row.table).places;
    for (const [key, p] of row.state.places) {
      const bytes = placeBytes(places, p);
      const pad = knowPadding({ padKey: row.padKey, viewerFp, edition: row.state.edition, place: p, writes: row.state.writes[p] });
      if (!sameBytes(bytes, pad)) held.set(key, bytes.slice());
    }
  }
  const target = knowTableSlots({ contacts: input.contacts, before: held, myFp: input.myFp, viewerFp });
  // What the viewer holds as its Trust field: the last one sent, or none (zeros) before the first letter.
  const fieldChanged = input.fieldUnknown === true || !sameBytes(row?.field ?? new Uint8Array(KNOW_LETTER_FIELD_BYTES), input.trustField);

  // The ask cap: only answers to an ASK count; a FULL needed for any other reason is never held.
  const answers = liveAnswers(row?.askAnswers ?? [], now);
  const asking = input.ask || (row?.askOwed ?? false);
  const mayAnswer = asking && answers.length < KNOW_ASK_ANSWERS_PER_DAY;

  // Hides: a place that held a slot and should not any more (hidden, removed, or its slot gone).
  let hides = [...held.keys()].some((k) => !target.slots.has(k));
  // A removed contact's places have no entry any more but may still hold its slot (their count was raised, so the
  // bytes no longer equal the padding): padding them is a remove, so it goes as a hide too.
  if (row && places && !hides) {
    const mapped = new Set(row.state.places.values());
    for (let p = 0; p < row.state.size && !hides; p++) {
      if (mapped.has(p)) continue;
      const pad = knowPadding({ padKey: row.padKey, viewerFp, edition: row.state.edition, place: p, writes: row.state.writes[p] });
      if (!sameBytes(placeBytes(places, p), pad)) hides = true;
    }
  }
  // A letter still waits: nothing new goes, unless the waiting letters carry somebody hidden meanwhile (a held slot the target lacks).
  // Then every waiting FULL and SMALL goes exactly as cleanKnowRow drops them and a FULL is owed; dropped to nothing, this plan builds it.
  // An ask that comes now stays owed, unless a FULL is already waiting (it answers it).
  if (row && row.pending.length > 0) {
    const dropped = hides && row.pending.some(carriesTable) ? dropWaitingTables(row) : null;
    if (!dropped || dropped.pending.length > 0) {
      const keep = dropped ?? row;
      const owe = input.ask && !keep.askOwed && !keep.pending.some((p) => p.carrierClass === 'bulk');
      // Unchanged unless something was dropped or the ask is newly owed: the same row back, so the caller writes nothing.
      return { row: owe ? { ...keep, askOwed: true } : keep, letters: [], cut: [] };
    }
    row = dropped;
  }
  let reason: 'none' | 'first' | 'ask' | 'owed' | 'step' | 'many' | 'no-place' | 'count' = 'none';
  const changes: KnowChange[] = [];
  const cutKeys: string[] = [];
  let state = row?.state;

  if (!row || !places || !state) reason = 'first';
  else if (mayAnswer) reason = 'ask';
  else if (row.fullOwed) reason = 'owed';
  else if (target.size > state.size) reason = 'step';
  else {
    // Places for new keys: free = no map entry AND write count 0 (a removed contact's place is never free again).
    const taken = new Set(state.places.values());
    const free: number[] = [];
    for (let p = 0; p < state.size; p++) if (!taken.has(p) && state.writes[p] === 0) free.push(p);
    const assign = new Map<string, number>();
    for (const key of target.slots.keys()) {
      if (state.places.has(key)) continue;
      if (free.length === 0) {
        // At the largest step a FULL cannot hold it either: it is cut (the rule below says when that still takes a FULL).
        if (key.startsWith('know:') && state.size === LARGEST) { cutKeys.push(key); continue; }
        if (key.startsWith('know:')) { reason = 'no-place'; break; }
        continue; // a leaving slot with no free place is left out; never a FULL for it
      }
      const k = random.index(free.length);
      assign.set(key, free[k]);
      free[k] = free[free.length - 1];
      free.pop();
    }
    // At the largest step a FULL cuts only what does not fit. Removed contacts' places are never free again, so this plan may cut more than
    // that: then a FULL instead. A plan where nothing changed is never a FULL. But the price of never reusing a place is real: with more
    // contacts than the largest step holds, each Remove costs every viewer one FULL; at or just under it, each person added once the free
    // places are used up does.
    if (reason === 'none' && cutKeys.length > 0) {
      const know = [...target.slots.keys()].filter((k) => k.startsWith('know:')).length;
      if (cutKeys.length > Math.max(0, know - LARGEST)) reason = 'no-place';
    }
    if (reason === 'none') {
      const wanted = new Map<number, Uint8Array | null>();
      for (const [key, slot] of target.slots) {
        const p = state.places.get(key) ?? assign.get(key);
        if (p === undefined) continue;
        if (!sameBytes(placeBytes(places, p), slot)) wanted.set(p, slot);
      }
      // Every place not wanted for a slot must hold its padding: hidden keys, removed contacts' raised counts.
      const slotPlaces = new Set<number>();
      for (const key of target.slots.keys()) {
        const p = state.places.get(key) ?? assign.get(key);
        if (p !== undefined) slotPlaces.add(p);
      }
      for (let p = 0; p < state.size; p++) {
        if (slotPlaces.has(p) || wanted.has(p)) continue;
        const pad = knowPadding({ padKey: row.padKey, viewerFp, edition: state.edition, place: p, writes: state.writes[p] });
        if (!sameBytes(placeBytes(places, p), pad)) wanted.set(p, null);
      }
      if (wanted.size > KNOW_SMALL_MAX_CHANGES) reason = 'many';
      else if ([...wanted.keys()].some((p) => (state as KnowViewerState).writes[p] === MAX_WRITES)) reason = 'count';
      else {
        const nextPlaces = new Map(state.places);
        for (const [key, p] of assign) nextPlaces.set(key, p);
        state = { ...state, places: nextPlaces };
        for (const [p, slot] of [...wanted].sort((a, b) => a[0] - b[0])) {
          const w = writeKnowPlace({ state, padKey: row.padKey, viewerFp, place: p, slot });
          state = w.state;
          changes.push([p, w.bytes]);
        }
      }
    }
  }

  const letters: KnowPending[] = [];
  const batch = () => bytesToHex(random.bytes(16));
  if (reason !== 'none') {
    // A FULL carries no Trust field: a changed field goes first, as its own field-only letter.
    if (fieldChanged) letters.push({ batchId: batch(), carrierClass: 'letter', bytes: packKnowLetter({ kind: 3, field: input.trustField }), breakKind: input.trustBreak || input.fieldUnknown === true });
    const f = full(input, target.slots, row);
    // With no row before it (none, or unreadable and deleted whole) nobody knows whether a hide was in the last table: always breakKind.
    f.letter.breakKind = hides || row === null || row.fullOwed; // an owed FULL may carry a hide whose letter was dropped
    letters.push(f.letter);
    // Only an answer to an ASK counts toward the cap; a FULL sent for any reason answers the ask.
    const answered = reason === 'ask' ? [...answers, now] : answers;
    const next: KnowViewerRow = { ...f.row, field: input.trustField.slice(), pending: letters, askAnswers: answered, askOwed: false };
    return { row: next, letters, cut: f.cut };
  }

  const r = row as KnowViewerRow;
  const askOwed = asking && !mayAnswer;
  const cut = cutKeys.map(contactOf);
  if (changes.length > 0) {
    const small = buildSmall(r.table, changes);
    letters.push({ batchId: batch(), carrierClass: 'letter', bytes: packKnowLetter({ kind: 1, field: input.trustField, small: small.bytes }), breakKind: hides || (fieldChanged && input.trustBreak) });
    const next: KnowViewerRow = { ...r, state: state as KnowViewerState, table: small.after, field: input.trustField.slice(), pending: letters, askAnswers: answers, askOwed };
    return { row: next, letters, cut };
  }
  if (fieldChanged) {
    letters.push({ batchId: batch(), carrierClass: 'letter', bytes: packKnowLetter({ kind: 3, field: input.trustField }), breakKind: input.trustBreak });
    return { row: { ...r, field: input.trustField.slice(), pending: letters, askAnswers: answers, askOwed }, letters, cut };
  }
  return { row: { ...r, askAnswers: answers, askOwed }, letters: [], cut };
}

/** Step 3 of sending: clears the ONE pending letter with this batch id from the row as it is NOW (never an older row). */
export function clearKnowPending(row: KnowViewerRow, batchId: string): KnowViewerRow {
  return { ...row, pending: row.pending.filter((p) => p.batchId !== batchId) };
}

/**
 * A removed or blocked `contact` taken out of ANOTHER viewer's row, at that row's next send (the counter's gone list): every entry of
 * the contact goes (its 'know' and leaving places) and each of those places' counts goes up by one, so the place is never
 * free again in this edition and the next plan finds the slot still in the last table and pads it (a hide, breakKind).
 * At the largest count the place is not raised (it would wrap to 0 and look free): the viewer is owed a FULL instead.
 * The contact's OWN viewer row is deleted by the store, not here.
 */
export function removeFromKnowRow(row: KnowViewerRow, contact: string): KnowViewerRow {
  const places = new Map(row.state.places);
  const writes = row.state.writes.slice();
  let fullOwed = row.fullOwed;
  for (const [key, p] of row.state.places) {
    if (contactOf(key) !== contact) continue;
    places.delete(key);
    if (writes[p] === MAX_WRITES) fullOwed = true;
    else writes[p] += 1;
  }
  return { ...row, state: { ...row.state, places, writes }, fullOwed };
}

/**
 * A row made clean of every person in `gone` removed after it was last cleaned (at > clean): the ONE cleaning that step 1 of a send and
 * the clearing pass both use, so the two can't drift apart. When that takes somebody out while letters wait, a waiting FULL or SMALL
 * could still carry the removed person's slot, so each goes: a waiting field-only (or ask) letter stays as it is, each dropped SMALL
 * leaves a field-only letter with ITS field and ITS breakKind under its batch id (no Trust change is lost), and a FULL is owed, which
 * goes out as breakKind (the slot is still in the last table). `took` = somebody was taken out.
 */
export function cleanKnowRow(row: KnowViewerRow, gone: readonly { person: string; at: number }[], clean: number): { row: KnowViewerRow; took: boolean } {
  let next = row;
  for (const e of gone) if (e.at > clean && [...next.state.places.keys()].some((k) => contactOf(k) === e.person)) next = removeFromKnowRow(next, e.person);
  if (next === row) return { row, took: false };
  if (next.pending.length === 0) return { row: next, took: true };
  return { row: dropWaitingTables(next), took: true };
}

/** A waiting FULL, or a SMALL (it holds slots); a field-only or ask letter holds none. */
function carriesTable(p: KnowPending): boolean {
  if (p.carrierClass === 'bulk') return true;
  const read = readKnowLetter(p.bytes);
  return !(read.state === 'read' && (read.part.kind === 'field-only' || read.part.kind === 'ask'));
}

/**
 * The waiting letters with every FULL and SMALL taken out, as cleanKnowRow and a plan that finds somebody hidden both do: a field-only (or
 * ask) letter stays, each dropped SMALL leaves a field-only letter with ITS field and ITS breakKind under its batch id, and a FULL is owed.
 */
function dropWaitingTables(next: KnowViewerRow): KnowViewerRow {
  const pending: KnowPending[] = [];
  let field = next.field;
  for (const p of next.pending) {
    if (p.carrierClass === 'bulk') continue;
    const read = readKnowLetter(p.bytes);
    if (read.state === 'read' && (read.part.kind === 'field-only' || read.part.kind === 'ask')) pending.push(p);
    // breakKind is our own carrier's note (ask again sooner, count it among the waiting breaks), never in the letter: a mark carried over
    // from a hide costs at most one earlier repeat, a lost one would leave a Trust break waiting.
    else if (read.state === 'read') pending.push({ batchId: p.batchId, carrierClass: 'letter', bytes: packKnowLetter({ kind: 3, field: read.field }), breakKind: p.breakKind });
    else field = new Uint8Array(KNOW_LETTER_FIELD_BYTES); // our own letter, damaged: its field may never have gone, so the next plan sends the field again
  }
  return { ...next, field, pending, fullOwed: true };
}
