// src/lib/trust/trust-line-matcher.ts
/**
 * The viewer's trust-line matcher: which lines between my contacts are lit for me. Pure: no storage, no clock. The
 * sealed at-rest record that holds this state is a separate module.
 *
 * NEWEST WINS:
 *   W1 One table per sender. A table is accepted only if its (roll, rollSeq) is greater than the one held for that
 *      sender, and it REPLACES the held one: the older table is gone from the returned state, not kept beside it.
 *   W2 A line P-V is lit only if P's and V's held tables are from the SAME roll, that roll is current or current-1,
 *      and a slot of P's and a slot of V's are the two halves of the line (trust-line-slot.ts lineHolds). Never across
 *      rolls. So a withdrawal wins at the withdrawing side's next table, scheduled or pulled forward.
 *      Expected, not a bug: across a roll boundary a line stays lit while both ends' newest tables are from the
 *      previous roll, and goes dark while exactly one end has sent in the new roll, until the other end sends too.
 *      Never "fix" that by matching across rolls: a kept older table would keep a withdrawn line lit.
 *   W3 At roll advance, every table older than current-1 is deleted.
 * A table outside {current, current-1} is refused at accept and ignored by litLines even if a caller skipped W3.
 *
 * Every line is checked with P = the LOWER fingerprint and V = the higher (the slot derivation's presenter and
 * voucher), so a swapped orientation is never tried at all.
 *
 * Version: this matcher reads table derivation v1 only (the roll frame header's VERSION). A table of any other
 * version is refused, never matched, so two derivations never mix.
 *
 * Retention: a held table is the only copy of a sender's slots; this module never copies one elsewhere. Lit lines
 * are the only thing a caller may keep past the window.
 */
import { TRUST_LINE_BIND_BYTES, TRUST_LINE_SLOT_BYTES, lineHolds, voucherKeyFor } from './trust-line-slot';

export const TRUST_LINE_TABLE_VERSION = 1;
const SLOT_BYTES = TRUST_LINE_SLOT_BYTES;
const CANONICAL_FP = /^[0-9a-f]{64}$/;
const U32_MAX = 2 ** 32 - 1;

export interface HeldTable {
  readonly roll: number;
  readonly rollSeq: number;
  readonly version: number;
  readonly slots: readonly Uint8Array[];
}

/** Sender fingerprint -> that sender's newest accepted table. */
export type MatcherState = ReadonlyMap<string, HeldTable>;

export type AcceptOutcome = 'accepted' | 'stale' | 'out-of-window' | 'bad-version';

export interface LitLine {
  readonly presenter: string;
  readonly voucher: string;
  readonly roll: number;
}

export class TrustLineMatcherError extends Error {
  constructor(readonly code: 'bad-fingerprint' | 'bad-roll' | 'bad-table', detail: string) {
    super(`trust-line-matcher: ${code}: ${detail}`);
    this.name = 'TrustLineMatcherError';
  }
}

function fp(v: unknown): string {
  if (typeof v !== 'string' || !CANONICAL_FP.test(v)) throw new TrustLineMatcherError('bad-fingerprint', 'fingerprint must be 64 lowercase hex');
  return v;
}

function u32(name: string, v: unknown): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > U32_MAX) {
    throw new TrustLineMatcherError('bad-roll', `${name} must be an integer in 0..2^32-1`);
  }
  return v;
}

function inWindow(roll: number, currentRoll: number): boolean {
  return roll === currentRoll || roll + 1 === currentRoll;
}

/** W1: accept `table` from `sender` if it is newer than the held one and inside the window. Returns the new state
 *  (the input is never changed) and what happened. Malformed input throws; a refusal returns the state unchanged. */
export function acceptTable(
  state: MatcherState,
  sender: string,
  table: HeldTable,
  currentRoll: number,
): { state: MatcherState; outcome: AcceptOutcome } {
  const s = fp(sender);
  const cur = u32('currentRoll', currentRoll);
  const roll = u32('roll', table.roll);
  const rollSeq = u32('rollSeq', table.rollSeq);
  if (!Array.isArray(table.slots) || table.slots.some((x) => !(x instanceof Uint8Array) || x.length !== SLOT_BYTES)) {
    throw new TrustLineMatcherError('bad-table', `slots must be ${SLOT_BYTES}-byte arrays`);
  }
  if (table.version !== TRUST_LINE_TABLE_VERSION) return { state, outcome: 'bad-version' };
  if (!inWindow(roll, cur)) return { state, outcome: 'out-of-window' };
  const held = state.get(s);
  if (held && (roll < held.roll || (roll === held.roll && rollSeq <= held.rollSeq))) return { state, outcome: 'stale' };
  const next = new Map(state);
  next.set(s, { roll, rollSeq, version: TRUST_LINE_TABLE_VERSION, slots: table.slots.map((x) => x.slice()) });
  return { state: next, outcome: 'accepted' };
}

/** W3: delete every table older than current-1. Returns the new state and the senders whose tables were deleted. */
export function advanceRoll(state: MatcherState, currentRoll: number): { state: MatcherState; deleted: string[] } {
  const cur = u32('currentRoll', currentRoll);
  const next = new Map<string, HeldTable>();
  const deleted: string[] = [];
  for (const [sender, t] of state) {
    if (t.roll + 1 < cur) deleted.push(sender);
    else next.set(sender, t);
  }
  return { state: next, deleted };
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** W2: the lines lit for me now, each once, presenter < voucher, sorted by (presenter, voucher) fingerprint.
 *  `holds` is lineHolds (tests pass a spy). */
export function litLines(state: MatcherState, currentRoll: number, holds: typeof lineHolds = lineHolds): LitLine[] {
  const cur = u32('currentRoll', currentRoll);
  // Index every slot by its binding part (its first TRUST_LINE_BIND_BYTES); a presenter's lookup key is the binding
  // part its voucher's slot carries. A slot from outside the window is indexed but never matched: a match needs the
  // presenter in the window and the same roll.
  const byBinding = new Map<string, { sender: string; roll: number; slot: Uint8Array }[]>();
  for (const [sender, t] of state) {
    for (const slot of t.slots) {
      const k = hex(slot.subarray(0, TRUST_LINE_BIND_BYTES));
      const list = byBinding.get(k);
      if (list) list.push({ sender, roll: t.roll, slot });
      else byBinding.set(k, [{ sender, roll: t.roll, slot }]);
    }
  }
  const lit = new Map<string, LitLine>();
  for (const [p, t] of state) {
    if (!inWindow(t.roll, cur)) continue;
    for (const a of t.slots) {
      for (const c of byBinding.get(hex(voucherKeyFor(a, p))) ?? []) {
        if (!(p < c.sender) || c.roll !== t.roll) continue;
        const key = `${p}:${c.sender}`;
        if (holds(a, p, c.slot, c.sender)) lit.set(key, { presenter: p, voucher: c.sender, roll: t.roll });
      }
    }
  }
  return [...lit.values()].sort((x, y) => (x.presenter + x.voucher < y.presenter + y.voucher ? -1 : 1));
}
