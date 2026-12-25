// src/lib/trust/know-held-store.ts
// What this phone HOLDS from each contact's Know token cell: the token, or the mark "not permitted". One sealed row per contact. DARK: nothing ships
// that calls it.
//
// It follows know-run-store's rules over the same two INJECTED contracts (KnowKV, KnowSealer), as a separate row family:
//  - DEVICE ONLY, and never a field of the contact row: a row here belongs in no export, vault or backup. After a restore this phone holds nothing
//    yet for everybody (wipeAll) until the cells come again.
//  - THREE STATES per contact: 'token' (with its 32 bytes), 'not-permitted' (the contact's cell said "none"), 'nothing-yet' (no row). Only the first
//    can feed a comparison; the other two both leave that person out.
//  - KEYS never name the contact: `know_held:<owner>:<rowId>`, rowId = hex(HMAC-SHA256(k, contact)) under the owner's own row-id key (the caller's
//    rowIdOf). BOUND: the NUMBER of rows (contacts whose cell arrived) is visible to whoever reads the settings table.
//  - AAD = `know-held:<owner>:<rowId>`: a row moved to another contact's key, another owner or another family does not open.
//  - FAIL-CLOSED: a row that is stored but cannot be opened, or is not a v1 row, makes every read and take THROW KnowHeldUnreadableError. It is never
//    read as "nothing yet", because a write decided on "nothing yet" would replace it. forget and wipeAll delete without opening: they must work
//    on a row that no longer opens.
//  - NEWEST WINS: a row keeps the carrier position (era, seq) of the cell it came from. A cell is taken only when its position is ABOVE the kept
//    one; a cell at or below it writes nothing. So a cell that arrives late never replaces a newer one, and taking one cell twice is the same as
//    taking it once. A newer cell that says what is already held still moves the position up.
//  - RE-CHECK OWED: a change of state leaves work for the caller (hide what was drawn through that contact, then check again). The row carries the
//    mark `recheck`, set in the SAME swap that stores the new state, so a stop between "stored" and "acted" cannot lose that work. take reports the
//    mark on EVERY outcome while it stands: handing the same cell over again writes nothing and still says a re-check is owed. Only recheckDone
//    clears it, and only for the position the caller acted on: a newer change that landed meanwhile keeps its own mark.
//  - Every change is ONE swap against the exact stored blob that was read; a lost swap reads again and decides again.
//  - "NONE" IS A MARK: a 'not-permitted' row holds no token bytes at all, and 32 zero bytes are refused as a token on the way in and in a stored row.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import type { KnowKV, KnowSealer } from './know-session-store';
import { KNOW_TOKEN_BYTES, type KnowCell } from './know-token';

/** The settings-key family this module writes (for the device-only lists and the restore wipe). */
export const KNOW_HELD_KEY_FAMILY = 'know_held:';

const AAD_PREFIX = 'know-held:';
const CANONICAL = /^[0-9a-f]{64}$/;
const ROW_ID = /^[0-9a-f]{64}$/;
const TOKEN_HEX = /^[0-9a-f]{64}$/;
const ZERO_TOKEN_HEX = '00'.repeat(KNOW_TOKEN_BYTES);
const DEC = /^(?:0|[1-9][0-9]*)$/;
const MAX_SWAP_ATTEMPTS = 8;
const ZERO = BigInt(0);

export type KnowHeldState = 'token' | 'not-permitted' | 'nothing-yet';

/** Where a cell stood in the carrier's order for its contact: the pair never goes back while that contact's carrier rows live. */
export interface KnowCellPosition {
  era: number;
  seq: bigint;
}

/**
 * What take did:
 *  - 'stored': the cell is newer and says something else than was held; the row now holds it.
 *  - 'same': the cell is newer and says what was already held; only the position moved.
 *  - 'again': the very cell that is held (its position and what it says); nothing was written.
 *  - 'ignored': at or below the kept position; nothing was written.
 */
export type KnowHeldTake = 'stored' | 'same' | 'again' | 'ignored';

/** What take answers: what it did, the state before the call, and whether the row's re-check mark stands after it. */
export interface KnowHeldTaken {
  result: KnowHeldTake;
  was: KnowHeldState;
  /** True while the caller still owes its work for a change of state, whichever call stored that change. Act, then call recheckDone. */
  recheckOwed: boolean;
}

/** A held row is stored but cannot be opened, or is not a v1 row. Never read as "nothing yet". */
export class KnowHeldUnreadableError extends Error {
  constructor() {
    super('know held store: a stored row cannot be read');
    this.name = 'KnowHeldUnreadableError';
  }
}

export interface SealedKnowHeldStoreDeps {
  kv: KnowKV;
  sealer: KnowSealer;
  owner: string;
  /** hex(HMAC-SHA256(k, contact)) under the owner's own row-id key. */
  rowIdOf: (contact: string) => Promise<string>;
}

export interface KnowHeldStore {
  /**
   * A cell from `contact` arrived at carrier position `at`. Stores before anything else happens and is safe to run twice with the same cell.
   * A change of state sets the re-check mark in the same write; `recheckOwed` says whether the mark stands after this call, whatever it did.
   */
  take(contact: string, cell: KnowCell, at: KnowCellPosition): Promise<KnowHeldTaken>;
  /**
   * The caller has done its work for the cell it was handed at `at`. Clears the mark only while the row still stands at exactly that position;
   * otherwise nothing is written (a newer cell landed, or the order was forgotten: the mark waits for the next cell handed over). Answers
   * whether a re-check is still owed after the call.
   */
  recheckDone(contact: string, at: KnowCellPosition): Promise<{ recheckOwed: boolean }>;
  /** The three-state read, for screens and for anything that only asks "may I": it never hands out token bytes. */
  heldFor(contact: string): Promise<KnowHeldState>;
  /**
   * The ONE read for a caller that builds a comparison element: the 32 token bytes when the state is 'token', else null. This is only what the
   * contact said. Whether this phone may USE it also depends on its own stored answer for that contact: the caller's port combines the two and
   * builds no element unless both say yes.
   */
  tokenFor(contact: string): Promise<Uint8Array | null>;
  /** The carrier's order for this contact starts over (its row here was reset): keep what is held and its mark, forget the position, so the next cell is taken. */
  forgetOrder(contact: string): Promise<void>;
  /** Back to "nothing yet" for this contact: when a different key set becomes current for that person, and when the contact is removed. */
  forget(contact: string): Promise<void>;
  /** Back to "nothing yet" for everybody (the restore step). Deletes every row of this owner, readable or not. */
  wipeAll(): Promise<void>;
}

type At = { era: number; seq: string } | null;
type Row = { v: 1; state: 'token'; token: string; at: At; recheck: boolean } | { v: 1; state: 'not-permitted'; at: At; recheck: boolean };

// ── strict parsing: anything not recognised is unreadable, never repaired ─────────────────────────────────────────────────────────────────────────────
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o: object, keys: string[]): boolean => Object.keys(o).length === keys.length && keys.every((k) => k in o);
const isEra = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0;

function parseAt(x: unknown): At | undefined {
  if (x === null) return null;
  if (!isObj(x) || !exactKeys(x, ['era', 'seq']) || !isEra(x.era) || typeof x.seq !== 'string' || !DEC.test(x.seq)) return undefined;
  return { era: x.era, seq: x.seq };
}

function parseRow(v: unknown): Row | null {
  if (!isObj(v) || v.v !== 1 || typeof v.recheck !== 'boolean') return null;
  const at = parseAt(v.at);
  if (at === undefined) return null;
  if (v.state === 'token') {
    if (!exactKeys(v, ['v', 'state', 'token', 'at', 'recheck']) || typeof v.token !== 'string' || !TOKEN_HEX.test(v.token) || v.token === ZERO_TOKEN_HEX) return null;
    return { v: 1, state: 'token', token: v.token, at, recheck: v.recheck };
  }
  if (v.state === 'not-permitted') return exactKeys(v, ['v', 'state', 'at', 'recheck']) ? { v: 1, state: 'not-permitted', at, recheck: v.recheck } : null;
  return null;
}

/** What a cell says, as a row's state fields. Throws unless it is a token of 32 bytes that are not all zero, or "none". */
function said(cell: KnowCell): { state: 'token'; token: string } | { state: 'not-permitted' } {
  if (cell && cell.kind === 'none') return { state: 'not-permitted' };
  if (!cell || cell.kind !== 'token') throw new Error('know held store: an unknown kind of cell');
  if (!(cell.token instanceof Uint8Array) || cell.token.length !== KNOW_TOKEN_BYTES) throw new Error('know held store: a token is 32 bytes');
  const token = bytesToHex(cell.token);
  if (token === ZERO_TOKEN_HEX) throw new Error('know held store: 32 zero bytes are never a token');
  return { state: 'token', token };
}

const tokenIn = (r: { state: 'token'; token: string } | { state: 'not-permitted' }): string | null => (r.state === 'token' ? r.token : null);
const isPosition = (at: KnowCellPosition): boolean => !!at && isEra(at.era) && typeof at.seq === 'bigint' && at.seq >= ZERO;

/** Above (1), equal (0) or below (-1) the kept position: the era first, then the number inside it. */
function compare(at: KnowCellPosition, kept: { era: number; seq: string }): number {
  if (at.era !== kept.era) return at.era > kept.era ? 1 : -1;
  const k = BigInt(kept.seq);
  return at.seq === k ? 0 : at.seq > k ? 1 : -1;
}

export function createSealedKnowHeldStore(d: SealedKnowHeldStoreDeps): KnowHeldStore {
  if (typeof d.owner !== 'string' || !CANONICAL.test(d.owner)) throw new Error('know held store: the owner is not a canonical durable id');
  if (!d.kv || !d.sealer || typeof d.rowIdOf !== 'function') throw new Error('know held store: every dependency is required; there are no defaults');
  const prefix = `${KNOW_HELD_KEY_FAMILY}${d.owner}:`;

  async function where(contact: string): Promise<{ key: string; aad: string }> {
    if (typeof contact !== 'string' || !CANONICAL.test(contact)) throw new Error('know held store: the contact is not a canonical durable id');
    const rowId = await d.rowIdOf(contact);
    if (typeof rowId !== 'string' || !ROW_ID.test(rowId)) throw new Error('know held store: a malformed row id');
    return { key: `${prefix}${rowId}`, aad: `${AAD_PREFIX}${d.owner}:${rowId}` };
  }

  async function read(contact: string): Promise<{ key: string; aad: string; blob: string | undefined; row: Row | null }> {
    const w = await where(contact);
    const blob = await d.kv.get(w.key);
    if (blob === undefined) return { ...w, blob, row: null };
    let opened: unknown;
    try {
      opened = await d.sealer.open(w.aad, blob); // throws on any doubt
    } catch {
      throw new KnowHeldUnreadableError();
    }
    const row = parseRow(opened);
    if (!row) throw new KnowHeldUnreadableError();
    return { ...w, blob, row };
  }

  /** Deletes whatever is under `key`, on the exact bytes read, without opening them. */
  async function remove(key: string): Promise<void> {
    for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
      const blob = await d.kv.get(key);
      if (blob === undefined || (await d.kv.swap(key, blob, undefined))) return;
    }
    throw new Error('know held store: the row kept changing');
  }

  return {
    async take(contact, cell, at) {
      const now = said(cell);
      if (!isPosition(at)) throw new Error('know held store: a malformed position');
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const cur = await read(contact);
        const was: KnowHeldState = cur.row ? cur.row.state : 'nothing-yet';
        const owed = !!cur.row && cur.row.recheck;
        const same = !!cur.row && cur.row.state === now.state && tokenIn(cur.row) === tokenIn(now);
        const order = cur.row && cur.row.at ? compare(at, cur.row.at) : 1;
        if (order < 0) return { result: 'ignored', was, recheckOwed: owed };
        if (order === 0) return { result: same ? 'again' : 'ignored', was, recheckOwed: owed };
        // A change of state and its mark are one row, one swap. The same state again keeps whatever mark stood.
        const next: Row = { v: 1, ...now, at: { era: at.era, seq: at.seq.toString() }, recheck: same ? owed : true };
        if (await d.kv.swap(cur.key, cur.blob, await d.sealer.seal(cur.aad, next))) return { result: same ? 'same' : 'stored', was, recheckOwed: next.recheck };
      }
      throw new Error('know held store: the row kept changing');
    },
    async recheckDone(contact, at) {
      if (!isPosition(at)) throw new Error('know held store: a malformed position');
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const cur = await read(contact);
        if (!cur.row || !cur.row.recheck) return { recheckOwed: false };
        if (!cur.row.at || compare(at, cur.row.at) !== 0) return { recheckOwed: true };
        const next: Row = { ...cur.row, recheck: false };
        if (await d.kv.swap(cur.key, cur.blob, await d.sealer.seal(cur.aad, next))) return { recheckOwed: false };
      }
      throw new Error('know held store: the row kept changing');
    },
    async heldFor(contact) {
      const { row } = await read(contact);
      return row ? row.state : 'nothing-yet';
    },
    async tokenFor(contact) {
      const { row } = await read(contact);
      return row && row.state === 'token' ? hexToBytes(row.token) : null;
    },
    async forgetOrder(contact) {
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const cur = await read(contact);
        if (!cur.row || cur.row.at === null) return;
        const next: Row = { ...cur.row, at: null };
        if (await d.kv.swap(cur.key, cur.blob, await d.sealer.seal(cur.aad, next))) return;
      }
      throw new Error('know held store: the row kept changing');
    },
    async forget(contact) {
      await remove((await where(contact)).key);
    },
    async wipeAll() {
      for (const key of await d.kv.keys(prefix)) if (key.startsWith(prefix)) await remove(key); // this owner's rows only, whatever the listing answers
    },
  };
}
