// src/lib/trust/know-session-store.ts
// The Know SESSION store (part A of the session layer): the persistence behind the session port the Know producer calls (KnowSessionPort in
// know-producer.ts), one sealed row per peer. It holds an open initiate of mine (its exponent, candidate list and wire order, for the rolls an answer may
// still come from), the region built for the current roll (so a second build in the same roll returns the same bytes), and an initiate of theirs that the
// receive side accepted and I have not answered yet.
//
// DARK: nothing ships that calls it. It adapts over two INJECTED things, as beacon-ports.ts does, so the rules are tested without IndexedDB:
//  - KnowKV: get / swap / keys over opaque strings (the BeaconKV contract). `swap` is the one atomic write: compare the stored string with what was read,
//    then replace or delete.
//  - KnowSealer: seals a value under an AAD and opens it again, THROWING on any doubt (tag, shape, wrong AAD, locked).
//
// Rules:
//  - KEYS never name the peer: a row is `know_session:<owner>:<rowId>`, rowId = hex(HMAC-SHA256(k, peer)) with k the owner's own row-id key (the caller's
//    rowIdOf). A row exists only for a mutual peer in my Know reveal set, both facts sealed everywhere else. BOUND: the NUMBER of rows (open sessions) is visible.
//  - AAD = `know-session:<owner>:<rowId>`, sealed under the owner as well. rowId is 1:1 with the peer under one k, so a row moved to another peer's key or another
//    owner's prefix does not open, and neither does a row of another family (the beacon rows' AADs start `beacon-`). Every row found by prefix can be opened
//    without knowing its peer. If the row-id key changes (a restore, a rotation), the old rows fail to open and are reset as unreadable; nothing an owner decided is lost.
//  - FAIL-CLOSED reads: a row that cannot be opened makes view / pendingInitiate / getBuilt / putBuilt / intakeInitiate THROW (the producer gives cover for the
//    roll). It is never read as absent, because a write decided on "absent" would replace it. resetUnreadable deletes it, by one swap on the exact row read, only
//    while unlocked (locked, every row reads unreadable).
//  - Every change is ONE swap. putBuilt(respond) stores the answer and clears the pending initiate in the same write.
//  - RETENTION: at most K+1 roll entries (K = EXPIRY_MAX_AHEAD_ROLLS, psi-section's one export), pruned in the same write that adds one; the region bytes only for
//    the newest roll; a respond entry keeps no exponent and no candidate list (the responder never completes). The exponent is key material: sealed here,
//    never in a plaintext row, a log or a recorded event.
//  - The WIRE ORDER of an initiate is derived at put time from the region, the exponent and the candidates (padToN shuffles, and the build hands no order over),
//    and a region whose points do not map back one-to-one is REFUSED: nothing is written and the producer gives cover.
//  - RECORDED events carry what happened plus an opaque id (the row id or a session id) only: never a fingerprint, point, exponent or candidate.
import { x25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { decodeKnowRegion, EXPIRY_MAX_AHEAD_ROLLS, KNOW_REGION_BYTES, PSI_N, POINT_BYTES, SESSION_ID_BYTES } from './psi-section';
import { knowElement, type BuiltRegion, type KnowSessionPort, type KnowSessionView, type PendingInitiate } from './know-producer';

export interface KnowKV {
  /** undefined = absent. A read FAILURE throws; it is never reported as absent. */
  get(key: string): Promise<string | undefined>;
  /** Atomically: if the stored value still equals `expected` (undefined = the key must be absent), replace it with `next` (undefined = delete). Returns whether it wrote. */
  swap(key: string, expected: string | undefined, next: string | undefined): Promise<boolean>;
  /** Keys that start with `prefix`. */
  keys(prefix: string): Promise<string[]>;
}

export interface KnowSealer {
  seal(aad: string, value: unknown): Promise<string>;
  /** Throws on a bad tag, a wrong AAD, a malformed blob or a locked session. Never returns a partial value. */
  open(aad: string, blob: string): Promise<unknown>;
}

export type KnowRecordWhat = 'reset';
/** A recorded event: what happened and an opaque id, nothing else. */
export interface KnowRecord { what: KnowRecordWhat; rowId?: string; sessionId?: string }

export interface KnowSessionStoreDeps {
  kv: KnowKV;
  sealer: KnowSealer;
  owner: string;
  /** hex(HMAC-SHA256(k, peer)) under the owner's own row-id key. */
  rowIdOf: (peer: string) => Promise<string>;
  /** Whether the session is unlocked now. A reset is decided only while it is. */
  unlocked: () => boolean;
  record: (r: KnowRecord) => void;
}

export type KnowSessionRead = { state: 'ok'; value: Row } | { state: 'absent' } | { state: 'unreadable' };

export interface KnowSessionStore extends KnowSessionPort {
  /** An initiate of theirs, accepted by the receive side. A newer one replaces an older one; an older one is ignored. */
  intakeInitiate: (peer: string, p: PendingInitiate) => Promise<void>;
  /** Delete every row of this owner that cannot be opened, each by one swap on the exact row read. 'locked' = nothing decided. */
  resetUnreadable: () => Promise<{ reset: number; raced: number } | 'locked'>;
  /** TEST SEAM: the opened row. Not for app code. */
  _readRowForTests: (peer: string) => Promise<KnowSessionRead>;
}

const PREFIX = 'know_session:';
const AAD_PREFIX = 'know-session:';
const CANONICAL = /^[0-9a-f]{64}$/;
const ROW_ID = /^[0-9a-f]{64}$/;
const SCALAR_BYTES = 32;
const MAX_SWAP_ATTEMPTS = 8;

/** The settings-key prefix under which ONE owner's Know session rows live. */
export function knowSessionPrefix(owner: string): string {
  if (typeof owner !== 'string' || !CANONICAL.test(owner)) throw new Error('know session store: the owner is not a canonical durable id');
  return `${PREFIX}${owner}:`;
}

/** The AAD a stored row is sealed under, from its settings key, or null when the key is not one of THIS owner's rows in the shape this module writes. */
export function knowSessionAad(owner: string, key: string): string | null {
  if (typeof owner !== 'string' || !CANONICAL.test(owner) || typeof key !== 'string') return null;
  const prefix = `${PREFIX}${owner}:`;
  if (!key.startsWith(prefix)) return null;
  const rowId = key.slice(prefix.length);
  return ROW_ID.test(rowId) ? `${AAD_PREFIX}${owner}:${rowId}` : null;
}

// ── the row ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
type InitiateEntry = { kind: 'initiate'; scalar: string; candidates: string[]; order: number[]; region?: string };
type RespondEntry = { kind: 'respond'; region?: string };
type Entry = InitiateEntry | RespondEntry;
type StoredPending = { sessionId: string; roll: number; expiryRoll: number; points: string[] };
/** `session` = my open initiate (its id and the roll it opened in); `byRoll` = what I built per roll; `pending` = theirs, unanswered. */
export type Row = { v: 1; session: { id: string; openedRoll: number } | null; byRoll: Record<string, Entry>; pending: StoredPending | null };

const toB64 = (u: Uint8Array): string => { let s = ''; for (const b of u) s += String.fromCharCode(b); return btoa(s); };
const fromB64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const isU32 = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 0xffffffff;
const isHex = (x: unknown, bytes: number): x is string => typeof x === 'string' && x.length === 2 * bytes && /^[0-9a-f]*$/.test(x);
const isB64 = (x: unknown, bytes: number): x is string => {
  if (typeof x !== 'string') return false;
  try { return fromB64(x).length === bytes; } catch { return false; }
};
const exactKeys = (o: object, allowed: string[], required: string[]): boolean => Object.keys(o).every((k) => allowed.includes(k)) && required.every((k) => k in o);

function parseEntry(e: unknown): Entry | null {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
  const r = e as Record<string, unknown>;
  if ('region' in r && !isB64(r.region, KNOW_REGION_BYTES)) return null;
  if (r.kind === 'respond') return exactKeys(r, ['kind', 'region'], ['kind']) ? (r as RespondEntry) : null;
  if (r.kind !== 'initiate' || !exactKeys(r, ['kind', 'scalar', 'candidates', 'order', 'region'], ['kind', 'scalar', 'candidates', 'order'])) return null;
  if (!isB64(r.scalar, SCALAR_BYTES)) return null;
  if (!Array.isArray(r.candidates) || r.candidates.length > PSI_N || !r.candidates.every((c) => typeof c === 'string' && CANONICAL.test(c))) return null;
  const n = r.candidates.length;
  if (!Array.isArray(r.order) || r.order.length !== PSI_N || !r.order.every((i) => Number.isInteger(i) && i >= -1 && i < n)) return null;
  return r as InitiateEntry;
}

/** The strict parser: anything it does not recognise is unreadable, never repaired. */
function parseRow(x: unknown): Row | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (r.v !== 1 || !exactKeys(r, ['v', 'session', 'byRoll', 'pending'], ['v', 'session', 'byRoll', 'pending'])) return null;
  const s = r.session as Record<string, unknown> | null;
  if (s !== null && (!s || typeof s !== 'object' || !exactKeys(s, ['id', 'openedRoll'], ['id', 'openedRoll']) || !isHex(s.id, SESSION_ID_BYTES) || !isU32(s.openedRoll))) return null;
  if (!r.byRoll || typeof r.byRoll !== 'object' || Array.isArray(r.byRoll)) return null;
  const rolls = Object.keys(r.byRoll as object);
  if (rolls.length > EXPIRY_MAX_AHEAD_ROLLS + 1 || !rolls.every((k) => isU32(Number(k)) && String(Number(k)) === k)) return null;
  if (!rolls.every((k) => parseEntry((r.byRoll as Record<string, unknown>)[k]) !== null)) return null;
  const p = r.pending as Record<string, unknown> | null;
  if (p !== null) {
    if (!p || typeof p !== 'object' || !exactKeys(p, ['sessionId', 'roll', 'expiryRoll', 'points'], ['sessionId', 'roll', 'expiryRoll', 'points'])) return null;
    if (!isHex(p.sessionId, SESSION_ID_BYTES) || !isU32(p.roll) || !isU32(p.expiryRoll)) return null;
    if (!Array.isArray(p.points) || p.points.length !== PSI_N || !p.points.every((pt) => isB64(pt, POINT_BYTES))) return null;
  }
  return r as Row;
}

const emptyRow = (): Row => ({ v: 1, session: null, byRoll: {}, pending: null });

/** Keep the newest K+1 rolls up to `newest`, and the region bytes for `newest` only. */
function prune(row: Row, newest: number): void {
  for (const k of Object.keys(row.byRoll)) {
    const r = Number(k);
    if (r < newest - EXPIRY_MAX_AHEAD_ROLLS || r > newest) delete row.byRoll[k];
    else if (r !== newest) delete row.byRoll[k]!.region;
  }
}

/** The wire order of an initiate: for each of its PSI_N own points, the index of the candidate it blinds, or -1 for a dummy. Throws unless one-to-one. */
function deriveOrder(owner: string, peer: string, rec: BuiltRegion, own: Uint8Array[]): number[] {
  const slotOf = new Map<string, number>();
  own.forEach((p, j) => slotOf.set(bytesToHex(p), j));
  const order = new Array<number>(PSI_N).fill(-1);
  rec.candidates.forEach((x, i) => {
    const j = slotOf.get(bytesToHex(x25519.getSharedSecret(rec.scalar, knowElement(owner, peer, rec.roll, x))));
    if (j === undefined || order[j] !== -1) throw new Error('know session store: the region does not map back to its candidates');
    order[j] = i;
  });
  return order;
}

/** Check a build against its own region before anything is stored. Returns the decoded own points (initiate) or null (respond). */
function checkBuild(owner: string, peer: string, rec: BuiltRegion): Uint8Array[] | null {
  if (!rec || typeof rec !== 'object' || (rec.kind !== 'initiate' && rec.kind !== 'respond')) throw new Error('know session store: not a build');
  if (!isU32(rec.roll) || !(rec.scalar instanceof Uint8Array) || rec.scalar.length !== SCALAR_BYTES) throw new Error('know session store: a malformed build');
  if (!(rec.sessionId instanceof Uint8Array) || rec.sessionId.length !== SESSION_ID_BYTES) throw new Error('know session store: a malformed session id');
  if (!Array.isArray(rec.candidates) || rec.candidates.length > PSI_N || new Set(rec.candidates).size !== rec.candidates.length
    || !rec.candidates.every((c) => typeof c === 'string' && CANONICAL.test(c))) throw new Error('know session store: a malformed candidate list');
  const d = decodeKnowRegion(rec.region, rec.roll);
  if (d.kind !== rec.kind || bytesToHex(d.sessionId) !== bytesToHex(rec.sessionId)) throw new Error('know session store: the region is not this build');
  return d.kind === 'initiate' ? d.own : null;
}

function checkPending(p: PendingInitiate): void {
  if (!p || typeof p !== 'object' || !(p.sessionId instanceof Uint8Array) || p.sessionId.length !== SESSION_ID_BYTES || !isU32(p.roll) || !isU32(p.expiryRoll)
    || !Array.isArray(p.points) || p.points.length !== PSI_N || !p.points.every((pt) => pt instanceof Uint8Array && pt.length === POINT_BYTES)) {
    throw new Error('know session store: a malformed pending initiate');
  }
}

export function createKnowSessionStore(deps: KnowSessionStoreDeps): KnowSessionStore {
  const { kv, sealer, owner, rowIdOf, unlocked, record } = deps;
  const prefix = knowSessionPrefix(owner);
  if (!kv || !sealer || typeof rowIdOf !== 'function' || typeof unlocked !== 'function' || typeof record !== 'function') {
    throw new Error('know session store: every dependency is required; there are no defaults');
  }
  const needPeer = (peer: string): void => {
    if (typeof peer !== 'string' || !CANONICAL.test(peer)) throw new Error('know session store: the peer is not a canonical durable id');
  };
  async function keyOf(peer: string): Promise<string> {
    needPeer(peer);
    const rowId = await rowIdOf(peer);
    if (typeof rowId !== 'string' || !ROW_ID.test(rowId)) throw new Error('know session store: a malformed row id');
    return prefix + rowId;
  }

  /** These exact stored bytes opened as a row, or null when they cannot be read. */
  async function openRaw(key: string, raw: string): Promise<Row | null> {
    const knowAad = knowSessionAad(owner, key);
    try { return knowAad === null ? null : parseRow(await sealer.open(knowAad, raw)); } catch { return null; }
  }

  /** The stored string and its opened row (absent = both undefined). THROWS when something is there but cannot be read. */
  async function openAt(key: string): Promise<{ raw?: string; row?: Row }> {
    const raw = await kv.get(key);
    if (raw === undefined) return {};
    const row = await openRaw(key, raw);
    if (!row) throw new Error('know session store: a stored row cannot be read');
    return { raw, row };
  }

  /** ONE swap per change. `change` returns the next row, null to delete, or undefined to write nothing. A lost swap re-reads and decides again. */
  async function update(peer: string, change: (row: Row | undefined) => Row | null | undefined): Promise<void> {
    const key = await keyOf(peer);
    const knowAad = knowSessionAad(owner, key)!;
    for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
      const { raw, row } = await openAt(key);
      const next = change(row ? (JSON.parse(JSON.stringify(row)) as Row) : undefined);
      if (next === undefined) return;
      const blob = next === null ? undefined : await sealer.seal(knowAad, next);
      if (blob === undefined && raw === undefined) return;
      if (await kv.swap(key, raw, blob)) return;
    }
    throw new Error('know session store: the row kept changing');
  }

  async function read(peer: string): Promise<Row | undefined> {
    return (await openAt(await keyOf(peer))).row;
  }

  return {
    async view(peer): Promise<KnowSessionView> {
      const row = await read(peer);
      return row?.session ? { kind: 'open', sessionId: hexToBytes(row.session.id), openedRoll: row.session.openedRoll } : { kind: 'none' };
    },

    async pendingInitiate(peer) {
      const p = (await read(peer))?.pending;
      return p ? { sessionId: hexToBytes(p.sessionId), roll: p.roll, expiryRoll: p.expiryRoll, points: p.points.map(fromB64) } : null;
    },

    async getBuilt(peer, roll) {
      const region = (await read(peer))?.byRoll[String(roll)]?.region;
      return region ? fromB64(region) : null;
    },

    async putBuilt(peer, rec) {
      needPeer(peer);
      const own = checkBuild(owner, peer, rec);
      const order = own ? deriveOrder(owner, peer, rec, own) : null;
      const sid = bytesToHex(rec.sessionId);
      await update(peer, (row) => {
        const next = row ?? emptyRow();
        // Builds only move forward: a late build for an older roll (two tabs across a roll boundary, a clock step-back) would prune the NEWER entry.
        if (Object.keys(next.byRoll).some((k) => Number(k) > rec.roll)) throw new Error('know session store: a build older than the newest stored roll');
        if (rec.kind === 'initiate') {
          if (next.session?.id !== sid) {
            // A new session of mine: the entries of the old one can never be answered under this id.
            for (const k of Object.keys(next.byRoll)) if (next.byRoll[k]!.kind === 'initiate') delete next.byRoll[k];
            next.session = { id: sid, openedRoll: rec.roll };
          }
          next.byRoll[String(rec.roll)] = { kind: 'initiate', scalar: toB64(rec.scalar), candidates: [...rec.candidates], order: order!, region: toB64(rec.region) };
        } else {
          // The answer and the consumed initiate are ONE write; an answer to an initiate that is no longer the pending one is refused (cover).
          if (next.pending?.sessionId !== sid) throw new Error('know session store: the answered initiate is not the pending one');
          next.pending = null;
          next.byRoll[String(rec.roll)] = { kind: 'respond', region: toB64(rec.region) };
        }
        prune(next, rec.roll);
        return next;
      });
    },

    async intakeInitiate(peer, p) {
      checkPending(p);
      await update(peer, (row) => {
        const next = row ?? emptyRow();
        if (next.pending && next.pending.roll > p.roll) return undefined;
        next.pending = { sessionId: bytesToHex(p.sessionId), roll: p.roll, expiryRoll: p.expiryRoll, points: p.points.map(toB64) };
        return next;
      });
    },

    async resetUnreadable() {
      if (!unlocked()) return 'locked';
      let reset = 0, raced = 0;
      for (const key of await kv.keys(prefix)) {
        const raw = await kv.get(key);
        if (raw === undefined || (await openRaw(key, raw)) !== null) continue; // gone, or readable: never reset
        if (!unlocked()) return 'locked'; // decided on a locked read: every row would look unreadable
        // The swap compares the EXACT bytes that failed to open, so a good row written since is never erased.
        if (await kv.swap(key, raw, undefined)) {
          reset++;
          record({ what: 'reset', rowId: key.slice(prefix.length) });
        } else raced++;
      }
      return { reset, raced };
    },

    async _readRowForTests(peer) {
      try {
        const row = await read(peer);
        return row ? { state: 'ok', value: row } : { state: 'absent' };
      } catch {
        return { state: 'unreadable' };
      }
    },
  };
}
