// src/lib/trust/know-engine.ts
// The Know ENGINE: runs the Know comparison for linked pairs, end to end through the relay mailboxes (every cell goes through the update carrier's
// 'bulk' class, sealed under the pair key). DARK: nothing ships that calls it; the wiring PR passes the ports and the two owner choices.
//
// A RUN (one direction; mutual Know = one run each way, and each phone shows only what its OWN run found):
//   initiator: blinds its reduced set (knowInputFor), pads to the bucket of its WHOLE book, sorts by value, sends the 'initiate' stream
//   responder: once every initiate cell is in, answers with 'reblinded' (the initiate's points raised, in the order received) and 'answer'
//              (its own reduced set, blinded, padded to ITS whole book's bucket, sorted)
//   initiator: once both streams are complete, the entries whose reblinded point meets the raised answer are the overlap (onOverlap)
//
// RULES (the reviewed plan):
//  K1 eligibility, read when a run is built AND when one is answered, in this order: latch first (unknown = no), then linked, then the reveal set,
//     then knowInputFor (an excluded peer gets filler: the run looks normal and finds nothing). Any port that throws = no.
//  K6 bucket = the smallest power of two >= the whole book (min 64, max 2,048); a delta run is one 64-point batch.
//  C1-i the RESPONDER's probing budget per peer, never trusting the initiator, counted by RUNS for full runs: one full run (up to BUCKET_MAX points,
//     whatever my own bucket) per 14 days, plus exactly one per nudge I sent; DELTAS have their own cap, DELTA_POINT_CAP points per rolling 30 days
//     (a run of 64 points or fewer counts as a delta: kind is judged by SIZE). A full run over its cap: nothing answered, nothing said (looks
//     offline); a delta over its cap waits (deferred). Every cap is checked again inside the one write. NAMED BOUND: a linked peer in my reveal
//     set can test up to BUCKET_MAX fingerprints of its choosing per 14 days, plus one batch per change I make, plus DELTA_POINT_CAP per 30 days.
//  C1-ii a BURST cap, not a daily one: up to DELTA_BURST delta runs per peer per hour are answered at once; beyond that the run is DEFERRED (stored,
//     answered by drainDeferred when the hour allows), so a day of honest adds is delayed, never lost. Deltas are INSTANT (Peter's rows: a living web).
//  C1a the stored answer is keyed by session id + a hash of that session's initiate cells: the same session again gets the stored answer and is not
//     charged; the same id with other points gets nothing and is not charged.
//  A1 an open run expires RUN_EXPIRY_MS after the last PHONE ack of its cells (the carrier reports it), never after a mailbox ack.
//  RESTORE GRANT: when the carrier says a contact restored (its rows are gone, so it runs toward me again), my responder lets ONE full run from it
//     past the 14-day cap: one grant per restore, at most one per 14 days, more restores coalesce into it; any answered full run uses it (it
//     needs no expiry: an unused grant outlives the 14-day spacing only when the spacing would let the run through anyway). A restore sends no nudge. NAMED BOUND: a contact faking restores gets at most one extra full run per 14 days.
//  NUDGE: any change in my book or choices that alters what a peer would learn (an addition, a widening, a narrowing) sends that peer ONE nudge cell, the
//     same for every reason. The peer drops what it learned from me at once (onOverlap with an empty overlap, kind 'withdrawn') and runs full again with
//     MY nudge id as its session id; my responder lets exactly that run past the 14-day cap (single use, sealed, expires with the run). Nudges received
//     ride the burst cap (NUDGE_BURST per peer per hour; more coalesce into one). Dropping is honour-system: a modified app can keep what it learned.
//  OWNER CHOICES: firstWavePairsPerDay (FAST) and fullRefreshMs (the backstop: a full re-run per pair at this spacing, catching a lost nudge) are
//     required inputs with NO default here; the wiring passes the owner's answers.
//  runState is LOCAL only: it never goes into a cell.
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { chunkStream, decodeKnowCell, encodeKnowCell, type KnowStream } from './know-batch';
import type { KnowScheme } from './know-scheme';
import type { Rng } from './psi-section';

export const DAY_MS = 86_400_000;
export const RUN_EXPIRY_MS = 14 * DAY_MS;
export const FULL_RUN_SPACING_MS = 14 * DAY_MS;
export const POINT_WINDOW_MS = 30 * DAY_MS;
/** Delta points answered per peer per POINT_WINDOW_MS (64 deltas); over it a delta waits. A number people feel: the owner's to confirm. */
export const DELTA_POINT_CAP = 64 * 64;
export const DELTA_POINTS = 64;
export const BUCKET_MIN = 64;
export const BUCKET_MAX = 2048;
const CANONICAL = /^[0-9a-f]{64}$/;

export type RunState = 'none' | 'queued' | 'running' | 'done';
export const DELTA_BURST = 6;
export const HOUR_MS = 3_600_000;
export const MAX_DEFERRED = 32;
export type RunKind = 'full' | 'delta';
/** What onOverlap reports: a completed run, or 'withdrawn' (a nudge: what was learned from that peer no longer stands). */
export type OverlapKind = RunKind | 'withdrawn';
export const NUDGE_BURST = 6;
export const MAX_NUDGES_OUT = 8;

/** The smallest power of two >= n, at least BUCKET_MIN; null past BUCKET_MAX (the engine does not run for a book that large: named bound). */
export function bucketFor(n: number): number | null {
  let b = BUCKET_MIN;
  while (b < n) b *= 2;
  return b > BUCKET_MAX ? null : b;
}

/** One peer's engine row. Key material (secret) lives only here, and the store seals it. */
export interface KnowRunRow {
  v: 1;
  /** My open run toward this peer, as initiator. */
  out: null | {
    session: string;
    kind: RunKind;
    secret: string;
    /** In send order: the candidate behind each sent point, or null for filler. */
    order: (string | null)[];
    sentPoints: number;
    lastPhoneAckAt: number;
    got: Partial<Record<'reblinded' | 'answer', { total: number; cells: Record<number, string[]> }>>;
  };
  /** Their initiate cells still arriving, keyed by session (at most one open). */
  inbound: null | { session: string; total: number; cells: Record<number, string[]> };
  /** Answers I gave (C1a), newest last, bounded. */
  answered: { session: string; batchHash: string; cells: string[] }[];
  caps: { lastFullAt: number | null; deltas: number[]; points: { at: number; n: number }[] };
  /** Delta runs over the burst cap, waiting for the hour to allow (C1-ii), oldest first. */
  deferred: { session: string; points: string[] }[];
  /** Nudges I sent this peer, not yet used for a run (F3: each lets ONE full run past the 14-day cap), with when they were sent. */
  nudgesOut: { id: string; at: number }[];
  /** A nudge they sent me that my next full run toward them must carry as its session id; null = none. */
  pendingNudge: string | null;
  /** When nudges from them arrived within the hour (burst cap). */
  nudgesIn: number[];
  /** When a restore grant was last opened for this contact, and whether it is still unused. */
  restoreGrantAt: number | null;
  restoreGrantOpen: boolean;
  /** My completed full run toward them (for runState and the first wave), and the last delta day I sent. */
  doneFullAt: number | null;
}

/**
 * What a run may compare: canonical fingerprints, once each, never either end of the pair. Each side drops both ends, so between
 * two honest phones either filter alone hides them; both stay because the other phone may not be honest.
 */
export function knowCandidates(contacts: readonly string[], owner: string, peer: string): string[] {
  return [...new Set(contacts.filter((c) => CANONICAL.test(c) && c !== peer && c !== owner))];
}

export const emptyRow = (): KnowRunRow => ({ v: 1, out: null, inbound: null, answered: [], caps: { lastFullAt: null, deltas: [], points: [] }, deferred: [], nudgesOut: [], pendingNudge: null, nudgesIn: [], restoreGrantAt: null, restoreGrantOpen: false, doneFullAt: null });

export interface KnowRunStore {
  /** null = no row. A read failure THROWS (never read as absent). */
  get(peer: string): Promise<KnowRunRow | null>;
  /** Replace the row read as `expected` (null = absent) with `next`; false = it changed meanwhile (nothing written). */
  swap(peer: string, expected: KnowRunRow | null, next: KnowRunRow): Promise<boolean>;
}

export interface KnowEngineDeps {
  owner: string;
  scheme: KnowScheme;
  rng: Rng;
  now: () => number;
  isLatched: (peer: string) => Promise<boolean | null>;
  isLinked: (peer: string) => Promise<boolean>;
  inRevealSet: (peer: string) => Promise<boolean>;
  knowInputFor: (peer: string) => Promise<{ kind: 'real'; contacts: string[] } | { kind: 'filler' }>;
  bookSize: () => Promise<number>;
  /** Hands Know payloads to the carrier ('bulk' class), in order. */
  send: (peer: string, payloads: Uint8Array[]) => Promise<void>;
  store: KnowRunStore;
  /** The owner's key for the first wave's per-pair order (never a peer's to compute). */
  orderKey: Uint8Array;
  /** OWNER CHOICES, required: no default. */
  firstWavePairsPerDay: number;
  fullRefreshMs: number;
}

export interface KnowEngine {
  /** Start a run toward this peer now (the scheduler's or a rerun's call). */
  start(peer: string, kind: RunKind, additions?: readonly string[]): Promise<'started' | 'not-eligible' | 'busy' | 'too-large'>;
  /** The visibility side's call when a choice changes for this peer (the KnowEngine seam): a full run now, if one can start. */
  rerun(peer: string): Promise<'started' | 'budget-spent' | 'not-mutual'>;
  /** My book or choices changed in a way this peer would learn: send ONE nudge (no reason). The caller coalesces changes made while the app is open. */
  nudge(peer: string): Promise<'sent' | 'not-eligible'>;
  /** The carrier's onPeerRestored: this contact restored; let its next full run past the 14-day cap (one per 14 days; more coalesce). */
  peerRestored(peer: string): Promise<'granted' | 'coalesced'>;
  /** A Know payload from this peer, already opened by the carrier. */
  receive(peer: string, payload: Uint8Array): Promise<'held' | 'deferred' | 'answered' | 'completed' | 'nudged' | 'ignored'>;
  /** Answer deferred delta runs the burst window now allows (C1-ii); returns how many were answered. */
  drainDeferred(peer: string): Promise<number>;
  /** The carrier saw a PHONE ack for this peer's cells (A1). */
  phoneAcked(peer: string): Promise<void>;
  /** Drop runs whose last phone ack is older than RUN_EXPIRY_MS (they are due again). */
  expire(peer: string): Promise<boolean>;
  /** Which peers to start now: the first wave (keyed order, firstWavePairsPerDay) and a delta for every pair with additions pending (instant; the caller coalesces adds). */
  due(linked: readonly string[], pendingAdditions: ReadonlyMap<string, readonly string[]>, startedToday: number): Promise<{ peer: string; kind: RunKind }[]>;
  runState(peer: string, queued: boolean): Promise<RunState>;
  onOverlap(handler: (peer: string, overlap: string[], kind: OverlapKind) => Promise<void>): void;
}


export function createKnowEngine(d: KnowEngineDeps): KnowEngine {
  if (!CANONICAL.test(d.owner)) throw new Error('know-engine: the owner is not canonical');
  if (!Number.isInteger(d.firstWavePairsPerDay) && d.firstWavePairsPerDay !== Infinity) throw new Error('know-engine: firstWavePairsPerDay is required');
  if (!(d.firstWavePairsPerDay > 0)) throw new Error('know-engine: firstWavePairsPerDay is required');
  if (!Number.isInteger(d.fullRefreshMs) || d.fullRefreshMs < FULL_RUN_SPACING_MS) throw new Error('know-engine: fullRefreshMs is required (at least the 14-day full-run spacing)');
  const handlers: ((peer: string, overlap: string[], kind: OverlapKind) => Promise<void>)[] = [];

  async function eligible(peer: string): Promise<boolean> {
    try {
      if ((await d.isLatched(peer)) !== false) return false; // first, before any other port
      if ((await d.isLinked(peer)) !== true) return false;
      return (await d.inRevealSet(peer)) === true;
    } catch {
      return false;
    }
  }

  async function reducedSet(peer: string): Promise<string[] | 'filler'> {
    const input = await d.knowInputFor(peer);
    if (input.kind === 'filler') return 'filler';
    return knowCandidates(input.contacts, d.owner, peer);
  }

  /** Blind `real`, add filler up to `size`, sort by value; returns the points (hex, sorted) and the candidate behind each. */
  function blindPadSort(secret: Uint8Array, peer: string, session: Uint8Array, real: string[], size: number) {
    const blinded = d.scheme.blind(secret, d.owner, peer, session, real);
    const tagged: { p: string; c: string | null }[] = blinded.map((p, i) => ({ p: bytesToHex(p), c: real[i] }));
    const seen = new Set(tagged.map((t) => t.p));
    while (tagged.length < size) {
      const f = bytesToHex(d.scheme.filler(d.rng));
      if (!seen.has(f)) { seen.add(f); tagged.push({ p: f, c: null }); }
    }
    tagged.sort((a, b) => (a.p < b.p ? -1 : a.p > b.p ? 1 : 0));
    return tagged;
  }

  function encodeStream(stream: KnowStream, session: Uint8Array, hexPoints: string[]): Uint8Array[] {
    const chunks = chunkStream(hexPoints.map((h) => hexToBytes(h)));
    return chunks.map((points, index) => encodeKnowCell({ version: d.scheme.version, stream, sessionId: session, index, total: chunks.length, points }));
  }

  async function update(peer: string, change: (row: KnowRunRow) => KnowRunRow | null): Promise<KnowRunRow | null> {
    for (let i = 0; i < 4; i++) {
      const read = await d.store.get(peer);
      const next = change(structuredClone(read ?? emptyRow()));
      if (!next) return null;
      if (await d.store.swap(peer, read, next)) return next;
    }
    throw new Error('know-engine: the row kept changing');
  }

  function complete(c: { total: number; cells: Record<number, string[]> } | undefined): string[] | null {
    if (!c) return null;
    const out: string[] = [];
    for (let i = 0; i < c.total; i++) {
      if (!c.cells[i]) return null;
      out.push(...c.cells[i]);
    }
    return out;
  }

  async function answer(peer: string, session: string, points: string[], fromDeferred = false): Promise<'answered' | 'deferred' | 'ignored'> {
    const now = d.now();
    const batchHash = bytesToHex(sha256(utf8ToBytes(points.join(''))));
    let send: string[];
    const prior = (await d.store.get(peer))?.answered.find((a) => a.session === session);
    if (prior) {
      if (prior.batchHash !== batchHash) return 'ignored'; // C1a: same id, other points: nothing, not charged
      send = prior.cells;
    } else {
      if (!(await eligible(peer))) return 'ignored';
      const mine = await reducedSet(peer).catch(() => null);
      const book = await d.bookSize().catch(() => null);
      const bucket = book === null ? null : bucketFor(book);
      if (mine === null || bucket === null) return 'ignored';
      if (points.length > BUCKET_MAX) return 'ignored';
      const kind: RunKind = points.length <= DELTA_POINTS ? 'delta' : 'full';
      // 'ok', 'over' (a full run: nothing) or 'wait' (a delta: deferred). Read again inside the write, so a second answer can't pass on a stale row.
      const verdict = (r: KnowRunRow): 'ok' | 'over' | 'wait' => {
        if (kind === 'full') {
          const myNudge = r.nudgesOut.some((n) => n.id === session && now - n.at <= RUN_EXPIRY_MS); // F3: a run answering MY nudge, once
          return myNudge || r.restoreGrantOpen || r.caps.lastFullAt === null || now - r.caps.lastFullAt >= FULL_RUN_SPACING_MS ? 'ok' : 'over';
        }
        const deltaPts = r.caps.points.filter((p) => now - p.at < POINT_WINDOW_MS).reduce((sum, p) => sum + p.n, 0);
        if (deltaPts + points.length > DELTA_POINT_CAP) return 'wait';
        return r.caps.deltas.filter((t) => now - t < HOUR_MS).length >= DELTA_BURST ? 'wait' : 'ok';
      };
      const v = verdict((await d.store.get(peer)) ?? emptyRow());
      if (v === 'over') return 'ignored';
      if (v === 'wait') {
        if (fromDeferred) return 'deferred';
        const kept = await update(peer, (r) => {
          if (r.deferred.some((x) => x.session === session) || r.deferred.length >= MAX_DEFERRED) return null;
          r.deferred = [...r.deferred, { session, points }];
          r.inbound = null;
          return r;
        });
        return kept ? 'deferred' : 'ignored';
      }
      const b = d.scheme.newSecret(d.rng);
      const sid = hexToBytes(session);
      let reblinded: string[];
      try {
        reblinded = d.scheme.reblind(b, points.map((h) => hexToBytes(h))).map(bytesToHex);
      } catch {
        return 'ignored'; // a refused point: the run is dropped
      }
      const own = blindPadSort(b, peer, sid, mine === 'filler' ? [] : mine, bucket).map((t) => t.p);
      const cells = [...encodeStream('reblinded', sid, reblinded), ...encodeStream('answer', sid, own)].map(bytesToHex);
      const wrote = await update(peer, (r) => {
        if (r.answered.some((a) => a.session === session) || verdict(r) !== 'ok') return null;
        r.answered = [...r.answered, { session, batchHash, cells }].slice(-4);
        if (kind === 'full') {
          r.caps.lastFullAt = now; // only DELTA points count toward the point window
          r.restoreGrantOpen = false; // any answered full run uses the grant
        } else {
          r.caps.points = [...r.caps.points.filter((p) => now - p.at < POINT_WINDOW_MS), { at: now, n: points.length }];
          r.caps.deltas = [...r.caps.deltas.filter((t) => now - t < HOUR_MS), now];
        }
        r.deferred = r.deferred.filter((x) => x.session !== session);
        r.nudgesOut = r.nudgesOut.filter((n) => n.id !== session && now - n.at <= RUN_EXPIRY_MS); // single use
        r.inbound = null;
        return r;
      });
      if (!wrote) return 'ignored';
      send = cells;
    }
    await d.send(peer, send.map((h) => hexToBytes(h)));
    return 'answered';
  }

  const engine: KnowEngine = {
    async start(peer, kind, additions) {
      if (!(await eligible(peer))) return 'not-eligible';
      const row = await d.store.get(peer);
      if (row?.out) return 'busy';
      const mine = await reducedSet(peer).catch(() => null);
      const book = await d.bookSize().catch(() => null);
      if (mine === null || book === null) return 'not-eligible';
      const bucket = bucketFor(book);
      if (bucket === null) return 'too-large';
      let real: string[] = mine === 'filler' ? [] : mine;
      if (kind === 'delta') {
        const add = new Set((additions ?? []).filter((a) => CANONICAL.test(a)));
        real = real.filter((c) => add.has(c)).slice(0, DELTA_POINTS);
      }
      const size = kind === 'delta' ? DELTA_POINTS : bucket;
      const session = kind === 'full' && row?.pendingNudge ? hexToBytes(row.pendingNudge) : d.rng(16);
      const secret = d.scheme.newSecret(d.rng);
      const tagged = blindPadSort(secret, peer, session, real, size);
      const payloads = encodeStream('initiate', session, tagged.map((t) => t.p));
      const now = d.now();
      const wrote = await update(peer, (r) => {
        if (r.out) return null;
        r.out = { session: bytesToHex(session), kind, secret: bytesToHex(secret), order: tagged.map((t) => t.c), sentPoints: tagged.length, lastPhoneAckAt: now, got: {} };
        if (kind === 'full') r.pendingNudge = null;
        return r;
      });
      if (!wrote) return 'busy';
      await d.send(peer, payloads);
      return 'started';
    },

    async rerun(peer) {
      const r = await engine.start(peer, 'full');
      return r === 'started' ? 'started' : r === 'not-eligible' ? 'not-mutual' : 'budget-spent';
    },

    async nudge(peer) {
      if (!(await eligible(peer))) return 'not-eligible';
      const id = d.rng(16);
      const now = d.now();
      await update(peer, (r) => {
        r.nudgesOut = [...r.nudgesOut.filter((n) => now - n.at <= RUN_EXPIRY_MS), { id: bytesToHex(id), at: now }].slice(-MAX_NUDGES_OUT);
        return r;
      });
      await d.send(peer, [encodeKnowCell({ version: d.scheme.version, stream: 'nudge', sessionId: id, index: 0, total: 1, points: [d.scheme.filler(d.rng)] })]);
      return 'sent';
    },

    async peerRestored(peer) {
      const now = d.now();
      let opened = false;
      await update(peer, (r) => {
        if (r.restoreGrantAt !== null && now - r.restoreGrantAt < FULL_RUN_SPACING_MS) return null; // one per 14 days: coalesced
        r.restoreGrantAt = now;
        r.restoreGrantOpen = true;
        opened = true;
        return r;
      });
      return opened ? 'granted' : 'coalesced';
    },

    async receive(peer, payload) {
      const cell = decodeKnowCell(payload);
      if (cell.kind !== 'cell' || cell.version !== d.scheme.version) return 'ignored';
      const session = bytesToHex(cell.sessionId);
      const pts = cell.points.map(bytesToHex);
      if (cell.stream === 'nudge') {
        const now = d.now();
        let fresh = false;
        const row = await update(peer, (r) => {
          r.nudgesIn = r.nudgesIn.filter((t) => now - t < HOUR_MS);
          const overBurst = r.nudgesIn.length >= NUDGE_BURST;
          fresh = r.pendingNudge === null || !overBurst; // over the burst, a nudge only replaces the one already waiting (coalesced)
          r.pendingNudge = session;
          if (!overBurst) r.nudgesIn = [...r.nudgesIn, now];
          r.doneFullAt = null; // what I learned from them no longer stands: due for a full run again
          return r;
        });
        if (!row) return 'ignored';
        if (fresh) for (const h of handlers) await h(peer, [], 'withdrawn');
        return 'nudged';
      }
      if (cell.stream === 'initiate') {
        // A re-delivered session collects again; once whole, answer() compares it with the stored hash (C1a).
        const row = await update(peer, (r) => {
          if (!r.inbound || r.inbound.session !== session) r.inbound = { session, total: cell.total, cells: {} };
          if (r.inbound.total !== cell.total) return null;
          r.inbound.cells[cell.index] = pts;
          return r;
        });
        const all = complete(row?.inbound ?? undefined);
        if (!all) return 'held';
        return answer(peer, session, all);
      }
      const row = await d.store.get(peer);
      if (!row?.out || row.out.session !== session) return 'ignored';
      const out = row.out;
      const key = cell.stream;
      const next = await update(peer, (r) => {
        if (!r.out || r.out.session !== session) return null;
        const g = r.out.got[key] ?? { total: cell.total, cells: {} };
        if (g.total !== cell.total) return null;
        g.cells[cell.index] = pts;
        r.out.got[key] = g;
        return r;
      });
      if (!next?.out) return 'ignored';
      const reblinded = complete(next.out.got.reblinded);
      const ans = complete(next.out.got.answer);
      if (!reblinded || !ans) return 'held';
      let overlap: string[] = [];
      let ok = reblinded.length === out.sentPoints;
      if (ok) {
        try {
          const idx = d.scheme.matches(hexToBytes(out.secret), reblinded.map((h) => hexToBytes(h)), ans.map((h) => hexToBytes(h)));
          overlap = idx.map((i) => out.order[i]).filter((c): c is string => c !== null);
        } catch {
          ok = false;
        }
      }
      const now = d.now();
      await update(peer, (r) => {
        if (!r.out || r.out.session !== session) return null;
        if (ok && r.out.kind === 'full') r.doneFullAt = now;
        r.out = null; // the secret goes with it
        return r;
      });
      if (!ok) return 'ignored';
      for (const h of handlers) await h(peer, overlap.sort(), out.kind);
      return 'completed';
    },

    async drainDeferred(peer) {
      const row = await d.store.get(peer);
      let n = 0;
      for (const x of row?.deferred ?? []) {
        const r = await answer(peer, x.session, x.points, true);
        if (r === 'deferred') break; // the hour is full again: the rest waits, in order
        if (r === 'answered') n++;
        else await update(peer, (w) => { w.deferred = w.deferred.filter((y) => y.session !== x.session); return w; });
      }
      return n;
    },

    async phoneAcked(peer) {
      const now = d.now();
      await update(peer, (r) => {
        if (!r.out) return null;
        r.out.lastPhoneAckAt = now;
        return r;
      });
    },

    async expire(peer) {
      const now = d.now();
      const r = await update(peer, (row) => {
        if (!row.out || now - row.out.lastPhoneAckAt <= RUN_EXPIRY_MS) return null;
        row.out = null;
        return row;
      });
      return r !== null;
    },

    async due(linked, pendingAdditions, startedToday) {
      const rank = (p: string) => bytesToHex(hmac(sha256, d.orderKey, concatBytes(utf8ToBytes('know-order:'), utf8ToBytes(p))));
      const out: { peer: string; kind: RunKind }[] = [];
      const rows = new Map<string, KnowRunRow | null>();
      for (const p of linked) rows.set(p, await d.store.get(p).catch(() => null));
      let room = d.firstWavePairsPerDay - startedToday;
      for (const p of [...linked].sort((a, b) => (rank(a) < rank(b) ? -1 : 1))) {
        const r = rows.get(p);
        if (room <= 0) break;
        if (r?.out) continue;
        if (r?.doneFullAt && d.now() - r.doneFullAt < d.fullRefreshMs) continue; // done and fresh; past the backstop it is due again
        out.push({ peer: p, kind: 'full' });
        room--;
      }
      for (const [p, adds] of pendingAdditions) {
        const r = rows.get(p);
        if (!adds.length || !r?.doneFullAt || r.out) continue;
        out.push({ peer: p, kind: 'delta' });
      }
      return out;
    },

    async runState(peer, queued) {
      const r = await d.store.get(peer).catch(() => null);
      if (r?.out) return 'running';
      if (r?.doneFullAt) return 'done';
      return queued ? 'queued' : 'none';
    },

    onOverlap(handler) {
      handlers.push(handler);
    },
  };
  return engine;
}

/** An in-memory store for tests and for the wiring's first step (the sealed store adapts the same contract). */
export function memoryKnowRunStore(): KnowRunStore & { rows: Map<string, string> } {
  const rows = new Map<string, string>();
  return {
    rows,
    async get(peer) {
      const s = rows.get(peer);
      return s === undefined ? null : (JSON.parse(s) as KnowRunRow);
    },
    async swap(peer, expected, next) {
      const cur = rows.get(peer);
      if ((cur ?? null) !== (expected === null ? null : JSON.stringify(expected))) return false;
      rows.set(peer, JSON.stringify(next));
      return true;
    },
  };
}
