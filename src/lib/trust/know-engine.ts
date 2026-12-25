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
//     ANSWERING a linked peer that is OUTSIDE the reveal set takes the same filler road as an excluded one (same streams, same sizes, same caps,
//     knowInputFor never read), so the peer cannot tell "held back" from "excluded" by what comes back. I still start no run and send no nudge to it.
//  TOKENS: an entry of knowInputFor is compared only WITH the token this phone holds from that person (tokenFor; know-scheme's sixth field). A
//     person whose answer is null is left out of what I compare, toward every peer and in both roles: the scheme is never asked for that person.
//     The streams keep their sizes (the bucket is the WHOLE book's), so no size says how many tokens a phone holds. tokenFor is read only where
//     knowInputFor's real entries are used, never on a filler road. An unreadable token (the port throws) or an answer the scheme refuses fails
//     like any unreadable read: no run is started, nothing is answered.
//  ROLES: every point of a run is blinded for (initiator, responder) in that order (know-scheme), so my own points sent back to me are not
//     elements of the run I would answer. On top of that a session id is only ever used in ONE direction of a pair: an initiate that carries the
//     id of my own open run is refused (when it arrives, and again inside the write that would answer it), and I never start a run under an id
//     this peer's runs toward me already used (answered, waiting or arriving; a nudge that names one is dropped and that start is refused).
//  K6 bucket = the smallest power of two >= the whole book + CHECK_POINTS (min 64, max 2,048), for a start and an answer alike; a delta run is
//     one 64-point batch.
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
//  SEND (K2): send() must hand each cell to the update carrier, which records it and sends it again until the partner's phone acks it.
//     One run's cells (or one answer's) go in ONE send() call: the carrier's sendEach WITHOUT a batch id, whose onRecorded says which
//     cells were recorded before the upload. Only a cell the carrier did NOT record is sent again here, the SAME bytes (same id, same
//     secret: nothing is blinded twice), on the next start(), receive() or drain; after its record its delivery is the carrier's.
//     A start whose send fails keeps its run (due() offers it again). The row is marked when the carrier REPORTS its record (not when
//     send returns), and cells being handed over right now are skipped by a drain or another cell (one copy). Named bounds: at most
//     MAX_ENGINE_RESENDS such re-sends per run or answer (a stop between the record and this row's write costs one extra copy); a stored
//     answer goes out at most MAX_ANSWER_SENDS times per session id, re-deliveries included. A send the carrier recorded NOTHING of
//     gives its counts back, so a refusal costs no attempt; attempts come only from outside (a start, a cell, a drain), never from a
//     loop here. Once a run has nothing unsent its cells leave the row. Right before a stored answer leaves, standing() is read again: 'no' sends nothing,
//     'outside' only an answer built as filler, 'in' either; an unsent run of mine goes again only while the peer is 'in'.
//     A road that deposits outside the carrier would lose an answer until the run expires: the wiring must not use one.
//  REPORTS: a run's result (and a caught stop's 'withdrawn') is written as owed in the SAME write that closes the run, and leaves the sealed run
//     row only after every onOverlap handler returned. A handler that throws leaves it owed; receive() and start() hand owed reports over first
//     (drainReports). Delivery is AT LEAST ONCE (a throw, or two calls that overlap): handlers must be safe to run twice.
//  runState is LOCAL only: it never goes into a cell.
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { chunkStream, decodeKnowCell, encodeKnowCell, type KnowStream } from './know-batch';
import type { KnowCandidate, KnowScheme } from './know-scheme';
import type { Rng } from './psi-section';

export const DAY_MS = 86_400_000;
export const RUN_EXPIRY_MS = 14 * DAY_MS;
export const FULL_RUN_SPACING_MS = 14 * DAY_MS;
export const POINT_WINDOW_MS = 30 * DAY_MS;
/** Delta points answered per peer per POINT_WINDOW_MS (64 deltas); over it a delta waits. A number people feel: the owner's to confirm. */
export const DELTA_POINT_CAP = 64 * 64;
export const DELTA_POINTS = 64;
/**
 * CHECK POINTS: every run I start hides this many checks among its sent points. A check is one of my own sent points raised again by a
 * fresh scalar s, so an honest answerer, who raises every point by its own secret in the order received, returns at the check's place
 * exactly s times what it returns at the base's place. An answerer that reorders or mislabels points is caught with a chance that grows
 * with each point it moves. Caught once = this peer is stopped: the run is withdrawn (onOverlap 'withdrawn'), no run of mine starts toward
 * it until a relink, and I keep answering its runs as before (silent). The checks travel inside the bucket: a start pads to the bucket of
 * book + CHECK_POINTS, and so does an answer (capped at BUCKET_MAX), so one phone's start and answer streams have the same size for every book.
 */
export const CHECK_POINTS = 8;
/** The most draws addChecks makes for its CHECK_POINTS checks. A secure source repeats a point almost never; one that keeps repeating ends the start. */
export const MAX_CHECK_DRAWS = CHECK_POINTS * 8;
/** Filler draws per needed point before a run is refused (a random source that keeps repeating). */
export const FILLER_DRAWS_PER_POINT = 8;
/** Engine re-sends of cells the carrier did not record, per run or stored answer (named bound). */
export const MAX_ENGINE_RESENDS = 2;
/** Sends of one stored answer per session id, the first and every re-delivery (a named cap). */
export const MAX_ANSWER_SENDS = 3;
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
/** The nudge ids a run was started under that a row remembers (newest kept), besides dropping those older than RUN_EXPIRY_MS. */
export const MAX_NUDGES_USED = 16;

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
    /** F-b: beside each order entry, a digest of the token it was blinded under (null for filler); a changed or gone token drops it at the end. */
    tokens?: (string | null)[];
    sentPoints: number;
    /** The hidden checks, by place in send order: the point at `at` is the point at `base` raised by `s` (hex). */
    checks?: { s: string; base: number; at: number }[];
    lastPhoneAckAt: number;
    /** The run's cells (hex) and the indexes the carrier has not reported recorded (absent = all recorded); engine re-sends so far. */
    cells?: string[];
    unsent?: number[];
    resends?: number;
    got: Partial<Record<'reblinded' | 'answer', { total: number; cells: Record<number, string[]> }>>;
  };
  /** Their initiate cells still arriving, keyed by session (at most one open). */
  inbound: null | { session: string; total: number; cells: Record<number, string[]> };
  /** Answers I gave (C1a), newest last, bounded. */
  /**
   * built: whether the answer was made from my tokens ('real') or is filler. unsent: indexes of cells the carrier has not reported recorded
   * (K2: they go again, the same cells, on the next cell of the session or a drain). sends: how often it went out; resends: engine re-sends.
   */
  answered: { session: string; batchHash: string; cells: string[]; built?: 'real' | 'filler'; unsent?: number[]; sends?: number; resends?: number }[];
  caps: { lastFullAt: number | null; deltas: number[]; points: { at: number; n: number }[] };
  /** Delta runs over the burst cap, waiting for the hour to allow (C1-ii), oldest first. */
  deferred: { session: string; points: string[] }[];
  /** Nudges I sent this peer, not yet used for a run (F3: each lets ONE full run past the 14-day cap), with when they were sent. */
  nudgesOut: { id: string; at: number }[];
  /** A nudge they sent me that my next full run toward them must carry as its session id; null = none. */
  pendingNudge: string | null;
  /** K5: nudge ids I already started a run under (dropped after RUN_EXPIRY_MS); a nudge naming one again is ignored. */
  nudgesUsed?: { id: string; at: number }[];
  /** When nudges from them arrived within the hour (burst cap). */
  nudgesIn: number[];
  /** When a restore grant was last opened for this contact, and whether it is still unused. */
  restoreGrantAt: number | null;
  restoreGrantOpen: boolean;
  /** My completed full run toward them (for runState and the first wave), and the last delta day I sent. */
  doneFullAt: number | null;
  /** Their answer failed a check (CHECK POINTS): no run of mine starts toward them until a relink. Absent = not stopped. */
  stopped?: true;
  /**
   * Results of closed runs not yet handed to every handler, oldest first: written in the SAME write that closes the run, removed only after
   * every handler returned. Holds who we share, so it lives only in this (sealed) row. Absent = none owed.
   */
  reportsOwed?: KnowReport[];
}

/** One closed run's result, owed to the handlers until they all returned. */
export interface KnowReport {
  session: string;
  overlap: string[];
  kind: OverlapKind;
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
  /**
   * The token this phone holds from that person, or null when it holds none, is not permitted, or this phone's own switch for that person is off.
   * A read failure THROWS (never read as null).
   */
  tokenFor: (person: string) => Promise<Uint8Array | null>;
  bookSize: () => Promise<number>;
  /**
   * Hands Know payloads to the carrier ('bulk' class), in order, in one call. `onRecorded` (optional for the port) is called once with,
   * per payload, whether the carrier recorded it, before the upload. A send that resolves without calling it recorded everything; one
   * that rejects without calling it recorded nothing.
   */
  send: (peer: string, payloads: Uint8Array[], onRecorded?: (recorded: boolean[]) => void) => Promise<void>;
  store: KnowRunStore;
  /** The owner's key for the first wave's per-pair order (never a peer's to compute). */
  orderKey: Uint8Array;
  /** OWNER CHOICES, required: no default. */
  firstWavePairsPerDay: number;
  fullRefreshMs: number;
}

export interface KnowEngine {
  /** Start a run toward this peer now (the scheduler's or a rerun's call). 'busy' = a run is open, or the id this one would carry is one the peer already used toward me (ROLES). */
  start(peer: string, kind: RunKind, additions?: readonly string[]): Promise<'started' | 'not-eligible' | 'busy' | 'too-large'>;
  /** The visibility side's call when a choice changes for this peer (the KnowEngine seam): a full run now, if one can start. */
  rerun(peer: string): Promise<'started' | 'budget-spent' | 'not-mutual'>;
  /** My book or choices changed in a way this peer would learn: send ONE nudge (no reason). The caller coalesces changes made while the app is open. */
  nudge(peer: string): Promise<'sent' | 'not-eligible'>;
  /** The carrier's onPeerRestored: this contact restored; let its next full run past the 14-day cap (one per 14 days; more coalesce). */
  peerRestored(peer: string): Promise<'granted' | 'coalesced'>;
  /**
   * K4: this phone itself restored (run rows kept, the carrier's rows gone). Every open run of mine toward these peers is withdrawn: closed
   * with 'withdrawn' owed in the same write, so the next start begins a new session. Returns how many were open. The app calls it after its own
   * restore, before the first tick.
   */
  restored(peers: readonly string[]): Promise<number>;
  /** The pair linked again (a new pass exchange): the stop and my open run go (F-d); caps, replay memory, answers and nudges stay. */
  relinked(peer: string): Promise<void>;
  /**
   * Hands every owed result to the handlers (oldest first) and removes each once they all returned; a handler that throws leaves it owed.
   * receive() and start() call it first, so a result whose handler threw arrives again on the next call: handlers must be safe to run twice.
   */
  drainReports(peer: string): Promise<number>;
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

  /** Peers with a drain running: a handler that calls start() or rerun() meanwhile does not drain again (it returns 0). */
  const draining = new Set<string>();
  /**
   * Every owed report of this peer, oldest first, the row read again before each; each leaves the row only after every handler returned
   * for it. A throw stops here, owed. Then the cells the carrier did not record go again (K2): my open run's, and each answer's but the
   * one of the session receive() has in hand (it takes its own road, so the answer goes once).
   */
  async function drainReports(peer: string, skipAnswer?: string): Promise<number> {
    if (draining.has(peer)) return 0;
    draining.add(peer);
    let n = 0;
    try {
      for (let guard = 0; guard < 64; guard++) {
        const rep = (await d.store.get(peer))?.reportsOwed?.[0];
        if (!rep) break;
        for (const h of handlers) await h(peer, rep.overlap, rep.kind);
        await update(peer, (r) => {
          const left = (r.reportsOwed ?? []).filter((o) => !(o.session === rep.session && o.kind === rep.kind));
          if (left.length === (r.reportsOwed ?? []).length) return null;
          r.reportsOwed = left;
          return r;
        });
        n++;
      }
    } finally {
      // The cells the carrier did not record go again even when a handler threw (the throw still reaches the caller).
      try {
        const row = await d.store.get(peer);
        if (row?.out?.unsent?.length) await resendOut(peer, row.out.session).catch(() => false);
        for (const a of row?.answered ?? []) if (a.unsent?.length && a.session !== skipAnswer) await sendAnswer(peer, a.session, 'retry').catch(() => false);
      } finally {
        draining.delete(peer);
      }
    }
    return n;
  }
  /** At the top of receive() and start(): an owed report goes first; if a handler still throws it stays owed and the call goes on. */
  const drainFirst = (peer: string, skipAnswer?: string) => drainReports(peer, skipAnswer).catch(() => 0);

  /** K1's first three reads, in order: 'no', 'outside' (linked and not latched, but not in the reveal set) or 'in'. */
  async function standing(peer: string): Promise<'no' | 'outside' | 'in'> {
    try {
      if ((await d.isLatched(peer)) !== false) return 'no'; // first, before any other port
      if ((await d.isLinked(peer)) !== true) return 'no';
      return (await d.inRevealSet(peer)) === true ? 'in' : 'outside';
    } catch {
      return 'no';
    }
  }

  const eligible = async (peer: string): Promise<boolean> => (await standing(peer)) === 'in';

  /** Has this peer already used the id for a run toward me (answered, waiting or still arriving)? Such an id is never my own run's. */
  const usedByPeer = (r: KnowRunRow, session: string): boolean =>
    r.answered.some((a) => a.session === session) || r.deferred.some((x) => x.session === session) || r.inbound?.session === session;

  /** F-b: the token's digest kept beside an order entry (the token itself stays out of the run row). */
  const tokenDigest = (t: Uint8Array) => bytesToHex(sha256(concatBytes(utf8ToBytes('know-order-token/v1'), t)));
  /**
   * F-b: the overlap without anyone whose token now differs from the one their point was blinded under, or is gone. A read that THROWS
   * throws here: the caller leaves the run open (never an overlap emptied by a failed read).
   */
  async function stillHeld(overlap: string[], order: (string | null)[], tokens: (string | null)[]): Promise<string[]> {
    const kept: string[] = [];
    for (const c of overlap) {
      const want = tokens[order.indexOf(c)];
      const now = await d.tokenFor(c);
      if (want && now !== null && tokenDigest(now) === want) kept.push(c);
    }
    return kept;
  }

  /** What I may compare with this peer: knowInputFor's entries, each WITH its token. An entry whose token answer is null is left out. */
  async function reducedSet(peer: string): Promise<KnowCandidate[] | 'filler'> {
    const input = await d.knowInputFor(peer);
    if (input.kind === 'filler') return 'filler';
    const out: KnowCandidate[] = [];
    for (const id of knowCandidates(input.contacts, d.owner, peer)) {
      const token = await d.tokenFor(id);
      if (token !== null) out.push({ id, token });
    }
    return out;
  }

  /** Blind `real` for a run in which I am `role`, add filler up to `size`, sort by value; returns the points (hex, sorted) and the candidate behind each. Throws when the scheme refuses a candidate. */
  function blindPadSort(secret: Uint8Array, role: 'initiator' | 'responder', peer: string, session: Uint8Array, real: KnowCandidate[], size: number) {
    const [initiator, responder] = role === 'initiator' ? [d.owner, peer] : [peer, d.owner];
    const blinded = d.scheme.blind(secret, initiator, responder, session, real);
    const tagged: { p: string; c: string | null }[] = blinded.map((p, i) => ({ p: bytesToHex(p), c: real[i].id }));
    const seen = new Set(tagged.map((t) => t.p));
    const limit = Math.max(0, size - tagged.length) * FILLER_DRAWS_PER_POINT;
    for (let draws = 0; tagged.length < size; draws++) {
      if (draws >= limit) throw new Error('know-engine: the filler draws kept repeating');
      const f = bytesToHex(d.scheme.filler(d.rng));
      if (!seen.has(f)) { seen.add(f); tagged.push({ p: f, c: null }); }
    }
    tagged.sort((a, b) => (a.p < b.p ? -1 : a.p > b.p ? 1 : 0));
    return tagged;
  }

  /**
   * Adds CHECK_POINTS checks to the sorted points (each base drawn uniformly from the points already there, filler or real) and sorts again.
   * Null when MAX_CHECK_DRAWS draws did not give CHECK_POINTS new points (a random source that keeps repeating).
   */
  function addChecks(tagged: { p: string; c: string | null }[]) {
    const base = tagged.length;
    const made: { p: string; s: string; from: string }[] = [];
    const seen = new Set(tagged.map((t) => t.p));
    for (let draws = 0; made.length < CHECK_POINTS; draws++) {
      if (draws >= MAX_CHECK_DRAWS) return null;
      const r = d.rng(4);
      const from = tagged[(((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0) % base].p;
      const s = d.scheme.newSecret(d.rng);
      const p = bytesToHex(d.scheme.reblind(s, [hexToBytes(from)])[0]);
      if (seen.has(p)) continue;
      seen.add(p);
      made.push({ p, s: bytesToHex(s), from });
    }
    const all = [...tagged, ...made.map((m) => ({ p: m.p, c: null }))].sort((a, b) => (a.p < b.p ? -1 : a.p > b.p ? 1 : 0));
    const at = new Map(all.map((t, i) => [t.p, i]));
    return { all, checks: made.map((m) => ({ s: m.s, base: at.get(m.from)!, at: at.get(m.p)! })) };
  }

  /** True when every hidden check holds in the answerer's reblinded stream (in my send order). A point the scheme refuses fails it. */
  function checksHold(checks: { s: string; base: number; at: number }[], reblinded: string[]): boolean {
    try {
      return checks.every((c) => bytesToHex(d.scheme.reblind(hexToBytes(c.s), [hexToBytes(reblinded[c.base])])[0]) === reblinded[c.at]);
    } catch {
      return false;
    }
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
    const prior = (await d.store.get(peer))?.answered.find((a) => a.session === session);
    if (prior) {
      if (prior.batchHash !== batchHash) return 'ignored'; // C1a: same id, other points: nothing, not charged
      if (!(await sendAnswer(peer, session, 'again'))) throw new Error(NOT_RECORDED);
    } else {
      const stand = await standing(peer);
      if (stand === 'no') return 'ignored';
      const mine = stand === 'outside' ? 'filler' : await reducedSet(peer).catch(() => null); // outside the reveal set: the excluded peer's road
      const book = await d.bookSize().catch(() => null);
      // The bucket my own start would use (book + the checks), so a phone's start and answer streams have one size; a book too large to start
      // still answers, in the largest bucket.
      const bucket = book === null || book > BUCKET_MAX ? null : bucketFor(Math.min(book + CHECK_POINTS, BUCKET_MAX));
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
      let own: string[];
      try {
        own = blindPadSort(b, 'responder', peer, sid, mine === 'filler' ? [] : mine, bucket).map((t) => t.p);
      } catch {
        return 'ignored'; // the scheme refused one of my own entries (a token that is not one): as an unreadable read
      }
      const cells = [...encodeStream('reblinded', sid, reblinded), ...encodeStream('answer', sid, own)].map(bytesToHex);
      const wrote = await update(peer, (r) => {
        if (r.answered.some((a) => a.session === session) || verdict(r) !== 'ok') return null;
        if (r.out?.session === session) return null; // never both roles of one id, even if my run opened after the cells were read
        r.answered = [...r.answered, { session, batchHash, cells, built: mine === 'filler' ? 'filler' as const : 'real' as const, unsent: cells.map((_, i) => i), sends: 0 }].slice(-4);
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
      if (!(await sendAnswer(peer, session, 'first'))) throw new Error(NOT_RECORDED);
    }
    return 'answered';
  }

  /**
   * K2: hands `idx` of `cells` to the carrier in one call; returns the indexes it did NOT report recorded. A send that resolves without
   * a report recorded everything; one that rejects without a report recorded nothing. `mark` writes the row: it STARTS when the carrier
   * reports what it recorded (a slow upload must not leave recorded cells marked unsent) and is awaited before this returns.
   */
  async function handOver(peer: string, cells: string[], idx: number[], mark: (left: number[]) => Promise<unknown>): Promise<number[]> {
    let said = null as boolean[] | null;
    let marking = null as Promise<unknown> | null;
    const leftOf = (rec: boolean[]) => idx.filter((_, k) => rec[k] !== true);
    try {
      await d.send(peer, idx.map((i) => hexToBytes(cells[i])), (rec) => {
        if (said) return;
        said = rec;
        marking = mark(leftOf(rec));
        marking.catch(() => {}); // awaited below; this only keeps a failed write from being an unhandled rejection meanwhile
      });
    } catch {
      if (said === null) {
        await mark(idx);
        return idx;
      }
    }
    if (said && marking) {
      await marking;
      return leftOf(said);
    }
    await mark([]);
    return [];
  }

  /** Cells being handed to the carrier right now, per peer and session: a drain or a cell that arrives meanwhile skips them (one copy). */
  const inFlight = new Set<string>();

  /**
   * Sends a stored answer: the same cells, nothing new is revealed. 'first' after it was built; 'again' when its session arrived whole
   * once more (what is unsent, else every cell); 'retry' only what is unsent (an engine re-send). standing() is read right before:
   * 'no' sends nothing, 'outside' only a filler-built answer. Each send is counted in a write BEFORE it goes, so two calls can't pass a cap.
   */
  async function sendAnswer(peer: string, session: string, why: 'first' | 'again' | 'retry'): Promise<boolean> {
    const key = `a\n${peer}\n${session}`;
    if (inFlight.has(key)) return true; // being handed over right now: a second copy would only repeat it
    inFlight.add(key); // claimed before the first await, so no second call passes the check above
    try {
      return await sendAnswerClaimed(peer, session, why);
    } finally {
      inFlight.delete(key);
    }
  }

  async function sendAnswerClaimed(peer: string, session: string, why: 'first' | 'again' | 'retry'): Promise<boolean> {
    const stand = await standing(peer);
    let idx: number[] = [];
    let cells: string[] = [];
    const took = await update(peer, (r) => {
      const a = r.answered.find((x) => x.session === session);
      if (!a) return null;
      if (stand === 'no' || (stand === 'outside' && a.built !== 'filler')) return null;
      if ((a.sends ?? 0) >= MAX_ANSWER_SENDS) return null;
      if (why === 'retry') {
        if (!a.unsent?.length || (a.resends ?? 0) >= MAX_ENGINE_RESENDS) return null;
        a.resends = (a.resends ?? 0) + 1;
      }
      idx = why === 'again' && !a.unsent?.length ? a.cells.map((_, i) => i) : [...(a.unsent ?? [])];
      if (!idx.length) return null;
      cells = a.cells;
      a.sends = (a.sends ?? 0) + 1;
      return r;
    });
    if (!took) return true;
    const left = await handOver(peer, cells, idx, (l) => markAnswer(peer, session, idx, l, why === 'retry'));
    return left.length === 0;
  }

  /**
   * Writes what of `idx` the carrier left unrecorded. A send it recorded NOTHING of gives back its counts (sends, and the re-send if it
   * was one): a refusal costs no attempt, and the next outside trigger (a cell, a drain) tries again. One recorded cell keeps the count.
   */
  async function markAnswer(peer: string, session: string, idx: number[], leftArr: number[], retry: boolean): Promise<void> {
    const left = new Set(leftArr);
    const none = leftArr.length === idx.length;
    await update(peer, (r) => {
      const a = r.answered.find((x) => x.session === session);
      if (!a) return null;
      if (none) {
        a.sends = Math.max(0, (a.sends ?? 0) - 1);
        if (retry) a.resends = Math.max(0, (a.resends ?? 0) - 1);
        return r;
      }
      if (!a.unsent) return null;
      const keep = a.unsent.filter((i) => !idx.includes(i) || left.has(i));
      if (keep.length) a.unsent = keep;
      else delete a.unsent;
      return r;
    });
  }

  /** On receive()'s road a cell left unrecorded THROWS, so the carrier hands the cell over again (a drain only leaves it unsent). */
  const NOT_RECORDED = 'know-engine: the answer was not recorded; hand the cell over again';

  /** K2: my open run's cells the carrier did not record go again, the same bytes, while the peer is 'in' (at most MAX_ENGINE_RESENDS). */
  async function resendOut(peer: string, session: string): Promise<boolean> {
    if (inFlight.has(`o\n${peer}\n${session}`)) return false; // being handed over right now
    if ((await standing(peer)) !== 'in') return false;
    let idx: number[] = [];
    let cells: string[] = [];
    const took = await update(peer, (r) => {
      if (r.out?.session !== session || !r.out.unsent?.length || !r.out.cells || (r.out.resends ?? 0) >= MAX_ENGINE_RESENDS) return null;
      r.out.resends = (r.out.resends ?? 0) + 1;
      idx = [...r.out.unsent];
      cells = r.out.cells;
      return r;
    });
    if (!took) return false;
    return (await sendOut(peer, session, cells, idx, true)).length === 0;
  }

  /** Hands my run's cells over under its in-flight mark; returns the indexes left unrecorded. */
  async function sendOut(peer: string, session: string, cells: string[], idx: number[], resend: boolean): Promise<number[]> {
    const key = `o\n${peer}\n${session}`;
    inFlight.add(key);
    try {
      return await handOver(peer, cells, idx, (l) => markOut(peer, session, idx, l, resend));
    } finally {
      inFlight.delete(key);
    }
  }

  /**
   * Writes what of `idx` the carrier left unrecorded. Nothing recorded of a re-send gives the re-send back (as markAnswer). Once nothing
   * is unsent the run's cells leave the row: the carrier holds them now.
   */
  async function markOut(peer: string, session: string, idx: number[], leftArr: number[], resend: boolean): Promise<void> {
    const left = new Set(leftArr);
    const none = leftArr.length === idx.length;
    await update(peer, (r) => {
      if (r.out?.session !== session) return null;
      if (none) {
        if (!resend) return null;
        r.out.resends = Math.max(0, (r.out.resends ?? 0) - 1);
        return r;
      }
      if (!r.out.unsent) return null;
      const keep = r.out.unsent.filter((i) => !idx.includes(i) || left.has(i));
      if (keep.length) r.out.unsent = keep;
      else {
        delete r.out.unsent;
        delete r.out.cells;
      }
      return r;
    });
  }

  const engine: KnowEngine = {
    async start(peer, kind, additions) {
      const was = await d.store.get(peer).catch(() => null);
      await drainFirst(peer); // K2: sends again what the carrier did not record of my open run
      if (!(await eligible(peer))) return 'not-eligible';
      const row = await d.store.get(peer);
      if (row?.out) {
        // My kept run: this call was its retry ('started' once all of it is recorded); any other open run is busy.
        if (was?.out?.session === row.out.session && was.out.unsent?.length) return row.out.unsent?.length ? 'not-eligible' : 'started';
        return 'busy';
      }
      if (row?.stopped) return 'not-eligible'; // their answer failed a check: nothing starts until a relink
      const mine = await reducedSet(peer).catch(() => null);
      const book = await d.bookSize().catch(() => null);
      if (mine === null || book === null) return 'not-eligible';
      const bucket = bucketFor(book + CHECK_POINTS);
      if (bucket === null) return 'too-large';
      let real: KnowCandidate[] = mine === 'filler' ? [] : mine;
      if (kind === 'delta') {
        const add = new Set((additions ?? []).filter((a) => CANONICAL.test(a)));
        real = real.filter((c) => add.has(c.id)).slice(0, DELTA_POINTS - CHECK_POINTS);
      }
      const size = (kind === 'delta' ? DELTA_POINTS : bucket) - CHECK_POINTS;
      const session = kind === 'full' && row?.pendingNudge ? hexToBytes(row.pendingNudge) : d.rng(16);
      const secret = d.scheme.newSecret(d.rng);
      let tagged: ReturnType<typeof blindPadSort>;
      try {
        tagged = blindPadSort(secret, 'initiator', peer, session, real, size);
      } catch {
        return 'not-eligible'; // the scheme refused one of my own entries (a token that is not one): as an unreadable read
      }
      const added = addChecks(tagged);
      if (!added) return 'not-eligible'; // the random source kept repeating: as a refused draw, nothing is written
      const { all, checks } = added;
      tagged = all;
      const dig = new Map(real.map((c) => [c.id, tokenDigest(c.token)]));
      const tokens = tagged.map((t) => (t.c === null ? null : dig.get(t.c) ?? null));
      const payloads = encodeStream('initiate', session, tagged.map((t) => t.p));
      const now = d.now();
      const id = bytesToHex(session);
      const mineKey = `o\n${peer}\n${id}`;
      if (inFlight.has(mineKey)) return 'busy'; // two starts under one nudge draw the same id: only the one that claimed it may release it
      inFlight.add(mineKey); // claimed before the row is written: a drain that reads the new row skips it
      try {
        let taken = false;
        const wrote = await update(peer, (r) => {
          taken = false;
          if (r.out) return null;
          if (usedByPeer(r, id)) {
            // The peer has run this id toward me: it is never my run's. A nudge that names it is dropped, so the next start draws a fresh id.
            if (r.pendingNudge !== id) return null;
            r.pendingNudge = null;
            taken = true;
            return r;
          }
          const cells = payloads.map((b) => bytesToHex(b));
          r.out = { session: id, kind, secret: bytesToHex(secret), order: tagged.map((t) => t.c), tokens, sentPoints: tagged.length, checks, lastPhoneAckAt: now, cells, unsent: cells.map((_, i) => i), got: {} };
          if (kind === 'full' && r.pendingNudge === id) r.nudgesUsed = [...(r.nudgesUsed ?? []).filter((n) => now - n.at <= RUN_EXPIRY_MS), { id, at: now }].slice(-MAX_NUDGES_USED);
          if (kind === 'full') r.pendingNudge = null;
          return r;
        });
        if (!wrote || taken) return 'busy';
        // K2: what the carrier did not record stays unsent in this run (same cells, same secret) and goes again on the next start, receive or
        // drain; the run ends as any run does (RUN_EXPIRY_MS, relinked(), restored()).
        const every = payloads.map((_, i) => i);
        const left = await sendOut(peer, id, payloads.map((b) => bytesToHex(b)), every, false);
        return left.length === 0 ? 'started' : 'not-eligible';
      } finally {
        inFlight.delete(mineKey);
      }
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

    async restored(peers) {
      let n = 0;
      for (const peer of peers) {
        let had = false;
        await update(peer, (r) => {
          had = false;
          if (!r.out) return null;
          had = true;
          r.reportsOwed = [...(r.reportsOwed ?? []), { session: r.out.session, overlap: [], kind: 'withdrawn' }];
          r.out = null;
          return r;
        });
        if (had) {
          n++;
          await drainFirst(peer);
        }
      }
      return n;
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
      await drainFirst(peer, cell.kind === 'cell' && cell.stream === 'initiate' ? bytesToHex(cell.sessionId) : undefined);
      if (cell.kind !== 'cell' || cell.version !== d.scheme.version) return 'ignored';
      const session = bytesToHex(cell.sessionId);
      const pts = cell.points.map(bytesToHex);
      if (cell.stream === 'nudge') {
        const now = d.now();
        let fresh = false;
        const row = await update(peer, (r) => {
          if ((r.nudgesUsed ?? []).some((n) => n.id === session && now - n.at <= RUN_EXPIRY_MS)) return null; // K5: already run under: a copy
          r.nudgesIn = r.nudgesIn.filter((t) => now - t < HOUR_MS);
          const overBurst = r.nudgesIn.length >= NUDGE_BURST;
          fresh = r.pendingNudge === null || !overBurst; // over the burst, a nudge only replaces the one already waiting (coalesced)
          r.pendingNudge = session;
          if (!overBurst) r.nudgesIn = [...r.nudgesIn, now];
          r.doneFullAt = null; // what I learned from them no longer stands: due for a full run again
          // An overlap still owed no longer stands either: it leaves in this write, and the withdrawal is owed in the same write.
          r.reportsOwed = (r.reportsOwed ?? []).filter((o) => o.kind === 'withdrawn');
          if (fresh && !r.reportsOwed.some((o) => o.session === session)) r.reportsOwed.push({ session, overlap: [], kind: 'withdrawn' });
          return r;
        });
        if (!row) return 'ignored';
        await drainReports(peer).catch(() => 0);
        return 'nudged';
      }
      if (cell.stream === 'initiate') {
        // An answer whose send failed goes out again at once on any cell of its session (K2: the carrier may hand over only the last one).
        const unsent = (await d.store.get(peer))?.answered.find((a) => a.session === session && a.unsent?.length);
        if (unsent) {
          if (!(await sendAnswer(peer, session, 'retry'))) throw new Error(NOT_RECORDED);
          return 'answered';
        }
        // A re-delivered session collects again; once whole, answer() compares it with the stored hash (C1a).
        let own = false;
        const row = await update(peer, (r) => {
          own = r.out?.session === session; // my own open run's id coming back as theirs: not collected, not answered
          if (own) return null;
          if (!r.inbound || r.inbound.session !== session) r.inbound = { session, total: cell.total, cells: {} };
          if (r.inbound.total !== cell.total) return null;
          r.inbound.cells[cell.index] = pts;
          return r;
        });
        if (own) return 'ignored';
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
      // F-a: an honest answer never repeats a point, in either stream, across cells too (a cell alone refuses its own repeats on decode).
      const repeats = (xs: string[]) => new Set(xs).size !== xs.length;
      let ok = reblinded.length === out.sentPoints && !repeats(reblinded) && !repeats(ans);
      if (ok && out.checks && !checksHold(out.checks, reblinded)) {
        // CAUGHT: the answer moved or mislabelled points. The run is withdrawn and this peer is stopped (CHECK POINTS).
        const took = await update(peer, (r) => {
          if (!r.out || r.out.session !== session) return null;
          r.out = null; // the secret goes with it
          r.stopped = true;
          r.reportsOwed = [...(r.reportsOwed ?? []), { session, overlap: [], kind: 'withdrawn' }]; // in the same write as the stop
          return r;
        });
        if (took) await drainReports(peer); // only THIS run's stop wrote a report: one that moved on was already reported
        return 'ignored';
      }
      if (ok) {
        try {
          const idx = d.scheme.matches(hexToBytes(out.secret), reblinded.map((h) => hexToBytes(h)), ans.map((h) => hexToBytes(h)));
          overlap = idx.map((i) => out.order[i]).filter((c): c is string => c !== null);
        } catch {
          ok = false;
        }
      }
      if (ok && out.tokens) {
        try {
          overlap = await stillHeld(overlap, out.order, out.tokens); // F-b: a token withdrawn meanwhile leaves that person out
        } catch {
          // A token read failed: the run stays open, and this THROW makes the carrier hand the cell over again, which completes it.
          throw new Error('know-engine: a token could not be read at completion; hand the cell over again');
        }
      }
      const now = d.now();
      const closed = await update(peer, (r) => {
        if (!r.out || r.out.session !== session) return null;
        if (ok && r.out.kind === 'full') r.doneFullAt = now;
        r.out = null; // the secret goes with it
        if (ok) r.reportsOwed = [...(r.reportsOwed ?? []), { session, overlap: overlap.sort(), kind: out.kind }]; // owed in the closing write
        return r;
      });
      if (!closed || !ok) return 'ignored'; // another delivery closed this run first: it reported, once
      await drainReports(peer);
      return 'completed';
    },

    async relinked(peer) {
      await update(peer, (r) => {
        if (!r.stopped && !r.out) return null;
        delete r.stopped;
        r.out = null; // the secret goes with it
        return r;
      });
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
        if (r?.stopped) continue; // a stopped peer takes no place: start() would refuse it
        if (r?.out) {
          // K2: a run whose cells were not all recorded is offered again (start() drains first, which sends them again); else busy.
          if (r.out.unsent?.length && (r.out.resends ?? 0) < MAX_ENGINE_RESENDS) { out.push({ peer: p, kind: r.out.kind }); room--; }
          continue;
        }
        if (r?.doneFullAt && d.now() - r.doneFullAt < d.fullRefreshMs) continue; // done and fresh; past the backstop it is due again
        out.push({ peer: p, kind: 'full' });
        room--;
      }
      for (const [p, adds] of pendingAdditions) {
        const r = rows.get(p);
        if (!adds.length || !r?.doneFullAt || r.out || r.stopped) continue;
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

    drainReports,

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
