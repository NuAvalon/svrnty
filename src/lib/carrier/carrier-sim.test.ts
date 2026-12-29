// src/lib/carrier/carrier-sim.test.ts
// A SEEDED, RANDOMIZED SIMULATION of the update carrier (update-carrier.ts): three phones, a fake clock and a relay the run controls.
// The hand-written suites cover named cases; this one draws random interleavings and checks, after every call into a carrier, the rules
// the carrier's header promises. Every run is a function of its seed: a failure prints the seed, the step, the check and a short trace,
// and the same seed (with the same store) runs it again.
//
// THE WORLD. Each phone is a carrier over the in-memory store, or over the sealed store when CARRIER_STORE=sealed. The relay keeps every
// cell it ever carried and, per cell, delivers, delays, drops or duplicates it; it reorders a mailbox, replays old cells, hands a cell to
// the wrong phone, withholds a whole pair, and answers a deposit with or without a mailbox ack, a hold time or a budget figure. Events
// per step: a send (update or bulk, one of three tags), a batch (sendBatch, sendEach with an id, the same id again), a tick, a fetch, a
// clock move (seconds to weeks, sometimes back), a restore (keys kept, rows gone, the phone announces itself; sometimes from a backup
// older than the pair's latest pass exchange), a pass exchange (a new set: current on one side and waiting on the other, later promoted,
// the old one leaving, later ended; older sets either ended first or kept, so a contact holds up to 4 waiting and 4 leaving sets at once),
// a waiting set ended on one phone alone (by age, also while the contact still sends on it), a handler, hook or listener that throws once, a row write that fails once, one side ending a contact. An injected write failure lands on whichever write comes next: a row, the era floor or the parting cells.
//
// THE CHECKS (each one names the rule it reads; the number is the group it belongs to):
//  0-no-unexpected-throw      a call into the carrier fails only for a reason the run gave it (no key, an ended contact, an injected failure).
//  1-right-handler            a body reaches the handler of its own tag, on the phone it was sent to, named as from its sender.
//  1-order-in-one-numbering   per (sender, receiver, tag), inside one row and order era: numbers and bodies only go forward.
//  1-order-across-eras        for a pair whose key set never changed: eras only go forward and no body arrives after a later one.
//  1-first-arrival-in-order   a body that arrives for the first time never arrives after a body sent later (per sender, receiver, tag).
//  1-era-and-number-follow-send-order  ORDER FOR FEATURES: a body sent later is never handed over with a lower (era, number) than the newest
//                             body before it was.
//  1-once                     a body arrives once; once more per pass exchange of the pair (the header's bound for an update not yet
//                             phone-acked when the key set changed); again only where the run failed the write that removes it.
//  1-refused-send-stays-out   a send the carrier refused (no key, ended, a skipped batch item) is never delivered.
//  1-batch-id-records-once    the same batch id again records nothing for a contact it already recorded.
//  2-take-needs-round-trip    an epoch is taken only inside a receive, from that contact's marker for that row, and only if the marker
//                             echoes this row's epoch while it holds none, or returns a challenge this row put on the wire since its last take.
//  2-take-is-one-step         the epoch a row holds changes only together with its take count, one at a time.
//  2-no-counter-back          while a row lives: its numbering, ack counters, take count and era never go back, and its own epoch never changes.
//  2-replay-changes-nothing   in a phase where the relay only hands over cells the phones have already settled on, with the clock held
//                             and every new cell kept back: no epoch is taken and no new body is delivered.
//  2-ack-follows-arrival      an update is reported phone-acked only after the receiving phone used its number.
//  3-nonce-once               no two cells under one key share a nonce.
//  3-one-plaintext-per-number under one (pair key, epoch, direction): an update number always seals the same plaintext, an ack counter leaves once.
//  3-every-cell-derives       every cell the relay sees opens under a key and an epoch the sending phone's rows held.
//  4-nothing-on-a-waiting-set no cell leaves under a waiting set, or under a key the phone no longer holds; a leaving set sends no update and no hello.
//  4-nothing-toward-an-ended  no cell is deposited for a contact this phone ended.
//  4-opens-only-taken-epoch   an update or ack is accepted only under the epoch the row had taken before the cell arrived.
//  4-misrouted-is-refused     a cell handed to another phone, or named as from another contact, is refused.
//  4-leaving-order           a leaving set uses nothing once the current, a waiting, or a newer leaving set of that contact has used an update.
//  4-held-set-receives       a fresh update (next numbers, under the epoch its row took) on a held set the order rule leaves open is not refused.
//  4-nothing-from-an-ended-set a cell under a set this phone no longer holds (ended, also a waiting set ended on this phone alone) is refused.
//  4-nothing-on-an-ended-row  a cell under a row this phone has ended (its contact ended, also an end cut off half-way) is refused.
//  4-number-window           an update numbered past the window above the highest number its row used is refused.
//  4-hooks-current-set-only   slotFor, onSlot and onPeerG are asked and told for the current key set only.
//  5-liveness                 once the relay is honest, the injected failures stop and the clock walks past every retry, backoff and
//                             cap: every pair that is still linked finishes its pass exchange and its round trip, every accepted update
//                             (sender and receiver not restored since) is delivered and reported phone-acked, and every row is at rest.
//  5-report-once-per-cause    onPeerRestored and onRelinkNeeded fire at most once per take that replaced an epoch (again only where the
//                             run failed the write that clears the report).
//  6-bounded-work             one tick (and one receive) deposits, per row: no update twice, at most one ack, and no more cells than the
//                             row's unacked entries + 2 + the candidate markers it was handed since its last tick.
//  6-answer-caps              markers that answer a candidate stay under ANSWERS_PER_EPOCH_PER_DAY and ANSWERS_PER_ROW_PER_DAY in any real day.
//
// Not judged here: the break counter (gOf is constant and no tag is in gJudged) and when the relink flag ends.
//
// KNOBS (environment): SIM_SEEDS (how many seeds), SIM_SEED0 (the first), SIM_SEED_LIST ("2,9,14"), SIM_STEPS (events per seed), SIM_SEED (one seed only),
// SIM_KINDS (event kinds to switch: "-restore,-writeFail,+endRaw"), SIM_SKIP (steps left out: "3,17,40"), SIM_TRACE=1 (print the whole
// trace), SIM_SHRINK=1 (shrink SIM_SEED's failure: fewer steps, then steps left out one group at a time, for SIM_SHRINK_MS),
// SIM_MUTANTS (paths of modules that export a createUpdateCarrier with one planted fault each: every one must fail a check).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { frameBody, unframeBody } from './body-frame';
import { SLOT_BYTES, createSealCounter, decodeInner, deriveRestoreKey, deriveUpdateKey, encodeInner, openBlob, pairKeyId, sealCounted } from './update-seal';
import {
  ANSWERS_PER_EPOCH_PER_DAY,
  ANSWERS_PER_ROW_PER_DAY,
  CARRIER_SETS_PER_STATE,
  SEQ_WINDOW,
  carrierRowId,
  createUpdateCarrier,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeviceStore,
  type CarrierIncoming,
  type CarrierKeySets,
  type CarrierOutgoing,
  type CarrierRepairPorts,
  type CarrierStore,
  type PeerState,
  type ReceiveResult,
  type SendOutcome,
  type UpdateCarrier,
} from './update-carrier';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import { SEALED } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

const MIN = 60_000;
/** The highest number the format holds (a sequence number is 8 bytes). */
const U64_MAX = (BigInt(1) << BigInt(64)) - BigInt(1);
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const ZERO16 = '00'.repeat(16);
const INJECTED = 'sim: injected failure';
const NO_KEY = 'no pair key for this contact';
const ENDED = 'contact ended';
const FP = ['a1', 'b2', 'c3'].map((x) => x.repeat(32));
const TAGS = ['know', 'line', 'trust'];
const PAIRS: [number, number][] = [[0, 1], [0, 2], [1, 2]];
const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const short = (hex: string) => (hex === ZERO16 ? '0' : hex.slice(0, 4));

/** The event kinds and how often each is drawn. A kind at 0 is off unless SIM_KINDS switches it on. */
const WEIGHTS = {
  send: 22,
  batch: 5,
  batchAgain: 2,
  tick: 16,
  fetch: 18,
  clock: 9,
  release: 4,
  replay: 5,
  misroute: 1,
  withhold: 2,
  restore: 1.2,
  staleRestore: 0.5,
  exchange: 1.5,
  promote: 2,
  endLeaving: 2,
  /** A waiting set ended on ONE phone alone (by age, or a newer set took over), also while the contact still holds it as current. */
  endWaiting: 1,
  handlerThrow: 2,
  hookThrow: 1.5,
  writeFail: 3,
  strictReplay: 1.2,
  endPeer: 0.25,
  /** A leaving set ended without a tick first and whatever its row still holds (see the report: its unacked updates go with the row). */
  endRaw: 0,
  /** A holder of an old key sends a fresh number under a set the receiver must take nothing from (see the FORGE test). */
  forge: 0,
};
type Kind = keyof typeof WEIGHTS;
const KIND_NAMES = Object.keys(WEIGHTS) as Kind[];

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let x = a;
    x = Math.imul(x ^ (x >>> 15), x | 1);
    x ^= x + Math.imul(x ^ (x >>> 7), x | 61);
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}
/** One generator per step, so leaving a step out changes no other step's draws. */
const mix = (seed: number, n: number) => (Math.imul((seed ^ 0x9e3779b9) >>> 0, 0x85ebca6b) ^ Math.imul((n + 0x7f4a7c15) >>> 0, 0xc2b2ae35)) >>> 0;

interface SimOptions {
  seed: number;
  steps: number;
  /** Steps left out (a shrunk run). */
  skip?: ReadonlySet<number>;
  /** Kind weights that differ from WEIGHTS. */
  weights?: Partial<Record<Kind, number>>;
  /** Another build of the carrier to run instead of the real one (how the checks themselves are tested, see SIM_MUTANTS). */
  create?: typeof createUpdateCarrier;
}
interface Violation {
  check: string;
  step: number;
  detail: string;
}
interface SimResult {
  seed: number;
  steps: number;
  violation: Violation | null;
  trace: string[];
  stats: Record<string, number>;
}

/** What the run can tell about a cell from the keys and epochs it knows. */
type Derived =
  | { kind: 'marker'; keyId: string; aes: string; epoch: string; echo: string; proof: string; challenge: string }
  | { kind: 'update'; keyId: string; aes: string; epoch: string; seq: bigint; plain: string; tag: string; body: string }
  | { kind: 'ack'; keyId: string; aes: string; epoch: string; counter: bigint; cumulative: bigint; plain: string };

interface Cell {
  n: number;
  from: number;
  to: number;
  sealed: Uint8Array;
  /** The sending phone's incarnation (it changes at a restore). */
  inc: number;
  /** The real (monotonic) time of the deposit. */
  mono: number;
  /** The call it was deposited in. */
  op: number;
  /** The sender's key sets for the recipient, and whether it had ended the contact, at the deposit. */
  keysAt: CarrierKeySets | null;
  endedAt: boolean;
  d?: Derived | null;
}

interface Faults {
  write: boolean;
  handler: Set<string>;
  hooks: Set<string>;
}

interface Phone {
  i: number;
  me: string;
  inc: number;
  c: UpdateCarrier;
  store: CarrierStore;
  /** The last state each stored row was written with (kept by the watched store). */
  shadow: Map<string, PeerState>;
  faults: Faults;
  /** Sets this incarnation saw proved ('peer|passId'). */
  proved: Set<string>;
  /** Candidate markers handed over per contact since this phone's last tick. */
  pending: number[];
}

interface SendRec {
  /** 'ok' = the carrier answered with a number; 'no' = it refused; 'maybe' = the call failed on an injected failure. */
  state: 'ok' | 'no' | 'maybe';
  sInc: number;
  rInc: number;
  ref?: string;
}

interface Item {
  s: number;
  r: number;
  tag: string;
  idx: number;
  out: CarrierOutgoing;
  rec: SendRec;
}

interface OpContext {
  phone: number;
  kind: string;
  cell: Cell | null;
  /** For a receive: the contact the cell was named as from. */
  label: number;
  faultHit: boolean;
  firstWire: number;
  takes: number;
  /** For a receive: the epoch each of the phone's rows held before the call. */
  pre: Map<string, string | null>;
  /** For a receive: each row as it was before the call, and whether the order rule closed each leaving row then. */
  preRows: Map<string, PeerState>;
  closed: Set<string>;
}

interface TakeSeen {
  p: number;
  inc: number;
  row: string;
  peer: number;
  keyId: string;
  prev: PeerState | null;
  next: PeerState;
  cell: Cell | null;
  wireAt: number;
}

class Stop extends Error {}

async function runSim(opt: SimOptions): Promise<SimResult> {
  const t = { now: 1_900_000_000_000, mono: 0 };
  const weights: Record<Kind, number> = { ...WEIGHTS, ...(opt.weights ?? {}) };
  let stepNo = -1;
  let rng = mulberry32(mix(opt.seed, 0x51ed));
  const int = (n: number) => Math.floor(rng() * n);
  const pick = <T>(list: readonly T[]): T => list[int(list.length)];
  const other = (i: number) => (i + 1 + int(2)) % 3;
  const shuffle = <T>(list: T[]) => {
    for (let i = list.length - 1; i > 0; i--) {
      const j = int(i + 1);
      [list[i], list[j]] = [list[j], list[i]];
    }
  };
  const trace: string[] = [];
  const say = (s: string): void => {
    trace.push(`${stepNo < 0 ? 'setup' : stepNo >= opt.steps ? 'rest' : stepNo}: ${s}`);
  };
  const stats: Record<string, number> = {};
  const count = (k: string, n = 1) => { stats[k] = (stats[k] ?? 0) + n; };
  let failed: Violation | null = null;
  /** Recorded, never thrown: a check may run inside a handler, where a throw would read as the handler's own. The run stops after the call. */
  const violate = (check: string, detail: string) => {
    if (!failed) failed = { check, step: stepNo, detail };
  };

  // ── keys: every pair's key sets, as the pass exchange would hold them ──
  const pairOf = (a: number, b: number) => (a < b ? `${a}-${b}` : `${b}-${a}`);
  const gens = new Map<string, Uint8Array[]>();
  const newKey = (pair: string): Uint8Array => {
    const list = gens.get(pair) ?? [];
    const k = sha256(utf8ToBytes(`sim:${opt.seed}:${pair}:${list.length}`));
    list.push(k);
    gens.set(pair, list);
    return k;
  };
  const setOf = (key: Uint8Array) => ({ key, passId: bytesToHex(key).slice(0, 32) });
  const keys: (CarrierKeySets | null)[][] = [[null, null, null], [null, null, null], [null, null, null]];
  const ended: boolean[][] = [[false, false, false], [false, false, false], [false, false, false]];
  const alive = (a: number, b: number) => !ended[a][b] && !ended[b][a];
  const rekeys = new Map<string, number>();
  const roleIn = (ks: CarrierKeySets | null, keyId: string): 'current' | 'leaving' | 'waiting' | 'none' => {
    if (!ks) return 'none';
    if (ks.current && pairKeyId(ks.current.key) === keyId) return 'current';
    return ks.others.find((o) => pairKeyId(o.key) === keyId)?.state ?? 'none';
  };
  const rowOf = (peer: number, key: Uint8Array) => carrierRowId(FP[peer], pairKeyId(key));
  const peerOfRow = (row: string) => FP.indexOf(row.slice(0, row.lastIndexOf(':')));
  const keyIdOfRow = (row: string) => row.slice(row.lastIndexOf(':') + 1);
  /**
   * THE ORDER RULE, read from the run's own view (the carrier's newerRowUsed): a leaving row of a contact uses nothing once the
   * current row, a waiting row, or a leaving set before it in the provider's list (newest first) has used an update.
   */
  const closedLeaving = (p: Phone, peer: number): string[] => {
    const ks = keys[p.i][peer];
    if (!ks) return [];
    const held = [...(ks.current ? [{ key: ks.current.key, state: 'current' as const }] : []), ...ks.others];
    const used = (key: Uint8Array) => BigInt(p.shadow.get(rowOf(peer, key))?.recvHighest ?? '0') > BigInt(0);
    const out: string[] = [];
    held.forEach((r, at) => {
      if (r.state !== 'leaving') return;
      if (held.some((o, i) => i !== at && !(o.state === 'leaving' && i > at) && used(o.key))) out.push(rowOf(peer, r.key));
    });
    return out;
  };

  // ── the relay ──
  const wire: Cell[] = [];
  const markers: Cell[] = [];
  const boxes: Cell[][] = [[], [], []];
  let delayed: Cell[] = [];
  const withheld = new Map<string, Cell[]>();
  let honest = false;
  /** Set during a replay-only phase: every new cell is kept back. */
  let keptBack: Cell[] | null = null;
  let derivedTo = 0;
  let opNo = 0;
  let cur: OpContext | null = null;

  function relayTakes(p: Phone, peer: string, sealed: Uint8Array): { peer: string; mailboxAck: boolean; holdUntil?: number; remaining?: number } {
    const to = FP.indexOf(peer);
    const cell: Cell = { n: wire.length, from: p.i, to, sealed, inc: p.inc, mono: t.mono, op: opNo, keysAt: keys[p.i][to], endedAt: ended[p.i][to] };
    wire.push(cell);
    count('cells');
    if (honest) {
      boxes[to].push(cell);
      return { peer, mailboxAck: true };
    }
    const reply: { peer: string; mailboxAck: boolean; holdUntil?: number; remaining?: number } = { peer, mailboxAck: rng() < 0.72 };
    if (rng() < 0.3) reply.holdUntil = pick([t.now + 1000, t.now + MIN, t.now + HOUR, t.now + DAY, t.now + 40 * DAY, t.now - HOUR, 0, -5, Number.NaN, Number.POSITIVE_INFINITY, 1.5]);
    if (rng() < 0.05) reply.remaining = pick([0, 1000, 1e9]);
    const pair = pairOf(p.i, to);
    const fate = rng();
    if (keptBack) keptBack.push(cell);
    else if (withheld.has(pair)) withheld.get(pair)!.push(cell);
    else if (fate < 0.6) boxes[to].push(cell);
    else if (fate < 0.75) boxes[to].push(cell, cell);
    else if (fate < 0.88) delayed.push(cell);
    else count('dropped');
    return reply;
  }

  // ── what the relay can be shown to have carried: every cell opened with the keys and epochs the phones' rows held ──
  const epochs = new Map<string, Set<string>>();
  const aesKeys = new Map<string, Uint8Array>();
  const cached = (id: string, make: () => Uint8Array) => {
    let k = aesKeys.get(id);
    if (!k) {
      k = make();
      aesKeys.set(id, k);
    }
    return k;
  };
  async function derive(cell: Cell): Promise<Derived | null> {
    const list = gens.get(pairOf(cell.from, cell.to)) ?? [];
    for (let g = list.length - 1; g >= 0; g--) {
      const keyId = pairKeyId(list[g]);
      const restoreId = `r|${cell.from}>${cell.to}|${keyId}`;
      const marker = await openBlob(cached(restoreId, () => deriveRestoreKey(list[g], FP[cell.from], FP[cell.to])), cell.sealed);
      if (marker) {
        const inner = decodeInner(marker);
        const p = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
        if (!p || p.length !== 64) {
          violate('3-every-cell-derives', `cell #${cell.n} opens under the restore key and is not a marker`);
          return null;
        }
        const f = (i: number) => bytesToHex(p.subarray(16 * i, 16 * i + 16));
        return { kind: 'marker', keyId, aes: restoreId, epoch: f(0), echo: f(1), proof: f(2), challenge: f(3) };
      }
      for (const epoch of epochs.get(`${cell.from}>${cell.to}|${keyId}`) ?? []) {
        const aes = `u|${cell.from}>${cell.to}|${keyId}|${epoch}`;
        const pt = await openBlob(cached(aes, () => deriveUpdateKey(list[g], FP[cell.from], FP[cell.to], hexToBytes(epoch))), cell.sealed);
        if (!pt) continue;
        const inner = decodeInner(pt);
        const body = inner ? unframeBody(inner.body) : null;
        const plain = bytesToHex(sha256(pt));
        if (inner && body && inner.type === 'update') return { kind: 'update', keyId, aes, epoch, seq: inner.seq, plain, tag: inner.feature, body: dec(body).slice(0, 40) };
        if (inner && body && inner.type === 'ack' && body.length >= 33) {
          const v = new DataView(body.buffer, body.byteOffset, body.byteLength);
          return { kind: 'ack', keyId, aes, epoch, counter: v.getBigUint64(16), cumulative: v.getBigUint64(24), plain };
        }
        violate('3-every-cell-derives', `cell #${cell.n} opens under an update key and is neither an update nor an ack`);
        return null;
      }
    }
    return null;
  }
  const show = (c: Cell): string => {
    const d = c.d;
    const what = !d
      ? '?'
      : d.kind === 'marker'
        ? `M(e=${short(d.epoch)} to=${short(d.echo)} proof=${short(d.proof)} ask=${short(d.challenge)})`
        : d.kind === 'update'
          ? `U${d.seq}[${d.body.split('|').slice(1, 3).join('#')}]`
          : `A${d.counter}(<=${d.cumulative})`;
    return `#${c.n} ${c.from}>${c.to} ${d ? d.keyId.slice(0, 4) : ''} ${what}`;
  };

  const nonces = new Map<string, Set<string>>();
  const plainOf = new Map<string, string>();
  const answersAt = new Map<string, number[]>();
  /** The wire-level rules, read once per cell when it is first seen. */
  function wireChecks(c: Cell): void {
    const d = c.d;
    if (c.endedAt) violate('4-nothing-toward-an-ended', `${show(c)} was deposited after phone ${c.from} ended contact ${c.to}`);
    if (!d) {
      violate('3-every-cell-derives', `cell #${c.n} ${c.from}>${c.to} opens under no key and epoch the sender's rows held`);
      return;
    }
    if (d.kind === 'marker') markers.push(c);
    const role = roleIn(c.keysAt, d.keyId);
    if (role === 'waiting') violate('4-nothing-on-a-waiting-set', `${show(c)} left on a waiting set`);
    if (role === 'none') violate('4-nothing-on-a-waiting-set', `${show(c)} left under a key phone ${c.from} no longer holds`);
    if (role === 'leaving' && d.kind === 'update') violate('4-nothing-on-a-waiting-set', `${show(c)}: an update left on a leaving set`);
    if (role === 'leaving' && d.kind === 'marker' && d.echo === ZERO16) violate('4-nothing-on-a-waiting-set', `${show(c)}: a hello left on a leaving set`);
    const nonce = bytesToHex(c.sealed.subarray(0, 12));
    const seen = nonces.get(d.aes) ?? new Set<string>();
    if (seen.has(nonce)) violate('3-nonce-once', `${show(c)} reuses a nonce under its key`);
    seen.add(nonce);
    nonces.set(d.aes, seen);
    if (d.kind === 'update') {
      const id = `${d.aes}|${d.seq}`;
      const before = plainOf.get(id);
      if (before !== undefined && before !== d.plain) violate('3-one-plaintext-per-number', `${show(c)}: number ${d.seq} sealed a different plaintext before under the same key, epoch and direction`);
      plainOf.set(id, d.plain);
    }
    if (d.kind === 'ack') {
      const id = `${d.aes}|ack|${d.counter}`;
      if (plainOf.has(id)) violate('3-one-plaintext-per-number', `${show(c)}: ack counter ${d.counter} left twice under one epoch`);
      plainOf.set(id, d.plain);
    }
    if (d.kind === 'marker' && d.challenge !== ZERO16) {
      // An answer to a candidate. Real elapsed time is the judge: the wall clock may have been moved.
      const row = `${c.from}#${c.inc}|${c.to}|${d.keyId}`;
      for (const [id, cap] of [[row, ANSWERS_PER_ROW_PER_DAY], [`${row}|${d.echo}`, ANSWERS_PER_EPOCH_PER_DAY]] as const) {
        const times = (answersAt.get(id) ?? []).filter((m) => c.mono - m < DAY);
        times.push(c.mono);
        answersAt.set(id, times);
        if (times.length > cap) violate('6-answer-caps', `${show(c)}: ${times.length} answers in one real day (cap ${cap})`);
      }
    }
  }

  // ── what the handlers and listeners saw ──
  const counters = new Map<string, number>();
  const sends = new Map<string, Map<number, SendRec>>();
  const delivered = new Map<string, Set<number>>();
  const attempted = new Map<string, Set<number>>();
  const order = new Map<string, { era: number; top: number; topAt: [number, bigint]; eras: Map<string, { seq: bigint; idx: number }>; seen: Map<number, number> }>();
  const again = new Map<string, number>();
  const ackedRefs: Set<string>[] = [new Set(), new Set(), new Set()];
  const causes = new Map<string, number>();
  const reports = new Map<string, number>();
  const allowed = new Map<string, number>();
  const lastBatch = new Map<number, { id: string; inc: number; items: Item[] }>();
  /** During the strict part of a replay-only phase: the bodies that were already inside a row when it began. */
  let strict: Set<string> | null = null;
  const setIn = (m: Map<string, Set<number>>, k: string): Set<number> => {
    let s = m.get(k);
    if (!s) {
      s = new Set();
      m.set(k, s);
    }
    return s;
  };
  const bump = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);
  const parseBody = (text: string) => {
    const m = /^(\d)>(\d)\|([a-z]+)\|(\d+)\|/.exec(text);
    return m ? { s: Number(m[1]), r: Number(m[2]), tag: m[3], idx: Number(m[4]) } : null;
  };
  /** The bodies waiting inside a phone's rows for one contact (used, not yet handed over). */
  const inboxBodies = (p: Phone): Set<string> => {
    const out = new Set<string>();
    for (const st of p.shadow.values()) {
      for (const e of st.inbox ?? []) {
        const body = unframeBody(hexToBytes(e.body));
        const b = body && parseBody(dec(body));
        if (b) out.add(`${b.s}>${b.r}|${b.tag}|${b.idx}`);
      }
    }
    return out;
  };

  async function handed(p: Phone, tag: string, m: CarrierIncoming): Promise<void> {
    // A forged body is judged by the check of the move that sent it, after the call (forge below), not here.
    if (dec(m.body).startsWith('forged|')) return;
    const b = parseBody(dec(m.body));
    const from = FP.indexOf(m.peer);
    if (!b || b.s !== from || b.r !== p.i || b.tag !== tag || m.feature !== tag) {
      violate('1-right-handler', `phone ${p.i} handler '${tag}' was handed "${dec(m.body).slice(0, 30)}" as from ${from}`);
      return;
    }
    const k = `${b.s}>${b.r}|${tag}`;
    setIn(attempted, k).add(b.idx);
    if (p.faults.handler.has(tag)) {
      p.faults.handler.delete(tag);
      count('handlerThrew');
      throw new Error(INJECTED);
    }
    count('delivered');
    const what = `${k}#${b.idx} (era ${m.era}, number ${m.seq})`;
    const rec = sends.get(k)?.get(b.idx);
    if (!rec || rec.state === 'no') violate('1-refused-send-stays-out', `${what} was delivered; its send was refused`);
    if (strict && !setIn(delivered, k).has(b.idx) && !strict.has(`${k}|${b.idx}`)) violate('2-replay-changes-nothing', `${what} was delivered for the first time while the relay only replayed`);
    const id = `${p.i}#${p.inc}|${k}`;
    const o = order.get(id) ?? { era: -1, top: 0, topAt: [-1, BigInt(0)] as [number, bigint], eras: new Map<string, { seq: bigint; idx: number }>(), seen: new Map<number, number>() };
    order.set(id, o);
    // The row it is handed over from: the one whose stored inbox holds this number of this era with this body.
    const bodyHex = (e: { body: string }) => {
      const body = unframeBody(hexToBytes(e.body));
      return body ? dec(body) : '';
    };
    const row = [...p.shadow].find(([r, st]) => peerOfRow(r) === from && (st.inbox ?? []).some((e) => e.era === m.era && e.seq === m.seq.toString() && bodyHex(e) === dec(m.body)))?.[0] ?? '?';
    const againOk = (again.get(`${p.i}#${p.inc}|${row}|${m.era}|${m.seq}`) ?? 0) > 0;
    const moved = rekeys.get(pairOf(b.s, b.r)) ?? 0;
    const inEra = o.eras.get(`${row}|${m.era}`);
    if (inEra && !(m.seq > inEra.seq && b.idx > inEra.idx) && !(m.seq === inEra.seq && b.idx === inEra.idx && againOk)) {
      violate('1-order-in-one-numbering', `${what} came after number ${inEra.seq} (body #${inEra.idx}) of the same row and era`);
    }
    if (moved === 0 && (m.era < o.era || (m.era > o.era && b.idx <= o.top))) violate('1-order-across-eras', `${what} came after era ${o.era}, body #${o.top}; the pair's key set never changed`);
    const times = (o.seen.get(b.idx) ?? 0) + 1;
    if (times === 1 && b.idx < o.top) violate('1-first-arrival-in-order', `${what} arrived for the first time after body #${o.top}`);
    if (times > 1 + moved && !againOk) violate('1-once', `${what} arrived ${times} times (pass exchanges of the pair: ${moved})`);
    // ORDER FOR FEATURES: a body sent later never carries a lower (era, number) than the newest body before it did.
    const above = m.era > o.topAt[0] || (m.era === o.topAt[0] && m.seq > o.topAt[1]);
    if (b.idx > o.top && !above) violate('1-era-and-number-follow-send-order', `${what} was sent after body #${o.top}, which was handed over as (era ${o.topAt[0]}, number ${o.topAt[1]})`);
    if (b.idx > o.top || (b.idx === o.top && above)) o.topAt = [m.era, m.seq];
    o.seen.set(b.idx, times);
    o.eras.set(`${row}|${m.era}`, { seq: m.seq, idx: b.idx });
    o.era = Math.max(o.era, m.era);
    o.top = Math.max(o.top, b.idx);
    setIn(delivered, k).add(b.idx);
  }

  function reported(p: Phone, kind: 'restored' | 'relink', peer: string): void {
    const id = `${kind}|${p.i}|${FP.indexOf(peer)}`;
    bump(reports, id);
    count(kind === 'restored' ? 'restoreReports' : 'relinkReports');
    const cap = (causes.get(id) ?? 0) + (allowed.get(id) ?? 0);
    if ((reports.get(id) ?? 0) > cap) violate('5-report-once-per-cause', `phone ${p.i} was told '${kind}' about ${FP.indexOf(peer)} ${reports.get(id)} times for ${cap} cause(s)`);
  }

  function phoneAcked(p: Phone, peer: string, ref: string): void {
    const b = parseBody(`${ref}|`);
    if (!b || b.s !== p.i || b.r !== FP.indexOf(peer)) {
      violate('2-ack-follows-arrival', `phone ${p.i} was told "${ref}" is phone-acked by ${FP.indexOf(peer)}: not a ref it sent there`);
      return;
    }
    const k = `${b.s}>${b.r}|${b.tag}`;
    const rec = sends.get(k)?.get(b.idx);
    const r = phones[b.r];
    const arrived = setIn(attempted, k).has(b.idx) || inboxBodies(r).has(`${k}|${b.idx}`);
    // A receiver that was restored, or that ended the contact, may have used the number and lost the body with its rows.
    if (!arrived && rec && rec.rInc === r.inc && !ended[b.r][b.s]) violate('2-ack-follows-arrival', `${k}#${b.idx} was reported phone-acked; phone ${b.r} never used it`);
    ackedRefs[p.i].add(ref);
  }

  // ── the phones ──
  const phones: Phone[] = [];
  const takes: TakeSeen[] = [];
  /** Per row of an incarnation: the wire length when its epoch was drawn, and at its last take. */
  const fresh = new Map<string, { drawn: number; take: number }>();
  const big = (s: string | undefined) => BigInt(s ?? '0');

  /** Every row write passes here once it is stored: the run's view of each row, and the rules a single write can break. */
  function observe(p: Phone, row: string, state: PeerState): void {
    const prev = p.shadow.get(row) ?? null;
    const next = JSON.parse(JSON.stringify(state)) as PeerState;
    p.shadow.set(row, next);
    const peer = peerOfRow(row);
    const keyId = keyIdOfRow(row);
    const where = `phone ${p.i}, row for ${peer} under ${keyId.slice(0, 4)}`;
    if (next.myEpoch !== undefined && prev?.myEpoch === undefined) {
      const id = `${p.i}>${peer}|${keyId}`;
      epochs.set(id, (epochs.get(id) ?? new Set<string>()).add(next.myEpoch));
      fresh.set(`${p.i}#${p.inc}|${row}`, { drawn: wire.length, take: wire.length });
    }
    if (prev) {
      const back = (name: string, a: bigint | number, b: bigint | number) => {
        if (b < a) violate('2-no-counter-back', `${where}: ${name} went from ${a} to ${b}`);
      };
      if (prev.myEpoch !== undefined && next.myEpoch !== prev.myEpoch) violate('2-no-counter-back', `${where}: its own epoch changed while the row lived`);
      back('nextSeq', big(prev.nextSeq), big(next.nextSeq));
      back('ackSeq', big(prev.ackSeq), big(next.ackSeq));
      back('peerHas', big(prev.peerHas), big(next.peerHas));
      back('takes', prev.takes ?? 0, next.takes ?? 0);
      back('era', prev.era ?? 0, next.era ?? 0);
      if ((prev.takes ?? 0) === (next.takes ?? 0)) {
        back('recvHighest', big(prev.recvHighest), big(next.recvHighest));
        back('peerAckSeq', big(prev.peerAckSeq), big(next.peerAckSeq));
      }
      if (prev.ended && !next.ended) violate('2-no-counter-back', `${where}: an ended row came back`);
    }
    const took = (next.takes ?? 0) - (prev?.takes ?? 0);
    if (took === 0 && next.recvEpoch === (prev?.recvEpoch ?? null)) return;
    if (took !== 1 || next.recvEpoch === null || next.recvEpoch === prev?.recvEpoch) {
      violate('2-take-is-one-step', `${where}: epoch ${prev?.recvEpoch ?? 'none'} -> ${next.recvEpoch ?? 'none'} with the take count moving by ${took}`);
      return;
    }
    count('takes');
    if (cur) cur.takes += 1;
    if (strict) violate('2-replay-changes-nothing', `${where}: an epoch was taken while the relay only replayed`);
    takes.push({ p: p.i, inc: p.inc, row, peer, keyId, prev, next, cell: cur && cur.kind === 'receive' ? cur.cell : null, wireAt: wire.length });
    if (prev?.recvEpoch) {
      // A take that replaced an epoch: the one cause of a restore report (or, on a leaving set, of a relink report).
      bump(causes, `${roleIn(keys[p.i][peer], keyId) === 'leaving' ? 'relink' : 'restored'}|${p.i}|${peer}`);
      count('replacingTakes');
    }
  }

  /** An injected failure met a write: what the header lets happen again because of it. */
  function failedWrite(p: Phone, row: string, state: PeerState): void {
    const prev = p.shadow.get(row);
    if (!prev) return;
    const peer = peerOfRow(row);
    const left = new Set((state.inbox ?? []).map((e) => `${e.era}|${e.seq}`));
    for (const e of prev.inbox ?? []) if (!left.has(`${e.era}|${e.seq}`)) bump(again, `${p.i}#${p.inc}|${row}|${e.era}|${e.seq}`);
    if (prev.restoredOwed !== undefined && state.restoredOwed === undefined) bump(allowed, `restored|${p.i}|${peer}`);
    if (prev.relinkOwed && !state.relinkOwed) bump(allowed, `relink|${p.i}|${peer}`);
  }

  function watched(p: Phone, inner: CarrierStore): CarrierStore {
    const trip = (rows: { row: string; state: PeerState }[]): boolean => {
      if (!p.faults.write) return false;
      p.faults.write = false;
      if (cur) cur.faultHit = true;
      count('writeFailed');
      for (const r of rows) failedWrite(p, r.row, r.state);
      return true;
    };
    const out: CarrierStore = {
      getRow: (row) => inner.getRow(row),
      async putRow(row, state, dueAt) {
        if (trip([{ row, state }])) throw new Error(INJECTED);
        await inner.putRow(row, state, dueAt);
        observe(p, row, state);
      },
      async deleteRow(row) {
        if (trip([])) throw new Error(INJECTED);
        await inner.deleteRow(row);
        p.shadow.delete(row);
      },
      rows: () => inner.rows(),
      getLastPhoneAckAt: () => inner.getLastPhoneAckAt(),
      setLastPhoneAckAt: (at) => inner.setLastPhoneAckAt(at),
      getRelink: (peer) => inner.getRelink(peer),
      setRelink: (peer, passId) => inner.setRelink(peer, passId),
    };
    if (inner.putRows) {
      out.putRows = async (rows, oneStep) => {
        if (trip(rows)) throw new Error(INJECTED);
        await inner.putRows!(rows, oneStep);
        for (const r of rows) observe(p, r.row, r.state);
      };
    }
    if (inner.rowsOf) out.rowsOf = (peer) => inner.rowsOf!(peer);
    if (inner.dueIndex) out.dueIndex = inner.dueIndex;
    if (inner.getSent) out.getSent = () => inner.getSent!();
    if (inner.putSent) out.putSent = (sent) => inner.putSent!(sent);
    if (inner.getEraFloor) out.getEraFloor = (peer) => inner.getEraFloor!(peer);
    // The era floor and the parting cells are writes too: an injected write failure may land on them.
    if (inner.setEraFloor) {
      out.setEraFloor = async (peer, era) => {
        if (trip([])) throw new Error(INJECTED);
        await inner.setEraFloor!(peer, era);
      };
    }
    if (inner.getParting) out.getParting = () => inner.getParting!();
    if (inner.putParting) {
      out.putParting = async (cells) => {
        if (trip([])) throw new Error(INJECTED);
        await inner.putParting!(cells);
      };
    }
    // A port this wrapper leaves out would run the carrier without it, unnoticed: refuse that here.
    for (const k of Object.keys(inner)) if (!(k in out)) throw new Error(`the test store leaves out the port ${k}`);
    return out;
  }

  const ackDelayMs = pick([0, 0, 5000]);
  const hourlyBudgetBytes = pick([undefined, undefined, 48 * 1024]);
  /** A wiring that ends the leaving set from inside the proof report itself (only with the endRaw kind on). */
  const endInProof = weights.endRaw > 0 && rng() < 0.5;

  async function boot(i: number, restoredAt: number | null): Promise<Phone> {
    const inc = phones[i] ? phones[i].inc + 1 : 0;
    const p = { i, me: FP[i], inc, shadow: new Map<string, PeerState>(), faults: { write: false, handler: new Set<string>(), hooks: new Set<string>() }, proved: new Set<string>(), pending: [0, 0, 0] } as Phone;
    let store: CarrierStore;
    let device: CarrierDeviceStore;
    let repairs: CarrierRepairPorts;
    if (SEALED) {
      // Its own owner and row-id key per incarnation; the row-id key comes from the seed, so the order rows are visited in does too.
      const label = `sim:${opt.seed}:${i}:${inc}`;
      const tagKey = crypto.subtle.importKey('raw', sha256(utf8ToBytes(`sim-tag:${label}`)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const side = sealedSide(ownerOf(label), undefined, undefined, tagKey);
      if (restoredAt !== null) await side.device.setRestoredAt(restoredAt); // what the restore flow does
      store = serialized(side.store);
      device = serialized(side.device);
      repairs = side.repairs;
    } else {
      store = memoryCarrierStore();
      device = memoryDeviceStore();
      repairs = {
        canaryOpens: async () => true,
        resetRow: async () => 'absent',
        resetsAt: async () => [],
        noteReset: async () => undefined,
        rebaseResets: async () => undefined,
        restoredAt: async () => restoredAt,
      };
    }
    p.store = watched(p, store);
    const hook = (name: string, peer: string, keyId: string, keySet: string) => {
      const ks = keys[i][FP.indexOf(peer)];
      if (keySet !== 'current' || !ks?.current || pairKeyId(ks.current.key) !== keyId) violate('4-hooks-current-set-only', `phone ${i}: ${name} was called for a set that is '${roleIn(ks, keyId)}' (told '${keySet}')`);
      if (p.faults.hooks.has(name)) {
        p.faults.hooks.delete(name);
        count('hookThrew');
        throw new Error(INJECTED);
      }
    };
    const listener = (name: string) => {
      if (!p.faults.hooks.has(name)) return;
      p.faults.hooks.delete(name);
      count('listenerThrew');
      throw new Error(INJECTED);
    };
    p.c = (opt.create ?? createUpdateCarrier)({
      me: p.me,
      keys: async (peer) => keys[i][FP.indexOf(peer)] ?? null,
      transport: { storedSize: testStoredSize, depositBatch: async (cells) => cells.map((x) => relayTakes(p, x.peer, x.sealed)) },
      store: p.store,
      device,
      repairs,
      gOf: async () => 0,
      now: () => t.now,
      mono: () => t.mono,
      ackDelayMs,
      ...(hourlyBudgetBytes === undefined ? {} : { hourlyBudgetBytes }),
      onSetProved: async (peer, passId) => {
        p.proved.add(`${peer}|${passId}`);
        const j = FP.indexOf(peer);
        const ks = keys[i][j];
        const gone = endInProof && ks?.current?.passId === passId ? ks.others.filter((o) => o.state === 'leaving' && movedOff(i, j, o.key)) : [];
        for (const o of gone) {
          say(`phone ${i} ends a leaving set for ${j} from inside the proof report`);
          keys[i][j] = { current: keys[i][j]!.current, others: keys[i][j]!.others.filter((x) => x !== o) };
          await p.c.endSet(peer, pairKeyId(o.key));
          await p.c.keysChanged(peer);
        }
      },
      slotFor: async (ctx) => {
        hook('slotFor', ctx.peer, ctx.keyId, ctx.keySet);
        return crypto.getRandomValues(new Uint8Array(SLOT_BYTES));
      },
      onSlot: async (ctx) => hook('onSlot', ctx.peer, ctx.keyId, ctx.keySet),
      onPeerG: async () => {
        if (p.faults.hooks.has('onPeerG')) {
          p.faults.hooks.delete('onPeerG');
          count('hookThrew');
          throw new Error(INJECTED);
        }
      },
    });
    for (const tag of TAGS) p.c.onDeliver(tag, (m) => handed(p, tag, m));
    p.c.onPeerRestored(async (peer) => {
      listener('restored'); // a listener that throws is told again until it returns: only a returned report counts
      reported(p, 'restored', peer);
    });
    p.c.onRelinkNeeded(async (peer) => {
      listener('relink'); // a listener that throws is told again until it returns: only a returned report counts
      reported(p, 'relink', peer);
    });
    p.c.onPhoneAcked(async (peer, ref) => {
      listener('acked');
      phoneAcked(p, peer, ref);
    });
    phones[i] = p;
    return p;
  }

  // ── one call into a carrier, and everything that is checked after it ──
  type Outcome<T> = { ok: true; value: T; faultHit: boolean } | { ok: false; error: Error; faultHit: boolean };
  async function op<T>(p: Phone, kind: string, fn: () => Promise<T>, cell: Cell | null = null, label = -1): Promise<Outcome<T>> {
    opNo += 1;
    const ctx: OpContext = { phone: p.i, kind, cell, label, faultHit: false, firstWire: wire.length, takes: 0, pre: new Map(), preRows: new Map(), closed: new Set() };
    if (kind === 'receive') {
      for (const [row, st] of p.shadow) {
        ctx.pre.set(row, st.recvEpoch);
        ctx.preRows.set(row, st);
      }
      if (label >= 0) for (const row of closedLeaving(p, label)) ctx.closed.add(row);
    }
    cur = ctx;
    let out: Outcome<T>;
    try {
      out = { ok: true, value: await fn(), faultHit: false };
    } catch (e) {
      out = { ok: false, error: e instanceof Error ? e : new Error(String(e)), faultHit: false };
    }
    cur = null;
    out.faultHit = ctx.faultHit;
    count('calls');
    await afterOp(p, ctx, out.ok ? null : out.error, out.ok ? out.value : undefined);
    return out;
  }

  async function afterOp(p: Phone, ctx: OpContext, error: Error | null, value: unknown): Promise<void> {
    for (; derivedTo < wire.length; derivedTo++) {
      const c = wire[derivedTo];
      c.d = await derive(c);
      wireChecks(c);
    }
    if (error && !ctx.faultHit && error.message !== INJECTED) {
      const refusal = (ctx.kind === 'send' || ctx.kind === 'sendBatch') && (error.message === NO_KEY || error.message === ENDED);
      if (!refusal) violate('0-no-unexpected-throw', `phone ${p.i} ${ctx.kind} failed: ${error.message}`);
    }
    for (const k of takes.splice(0)) {
      const where = `phone ${k.p}, row for ${k.peer} under ${k.keyId.slice(0, 4)}, took ${short(k.next.recvEpoch ?? '')}`;
      const f = fresh.get(`${k.p}#${k.inc}|${k.row}`);
      const c = k.cell;
      const d = c?.d;
      if (!c || ctx.label !== k.peer || ctx.phone !== k.p) violate('2-take-needs-round-trip', `${where} outside a receive from that contact`);
      else if (!d || d.kind !== 'marker' || d.keyId !== k.keyId || c.from !== k.peer || c.to !== k.p || d.epoch !== k.next.recvEpoch) violate('2-take-needs-round-trip', `${where} from ${show(c)}, which is not that contact's marker for this row`);
      else {
        const echoes = !k.prev?.recvEpoch && k.prev?.myEpoch !== undefined && d.echo === k.prev.myEpoch;
        const since = f?.take ?? 0;
        const asked = d.proof !== ZERO16 && wire.some((w) => w.from === k.p && w.inc === k.inc && w.to === k.peer && w.n >= since && w.d?.kind === 'marker' && w.d.keyId === k.keyId && w.d.echo === d.epoch && w.d.challenge === d.proof);
        if (!echoes && !asked) violate('2-take-needs-round-trip', `${where} from ${show(c)}: it echoes no epoch of a row that holds none, and returns no challenge this row put on the wire since its last take (wire #${since})`);
        if (f && c.n < f.drawn) violate('2-take-needs-round-trip', `${where} from ${show(c)}, a cell older than the row's own epoch`);
      }
      if (f) f.take = k.wireAt;
    }
    if (ctx.kind === 'receive' && ctx.cell) {
      const c = ctx.cell;
      const res = error ? 'threw' : (value as ReceiveResult);
      const routed = ctx.phone === c.to && ctx.label === c.from;
      if (!routed && res !== 'refused' && res !== 'threw') violate('4-misrouted-is-refused', `${show(c)} handed to phone ${ctx.phone} as from ${ctx.label}: '${res}'`);
      if (routed && c.d && c.d.kind !== 'marker' && (res === 'delivered' || res === 'held' || res === 'duplicate' || res === 'ack')) {
        const had = ctx.pre.get(carrierRowId(FP[c.from], c.d.keyId)) ?? null;
        if (had !== c.d.epoch) violate('4-opens-only-taken-epoch', `${show(c)} was '${res}' under epoch ${short(c.d.epoch)}; the row held ${had ? short(had) : 'none'}`);
      }
      if (routed && c.d && c.d.kind === 'update') {
        const row = carrierRowId(FP[c.from], c.d.keyId);
        const role = roleIn(keys[ctx.phone][c.from], c.d.keyId);
        const was = ctx.preRows.get(row);
        if (role === 'leaving' && ctx.closed.has(row) && (res === 'delivered' || res === 'held')) violate('4-leaving-order', `${show(c)} was '${res}' on a leaving set after a newer set of that contact had used an update`);
        const fresh = was && was.recvEpoch === c.d.epoch && !was.ended && c.d.seq > BigInt(was.recvHighest) && c.d.seq <= BigInt(was.recvHighest) + SEQ_WINDOW;
        if (res === 'refused' && !ctx.faultHit && role !== 'none' && !ctx.closed.has(row) && fresh && alive(ctx.phone, c.from)) violate('4-held-set-receives', `${show(c)} was refused on a ${role} set the order rule leaves open, under the epoch its row had taken`);
      }
      if (routed && c.d && res !== 'refused' && res !== 'threw' && roleIn(keys[ctx.phone][c.from], c.d.keyId) === 'none') violate('4-nothing-from-an-ended-set', `${show(c)} was '${res}' under a set phone ${ctx.phone} no longer holds`);
      if (res === 'marker' && ctx.takes === 0) violate('2-take-is-one-step', `${show(c)} answered 'marker' and no row stored a take`);
      if (res === 'pending' && ctx.label >= 0) p.pending[ctx.label] += 1;
    }
    if (ctx.kind === 'tick' || ctx.kind === 'receive') {
      const perRow = new Map<string, Cell[]>();
      for (const c of wire.slice(ctx.firstWire)) {
        if (c.op !== opNo || !c.d) continue;
        const id = `${c.to}|${c.d.keyId}`;
        perRow.set(id, [...(perRow.get(id) ?? []), c]);
      }
      for (const [id, cells] of perRow) {
        const to = Number(id.split('|')[0]);
        const st = p.shadow.get(carrierRowId(FP[to], id.split('|')[1]));
        const bound = (st?.out.length ?? 0) + 2 + p.pending[to];
        const seqs = cells.filter((c) => c.d?.kind === 'update').map((c) => (c.d as { seq: bigint }).seq.toString());
        const acks = cells.filter((c) => c.d?.kind === 'ack').length;
        stats.maxCellsPerRowPerCall = Math.max(stats.maxCellsPerRowPerCall ?? 0, cells.length);
        if (new Set(seqs).size !== seqs.length) violate('6-bounded-work', `one ${ctx.kind} of phone ${p.i} deposited an update twice for ${to}: ${cells.map(show).join(', ')}`);
        if (acks > 1) violate('6-bounded-work', `one ${ctx.kind} of phone ${p.i} deposited ${acks} acks for one row: ${cells.map(show).join(', ')}`);
        if (cells.length > bound) violate('6-bounded-work', `one ${ctx.kind} of phone ${p.i} deposited ${cells.length} cells for one row (bound ${bound}): ${cells.map(show).join(', ')}`);
      }
      if (ctx.kind === 'tick') p.pending = [0, 0, 0];
    }
    if (failed) throw new Stop();
  }

  async function give(c: Cell, to = c.to, label = c.from): Promise<string> {
    const p = phones[to];
    const out = await op(p, 'receive', () => p.c.receive(FP[label], c.sealed, t.now), c, label);
    count('handed');
    return `${show(c)}=${out.ok ? out.value : 'threw'}`;
  }
  const tick = (p: Phone) => op(p, 'tick', () => p.c.tick(t.now));
  const move = (ms: number) => {
    t.now += ms;
    t.mono += Math.abs(ms);
  };

  // ── sends ──
  function item(s: number, r: number): Item {
    const tag = pick(TAGS);
    const k = `${s}>${r}|${tag}`;
    const idx = (counters.get(k) ?? 0) + 1;
    counters.set(k, idx);
    const bulk = rng() < 0.12;
    const ref = rng() < 0.5 ? `${k}|${idx}` : undefined;
    const rec: SendRec = { state: 'maybe', sInc: phones[s].inc, rInc: phones[r].inc, ...(ref ? { ref } : {}) };
    const map = sends.get(k) ?? new Map<number, SendRec>();
    map.set(idx, rec);
    sends.set(k, map);
    const out: CarrierOutgoing = { peer: FP[r], kind: bulk ? 'bulk' : 'update', feature: tag, breakKind: rng() < 0.2, body: enc(`${k}|${idx}|${bulk ? 'x'.repeat(200 + int(6000)) : ''}`), ...(ref ? { ref } : {}) };
    return { s, r, tag, idx, out, rec };
  }
  const name = (it: Item) => `${it.s}>${it.r}|${it.tag}#${it.idx}${it.out.kind === 'bulk' ? '(bulk)' : ''}`;
  const settleSend = (it: Item, out: Outcome<unknown>) => {
    if (out.ok) it.rec.state = 'ok';
    else if (!out.faultHit && (out.error.message === NO_KEY || out.error.message === ENDED)) it.rec.state = 'no';
    if (it.rec.state === 'ok') count('accepted');
  };

  // ── pass exchanges ──
  /** The contact no longer holds this set as its current one (so ending it here strands nothing the contact still sends on). */
  const movedOff = (z: number, peer: number, key: Uint8Array): boolean => {
    const theirs = keys[peer][z];
    return !!theirs?.current && bytesToHex(theirs.current.key) !== bytesToHex(key);
  };
  /** The other sets that may end now: a leaving set, or a waiting set that is not the newest waiting one (a loser), the contact moved off. */
  const endable = (z: number, peer: number) => {
    const ks = keys[z][peer];
    if (!ks) return [];
    const newestWaiting = ks.others.find((o) => o.state === 'waiting');
    return ks.others.filter((o) => o !== newestWaiting && movedOff(z, peer, o.key));
  };
  /** Ends ONE other set the careful way: a tick first, and not while its row still holds an update of this phone's. */
  async function endOne(z: number, peer: number, key: Uint8Array, raw = false): Promise<boolean> {
    const p = phones[z];
    if (!raw) {
      await tick(p);
      if (p.shadow.get(rowOf(peer, key))?.out.some((e) => !e.marker)) return false;
    }
    const keyId = pairKeyId(key);
    await op(p, 'endSet', () => p.c.endSet(FP[peer], keyId));
    const ks = keys[z][peer]!;
    keys[z][peer] = { current: ks.current, others: ks.others.filter((o) => pairKeyId(o.key) !== keyId) };
    await p.c.keysChanged(FP[peer]);
    return true;
  }
  /** Ends every other set of a phone for a contact (oldest first); false if one still holds updates. */
  async function endSecond(z: number, peer: number, raw = false): Promise<boolean> {
    for (const o of [...(keys[z][peer]?.others ?? [])].reverse()) if (!(await endOne(z, peer, o.key, raw))) return false;
    return true;
  }
  /** Makes room for one more set of a state: ends the oldest of that state while there are CARRIER_SETS_PER_STATE of them. */
  async function roomFor(z: number, peer: number, state: 'waiting' | 'leaving'): Promise<boolean> {
    for (;;) {
      const same = (keys[z][peer]?.others ?? []).filter((o) => o.state === state);
      if (same.length < CARRIER_SETS_PER_STATE) return true;
      const oldest = same[same.length - 1];
      if (!movedOff(z, peer, oldest.key) || !(await endOne(z, peer, oldest.key))) return false; // the contact still sends on it: not now
    }
  }
  /**
   * A pass exchange: a new set, current on the giver and WAITING on the joiner (newest first in both lists); the giver's old current
   * becomes leaving. Half the time every older set ends first (one other set at a time, as before); otherwise the older sets stay, up to
   * CARRIER_SETS_PER_STATE of each state, so a contact holds several waiting and leaving sets at once.
   */
  async function exchange(g: number, j: number, endAll = false): Promise<boolean> {
    if (endAll) {
      if (!(await endSecond(g, j)) || !(await endSecond(j, g))) return false;
    } else if (!(await roomFor(g, j, 'leaving')) || !(await roomFor(j, g, 'waiting'))) return false;
    const k = newKey(pairOf(g, j));
    const [gk, jk] = [keys[g][j], keys[j][g]];
    keys[g][j] = { current: setOf(k), others: [...(gk?.current ? [{ ...gk.current, state: 'leaving' as const }] : []), ...(gk?.others ?? [])] };
    keys[j][g] = { current: jk?.current ?? null, others: [{ ...setOf(k), state: 'waiting' as const }, ...(jk?.others ?? [])] };
    bump(rekeys, pairOf(g, j));
    count('exchanges');
    if ((keys[g][j]?.others.length ?? 0) > 1 || (keys[j][g]?.others.length ?? 0) > 1) count('severalSets');
    for (const ks of [keys[g][j], keys[j][g]]) {
      stats.maxLeaving = Math.max(stats.maxLeaving ?? 0, ks?.others.filter((o) => o.state === 'leaving').length ?? 0);
      stats.maxWaiting = Math.max(stats.maxWaiting ?? 0, ks?.others.filter((o) => o.state === 'waiting').length ?? 0);
    }
    await phones[g].c.keysChanged(FP[j]);
    await phones[j].c.keysChanged(FP[g]);
    // The weighted run (SEVERAL KEY SETS) ends a contact the moment one holds the full list of leaving sets: a Block or Remove with a
    // full list. Once per run, before the relay turns honest.
    if (weights.endPeer > 1 && !honest && PAIRS.every(([a, b]) => alive(a, b)) && (keys[g][j]?.others.filter((o) => o.state === 'leaving').length ?? 0) === CARRIER_SETS_PER_STATE) {
      const held = keys[g][j]!.others.length;
      await endContact(phones[g], j);
      count('endedPairs');
      if (held > 1) count('endedWithSeveral');
      count('endedWithFullLeaving');
      say(`phone ${g} ends contact ${j} while it holds ${held} other sets`);
    }
    return true;
  }
  /** The joiner promotes its NEWEST waiting set; its old current leaves (in front); older waiting sets stay waiting (losers). */
  async function promote(j: number, g: number): Promise<boolean> {
    const ks = keys[j][g];
    const w = ks?.others.find((o) => o.state === 'waiting');
    if (!ks || !w) return true;
    if (ks.current && !(await roomFor(j, g, 'leaving'))) return false;
    const now = keys[j][g]!;
    const rest = now.others.filter((o) => o !== w);
    keys[j][g] = { current: { key: w.key, passId: w.passId }, others: [...(now.current ? [{ ...now.current, state: 'leaving' as const }] : []), ...rest] };
    count('promotions');
    await phones[j].c.keysChanged(FP[g]);
    return true;
  }
  const sides = (want: (z: number, peer: number) => boolean): [number, number][] => {
    const out: [number, number][] = [];
    for (const [a, b] of PAIRS) {
      if (!alive(a, b)) continue;
      if (want(a, b)) out.push([a, b]);
      if (want(b, a)) out.push([b, a]);
    }
    return out;
  };
  const provedCurrent = (z: number, peer: number) => {
    const ks = keys[z][peer];
    return !!ks?.current && phones[z].proved.has(`${FP[peer]}|${ks.current.passId}`);
  };

  /** Ends a contact; a call that failed on an injected write is made again, as the app would (the contact counts as ended only once it returned). */
  async function endContact(p: Phone, peer: number): Promise<void> {
    for (let tries = 0; tries < 3; tries++) {
      if (!(await op(p, 'endPeer', () => p.c.endPeer(FP[peer]))).ok) continue;
      ended[p.i][peer] = true;
      return;
    }
    violate('0-no-unexpected-throw', `phone ${p.i} could not end contact ${peer} in three calls`);
  }

  /** Keys kept, rows gone: a new carrier over empty stores, which announces itself to every contact. `stale`: from a backup older than a pass exchange in flight. */
  async function restore(i: number, stale: boolean): Promise<void> {
    for (let j = 0; j < 3; j++) {
      const ks = keys[i][j];
      const theirs = keys[j][i];
      if (!stale || j === i || !ks?.others[0]) continue;
      // The backup holds only the older set, and only while the contact can still read it.
      const older = ks.others[0].state === 'waiting' ? ks.current : { key: ks.others[0].key, passId: ks.others[0].passId };
      if (!older || roleIn(theirs, pairKeyId(older.key)) === 'none') continue;
      keys[i][j] = { current: older, others: [] };
      say(`phone ${i} comes back holding only the older set for ${j}`);
    }
    const p = await boot(i, t.now);
    lastBatch.delete(i);
    count('restores');
    for (let j = 0; j < 3; j++) {
      if (j === i || !keys[i][j]) continue;
      // The ended mark is a row and went with the rows: the restore flow ends that contact again (it knows from its own data), before anything else.
      if (ended[i][j]) await endContact(p, j);
      else await op(p, 'announce', () => p.c.announce(FP[j], t.now));
    }
  }

  // ── a phase where the relay only replays ──
  const signature = () => phones.map((p) => [...p.shadow].map(([row, st]) => [row, st.myEpoch, st.recvEpoch, st.takes, st.era, st.recvHighest, st.held.map((h) => h.seq), st.peerAckSeq, st.peerHas, st.nextSeq, st.out.map((e) => e.seq), (st.inbox ?? []).map((e) => e.seq)]));
  async function strictReplay(): Promise<void> {
    if (wire.length === 0 || phones.some((p) => p.faults.write || p.faults.handler.size > 0 || p.faults.hooks.size > 0)) {
      say('replay-only phase: not now');
      return;
    }
    const pool: Cell[] = [];
    for (let i = 0, n = 6 + int(14); i < n; i++) pool.push(rng() < 0.5 && markers.length > 0 ? pick(markers) : pick(wire));
    keptBack = [];
    try {
      // First the pool is handed over until one whole pass changes nothing: a cell the phones never settled on (delayed, dropped, handed
      // over before its marker, waiting on a cap) may still do its work here, like any late cell.
      let quiet = false;
      for (let pass = 0; pass < 6 && !quiet; pass++) {
        const before = JSON.stringify([signature(), stats.delivered ?? 0]);
        for (const c of pool) await give(c);
        quiet = JSON.stringify([signature(), stats.delivered ?? 0]) === before;
      }
      if (!quiet) {
        say('replay-only phase: the pool never came to rest');
        return;
      }
      strict = new Set<string>();
      for (const p of phones) for (const b of inboxBodies(p)) strict.add(b);
      const seen: string[] = [];
      for (let i = 0, n = 2 * pool.length; i < n; i++) {
        seen.push(await give(pick(pool)));
        if (rng() < 0.2) await tick(pick(phones));
      }
      count('replayPhases');
      say(`replay-only phase: ${pool.length} old cells, ${seen.length} hand-overs, nothing taken, nothing new delivered`);
    } finally {
      strict = null;
      for (const c of keptBack) boxes[c.to].push(c);
      keptBack = null;
    }
  }

  // ── the events ──
  const events: Record<Kind, () => Promise<void>> = {
    async send() {
      const s = int(3);
      const it = item(s, other(s));
      const out = await op(phones[s], 'send', () => phones[s].c.send(it.out));
      settleSend(it, out);
      say(`send ${name(it)}${it.out.breakKind ? ' break' : ''}${it.rec.ref ? ' ref' : ''} -> ${out.ok ? `number ${out.value.seq}` : out.error.message}`);
    },
    async batch() {
      const s = int(3);
      const each = rng() < 0.5;
      const others = [0, 1, 2].filter((x) => x !== s);
      const items = each ? (rng() < 0.6 ? others : [pick(others)]).map((r) => item(s, r)) : Array.from({ length: 2 + int(3) }, () => item(s, pick(others)));
      if (!each) {
        const out = await op(phones[s], 'sendBatch', () => phones[s].c.sendBatch(items.map((it) => it.out)));
        for (const it of items) settleSend(it, out);
        say(`sendBatch ${items.map(name).join(', ')} -> ${out.ok ? 'recorded' : out.error.message}`);
        return;
      }
      const id = `batch-${stepNo}`;
      const out = await op(phones[s], 'sendEach', () => phones[s].c.sendEach(items.map((it) => it.out), undefined, id));
      const answers: (SendOutcome | null)[] = out.ok ? out.value : items.map(() => null);
      items.forEach((it, n) => {
        const a = answers[n];
        if (a && 'seq' in a) it.rec.state = 'ok';
        else if (a && 'skipped' in a && !out.faultHit && (a.skipped === 'no-key' || a.skipped === 'ended')) it.rec.state = 'no';
        if (it.rec.state === 'ok') count('accepted');
      });
      lastBatch.set(s, { id, inc: phones[s].inc, items });
      say(`sendEach ${id}: ${items.map((it) => `${name(it)}=${it.rec.state}`).join(', ')}`);
    },
    async batchAgain() {
      const s = int(3);
      const last = lastBatch.get(s);
      if (!last || last.inc !== phones[s].inc) return say('the same batch again: none to repeat');
      // What the first call recorded keeps its body (it must record nothing now); what it did not gets a new one, sent now.
      const items = last.items.map((it) => (it.rec.state === 'ok' ? it : item(s, it.r)));
      const was = items.map((it) => it.rec.state);
      const out = await op(phones[s], 'sendEach', () => phones[s].c.sendEach(items.map((it) => it.out), undefined, last.id));
      const answers: (SendOutcome | null)[] = out.ok ? out.value : items.map(() => null);
      items.forEach((it, n) => {
        const a = answers[n];
        if (a && 'seq' in a) {
          if (was[n] === 'ok') violate('1-batch-id-records-once', `${name(it)} was recorded again by batch id ${last.id}`);
          it.rec.state = 'ok';
          count('accepted');
        } else if (a && !out.faultHit && was[n] !== 'ok' && ('recorded' in a || ('skipped' in a && (a.skipped === 'no-key' || a.skipped === 'ended')))) it.rec.state = 'no';
      });
      last.items = items;
      say(`sendEach ${last.id} again: ${items.map((it, n) => `${name(it)} ${was[n]}->${it.rec.state}`).join(', ')}`);
    },
    async tick() {
      const p = pick(phones);
      const from = wire.length;
      const out = await tick(p);
      say(`tick ${p.i} -> ${out.ok ? '' : `${out.error.message} `}${wire.slice(from).map(show).join(', ') || 'nothing'}`);
    },
    async fetch() {
      const i = int(3);
      const cells = boxes[i].splice(0, rng() < 0.7 ? boxes[i].length : 1 + int(boxes[i].length));
      if (rng() < 0.3) shuffle(cells);
      const seen: string[] = [];
      for (const c of cells) seen.push(await give(c));
      say(`fetch ${i}: ${seen.join(', ') || 'empty'}`);
    },
    async clock() {
      const r = rng();
      const ms = r < 0.08 ? -(1000 + int(2 * DAY)) : r < 0.4 ? 1000 + int(58_000) : r < 0.65 ? 61_000 + int(10 * MIN) : r < 0.8 ? 16 * MIN + int(2 * HOUR) : r < 0.97 ? DAY + int(2 * DAY) : 31 * DAY + int(9 * DAY);
      move(ms);
      say(`clock ${ms < 0 ? 'back' : 'on'} ${Math.abs(ms) >= DAY ? `${(Math.abs(ms) / DAY).toFixed(1)} d` : Math.abs(ms) >= MIN ? `${(Math.abs(ms) / MIN).toFixed(1)} min` : `${Math.abs(ms) / 1000} s`}`);
    },
    async release() {
      if (delayed.length === 0) return say('release: nothing delayed');
      shuffle(delayed);
      const out = delayed.splice(0, 1 + int(delayed.length));
      for (const c of out) boxes[c.to].splice(int(boxes[c.to].length + 1), 0, c);
      say(`release ${out.map((c) => `#${c.n}`).join(' ')}`);
    },
    async replay() {
      if (wire.length === 0) return say('replay: nothing yet');
      const seen: string[] = [];
      for (let i = 0, n = 1 + int(4); i < n; i++) seen.push(await give(rng() < 0.5 && markers.length > 0 ? pick(markers) : pick(wire)));
      say(`replay: ${seen.join(', ')}`);
    },
    async misroute() {
      if (wire.length === 0) return say('misroute: nothing yet');
      const c = pick(wire);
      const to = int(3);
      const label = other(to);
      if (to === c.to && label === c.from) return say('misroute: drew the right route');
      say(`misroute to ${to} as from ${label}: ${await give(c, to, label)}`);
    },
    async withhold() {
      const [a, b] = pick(PAIRS);
      const pair = pairOf(a, b);
      const kept = withheld.get(pair);
      if (!kept) {
        withheld.set(pair, []);
        return say(`the relay withholds pair ${pair}`);
      }
      withheld.delete(pair);
      const drop = rng() < 0.2;
      if (!drop) for (const c of kept) boxes[c.to].push(c);
      say(`the relay stops withholding pair ${pair}: ${kept.length} cells ${drop ? 'dropped' : 'released'}`);
    },
    async restore() {
      const i = int(3);
      say(`restore ${i}`);
      await restore(i, false);
    },
    async staleRestore() {
      const i = int(3);
      say(`restore ${i} from an older backup`);
      await restore(i, true);
    },
    async exchange() {
      const open = PAIRS.filter(([a, b]) => alive(a, b) && (gens.get(pairOf(a, b))?.length ?? 0) < 8);
      if (open.length === 0) return say('pass exchange: none possible');
      const [a, b] = pick(open);
      const [g, j] = rng() < 0.5 ? [a, b] : [b, a];
      const endAll = rng() < 0.5;
      say(`pass exchange ${g} (giver) and ${j} (joiner)${endAll ? ', older sets ended first' : ', older sets kept'}: ${(await exchange(g, j, endAll)) ? `set ${gens.get(pairOf(g, j))!.length - 1}` : 'not now, an older set still holds updates or is still in use'}`);
    },
    async promote() {
      const waiting = sides((z, peer) => !!keys[z][peer]?.others.some((o) => o.state === 'waiting'));
      if (waiting.length === 0) return say('promote: no waiting set');
      const [j, g] = pick(waiting);
      say(`phone ${j} promotes its newest waiting set for ${g}: ${(await promote(j, g)) ? 'done' : 'not now, no room to leave'}`);
    },
    async endLeaving() {
      const ready = sides((z, peer) => provedCurrent(z, peer) && endable(z, peer).length > 0);
      if (ready.length === 0) return say('end a leaving set: none ready');
      const [z, peer] = pick(ready);
      const o = pick(endable(z, peer));
      say(`phone ${z} ends a ${o.state} set for ${peer}: ${(await endOne(z, peer, o.key)) ? 'ended' : 'not now, it still holds updates'}`);
    },
    async endWaiting() {
      const has = sides((z, peer) => !!keys[z][peer]?.others.some((o) => o.state === 'waiting'));
      if (has.length === 0) return say('end a waiting set alone: none');
      const [z, peer] = pick(has);
      const o = pick(keys[z][peer]!.others.filter((x) => x.state === 'waiting'));
      const theirs = keys[peer][z]?.current && bytesToHex(keys[peer][z]!.current!.key) === bytesToHex(o.key);
      const raw = rng() < 0.5;
      await endOne(z, peer, o.key, raw);
      count('waitingEndedAlone');
      if (theirs) count('waitingEndedInUse');
      say(`phone ${z} ends a waiting set for ${peer} on its own${raw ? ' (no tick first)' : ''}${theirs ? ', while the contact sends on it' : ''}`);
    },
    async endRaw() {
      const ready = sides((z, peer) => provedCurrent(z, peer) && endable(z, peer).some((o) => o.state === 'leaving'));
      if (ready.length === 0) return say('end a leaving set at once: none ready');
      const [z, peer] = pick(ready);
      const o = pick(endable(z, peer).filter((x) => x.state === 'leaving'));
      await endOne(z, peer, o.key, true);
      say(`phone ${z} ends a leaving set for ${peer} at once (no tick first)`);
    },
    async handlerThrow() {
      const p = pick(phones);
      const tag = pick(TAGS);
      p.faults.handler.add(tag);
      say(`phone ${p.i}: the '${tag}' handler will throw once`);
    },
    async hookThrow() {
      const p = pick(phones);
      const hook = pick(['slotFor', 'onSlot', 'onPeerG', 'restored', 'relink', 'acked']);
      p.faults.hooks.add(hook);
      say(`phone ${p.i}: ${hook} will throw once`);
    },
    async writeFail() {
      const p = pick(phones);
      p.faults.write = true;
      say(`phone ${p.i}: its next row write will fail`);
    },
    async strictReplay() {
      await strictReplay();
    },
    async endPeer() {
      if (stepNo < opt.steps * 0.3 || PAIRS.some(([a, b]) => !alive(a, b))) return say('end a contact: not now');
      const x = int(3);
      const y = other(x);
      if (weights.endPeer > 1) return say('end a contact: the weighted run ends one at a full list of leaving sets');
      const held = keys[x][y]?.others.length ?? 0;
      await endContact(phones[x], y);
      count('endedPairs');
      if (held > 1) count('endedWithSeveral');
      if ((keys[x][y]?.others.filter((o) => o.state === 'leaving').length ?? 0) === CARRIER_SETS_PER_STATE) count('endedWithFullLeaving');
      say(`phone ${x} ends contact ${y}`);
    },
    /**
     * A HOLDER OF AN OLD KEY: phone s's old pair key, sealed under the epoch phone r's row took, with a fresh number. Honest phones never
     * send these. Four moves, each judged by its own check: under a leaving set a newer set has overtaken (4-leaving-order), under a row
     * phone r has ended (4-nothing-on-an-ended-row), under a set phone r no longer holds (4-nothing-from-an-ended-set), and under a leaving set the order rule still leaves open, numbered past the window,
     * up to the highest number the format holds (4-number-window).
     */
    async forge() {
      const r = int(3);
      const s = other(r);
      const p = phones[r];
      const closed = new Set(closedLeaving(p, s));
      // Every key this pair ever had, with the newest epoch phone s sealed under it: the attacker holds the key and has seen that epoch
      // on the wire. Phone r's row may be gone already (swept, or never stored); then nothing has been used on it.
      const rows = (gens.get(pairOf(r, s)) ?? []).flatMap((key) => {
        const keyId = pairKeyId(key);
        const epoch = [...(epochs.get(`${s}>${r}|${keyId}`) ?? [])].pop();
        if (!epoch) return [];
        const row = rowOf(s, key);
        const st = p.shadow.get(row);
        const role = roleIn(keys[r][s], keyId);
        const move = ended[r][s] || st?.ended ? ('ended' as const) : role === 'none' ? ('gone' as const) : role !== 'leaving' ? null : closed.has(row) ? ('closed' as const) : ('window' as const);
        return move ? [{ key, epoch, st, move }] : [];
      });
      if (rows.length === 0) return say(`forge ${s}>${r}: no old set to forge under`);
      const x = pick(rows);
      const highest = BigInt(x.st?.recvHighest ?? '0');
      const top = x.move === 'window' && rng() < 0.3;
      const seq = x.move !== 'window' ? highest + BigInt(1 + int(3)) : top ? U64_MAX : highest + SEQ_WINDOW + BigInt(1 + int(3));
      const tag = pick(TAGS);
      const inner = encodeInner({ type: 'update', g: 0, seq, feature: tag, slot: new Uint8Array(SLOT_BYTES).fill(7), body: frameBody(enc(`forged|${stepNo}|`), 'update') });
      const sealed = await sealCounted(createSealCounter(memoryDeviceStore()), deriveUpdateKey(x.key, FP[s], FP[r], hexToBytes(x.epoch)), inner);
      const c: Cell = { n: -1 - stepNo, from: s, to: r, sealed, inc: phones[s].inc, mono: t.mono, op: opNo, keysAt: keys[s][r], endedAt: ended[s][r] };
      c.d = await derive(c);
      count(x.move === 'ended' ? (ended[r][s] ? 'forgedEnded' : 'forgedEndedHalfway') : x.move === 'gone' ? 'forgedGone' : x.move === 'closed' ? 'forgedClosed' : top ? 'forgedTop' : 'forgedPastWindow');
      const out = await give(c, r, s);
      const res = out.slice(out.lastIndexOf('=') + 1);
      const taken = res !== 'refused' && res !== 'threw';
      if (x.move === 'ended' && taken) violate('4-nothing-on-an-ended-row', `${out}: a fresh number under a row phone ${r} had ended was taken`);
      if (x.move === 'window' && taken) violate('4-number-window', `${out}: number ${seq} is past the window above ${highest}, the highest its row used`);
      say(`forge ${x.move} ${out}`);
    },
  };

  // ── the rest: an honest relay, no more failures, the clock walked past every wait ──
  async function pump(): Promise<void> {
    for (let quiet = 0, round = 0; quiet < 2; round++) {
      if (round === 40) {
        violate('5-liveness', 'with an honest relay and the clock held, the phones never stop depositing');
        throw new Stop();
      }
      const before = wire.length;
      for (const p of phones) await tick(p);
      for (let i = 0; i < 3; i++) for (const c of boxes[i].splice(0)) await give(c);
      quiet = wire.length === before ? quiet + 1 : 0;
    }
  }
  /** One step of each living pair's pass exchange, as the wiring would finish it. */
  async function finishExchanges(): Promise<void> {
    for (const [a, b] of PAIRS) {
      if (!alive(a, b)) continue;
      const waiting = ([[a, b], [b, a]] as const).find(([z, peer]) => !!keys[z][peer]?.others.some((o) => o.state === 'waiting' && !movedOff(z, peer, o.key)));
      const [ka, kb] = [keys[a][b]?.current, keys[b][a]?.current];
      if (waiting) await promote(waiting[0], waiting[1]);
      else if (!ka || !kb || bytesToHex(ka.key) !== bytesToHex(kb.key)) await exchange(ka ? a : b, ka ? b : a);
      else for (const [z, peer] of [[a, b], [b, a]] as const) if (keys[z][peer]?.others.length && provedCurrent(z, peer)) await endSecond(z, peer);
    }
  }
  function unmet(): string[] {
    const out: string[] = [];
    for (const [a, b] of PAIRS) {
      if (!alive(a, b)) continue;
      const [ka, kb] = [keys[a][b], keys[b][a]];
      if (!ka?.current || !kb?.current || bytesToHex(ka.current.key) !== bytesToHex(kb.current.key) || ka.others.length || kb.others.length) {
        out.push(`pair ${a}-${b}: its pass exchange is not finished (${a}: ${ka?.current ? 'current' : 'none'}+${ka?.others.map((o) => o.state).join('+') || 'none'}, ${b}: ${kb?.current ? 'current' : 'none'}+${kb?.others.map((o) => o.state).join('+') || 'none'})`);
        continue;
      }
      for (const [z, peer] of [[a, b], [b, a]] as const) {
        const st = phones[z].shadow.get(rowOf(peer, ka.current.key));
        if (!st || !st.recvEpoch || !st.opened) out.push(`phone ${z}: its current row for ${peer} has taken no epoch (${st ? `own epoch ${st.myEpoch ? 'drawn' : 'none'}, opened ${!!st.opened}` : 'no row'})`);
      }
    }
    for (const p of phones) {
      for (const [row, st] of p.shadow) {
        const peer = peerOfRow(row);
        if (!alive(p.i, peer)) continue;
        const where = `phone ${p.i}, row for ${peer} under ${keyIdOfRow(row).slice(0, 4)}`;
        const role = roleIn(keys[p.i][peer], keyIdOfRow(row));
        if (role === 'none') out.push(`${where}: still stored, its key is no longer held`);
        if (st.out.length > 0) out.push(`${where}: ${st.out.length} unacked (${st.out.map((e) => e.seq).join(' ')})`);
        if ((st.inbox ?? []).length > 0) out.push(`${where}: ${st.inbox!.length} used updates not handed over`);
        if ((st.ackedOwed ?? []).length > 0) out.push(`${where}: ${st.ackedOwed!.length} phone-ack reports not given`);
        if (st.held.length > 0) out.push(`${where}: ${st.held.length} updates held past a gap`);
        if (st.ackOwedAt !== null && role !== 'waiting') out.push(`${where}: an ack is owed`);
        if (st.restoredOwed !== undefined) out.push(`${where}: a restore report is owed`);
      }
    }
    for (const [k, map] of sends) {
      const [s, r] = [Number(k[0]), Number(k[2])];
      if (!alive(s, r)) continue;
      for (const [idx, rec] of map) {
        if (rec.state !== 'ok' || rec.sInc !== phones[s].inc || rec.rInc !== phones[r].inc) continue;
        if (!setIn(delivered, k).has(idx)) out.push(`${k}#${idx} was accepted and never delivered`);
        else if (rec.ref && !ackedRefs[s].has(rec.ref)) out.push(`${k}#${idx} was delivered and never reported phone-acked`);
      }
    }
    return out;
  }
  async function rest(): Promise<void> {
    stepNo = opt.steps;
    rng = mulberry32(mix(opt.seed, 0xe57));
    honest = true;
    for (const p of phones) p.faults = { write: false, handler: new Set(), hooks: new Set() };
    const late = [...delayed, ...[...withheld.values()].flat()].sort((x, y) => x.n - y.n);
    delayed = [];
    withheld.clear();
    for (const c of late) boxes[c.to].push(c);
    say(`the relay turns honest: ${late.length} late cells released`);
    let left: string[] = [];
    // Past every wait the header names: the retry and its backoff, the hour's budget, the day's caps and the break timeout, the hold.
    const walk = [1000, 61_000, 2 * MIN + 1000, 4 * MIN + 1000, 8 * MIN + 1000, 16 * MIN, HOUR + 1000, 25 * HOUR, 25 * HOUR, 31 * DAY];
    for (let cycle = 0; cycle < 4; cycle++) {
      for (const ms of walk) {
        move(ms);
        await finishExchanges();
        await pump();
        left = unmet();
        count('restRounds');
        if (left.length === 0) return say(`at rest after ${cycle * walk.length + walk.indexOf(ms) + 1} clock moves`);
      }
    }
    violate('5-liveness', `${left.length} unmet: ${left.slice(0, 8).join('; ')}`);
    throw new Stop();
  }

  // ── the run ──
  try {
    for (const [a, b] of PAIRS) {
      const k = newKey(pairOf(a, b));
      const [g, j] = rng() < 0.5 ? [a, b] : [b, a];
      // Linked already (first contact still to come), or a first exchange in flight: the joiner holds only its waiting set.
      const joining = rng() < 0.4;
      keys[g][j] = { current: setOf(k), others: [] };
      keys[j][g] = joining ? { current: null, others: [{ ...setOf(k), state: 'waiting' }] } : { current: setOf(k), others: [] };
      if (joining) say(`pair ${a}-${b}: phone ${j} holds only a waiting set`);
    }
    for (let i = 0; i < 3; i++) await boot(i, null);
    for (const p of phones) for (let j = 0; j < 3; j++) if (j !== p.i) await p.c.keysChanged(FP[j]);
    const kinds = KIND_NAMES.filter((k) => weights[k] > 0);
    const total = kinds.reduce((n, k) => n + weights[k], 0);
    for (let n = 0; n < opt.steps; n++) {
      if (opt.skip?.has(n)) continue;
      stepNo = n;
      rng = mulberry32(mix(opt.seed, n));
      let at = rng() * total;
      const kind = kinds.find((k) => (at -= weights[k]) < 0) ?? kinds[kinds.length - 1];
      count(`kind:${kind}`);
      await events[kind]();
      if (failed) throw new Stop();
    }
    await rest();
  } catch (e) {
    if (!(e instanceof Stop)) {
      violate('0-no-unexpected-throw', `the run itself failed: ${e instanceof Error ? e.stack ?? e.message : String(e)}`);
    }
  }
  return { seed: opt.seed, steps: opt.steps, violation: failed, trace, stats };
}

// ── the knobs, the report and the shrinker ──
const num = (name: string, fallback: number) => (process.env[name] !== undefined && process.env[name] !== '' ? Number(process.env[name]) : fallback);
const STEPS = num('SIM_STEPS', 220);
const SEEDS = process.env.SIM_SEED ? 1 : num('SIM_SEEDS', 10);
const SEED0 = num('SIM_SEED', num('SIM_SEED0', 1));
/** SIM_SEED_LIST="2,9,14": exactly these seeds. */
const SEED_LIST = process.env.SIM_SEED_LIST ? process.env.SIM_SEED_LIST.split(',').map(Number) : Array.from({ length: SEEDS }, (_, i) => SEED0 + i);
const SKIP = new Set((process.env.SIM_SKIP ?? '').split(',').filter((x) => x !== '').map(Number));
const SWITCHED: Partial<Record<Kind, number>> = {};
for (const word of (process.env.SIM_KINDS ?? '').split(',').filter((x) => x !== '')) {
  const kind = word.slice(1) as Kind;
  assert.ok((word[0] === '-' || word[0] === '+') && KIND_NAMES.includes(kind), `SIM_KINDS: "${word}" is not -kind or +kind of ${KIND_NAMES.join(' ')}`);
  SWITCHED[kind] = word[0] === '-' ? 0 : WEIGHTS[kind] || 1;
}
const STORE = SEALED ? 'sealed' : 'memory';
const MUTANTS = (process.env.SIM_MUTANTS ?? '').split(',').filter((x) => x !== '');

function describe(r: SimResult, skip: ReadonlySet<number> = SKIP, last = 60): string {
  const v = r.violation!;
  const again = `SIM_SEED=${r.seed} SIM_STEPS=${r.steps}${skip.size > 0 ? ` SIM_SKIP=${[...skip].join(',')}` : ''}${process.env.SIM_KINDS ? ` SIM_KINDS=${process.env.SIM_KINDS}` : ''}${SEALED ? ' CARRIER_STORE=sealed' : ''}`;
  const shown = process.env.SIM_TRACE ? r.trace : r.trace.slice(-last);
  return `carrier-sim FAILED [${STORE}] seed=${r.seed} steps=${r.steps} step=${v.step} check=${v.check}\n  ${v.detail}\n  trace (${shown.length} of ${r.trace.length} events):\n    ${shown.join('\n    ')}\n  again: ${again}`;
}

test(`the same seed gives the same run: every draw comes from the seed, so a failure can be run again [${STORE}]`, async () => {
  const [a, b] = [await runSim({ seed: 7, steps: 80 }), await runSim({ seed: 7, steps: 80 })];
  // Epochs, nonces and slots are fresh randomness in both runs; everything the run decides is the same.
  const shape = (r: SimResult) => r.trace.map((line) => line.replace(/[0-9a-f]{4}/g, '_')).join('\n');
  assert.equal(shape(a), shape(b));
  assert.deepEqual(a.stats, b.stats);
});

test(`RANDOM INTERLEAVINGS: ${SEED_LIST.length} seed(s) from ${SEED_LIST[0]}, ${STEPS} steps each, then an honest relay until every pair is at rest; every check holds after every call [${STORE}]`, async () => {
  const failures: string[] = [];
  const totals: Record<string, number> = {};
  for (const seed of SEED_LIST) {
    const r = await runSim({ seed, steps: STEPS, skip: SKIP, weights: SWITCHED });
    for (const [k, n] of Object.entries(r.stats)) totals[k] = k.startsWith('max') ? Math.max(totals[k] ?? 0, n) : (totals[k] ?? 0) + n;
    if (r.violation) failures.push(describe(r));
    else if (process.env.SIM_TRACE) console.log(r.trace.join('\n'));
  }
  const kept = ['calls', 'cells', 'handed', 'accepted', 'delivered', 'takes', 'replacingTakes', 'restores', 'exchanges', 'promotions', 'replayPhases', 'writeFailed', 'handlerThrew', 'hookThrew', 'restoreReports', 'relinkReports', 'endedPairs', 'maxCellsPerRowPerCall', 'severalSets', 'maxLeaving', 'maxWaiting', 'waitingEndedAlone', 'waitingEndedInUse', 'endedWithSeveral', 'endedWithFullLeaving'];
  console.log(`carrier-sim [${STORE}] seeds ${SEED_LIST[0]}..${SEED_LIST[SEED_LIST.length - 1]} (${SEED_LIST.length}) x ${STEPS} steps: ${kept.map((k) => `${k}=${totals[k] ?? 0}`).join(' ')}; failing seeds: ${failures.length}`);
  assert.equal(failures.length, 0, `\n${failures.join('\n\n')}`);
});

// SEVERAL KEY SETS: the same checks with pass exchanges, waiting sets ended on one phone and contact ends drawn far more often, so a contact
// holds up to 4 leaving and several waiting sets and is sometimes ended while it does. The run asserts its own coverage, so a change that
// stops reaching those states fails here instead of passing quietly.
const SEVERAL: Partial<Record<Kind, number>> = { exchange: 8, promote: 3, endWaiting: 2, endLeaving: 1, endPeer: 3 };
test(`SEVERAL KEY SETS: ${SEED_LIST.length} seed(s) from ${SEED0 + 1000}, ${STEPS} steps each, weighted to hold several waiting and leaving sets; every check holds and the states are reached [${STORE}]`, async () => {
  const failures: string[] = [];
  const totals: Record<string, number> = {};
  for (const seed of SEED_LIST.map((x) => x + 1000)) {
    const r = await runSim({ seed, steps: STEPS, weights: { ...SEVERAL, ...SWITCHED } });
    for (const [k, n] of Object.entries(r.stats)) totals[k] = k.startsWith('max') ? Math.max(totals[k] ?? 0, n) : (totals[k] ?? 0) + n;
    if (r.violation) failures.push(describe(r));
  }
  const kept = ['exchanges', 'promotions', 'delivered', 'severalSets', 'maxLeaving', 'maxWaiting', 'waitingEndedAlone', 'waitingEndedInUse', 'endedPairs', 'endedWithSeveral', 'endedWithFullLeaving'];
  console.log(`carrier-sim SEVERAL [${STORE}] ${kept.map((k) => `${k}=${totals[k] ?? 0}`).join(' ')}; failing seeds: ${failures.length}`);
  assert.equal(failures.length, 0, `\n${failures.join('\n\n')}`);
  if (SEED_LIST.length >= 10 && STEPS >= 200) {
    assert.equal(totals.maxLeaving, CARRIER_SETS_PER_STATE, 'a contact held the full list of leaving sets');
    assert.ok((totals.maxWaiting ?? 0) >= 2, 'a contact held several waiting sets');
    assert.ok((totals.waitingEndedInUse ?? 0) > 0, 'a waiting set ended on one phone while the other still sent on it');
    assert.ok((totals.waitingEndedAlone ?? 0) > (totals.waitingEndedInUse ?? 0), 'a waiting set ended on one phone while the other no longer sent on it');
    assert.ok((totals.endedWithSeveral ?? 0) > 0, 'a contact was ended while it held several sets');
    assert.ok((totals.endedWithFullLeaving ?? 0) > 0, 'a contact was ended while it held the full list of leaving sets');
  }
});

// FORGE: the SEVERAL run with a holder of an old key in it (the forge kind). Every forged cell must be refused; the run asserts it reached
// each move, so the moves can't drop out without notice.
test(`FORGE: ${SEED_LIST.length} seed(s) from ${SEED0 + 2000}, ${STEPS} steps each, the weighted run with a holder of an old key sending fresh numbers; every forged cell is refused [${STORE}]`, async () => {
  const failures: string[] = [];
  const totals: Record<string, number> = {};
  for (const seed of SEED_LIST.map((x) => x + 2000)) {
    // endPeer at 1 (not SEVERAL's 3): contacts end at random, so ended rows are there to forge under.
    const r = await runSim({ seed, steps: STEPS, weights: { ...SEVERAL, endPeer: 1, forge: 4, ...SWITCHED } });
    for (const [k, n] of Object.entries(r.stats)) totals[k] = (totals[k] ?? 0) + n;
    if (r.violation) failures.push(describe(r));
  }
  const kept = ['kind:forge', 'forgedClosed', 'forgedEnded', 'forgedEndedHalfway', 'forgedGone', 'forgedPastWindow', 'forgedTop', 'delivered', 'endedPairs'];
  console.log(`carrier-sim FORGE [${STORE}] ${kept.map((k) => `${k}=${totals[k] ?? 0}`).join(' ')}; failing seeds: ${failures.length}`);
  assert.equal(failures.length, 0, `\n${failures.join('\n\n')}`);
  if (SEED_LIST.length >= 10 && STEPS >= 200) {
    assert.ok((totals.forgedClosed ?? 0) > 0, 'a fresh number was forged under a leaving set a newer set had overtaken');
    assert.ok((totals.forgedEnded ?? 0) > 0, 'a fresh number was forged under a row of an ended contact');
    assert.ok((totals.forgedGone ?? 0) > 0, 'a fresh number was forged under a set the receiver no longer holds');
    assert.ok((totals.forgedPastWindow ?? 0) > 0, 'a number past the window was forged under an open leaving set');
    assert.ok((totals.forgedTop ?? 0) > 0, 'the highest number the format holds was forged under an open leaving set');
  }
});

test(`SHRINK (SIM_SHRINK=1 with SIM_SEED): a failing seed is cut to fewer steps, then steps are left out while the same check still fails [${STORE}]`, { skip: !process.env.SIM_SHRINK }, async () => {
  const deadline = Date.now() + num('SIM_SHRINK_MS', 150_000);
  const first = await runSim({ seed: SEED0, steps: STEPS, skip: SKIP, weights: SWITCHED });
  assert.ok(first.violation, 'this seed does not fail');
  const check = first.violation.check;
  let steps = Math.min(STEPS, first.violation.step + 1);
  const skip = new Set(SKIP);
  let best = first;
  const fails = async (s: number, k: ReadonlySet<number>): Promise<SimResult | null> => {
    const r = await runSim({ seed: SEED0, steps: s, skip: k, weights: SWITCHED });
    return r.violation?.check === check ? r : null;
  };
  const shorter = await fails(steps, skip);
  if (shorter) best = shorter;
  else steps = STEPS;
  for (let size = Math.ceil(steps / 2); size >= 1 && Date.now() < deadline; size = size === 1 ? 0 : Math.ceil(size / 2)) {
    for (let from = 0; from < steps && Date.now() < deadline; from += size) {
      const group = Array.from({ length: Math.min(size, steps - from) }, (_, i) => from + i).filter((n) => !skip.has(n));
      if (group.length === 0) continue;
      const without = new Set([...skip, ...group]);
      const r = await fails(steps, without);
      if (!r) continue;
      for (const n of group) skip.add(n);
      best = r;
    }
  }
  console.log(`carrier-sim SHRUNK [${STORE}] seed=${SEED0}: ${steps - skip.size} of ${steps} steps kept (check ${check})\n${describe({ ...best, steps }, skip, 200)}`);
});

test(`PLANTED FAULTS (SIM_MUTANTS): a carrier with one fault planted fails a check on a seed the real carrier passes [${STORE}]`, { skip: MUTANTS.length === 0 }, async () => {
  const missed: string[] = [];
  // Only a seed the real carrier passes can show a planted fault.
  const clean = new Map<number, boolean>();
  for (const path of MUTANTS) {
    const create = ((await import(path)) as { createUpdateCarrier: typeof createUpdateCarrier }).createUpdateCarrier;
    let caught: SimResult | null = null;
    for (const seed of SEED_LIST) {
      if (!clean.has(seed)) clean.set(seed, (await runSim({ seed, steps: STEPS, weights: SWITCHED })).violation === null);
      if (!clean.get(seed)) continue;
      const r = await runSim({ seed, steps: STEPS, weights: SWITCHED, create });
      if (!r.violation) continue;
      caught = r;
      break;
    }
    const name = path.slice(path.lastIndexOf('/') + 1);
    if (!caught) missed.push(name);
    console.log(`carrier-sim MUTANT [${STORE}] ${name}: ${caught ? `caught by ${caught.violation!.check} (seed ${caught.seed}, step ${caught.violation!.step}): ${caught.violation!.detail.slice(0, 220)}` : `NOT CAUGHT in ${[...clean.values()].filter(Boolean).length} clean seeds`}`);
  }
  assert.deepEqual(missed, [], 'every planted fault fails a check');
});
