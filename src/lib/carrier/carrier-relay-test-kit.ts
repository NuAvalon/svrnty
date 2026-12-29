// src/lib/carrier/carrier-relay-test-kit.ts
// A TEST KIT: phones with the REAL update carrier, a relay the test controls, one fake clock, and a protocol of the test's choosing on top.
// (Moved here from the Know engine's carrier test so that any protocol carried by the update carrier can be run over the same rig.)
//
// THE RIG: each phone has a real carrier (real seals under a per-pair key drawn here, a real first contact: no seeded epochs) over the
// in-memory store, or over the sealed store with CARRIER_STORE=sealed. The PROTOCOL comes in through `make`: its bodies go out through the
// send port the kit hands it (one carrier send per body, 'bulk' class, the feature's tag), and the carrier's handler for that tag, its restore
// report and its phone-ack report go to the three calls of RigProtocol. A RELAY the test controls passes sealed cells between mailboxes,
// counts them by size class, and can delay, lose one cell it said it stored, duplicate, or answer past a per-sender rate (a deposit past N
// in a rolling minute is refused, or deferred, with the time the minute frees). ONE fake clock drives every phone.
//
// A ROUND = the clock moves one second, every phone ticks, then every phone fetches its mailbox. When a round moved nothing, the clock jumps
// to the earliest time a row or the relay has something due (dueOf), so a wait of a minute or of the relay's hold time costs one round.
//
// EVERY FAULT IS COUNTED where it is made: the relay's count (lost, copies, delayed, refused, refusedBulk, deferred) and each phone's
// `fired` (handlerThrown, sendFailed, consumerThrown). A test that sets a fault asserts its count afterwards: a fault that never fired
// proves nothing.
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { CLASS_BODY_SIZE, unframeBody } from './body-frame';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import {
  RETRY_MS,
  carrierRowId,
  createUpdateCarrier,
  dueOf,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeviceStore,
  type CarrierKeySets,
  type CarrierRepairPorts,
  type CarrierStore,
  type UpdateCarrier,
} from './update-carrier';
import { SEALED } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';
import { decodeInner, deriveRestoreKey, openBlob, pairKeyId } from './update-seal';

export const START = 2_000_000_000_000;
export const STEP_MS = 1_000;
export const MINUTE_MS = 60_000;
export const HOUR_MS = 60 * MINUTE_MS;
export const DAY_MS = 24 * HOUR_MS;
export const MAX_ROUNDS = 4_000;
export const STORE = SEALED ? 'sealed' : 'memory';
export const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
export const isBulk = (sealed: Uint8Array) => sealed.length >= CLASS_BODY_SIZE.bulk;
const pairId = (x: string, y: string) => (x < y ? `${x}|${y}` : `${y}|${x}`);

export type Clock = { now: number; mono: number };
export type CellKind = 'bulk' | 'hello' | 'answer' | 'proof' | 'marker' | 'ack';

export interface Parcel {
  n: number;
  from: string;
  to: string;
  sealed: Uint8Array;
  releaseAt: number;
  lost: boolean;
}

export interface WorldOptions {
  /** Deposits one sender may make in a rolling minute; the next is refused with the time the minute frees. null = no limit. */
  perMinute?: number | null;
  /** How long the relay says it holds a stored cell (the carrier resends at the earlier of this and its own default). */
  holdMs?: number;
  /** false = the send port passes no `ref`, so the carrier has no phone-ack report to give for a Know cell. */
  refs?: boolean;
  /**
   * How the relay answers a deposit past the rolling minute. 'refused' = a plain refusal ({ mailboxAck: false, holdUntil }), which grows the
   * carrier's backoff. 'deferred' = { mailboxAck: false, deferred: true, holdUntil }, what the transport gives the carrier for a "too many
   * requests" today, which does not. The default is 'refused'. The two are counted apart (count.refused, count.deferred).
   */
  spentMinute?: 'refused' | 'deferred';
  /** More feature tags the carrier declares beside the protocol's own, for a test that registers its own handlers on a phone's carrier. */
  features?: string[];
}

/** The relay: mailboxes, the per-sender rate, and the three things a test may make it do to a stored cell. */
export function makeRelay(t: Clock, o: Required<Pick<WorldOptions, 'perMinute' | 'holdMs' | 'spentMinute'>>) {
  const boxes = new Map<string, Parcel[]>();
  /** Every cell the relay said it stored, in order. */
  const log: Parcel[] = [];
  const accepted = new Map<string, number[]>();
  const sizes = new Set<number>();
  const count = { uploads: 0, offered: 0, stored: 0, storedBytes: 0, refused: 0, refusedBulk: 0, deferred: 0, delivered: 0, delayed: 0, lost: 0, copies: 0 };
  const rules: {
    /** Loses the first stored cell it returns true for (the relay said "stored"), then clears itself. */
    drop: ((p: Parcel) => boolean) | null;
    /** Refuses these deposits like a spent minute (as when the sender's minute went to its other contacts). */
    refuse: ((from: string, sealed: Uint8Array) => boolean) | null;
    duplicate: boolean;
    delayMs: number;
  } = { drop: null, refuse: null, duplicate: false, delayMs: 0 };
  const put = (p: Parcel) => boxes.set(p.to, [...(boxes.get(p.to) ?? []), p]);
  return {
    boxes,
    log,
    sizes,
    count,
    rules,
    deposit(from: string, cells: { peer: string; sealed: Uint8Array }[]) {
      count.uploads += 1;
      return cells.map((c) => {
        count.offered += 1;
        sizes.add(c.sealed.length);
        const recent = (accepted.get(from) ?? []).filter((at) => t.now - at < MINUTE_MS);
        accepted.set(from, recent);
        const spent = o.perMinute !== null && recent.length >= o.perMinute;
        if (spent && o.spentMinute === 'deferred') {
          count.deferred += 1;
          return { peer: c.peer, mailboxAck: false, deferred: true, holdUntil: recent[0] + MINUTE_MS };
        }
        if (spent || rules.refuse?.(from, c.sealed)) {
          count.refused += 1;
          if (isBulk(c.sealed)) count.refusedBulk += 1;
          return { peer: c.peer, mailboxAck: false, holdUntil: spent ? recent[0] + MINUTE_MS : t.now + MINUTE_MS };
        }
        recent.push(t.now);
        const p: Parcel = { n: log.length, from, to: c.peer, sealed: c.sealed, releaseAt: t.now + rules.delayMs, lost: false };
        log.push(p);
        count.stored += 1;
        count.storedBytes += c.sealed.length;
        if (rules.delayMs > 0) count.delayed += 1;
        if (rules.drop?.(p)) {
          rules.drop = null;
          p.lost = true;
          count.lost += 1;
        } else {
          put(p);
          if (rules.duplicate) {
            put({ ...p, releaseAt: p.releaseAt + 2 * STEP_MS }); // the copy arrives two rounds later, after what followed it
            count.copies += 1;
          }
        }
        return { peer: c.peer, mailboxAck: true, holdUntil: t.now + o.holdMs };
      });
    },
    collect(to: string): Parcel[] {
      const all = boxes.get(to) ?? [];
      const ready = all.filter((p) => p.releaseAt <= t.now);
      boxes.set(to, all.filter((p) => p.releaseAt > t.now));
      count.delivered += ready.length;
      return ready;
    },
    waiting: () => [...boxes.values()].reduce((n, q) => n + q.length, 0),
    nextRelease: () => [...boxes.values()].flat().reduce((m, p) => Math.min(m, p.releaseAt), Infinity),
  };
}


/** What a protocol gives the rig, per phone. */
export interface RigProtocol {
  /** The carrier's handler for the feature's tag. What it returns is kept in the phone's `results`. */
  receive(peer: string, body: Uint8Array): Promise<string>;
  /** The carrier's report that this contact was restored. What it returns is kept in `signals.grants`. */
  peerRestored(peer: string): Promise<string>;
  /** The carrier's report that the contact's phone acked a cell sent with a ref. */
  phoneAcked(peer: string): Promise<unknown>;
  /** Called each round for a phone whose `auto` is true: start what is due. */
  schedule?(linked: string[]): Promise<void>;
}

/** What the rig gives a protocol. */
export interface RigPorts {
  /** One carrier send per body; `onRecorded` hears which bodies the carrier recorded (a failure part way leaves the rest unrecorded). */
  send(peer: string, payloads: Uint8Array[], onRecorded?: (recorded: boolean[]) => void): Promise<void>;
  now(): number;
  rng(n: number): Uint8Array;
}

/** Builds a phone's protocol over fresh protocol rows. `again` = this phone was restored and its protocol rows are lost. */
export type MakeProtocol<X extends object> = (phone: RigPhone<X>, ports: RigPorts, again: boolean) => RigProtocol;

/** A phone of the rig; X is what the protocol's own test keeps on it. */
export type RigPhone<X extends object> = X & {
  me: string;
  carrier: UpdateCarrier;
  store: CarrierStore;
  device: CarrierDeviceStore;
  protocol: RigProtocol;
  linked: string[];
  /** Per (peer, body hash): how often the carrier handed that body to this phone's handler. */
  seen: Map<string, number>;
  results: string[];
  /** The scheduler: each round, the protocol starts what it says is due. */
  auto: boolean;
  /** Countdowns: the k-th coming event of that kind fails once (0 = none). `consumer` is for the protocol's own result consumer. */
  faults: { handlerBefore: number; send: number; consumer: number };
  /** How often each of those faults really fired. */
  fired: { handlerThrown: number; sendFailed: number; consumerThrown: number };
  /** What the carrier reported to this phone. */
  signals: { restored: number; relink: number; rowReset: number; phoneAcked: number; grants: string[] };
  sent: number;
  refs: number;
  /** When the carrier will hand over again after this phone's handler threw. */
  retryAt: number;
};

export interface Measure {
  label: string;
  reached: boolean;
  clean: boolean;
  roundsToGoal: number | null;
  msToGoal: number | null;
  roundsToClean: number | null;
  msToClean: number | null;
  rounds: number;
  ms: number;
  cells: Record<CellKind, number>;
  bulk: number;
  small: number;
  sealedBytes: number;
  uploads: number;
  offered: number;
  refused: number;
  refusedBulk: number;
  left: string;
}

export function makeWorld<X extends object>(o: WorldOptions & { feature: string; make: MakeProtocol<X> }) {
  const t: Clock = { now: START, mono: 0 };
  const opt = { perMinute: o.perMinute ?? null, holdMs: o.holdMs ?? 30 * DAY_MS, refs: o.refs ?? true, spentMinute: o.spentMinute ?? ('refused' as 'refused' | 'deferred') };
  const relay = makeRelay(t, opt);
  const keys = new Map<string, CarrierKeySets | null>();
  /** Every key a pair ever held, for opening the carrier's own markers when the cells are counted. */
  const pairKeys = new Map<string, Uint8Array[]>();
  const phones: RigPhone<X>[] = [];
  let serial = 0;

  /** A new carrier for this phone over fresh rows (a first start, or a restore: keys kept, rows gone), wired to the phone's protocol. */
  function carrierFor(p: RigPhone<X>, restoredAt: number | null) {
    const sealed = SEALED ? sealedSide(ownerOf(`${p.me}:${serial++}`)) : null;
    p.store = sealed ? serialized(sealed.store) : memoryCarrierStore();
    p.device = sealed ? serialized(sealed.device) : memoryDeviceStore();
    const repairs: CarrierRepairPorts = {
      canaryOpens: async () => true,
      resetRow: async () => 'absent',
      resetsAt: async () => [],
      noteReset: async () => undefined,
      rebaseResets: async () => undefined,
      restoredAt: async () => restoredAt,
    };
    const c = createUpdateCarrier({
      me: p.me,
      keys: async (peer) => keys.get(`${p.me}>${peer}`) ?? null,
      transport: { storedSize: testStoredSize, depositBatch: async (cells) => relay.deposit(p.me, cells) },
      store: p.store,
      device: p.device,
      repairs,
      gOf: async () => 0,
      now: () => t.now,
      mono: () => t.mono,
      features: [o.feature, ...(o.features ?? [])],
    });
    c.onDeliver(o.feature, async (m) => {
      const k = `${m.peer}:${bytesToHex(sha256(m.body))}`;
      p.seen.set(k, (p.seen.get(k) ?? 0) + 1);
      try {
        if (p.faults.handlerBefore > 0 && --p.faults.handlerBefore === 0) {
          p.fired.handlerThrown += 1;
          throw new Error('the handler failed before the protocol saw the cell (test)');
        }
        p.results.push(await p.protocol.receive(m.peer, m.body));
      } catch (e) {
        p.retryAt = t.now + RETRY_MS;
        throw e;
      }
    });
    c.onPeerRestored(async (peer) => {
      p.signals.restored += 1;
      p.signals.grants.push(await p.protocol.peerRestored(peer));
    });
    c.onPhoneAcked(async (peer) => {
      p.signals.phoneAcked += 1;
      await p.protocol.phoneAcked(peer);
    });
    c.onRelinkNeeded(async () => {
      p.signals.relink += 1;
    });
    c.onRowReset(async () => {
      p.signals.rowReset += 1;
    });
    p.carrier = c;
  }

  /** The send port a protocol gets: one carrier send per body ('bulk' class, the feature's tag, a ref unless refs is false). It says which bodies the carrier recorded. */
  const sendPort = (p: RigPhone<X>): RigPorts['send'] => async (peer, payloads, onRecorded) => {
    const rec = payloads.map(() => false);
    try {
      for (const [i, body] of payloads.entries()) {
        if (p.faults.send > 0 && --p.faults.send === 0) {
          p.fired.sendFailed += 1;
          throw new Error('the carrier could not record the send (test)');
        }
        p.refs += 1;
        await p.carrier.send({ peer, kind: 'bulk', feature: o.feature, body, ...(opt.refs ? { ref: `${o.feature}-${p.refs}` } : {}) });
        rec[i] = true;
        p.sent += 1;
      }
    } catch (e) {
      onRecorded?.(rec);
      throw e;
    }
    onRecorded?.(rec);
  };

  /** A new protocol for this phone over fresh protocol rows (`again` = after a restore that lost them). */
  function protocolFor(p: RigPhone<X>, again: boolean) {
    p.protocol = o.make(p, { send: sendPort(p), now: () => t.now, rng }, again);
  }

  function phone(me: string, extra: X): RigPhone<X> {
    const p = {
      ...extra,
      me, linked: [], seen: new Map(), results: [], auto: false,
      faults: { handlerBefore: 0, send: 0, consumer: 0 }, fired: { handlerThrown: 0, sendFailed: 0, consumerThrown: 0 },
      signals: { restored: 0, relink: 0, rowReset: 0, phoneAcked: 0, grants: [] },
      sent: 0, refs: 0, retryAt: 0,
    } as unknown as RigPhone<X>;
    carrierFor(p, null);
    protocolFor(p, false);
    phones.push(p);
    return p;
  }

  const setOf = (key: Uint8Array) => ({ key, passId: bytesToHex(key).slice(0, 32) });

  /** A pair key both phones hold as current (a first pass exchange). Nothing is said yet. */
  function link(x: RigPhone<X>, y: RigPhone<X>): Uint8Array {
    const key = rng(32);
    pairKeys.set(pairId(x.me, y.me), [key]);
    keys.set(`${x.me}>${y.me}`, { current: setOf(key), others: [] });
    keys.set(`${y.me}>${x.me}`, { current: setOf(key), others: [] });
    x.linked.push(y.me);
    y.linked.push(x.me);
    return key;
  }

  /** Both carriers are told the pair's keys changed (as the pass exchange tells them): each says hello at its next tick. */
  async function meet(x: RigPhone<X>, y: RigPhone<X>) {
    await x.carrier.keysChanged(y.me);
    await y.carrier.keysChanged(x.me);
  }

  /** A new pass exchange: these phones hold a new current key for the pair and keep the old one as the set they are leaving. */
  async function rekey(x: RigPhone<X>, y: RigPhone<X>, who: RigPhone<X>[] = [x, y], next: Uint8Array = rng(32)): Promise<Uint8Array> {
    const all = pairKeys.get(pairId(x.me, y.me))!;
    const old = all[0];
    if (!all.includes(next)) all.push(next);
    for (const p of who) {
      const peer = p === x ? y.me : x.me;
      keys.set(`${p.me}>${peer}`, { current: setOf(next), others: [{ ...setOf(old), state: 'leaving' }] });
      await p.carrier.keysChanged(peer);
    }
    return next;
  }

  /** This phone was restored: its pair keys are kept and its carrier rows are gone; it announces itself to every contact. */
  async function restore(p: RigPhone<X>, protocolRows: 'kept' | 'lost') {
    carrierFor(p, t.now);
    if (protocolRows === 'lost') protocolFor(p, true);
    for (const peer of p.linked) await p.carrier.announce(peer, t.now);
  }

  const rowOf = (p: RigPhone<X>, q: RigPhone<X>) => carrierRowId(q.me, pairKeyId(keys.get(`${p.me}>${q.me}`)!.current!.key));

  /** Both phones have taken the other's epoch on the pair's current key and addressed a marker to it. */
  async function epochsSet(x: RigPhone<X>, y: RigPhone<X>): Promise<boolean> {
    for (const [p, q] of [[x, y], [y, x]]) {
      const st = await p.store.getRow(rowOf(p, q));
      if (!st?.recvEpoch || !st.opened) return false;
    }
    return true;
  }

  /** What any carrier row still holds or owes, and what waits at the relay: '' when nothing does. */
  async function unsettled(): Promise<string> {
    const parts: string[] = [];
    for (const p of phones) {
      for (const id of await p.store.rows()) {
        const st = await p.store.getRow(id);
        if (!st || st.ended) continue;
        const updates = st.out.filter((e) => !e.marker).length;
        const bits = [
          updates > 0 ? `${updates} unacked` : '', st.out.length > updates ? 'marker unacked' : '', st.held.length > 0 ? `${st.held.length} held` : '',
          (st.inbox?.length ?? 0) > 0 ? `${st.inbox!.length} not handed over` : '', st.ackOwedAt !== null ? 'ack owed' : '',
          (st.ackedOwed?.length ?? 0) > 0 ? `${st.ackedOwed!.length} reports owed` : '',
        ].filter((x) => x !== '');
        if (bits.length > 0) parts.push(`${p.me.slice(0, 2)}>${id.slice(0, 2)}: ${bits.join(', ')}`);
      }
    }
    if (relay.waiting() > 0) parts.push(`relay: ${relay.waiting()} waiting`);
    return parts.join('; ');
  }

  /** The earliest time anything is due: a carrier row, a hand-over after a throw, a cell the relay is still keeping back. */
  async function nextDue(): Promise<number> {
    let due = relay.nextRelease();
    for (const p of phones) {
      if (p.retryAt > t.now) due = Math.min(due, p.retryAt);
      for (const id of await p.store.rows()) {
        const st = await p.store.getRow(id);
        if (st) due = Math.min(due, dueOf(st));
      }
    }
    return due;
  }

  /** The scheduler the wiring will have: the protocol starts what it says is due. */
  async function schedule(p: RigPhone<X>) {
    await p.protocol.schedule?.(p.linked);
  }

  /** One round: the clock moves to `at` (default one second on), every phone ticks, then every phone fetches. Returns whether anything moved. */
  async function round(at = t.now + STEP_MS): Promise<boolean> {
    t.mono += at - t.now;
    t.now = at;
    const before = relay.count.offered + relay.count.delivered;
    for (const p of phones) {
      if (p.auto) await schedule(p);
      await p.carrier.tick(t.now);
    }
    for (const p of phones) for (const parcel of relay.collect(p.me)) await p.carrier.receive(parcel.from, parcel.sealed, t.now);
    return relay.count.offered + relay.count.delivered !== before;
  }

  async function kindOf(p: Parcel): Promise<CellKind> {
    if (isBulk(p.sealed)) return 'bulk';
    for (const key of pairKeys.get(pairId(p.from, p.to)) ?? []) {
      const pt = await openBlob(deriveRestoreKey(key, p.from, p.to), p.sealed);
      const inner = pt && decodeInner(pt);
      const m = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
      if (!m || m.length !== 64) continue;
      const zero = (i: number) => m.subarray(16 * i, 16 * i + 16).every((x) => x === 0);
      if (zero(1)) return 'hello'; // addressed to no epoch
      if (!zero(3)) return 'answer'; // puts a challenge to the epoch it is addressed to
      return zero(2) ? 'marker' : 'proof';
    }
    return 'ack'; // the only other small cell here: every protocol cell is bulk
  }

  /**
   * Runs `begin`, then rounds until `goal` holds and nothing is left unsettled, or until nothing can move any more, or `patienceMs` of fake time
   * has gone. Measures the rounds and fake time to the goal and to settled rows, and counts every cell the relay stored meanwhile by size class
   * and kind.
   */
  async function phase(label: string, goal: () => boolean | Promise<boolean>, patienceMs = 2 * HOUR_MS, begin?: () => Promise<void>): Promise<Measure> {
    const start = t.now;
    const c0 = { ...relay.count };
    const log0 = relay.log.length;
    if (begin) await begin(); // what starts the phase (a run, a nudge) is counted with it
    let rounds = 0;
    let idle = false;
    let goalAt: { rounds: number; ms: number } | null = null;
    let cleanAt: { rounds: number; ms: number } | null = null;
    while (rounds < MAX_ROUNDS) {
      if (goalAt === null && (await goal())) goalAt = { rounds, ms: t.now - start };
      if (goalAt !== null && (await unsettled()) === '') {
        cleanAt = { rounds, ms: t.now - start };
        break;
      }
      let next = t.now + STEP_MS;
      if (idle) {
        const due = await nextDue();
        if (due === Infinity) break; // nothing will ever move again
        next = Math.max(next, due);
      }
      if (next - start > patienceMs) break;
      idle = !(await round(next));
      rounds += 1;
    }
    const cells: Record<CellKind, number> = { bulk: 0, hello: 0, answer: 0, proof: 0, marker: 0, ack: 0 };
    for (const p of relay.log.slice(log0)) cells[await kindOf(p)] += 1;
    const m: Measure = {
      label, reached: goalAt !== null, clean: cleanAt !== null,
      roundsToGoal: goalAt?.rounds ?? null, msToGoal: goalAt?.ms ?? null, roundsToClean: cleanAt?.rounds ?? null, msToClean: cleanAt?.ms ?? null,
      rounds, ms: t.now - start, cells, bulk: cells.bulk, small: relay.log.length - log0 - cells.bulk,
      sealedBytes: relay.count.storedBytes - c0.storedBytes, uploads: relay.count.uploads - c0.uploads, offered: relay.count.offered - c0.offered,
      refused: relay.count.refused - c0.refused, refusedBulk: relay.count.refusedBulk - c0.refusedBulk, left: await unsettled(),
    };
    return m;
  }

  return { t, opt, relay, keys, phones, phone, link, meet, rekey, restore, epochsSet, unsettled, round, phase, schedule };
}
