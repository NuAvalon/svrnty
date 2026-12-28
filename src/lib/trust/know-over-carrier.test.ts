// src/lib/trust/know-over-carrier.test.ts
// The Know engine run over the REAL update carrier (know-engine.test.ts uses a queue for the carrier; the carrier's suites use text bodies).
//
// THE RIG (src/lib/carrier/carrier-relay-test-kit.ts holds it; the Know engine is the protocol on top): two (then three) phones. Each has a real carrier (real seals under a per-pair key drawn here, a real first contact: no seeded
// epochs) over the in-memory store, or over the sealed store with CARRIER_STORE=sealed, and a real Know engine whose `send` port is the
// carrier's send (one call per cell, 'bulk' class, the 'know' tag) and whose `receive` is the carrier's handler for that tag. The carrier's
// restore and phone-ack reports go to the engine calls its header names for them. A RELAY the test controls passes sealed cells between
// mailboxes, counts them by size class, and can delay, lose one cell it said it stored, duplicate, or refuse past a per-sender rate (a
// deposit past N in a rolling minute is refused with the time the minute frees). ONE fake clock drives every phone.
//
// A ROUND = the clock moves one second, every phone ticks, then every phone fetches its mailbox. When a round moved nothing, the clock jumps
// to the earliest time a row or the relay has something due (dueOf), so a wait of a minute or of the relay's hold time costs one round.
//
// Every test asserts the END STATE: each phone holds exactly the shared set its own run could find, no carrier row holds anything unacked,
// held or owed, and no handler saw a body twice. Where today's end state is something else, the test says what it is in plain words and
// asserts that instead. The counts (cells by size class and kind, sealed bytes, rounds, fake seconds) are appended as JSON lines to the
// folder named by KNOW_OVER_CARRIER_OUT when it is set: all of them are MEASURED IN MEMORY OVER THE REAL CARRIER, WITH A FAKE RELAY.
//
// Run: npx tsx --test src/lib/trust/know-over-carrier.test.ts            (again with CARRIER_STORE=sealed)
//      KNOW_OVER_CARRIER_SIZES=60,150,300,600,1200 runs the first table for every book size (the default stops at 300: the two largest
//      take about a minute each of curve work).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { sha256 } from '@noble/hashes/sha2.js';
import { maxPayload } from '../carrier/body-frame';
import { RETRY_MS } from '../carrier/update-carrier';
import {
  DAY_MS,
  HOUR_MS,
  MINUTE_MS,
  STORE,
  isBulk,
  makeWorld as makeRigWorld,
  type Measure,
  type Parcel,
  type RigPhone,
  type RigPorts,
  type RigProtocol,
  type WorldOptions,
} from '../carrier/carrier-relay-test-kit';
import { KNOW_CELL_PAYLOAD_MAX, KNOW_POINTS_PER_CELL } from './know-batch';
import { bucketFor, createKnowEngine, knowCandidates, memoryKnowRunStore, type KnowEngine, type OverlapKind } from './know-engine';
import { dhPsiX25519 } from './know-scheme';

const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const C = 'c3'.repeat(32);
const KNOW_TAG = 'know';
const OUT = process.env.KNOW_OVER_CARRIER_OUT;
const SIZES = (process.env.KNOW_OVER_CARRIER_SIZES ?? '60,150,300').split(',').map(Number);
const fp = (i: number) => i.toString(16).padStart(64, '0');
const cellsOf = (points: number) => Math.ceil(points / KNOW_POINTS_PER_CELL);

/** What the Know engine's tests keep on a phone of the rig. */
interface KnowSide {
  engine: KnowEngine;
  runs: ReturnType<typeof memoryKnowRunStore>;
  book: string[];
  /** What this phone holds as learned from each peer: a full run replaces it, a delta adds to it, a nudge empties it. */
  learned: Map<string, Set<string>>;
  overlaps: { peer: string; kind: OverlapKind; n: number }[];
  /** Additions waiting for a delta, per peer (the caller's list in KnowEngine.due). */
  pending: Map<string, string[]>;
}
type Phone = RigPhone<KnowSide>;

/** A new engine for this phone over fresh run rows, as the rig's protocol. */
function knowProtocol(p: Phone, ports: RigPorts, again: boolean): RigProtocol {
  if (again) p.learned.clear();
  p.runs = memoryKnowRunStore();
  p.engine = createKnowEngine({
    owner: p.me,
    scheme: dhPsiX25519,
    rng: ports.rng,
    now: ports.now,
    isLatched: async () => false,
    isLinked: async (peer) => p.linked.includes(peer),
    inRevealSet: async () => true,
    knowInputFor: async () => ({ kind: 'real', contacts: p.book }),
    // The same test token as the engine's own tests (32 bytes from the id), so the phones' tokens agree.
    tokenFor: async (person) => sha256(new TextEncoder().encode(`test token of ${person}`)),
    bookSize: async () => p.book.length,
    send: ports.send,
    store: p.runs,
    orderKey: ports.rng(32),
    firstWavePairsPerDay: Infinity,
    fullRefreshMs: 30 * DAY_MS,
  });
  p.engine.onOverlap(async (peer, overlap, kind) => {
    p.overlaps.push({ peer, kind, n: overlap.length });
    if (p.faults.consumer > 0 && --p.faults.consumer === 0) {
      p.fired.consumerThrown += 1;
      throw new Error('the overlap consumer failed (test)');
    }
    if (kind === 'delta') p.learned.set(peer, new Set([...(p.learned.get(peer) ?? []), ...overlap]));
    else p.learned.set(peer, new Set(overlap)); // a full run replaces; 'withdrawn' comes with an empty overlap
  });
  return {
    receive: (peer, body) => p.engine.receive(peer, body),
    peerRestored: (peer) => p.engine.peerRestored(peer),
    phoneAcked: (peer) => p.engine.phoneAcked(peer),
    // The scheduler the wiring will have: start what the engine says is due (a full run, or a delta for pending additions).
    schedule: async (linked) => {
      for (const d of await p.engine.due(linked, p.pending, 0)) {
        const r = await p.engine.start(d.peer, d.kind, p.pending.get(d.peer));
        if (r === 'started' && d.kind === 'delta') p.pending.delete(d.peer);
      }
    },
  };
}

/** The rig with the Know engine on every phone. */
function makeWorld(o: WorldOptions = {}) {
  const w = makeRigWorld<KnowSide>({ ...o, feature: KNOW_TAG, make: knowProtocol });
  const phone = (me: string, book: string[]): Phone => w.phone(me, { book: [...book], learned: new Map(), overlaps: [], pending: new Map() } as unknown as KnowSide);
  return { ...w, phone };
}

type World = ReturnType<typeof makeWorld>;

// ── what the tests read and assert ───────────────────────────────────────────────────────────────────────────────────────────

/** A book of `size`: a third shared with every other book made here, the rest this phone's own. Neither end of any pair is in it. */
function bookOf(size: number, own: number): string[] {
  const shared = Math.floor(size / 3);
  return [...Array.from({ length: shared }, (_, i) => fp(0x100000 + i)), ...Array.from({ length: size - shared }, (_, i) => fp(own * 0x1000000 + i))];
}

/** What x's own run toward y can find: x's candidates that y's book holds too. */
function shared(x: Phone, y: Phone): string[] {
  const theirs = new Set(knowCandidates(y.book, y.me, x.me));
  return knowCandidates(x.book, x.me, y.me).filter((c) => theirs.has(c)).sort();
}

/** What x holds as shared with y now: what its runs learned, less anything it has since removed from its own book. */
function held(x: Phone, y: Phone): string[] {
  const mine = new Set(x.book);
  return [...(x.learned.get(y.me) ?? [])].filter((c) => mine.has(c)).sort();
}

const done = (p: Phone, peer: Phone, kind: OverlapKind) => p.overlaps.filter((o) => o.peer === peer.me && o.kind === kind).length;
const twice = (p: Phone) => [...p.seen.values()].filter((n) => n > 1).length;

/** The n-th bulk cell `from` deposits for `to` from now on. */
function nthBulk(from: string, to: string, n: number): (p: Parcel) => boolean {
  let seen = 0;
  return (p) => p.from === from && p.to === to && isBulk(p.sealed) && ++seen === n;
}

/** THE END STATE: each named side holds exactly what its own run could find; nothing is unacked, held or owed; no handler saw a body twice. */
async function assertEndState(w: World, views: [Phone, Phone][], bodiesTwice = 0) {
  for (const [x, y] of views) assert.deepEqual(held(x, y), shared(x, y), `${x.me.slice(0, 2)} holds the set it shares with ${y.me.slice(0, 2)}`);
  assert.equal(await w.unsettled(), '', 'no carrier row holds anything unacked, held or owed, and nothing waits at the relay');
  assert.equal(allTwice(w), bodiesTwice, 'bodies a handler saw more than once');
}

const allTwice = (w: World) => w.phones.reduce((n, p) => n + twice(p), 0);

/** One line of the fault table. */
function fault(name: string, w: World, m: Measure, extra: Record<string, unknown> = {}) {
  record('faults', { case: name, twice: allTwice(w), ...extra }, m);
}

/** One line of a table: every number in it is measured in memory over the real carrier, with a fake relay. */
function record(table: string, row: Record<string, unknown>, m?: Measure) {
  if (!OUT) return;
  const line = { table, label: 'measured in memory over the real carrier, fake relay', store: STORE, ...row, ...(m ?? {}) };
  appendFileSync(join(OUT, `know-over-carrier-${STORE}.jsonl`), `${JSON.stringify(line)}\n`);
}

/** Two phones that hold a pair key and have finished the first contact (each took the other's epoch): nothing else has been said. */
async function met(size: number, o: WorldOptions = {}) {
  const w = makeWorld(o);
  const a = w.phone(A, bookOf(size, 0xa));
  const b = w.phone(B, bookOf(size, 0xb));
  w.link(a, b);
  await w.meet(a, b);
  const m = await w.phase('first contact', () => w.epochsSet(a, b));
  assert.ok(m.reached && m.clean, `the first contact comes to rest (${m.left})`);
  return { w, a, b, first: m };
}

/** A full run from x toward y, started now, pumped until x has its result. */
async function fullRun(w: World, x: Phone, y: Phone, label: string, patienceMs?: number): Promise<Measure> {
  const before = done(x, y, 'full');
  return w.phase(label, () => done(x, y, 'full') > before, patienceMs, async () => {
    assert.equal(await x.engine.start(y.me, 'full'), 'started');
  });
}

// ── the two modules' sizes agree ─────────────────────────────────────────────────────────────────────────────────────────────

test('SIZES: a Know cell fits the carrier\'s bulk class, and the relay only ever sees the two sealed sizes', async () => {
  assert.ok(KNOW_CELL_PAYLOAD_MAX <= maxPayload('bulk'), 'the largest Know cell fits one bulk body');
  const { w, a, b } = await met(60);
  await fullRun(w, a, b, 'run');
  await w.phase('nudge', () => b.results.includes('nudged'), undefined, async () => {
    assert.equal(await a.engine.nudge(B), 'sent');
  });
  assert.equal(w.relay.sizes.size, 2, 'two sealed sizes: the small class and the bulk class');
  const [small, bulk] = [...w.relay.sizes].sort((x, y) => x - y);
  record('sizes', { smallSealedBytes: small, bulkSealedBytes: bulk, pointsPerCell: KNOW_POINTS_PER_CELL, knowPayloadMax: KNOW_CELL_PAYLOAD_MAX, bulkPayloadMax: maxPayload('bulk') });
  // A nudge is one cell with one filler point, and it travels in the bulk class like every Know cell.
  const last = w.relay.log.filter((p) => p.from === A && isBulk(p.sealed)).pop()!;
  assert.equal(last.sealed.length, bulk);
});

// ── 1 and 2: first contact, a full run each way, an addition, a removal ──────────────────────────────────────────────────────

for (const size of SIZES) {
  for (const perMinute of [null, 8]) {
    const rate = perMinute === null ? 'no limit' : `${perMinute} deposits a minute`;
    test(`BOOK OF ${size}, ${rate}: first contact, a full run each way, one addition answered by a delta, one removal answered by a nudge and the peer's full run`, async () => {
      const w = makeWorld({ perMinute });
      const a = w.phone(A, bookOf(size, 0xa));
      const b = w.phone(B, bookOf(size, 0xb));
      w.link(a, b);
      const ctx = { book: size, bucket: bucketFor(size), rate };
      const strict = perMinute === null; // with no limit every phase must also leave the rows settled
      const check = (m: Measure) => {
        record('sequence', ctx, m);
        assert.ok(m.reached, `${m.label}: reached (${m.left})`);
        if (strict) assert.ok(m.clean, `${m.label}: the rows settle (${m.left})`);
      };

      await w.meet(a, b);
      check(await w.phase('first contact', () => w.epochsSet(a, b)));

      const ab = await fullRun(w, a, b, 'full run, first way');
      check(ab);
      const ba = await fullRun(w, b, a, 'full run, second way');
      check(ba);
      assert.deepEqual([held(a, b), held(b, a)], [shared(a, b), shared(b, a)]);
      if (strict) {
        // The engine's own cells: the initiate stream one way, the reblinded and answer streams back.
        const cells = cellsOf(bucketFor(size)!);
        assert.equal(ab.bulk, 3 * cells);
        assert.equal(ba.bulk, 3 * cells);
      }

      // ONE ADDITION: a contact the peer already has. The scheduler sends a delta (one 64-point batch).
      const added = b.book.find((c) => !a.book.includes(c))!;
      const delta = await w.phase('one addition: a delta', () => done(a, b, 'delta') === 1, undefined, async () => {
        a.book.push(added);
        a.pending.set(B, [added]);
        a.auto = true;
        b.auto = true;
      });
      check(delta);
      assert.ok(held(a, b).includes(added), 'the adder learns the new contact is shared');
      if (strict) assert.equal(delta.bulk, 1 + 1 + cellsOf(bucketFor(size)!), 'one initiate cell, one reblinded cell, and the responder\'s whole answer stream');

      // ONE REMOVAL: a contact both hold. One nudge; the peer drops what it learned and runs full again under the nudge's id.
      const removed = shared(a, b)[0];
      const nudge = await w.phase('one removal: a nudge and the peer\'s full run', () => done(b, a, 'withdrawn') === 1 && done(b, a, 'full') === 2, undefined, async () => {
        a.book = a.book.filter((c) => c !== removed);
        assert.equal(await a.engine.nudge(B), 'sent');
      });
      check(nudge);
      if (strict) assert.equal(nudge.bulk, 1 + 3 * cellsOf(bucketFor(size)!));
      a.auto = false;
      b.auto = false;

      // Whatever a refused deposit left unacked is given the relay's whole hold time to come to rest.
      const rest = await w.phase('rest', () => true, 40 * DAY_MS);
      record('sequence', ctx, rest);
      assert.ok(!held(a, b).includes(removed) && !held(b, a).includes(removed));
      await assertEndState(w, [[a, b], [b, a]]);
    });
  }
}

// ── 3: faults ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

for (const c of [
  { what: 'the first cell of the initiate stream', size: 150, from: A, to: B, nth: 1, holdMs: 30 * DAY_MS },
  { what: 'a middle cell of the answer', size: 150, from: B, to: A, nth: 2, holdMs: 30 * DAY_MS },
  { what: 'the last cell of the answer', size: 150, from: B, to: A, nth: 4, holdMs: 30 * DAY_MS },
  { what: 'the last cell of the answer, with a relay that holds for an hour', size: 150, from: B, to: A, nth: 4, holdMs: HOUR_MS },
  { what: 'the first cell of a ten-cell answer', size: 600, from: B, to: A, nth: 1, holdMs: 30 * DAY_MS },
]) {
  test(`FAULT, a cell lost once by the relay: ${c.what} (book of ${c.size}): the run still finishes and the rows settle`, async () => {
    const { w, a, b } = await met(c.size, { holdMs: c.holdMs });
    w.relay.rules.drop = nthBulk(c.from, c.to, c.nth);
    const m = await fullRun(w, a, b, c.what, 40 * DAY_MS);
    fault(`lost once: ${c.what}`, w, m, { book: c.size, holdMs: c.holdMs, lost: w.relay.count.lost });
    assert.equal(w.relay.count.lost, 1);
    assert.ok(m.reached, `the run finishes (${m.left})`);
    await assertEndState(w, [[a, b]]);
  });
}

test('FAULT, every cell delivered twice (the copy two rounds late): each run finishes once and no handler sees a body twice', async () => {
  const w = makeWorld();
  w.relay.rules.duplicate = true;
  const a = w.phone(A, bookOf(150, 0xa));
  const b = w.phone(B, bookOf(150, 0xb));
  w.link(a, b);
  await w.meet(a, b);
  const steps = [await w.phase('first contact', () => w.epochsSet(a, b)), await fullRun(w, a, b, 'first way'), await fullRun(w, b, a, 'second way')];
  for (const m of steps) {
    fault(`every cell twice: ${m.label}`, w, m, { book: 150, copies: w.relay.count.copies });
    assert.ok(m.reached && m.clean, `${m.label}: ${m.left}`);
  }
  assert.ok(w.relay.count.copies > 0);
  assert.deepEqual([done(a, b, 'full'), done(b, a, 'full')], [1, 1]);
  await assertEndState(w, [[a, b], [b, a]]);
});

test('DELAY, every cell kept back 45 seconds by the relay: the first contact and a run each way finish, only later', async () => {
  const w = makeWorld();
  w.relay.rules.delayMs = 45_000;
  const a = w.phone(A, bookOf(150, 0xa));
  const b = w.phone(B, bookOf(150, 0xb));
  w.link(a, b);
  await w.meet(a, b);
  const steps = [await w.phase('first contact', () => w.epochsSet(a, b)), await fullRun(w, a, b, 'first way'), await fullRun(w, b, a, 'second way')];
  for (const m of steps) {
    fault(`every cell 45 s late: ${m.label}`, w, m, { book: 150 });
    assert.ok(w.relay.count.delayed > 0, 'the fault fired: cells were kept back');
    assert.ok(m.reached && m.clean, `${m.label}: ${m.left}`);
  }
  await assertEndState(w, [[a, b], [b, a]]);
});

for (const cold of [true, false]) {
  test(`FAULT, both phones start a run toward each other in the same tick, ${cold ? 'before any first contact' : 'after the first contact'}: both runs finish`, async () => {
    const w = cold ? makeWorld() : null;
    const pair = w ? { w, a: w.phone(A, bookOf(150, 0xa)), b: w.phone(B, bookOf(150, 0xb)) } : await met(150);
    const { a, b } = pair;
    if (w) w.link(a, b);
    const m = await pair.w.phase('both at once', () => done(a, b, 'full') === 1 && done(b, a, 'full') === 1, undefined, async () => {
      assert.equal(await a.engine.start(B, 'full'), 'started');
      assert.equal(await b.engine.start(A, 'full'), 'started');
    });
    fault(`both start in one tick, ${cold ? 'cold' : 'after first contact'}`, pair.w, m, { book: 150 });
    assert.ok(m.reached && m.clean, m.left);
    await assertEndState(pair.w, [[a, b], [b, a]]);
  });
}

// A restore, as the carrier's restore tests make one: the pair keys are kept, the carrier rows (each with its epoch) are gone, and the
// restored phone announces itself. The Know run rows are a separate store: both cases are run.
for (const c of [
  { what: 'the initiator restores while its initiate cells wait in the mailbox', who: 'a', answered: false, twice: 0 },
  { what: 'the initiator restores while the answer waits in the mailbox', who: 'a', answered: true, twice: 0 },
  { what: 'the responder restores while the initiate cells wait in its mailbox', who: 'b', answered: false, twice: 0 },
  { what: 'the responder restores after it answered, while the answer waits in the mailbox', who: 'b', answered: true, twice: -1 },
] as const) {
  test(`FAULT, a run in flight across a restore (run rows kept): ${c.what}: the run finishes`, async () => {
    const { w, a, b } = await met(150);
    const m = await w.phase(c.what, () => done(a, b, 'full') === 1, undefined, async () => {
      assert.equal(await a.engine.start(B, 'full'), 'started');
      if (c.answered) await w.round(); // the responder fetches, answers, and has not acked yet
      await w.restore(c.who === 'a' ? a : b, 'kept');
    });
    fault(`restore: ${c.what}`, w, m, { book: 150, restoredReports: [a.signals.restored, b.signals.restored], grants: [...a.signals.grants, ...b.signals.grants] });
    assert.ok(m.reached, `the run finishes (${m.left})`);
    assert.deepEqual(held(a, b), shared(a, b));
    assert.equal(await w.unsettled(), '');
    if (c.twice >= 0) assert.equal(allTwice(w), c.twice, 'bodies a handler saw more than once');
  });
}

test('FAULT, the initiator restores and its run rows are lost too: it runs again, and the responder answers a second full run inside 14 days because the carrier reported the restore', async () => {
  const { w, a, b } = await met(150);
  const m = await w.phase('restore, run rows lost, run again', () => done(a, b, 'full') === 1, undefined, async () => {
    assert.equal(await a.engine.start(B, 'full'), 'started');
    await w.round(); // the responder answered the first run: its 14-day full-run cap is spent
    await w.restore(a, 'lost');
    assert.equal(await a.engine.start(B, 'full'), 'started');
  });
  fault('restore: initiator, run rows lost, runs again', w, m, { book: 150, restoredReports: [a.signals.restored, b.signals.restored], grants: b.signals.grants });
  assert.ok(m.reached, `the second run is answered (${m.left})`);
  assert.deepEqual(b.signals.grants, ['granted']);
  await assertEndState(w, [[a, b]]);
});

test('FAULT, the initiator restores while one initiate cell the relay refused still waits in its row (run rows kept): restored() withdraws the open run, and a new run completes the same day', async () => {
  const { w, a, b } = await met(300);
  w.opt.perMinute = 2; // three initiate cells: the relay takes two and refuses the third for a minute
  await w.round(w.t.now + 2 * MINUTE_MS);
  const m = await w.phase('restore with a refused cell waiting, then restored() and a new run', () => done(a, b, 'full') === 1, 2 * HOUR_MS, async () => {
    assert.equal(await a.engine.start(B, 'full'), 'started');
    assert.equal(w.relay.count.refusedBulk, 1);
    await w.restore(a, 'kept');
    assert.equal(await a.engine.restored([B]), 1, 'the open run is withdrawn');
    assert.notEqual(await a.engine.runState(B, false), 'running');
    assert.equal(await a.engine.start(B, 'full'), 'started', 'a new session');
  });
  fault('restore: initiator, one refused cell still in its row, then restored()', w, m, { book: 300 });
  assert.ok(m.reached, m.left);
  assert.ok(m.msToGoal! < DAY_MS, 'the same day');
  assert.equal(done(a, b, 'withdrawn'), 1, 'the withdrawn run was reported once');
  assert.deepEqual(held(a, b), shared(a, b));
});

for (const c of [
  { what: 'both phones at once, while the initiate cells wait in the mailbox', answered: false, staggered: false },
  { what: 'both phones at once, while the answer waits in the mailbox', answered: true, staggered: false },
  { what: 'the initiator five rounds before the responder, while the initiate cells wait in the mailbox', answered: false, staggered: true },
]) {
  test(`FAULT, a run in flight across a key-set change: ${c.what}: the run finishes on the new set`, async () => {
    const { w, a, b } = await met(150);
    const m = await w.phase(c.what, () => done(a, b, 'full') === 1, undefined, async () => {
      assert.equal(await a.engine.start(B, 'full'), 'started');
      if (c.answered) await w.round();
      const next = await w.rekey(a, b, c.staggered ? [a] : [a, b]);
      if (c.staggered) {
        for (let i = 0; i < 5; i++) await w.round();
        await w.rekey(a, b, [b], next);
      }
    });
    fault(`key-set change: ${c.what}`, w, m, { book: 150, results: [a.results.join(','), b.results.join(',')] });
    assert.ok(m.reached, `the run finishes (${m.left})`);
    assert.deepEqual(held(a, b), shared(a, b));
    assert.equal(await w.unsettled(), '');
    assert.equal(done(a, b, 'full'), 1, 'one result, whatever was handed over twice');
  });
}

test('FAULT, the handler throws once before the engine sees a cell (the last initiate cell; a middle answer cell): the carrier hands the cell over again a minute later and the run finishes', async () => {
  for (const who of ['responder', 'initiator'] as const) {
    const { w, a, b } = await met(150);
    (who === 'responder' ? b : a).faults.handlerBefore = 2;
    const m = await fullRun(w, a, b, `the ${who}'s handler throws once`);
    fault(`handler throws once before the engine (${who})`, w, m, { book: 150 });
    assert.equal((who === 'responder' ? b : a).fired.handlerThrown, 1, 'the fault fired');
    assert.ok(m.reached && m.clean, m.left);
    assert.ok(m.msToGoal! >= RETRY_MS, 'handed over again after the carrier\'s retry time');
    await assertEndState(w, [[a, b]], 1); // the one body handed over again
  }
});

test('FAULT, the send port fails once while the responder answers a run of two initiate cells: the answer is stored unsent, the last cell handed over again sends it, and the run completes', async () => {
  const { w, a, b } = await met(150);
  b.faults.send = 1;
  const m = await fullRun(w, a, b, 'the stored answer goes out when the last cell comes again');
  fault('send fails once while answering (2 initiate cells)', w, m, { book: 150, results: b.results.join(',') });
  assert.equal(b.fired.sendFailed, 1, 'the fault fired');
  assert.ok(m.reached && m.clean, m.left);
  const row = (await b.runs.get(A))!;
  assert.equal(row.answered.length, 1, 'one answer, stored once');
  assert.equal(row.answered[0].unsent, undefined, 'and marked recorded');
  assert.notEqual(row.caps.lastFullAt, null, 'the 14-day cap charged once, for that answer');
  await assertEndState(w, [[a, b]], 1);
  assert.deepEqual(held(a, b), shared(a, b));
});

test('FAULT, the send port fails once while the responder answers a run of ONE initiate cell: the cell handed over again is the whole run, and the stored answer goes out', async () => {
  const { w, a, b } = await met(60);
  b.faults.send = 1;
  const m = await fullRun(w, a, b, 'the stored answer goes out a minute later');
  fault('send fails once while answering (1 initiate cell)', w, m, { book: 60, results: b.results.join(',') });
  assert.equal(b.fired.sendFailed, 1, 'the fault fired');
  assert.ok(m.reached && m.clean, m.left);
  await assertEndState(w, [[a, b]], 1);
});

test('FAULT, the overlap consumer throws once when the run completes: the result stays owed in the run row and arrives on the next call into the engine (the cell handed over again), once', async () => {
  const { w, a, b } = await met(150);
  a.faults.consumer = 1;
  const m = await w.phase('the result arrives', () => a.learned.has(B), 2 * HOUR_MS, async () => {
    assert.equal(await a.engine.start(B, 'full'), 'started');
  });
  fault('overlap consumer throws once', w, m, { book: 150, results: a.results.join(',') });
  assert.equal(a.fired.consumerThrown, 1, 'the fault fired');
  assert.equal(m.reached, true);
  assert.equal(a.overlaps.filter((o) => o.peer === B && o.kind === 'full').length, 2, 'handed over twice: the throw, then the owed report');
  assert.deepEqual([...a.learned.get(B)!].sort(), shared(a, b).sort());
  assert.equal((await a.runs.get(B))?.reportsOwed?.length ?? 0, 0, 'nothing owed once the handler returned');
  assert.equal(await a.engine.runState(B, false), 'done');
  assert.equal(await w.unsettled(), '');
});

test('FAULT, a nudge whose phone ack the relay refused is still tracked when the pair\'s key set changes: handed over a second time on the new set, it is ignored as one already run under, and the rerun stands', async () => {
  const { w, a, b } = await met(150);
  await fullRun(w, a, b, 'first way');
  await fullRun(w, b, a, 'second way');
  b.auto = true;
  // The nudged phone's small cells are refused for a while, as when its minute is used up by its other contacts: its phone acks are lost.
  w.relay.rules.refuse = (from, sealed) => from === B && !isBulk(sealed);
  const first = await w.phase('nudge and rerun, the acks refused', () => done(b, a, 'full') === 2, HOUR_MS, async () => {
    assert.equal(await a.engine.nudge(B), 'sent');
  });
  w.relay.rules.refuse = null;
  assert.ok(w.relay.count.refused > 0, 'the fault fired: acks were refused');
  fault('nudge twice: nudge and rerun with the acks refused', w, first, { book: 150 });
  assert.ok(first.reached, first.left);
  assert.deepEqual(held(b, a), shared(b, a));
  assert.match(first.left, /^a1>b2: 5 unacked; b2>a1: ack owed$/, 'the nudge and the four answer cells are still tracked by their sender, and the refused ack is owed again');
  const m = await w.phase('then a key-set change', async () => (await w.unsettled()) === '', 2 * HOUR_MS, async () => {
    await w.rekey(a, b);
  });
  fault('nudge twice: then a key-set change', w, m, { book: 150, results: [a.results.slice(-4).join(','), b.results.slice(-6).join(',')] });
  // The five tracked cells move to the new set and are handed over again. The nudge comes a second time with an id its receiver already
  // ran under: it is ignored, so the finished rerun stands, nothing is withdrawn again and no run is left open.
  assert.ok(m.reached, m.left);
  assert.equal(done(b, a, 'withdrawn'), 1, 'withdrawn once, by the first nudge');
  assert.equal(done(b, a, 'full'), 2, 'no third run');
  assert.deepEqual(held(b, a), shared(b, a));
  assert.notEqual(await b.engine.runState(A, false), 'running');
});

test('FAULT, a phone ack the relay refuses (the acker had just used its minute): it is owed again and goes when the minute frees, so the cells it acks are never sent again and the rows settle within the run', async () => {
  const { w, a, b } = await met(150);
  w.opt.perMinute = 4; // the responder's four answer cells use its whole minute; the ack it owes for the initiate cells is its fifth deposit
  await w.round(w.t.now + 2 * MINUTE_MS);
  const m = await fullRun(w, a, b, 'run with the ack refused');
  fault('phone ack refused by the rate limit', w, m, { book: 150 });
  assert.ok(m.reached && m.clean, m.left);
  assert.equal(m.bulk, 3 * cellsOf(bucketFor(150)!), 'no initiate cell went again');
  assert.ok(m.refused >= 1, 'the ack was refused once');
  await assertEndState(w, [[a, b]]);
});

// ── three phones ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

for (const perMinute of [null, 8]) {
  const rate = perMinute === null ? 'no limit' : `${perMinute} deposits a minute`;
  test(`THREE PHONES, ${rate}: every pair runs both ways from a cold start in the same tick; each of the six results is the pair's own`, async () => {
    const w = makeWorld({ perMinute });
    const [a, b, c] = [w.phone(A, bookOf(150, 0xa)), w.phone(B, bookOf(150, 0xb)), w.phone(C, bookOf(150, 0xc))];
    w.link(a, b);
    w.link(a, c);
    w.link(b, c);
    const views: [Phone, Phone][] = [[a, b], [b, a], [a, c], [c, a], [b, c], [c, b]];
    const m = await w.phase('six runs at once', () => views.every(([x, y]) => done(x, y, 'full') === 1), undefined, async () => {
      for (const [x, y] of views) assert.equal(await x.engine.start(y.me, 'full'), 'started');
    });
    record('three', { book: 150, rate }, m);
    assert.ok(m.reached, m.left);
    const rest = await w.phase('rest', () => true, 40 * DAY_MS);
    record('three', { book: 150, rate }, rest);
    await assertEndState(w, views);
  });
}

// ── 4: what the engine is told ───────────────────────────────────────────────────────────────────────────────────────────────

test('SIGNALS: a phone ack reaches the engine only for a cell sent with a ref; a send the carrier refuses keeps the run unsent, and a later start sends the same cells', async () => {
  const { w, a, b } = await met(60);
  await fullRun(w, a, b, 'run');
  assert.deepEqual([a.signals.phoneAcked, b.signals.phoneAcked], [a.sent, b.sent], 'one report per cell sent with a ref');
  assert.deepEqual([a.signals.restored, a.signals.relink, a.signals.rowReset], [0, 0, 0]);

  const plain = await met(60, { refs: false });
  await fullRun(plain.w, plain.a, plain.b, 'run');
  assert.deepEqual([plain.a.signals.phoneAcked, plain.b.signals.phoneAcked], [0, 0], 'the engine\'s send port names no ref, so without one the carrier has nothing to report');

  // The carrier refuses a send for a contact whose pair key this phone does not hold (its keys are not back yet).
  const key = w.keys.get(`${B}>${A}`);
  w.keys.set(`${B}>${A}`, null);
  const offered = w.relay.count.offered;
  assert.equal(await b.engine.start(A, 'full'), 'not-eligible', 'a refused send is a refused start');
  assert.equal(w.relay.count.offered, offered, 'nothing left the phone');
  const kept = (await b.runs.get(A))?.out;
  assert.ok(kept && kept.unsent?.length === kept.cells?.length, 'the run is kept, every cell unsent');
  w.keys.set(`${B}>${A}`, key!);
  assert.equal(await b.engine.start(A, 'full'), 'started', 'once the key is back, the next start sends the kept run');
  const sent = (await b.runs.get(A))?.out;
  assert.equal(sent?.session, kept!.session, 'the same run, the same id');
  assert.equal(sent?.secret, kept!.secret, 'the same secret: nothing blinded twice');
  assert.equal(sent?.unsent, undefined, 'all of it recorded now');
});
