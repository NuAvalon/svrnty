// src/lib/carrier/carrier-over-relay.test.ts
// A small request-and-answer protocol run over the REAL update carrier on the relay rig (carrier-relay-test-kit.ts).
//
// WHY THIS FILE: the carrier's randomized simulation (carrier-sim.test.ts) draws the relay's faults (a cell lost, doubled, delayed, a restore,
// a key-set change in flight, a handler that throws) and checks the carrier's own rules, but its bodies are text and nothing answers them.
// These cases are the ones only a protocol WITH STORED STATE can show: what a feature carried by the update carrier has to do so that an
// exchange ends once, on both phones, whatever the relay and the phone did in between.
//
// THE STAND-IN PROTOCOL (in this file; it is a test double, not a product protocol):
//   start(peer, n)   sends n numbered request cells of one exchange id.
//   the responder    on the LAST request cell STORES its answer, then sends it (m cells). A send that fails leaves the answer stored and
//                    unsent and the handler throws, so the carrier hands the cell over again and the stored answer goes out then.
//                    It answers ONE exchange per contact, and one more for each grant (a restore report, or a "do it again" it sent).
//   the starter      on the last answer cell marks the exchange done and tells its consumer ONCE. A consumer that throws leaves the
//                    result owed; it is told again on the next call into the protocol.
//   nudge(peer)      one "do it again" cell with an id: the peer drops its result (tells its consumer 'withdrawn') and owes an exchange
//                    of its own; the same id a second time is ignored.
//   restored(peers)  this phone was restored: an exchange still open is withdrawn.
// It keeps no time-based cap and no book of contacts: those belong to a real protocol's own tests.
//
// Every case sets one fault and ASSERTS THAT IT FIRED (the kit counts each one), then asserts the end state: each starter was told its
// result once, the responder holds one sent answer for it, and no carrier row holds anything unacked, held or owed.
//
// Run: npx tsx --test src/lib/carrier/carrier-over-relay.test.ts            (again with CARRIER_STORE=sealed)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  DAY_MS,
  HOUR_MS,
  MINUTE_MS,
  STORE,
  isBulk,
  makeWorld as makeRigWorld,
  type Measure,
  type RigPhone,
  type RigPorts,
  type RigProtocol,
  type WorldOptions,
} from './carrier-relay-test-kit';

const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const TAG = 'standin';
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const digest = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

type Told = { peer: string; id: string; kind: 'full' | 'withdrawn' };
type Cell = { t: 'req'; id: string; i: number; n: number } | { t: 'ans'; id: string; j: number; m: number } | { t: 'again'; id: string };

interface Row {
  /** This phone's own exchange toward the contact. `unsent` = the cells the carrier has not recorded. */
  out: { id: string; cells: Uint8Array[]; unsent: number[]; got: Set<number>; done: boolean } | null;
  /** Request cells seen, per exchange id. */
  seen: Map<string, Set<number>>;
  /** The answers stored for the contact's exchanges. */
  answered: { id: string; cells: Uint8Array[]; unsent: boolean }[];
  /** Exchanges this phone still answers for the contact (1 at first; +1 per restore report or "do it again" it sent). */
  allowance: number;
  /** "do it again" ids already acted on. */
  ranUnder: Set<string>;
  /** Results the consumer has not taken yet. */
  owed: Told[];
  /** A "do it again" asked for an exchange that has not started yet. */
  due: boolean;
  acked: number;
}

interface StandIn extends RigProtocol {
  start(peer: string, n?: number): Promise<'started' | 'not-sent'>;
  nudge(peer: string): Promise<'sent'>;
  restored(peers: string[]): Promise<number>;
  row(peer: string): Row;
}

interface Side {
  proto: StandIn;
  /** What the consumer was told, in order (a throw counts: it was told, and will be told again). */
  told: Told[];
  /** The result this phone holds per contact: the id of its last finished exchange. */
  have: Map<string, string>;
  /** How many answer cells this phone sends for one exchange. */
  answerCells: number;
}
type Phone = RigPhone<Side>;

const enc = (c: Cell, pad: Uint8Array) => new TextEncoder().encode(`${JSON.stringify(c)}\n${hex(pad)}`);
const dec = (body: Uint8Array) => JSON.parse(new TextDecoder().decode(body).split('\n')[0]) as Cell;

function standIn(p: Phone, ports: RigPorts, again: boolean): RigProtocol {
  if (again) p.have.clear();
  const rows = new Map<string, Row>();
  const row = (peer: string): Row => {
    let r = rows.get(peer);
    if (!r) rows.set(peer, (r = { out: null, seen: new Map(), answered: [], allowance: 1, ranUnder: new Set(), owed: [], due: false, acked: 0 }));
    return r;
  };
  const newId = () => hex(ports.rng(8));

  /** Hands every owed result to the consumer; one that throws stays owed. */
  async function tell(peer: string) {
    const r = row(peer);
    while (r.owed.length > 0) {
      const t = r.owed[0];
      p.told.push(t);
      if (p.faults.consumer > 0 && --p.faults.consumer === 0) {
        p.fired.consumerThrown += 1;
        throw new Error('the result consumer failed (test)');
      }
      if (t.kind === 'full') p.have.set(peer, t.id);
      else p.have.delete(peer);
      r.owed.shift();
    }
  }

  /** Sends the cells of `out` the carrier has not recorded yet. */
  async function sendOut(peer: string): Promise<'started' | 'not-sent'> {
    const out = row(peer).out!;
    const going = [...out.unsent];
    try {
      await ports.send(peer, going.map((i) => out.cells[i]), (rec) => {
        out.unsent = going.filter((_, k) => !rec[k]);
      });
    } catch {
      return 'not-sent';
    }
    return 'started';
  }

  /** Sends a stored answer; it stays marked unsent until every cell is recorded. */
  async function sendAnswer(peer: string, a: Row['answered'][number]) {
    await ports.send(peer, a.cells);
    a.unsent = false;
  }

  const proto: StandIn = {
    row,
    async start(peer, n = 2) {
      const r = row(peer);
      await tell(peer);
      if (!r.out || r.out.done) {
        const id = newId();
        r.out = { id, cells: Array.from({ length: n }, (_, i) => enc({ t: 'req', id, i, n }, ports.rng(24))), unsent: Array.from({ length: n }, (_, i) => i), got: new Set(), done: false };
      }
      if (r.out.unsent.length === 0) return 'started';
      return sendOut(peer);
    },
    async nudge(peer) {
      const r = row(peer);
      await ports.send(peer, [enc({ t: 'again', id: newId() }, ports.rng(24))]);
      r.allowance += 1;
      return 'sent';
    },
    async restored(peers) {
      let n = 0;
      for (const peer of peers) {
        const r = row(peer);
        if (r.out && !r.out.done) {
          r.owed.push({ peer, id: r.out.id, kind: 'withdrawn' });
          r.out = null;
          n += 1;
        }
        await tell(peer);
      }
      return n;
    },
    async receive(peer, body) {
      const r = row(peer);
      await tell(peer);
      const c = dec(body);
      if (c.t === 'req') {
        const got = r.seen.get(c.id) ?? new Set<number>();
        r.seen.set(c.id, got.add(c.i));
        if (got.size < c.n) return 'part';
        const stored = r.answered.find((a) => a.id === c.id);
        if (stored) {
          if (!stored.unsent) return 'duplicate';
          await sendAnswer(peer, stored);
          return 'answer-sent-late';
        }
        if (r.allowance < 1) return 'capped';
        r.allowance -= 1;
        const answer = { id: c.id, cells: Array.from({ length: p.answerCells }, (_, j) => enc({ t: 'ans', id: c.id, j, m: p.answerCells }, ports.rng(24))), unsent: true };
        r.answered.push(answer); // stored BEFORE it is sent
        await sendAnswer(peer, answer);
        return 'answered';
      }
      if (c.t === 'ans') {
        if (!r.out || r.out.id !== c.id) return 'stale';
        if (r.out.done) return 'duplicate';
        if (r.out.got.add(c.j).size < c.m) return 'part';
        r.out.done = true;
        r.owed.push({ peer, id: c.id, kind: 'full' });
        await tell(peer);
        return 'done';
      }
      if (r.ranUnder.has(c.id)) return 'ignored';
      r.ranUnder.add(c.id);
      if (p.have.has(peer)) r.owed.push({ peer, id: p.have.get(peer)!, kind: 'withdrawn' });
      r.due = true;
      await tell(peer);
      return 'again';
    },
    async peerRestored(peer) {
      row(peer).allowance += 1;
      return 'granted';
    },
    async phoneAcked(peer) {
      row(peer).acked += 1;
    },
    async schedule(linked) {
      for (const peer of linked) {
        const r = row(peer);
        if (r.due && (await proto.start(peer)) === 'started') r.due = false;
      }
    },
  };
  p.proto = proto;
  return proto;
}

function makeWorld(o: WorldOptions = {}) {
  const w = makeRigWorld<Side>({ ...o, feature: TAG, make: standIn });
  const phone = (me: string, answerCells = 1): Phone => w.phone(me, { told: [], have: new Map(), answerCells } as unknown as Side);
  return { ...w, phone };
}
type World = ReturnType<typeof makeWorld>;

// ── what the tests read and assert ───────────────────────────────────────────────────────────────

const told = (p: Phone, peer: Phone, kind: Told['kind']) => p.told.filter((t) => t.peer === peer.me && t.kind === kind).length;
const allTwice = (w: World) => w.phones.reduce((n, p) => n + [...p.seen.values()].filter((k) => k > 1).length, 0);

/** THE END STATE for x's exchange toward y: x holds its own last exchange as its result; y holds one sent answer for it; nothing is left anywhere. */
async function assertEndState(w: World, views: [Phone, Phone][], bodiesTwice = 0) {
  for (const [x, y] of views) {
    const out = x.proto.row(y.me).out;
    assert.ok(out?.done, `${x.me.slice(0, 2)}'s exchange toward ${y.me.slice(0, 2)} is done`);
    assert.equal(x.have.get(y.me), out!.id, 'the starter holds that exchange as its result');
    assert.deepEqual(y.proto.row(x.me).answered.filter((a) => a.id === out!.id).map((a) => a.unsent), [false], 'the responder holds one answer for it, sent');
  }
  assert.equal(await w.unsettled(), '', 'no carrier row holds anything unacked, held or owed, and nothing waits at the relay');
  assert.equal(allTwice(w), bodiesTwice, 'bodies a handler saw more than once');
}

/** Two phones that hold a pair key and have finished the first contact: nothing else has been said. */
async function met(o: WorldOptions = {}, answerCells = 1) {
  const w = makeWorld(o);
  const a = w.phone(A, answerCells);
  const b = w.phone(B, answerCells);
  w.link(a, b);
  await w.meet(a, b);
  const m = await w.phase('first contact', () => w.epochsSet(a, b));
  assert.ok(m.reached && m.clean, `the first contact comes to rest (${m.left})`);
  return { w, a, b };
}

/** An exchange from x toward y of n request cells, started now, pumped until x was told its result. */
async function exchange(w: World, x: Phone, y: Phone, n = 2, patienceMs?: number): Promise<Measure> {
  const before = told(x, y, 'full');
  return w.phase('exchange', () => told(x, y, 'full') > before && x.have.has(y.me), patienceMs, async () => {
    assert.equal(await x.proto.start(y.me, n), 'started');
  });
}

// ── the control: no fault ──────────────────────────────────────────────────────────────────

test(`CONTROL, no fault: an exchange each way ends once on both phones, and every counter of the kit stays at zero [${STORE}]`, async () => {
  const { w, a, b } = await met();
  for (const m of [await exchange(w, a, b), await exchange(w, b, a)]) assert.ok(m.reached && m.clean, m.left);
  assert.deepEqual([told(a, b, 'full'), told(b, a, 'full')], [1, 1]);
  const c = w.relay.count;
  assert.deepEqual([c.lost, c.copies, c.delayed, c.refused, c.deferred], [0, 0, 0, 0, 0]);
  for (const p of [a, b]) assert.deepEqual(p.fired, { handlerThrown: 0, sendFailed: 0, consumerThrown: 0 });
  assert.deepEqual([a.signals.phoneAcked, b.signals.phoneAcked], [a.sent, b.sent], 'one phone-ack report per cell sent with a ref');
  await assertEndState(w, [[a, b], [b, a]]);
});

// ── the answer is stored before it is sent ─────────────────────────────────────────────────────────

for (const n of [2, 1]) {
  test(`FAULT, the send port fails once while the responder answers an exchange of ${n} request cell(s): the answer is stored unsent, the last cell handed over again sends it, and the exchange ends once [${STORE}]`, async () => {
    const { w, a, b } = await met();
    b.faults.send = 1; // the responder's first send is its answer
    const m = await exchange(w, a, b, n);
    assert.equal(b.fired.sendFailed, 1, 'the fault fired');
    assert.ok(m.reached && m.clean, m.left);
    assert.ok(b.results.includes('answer-sent-late'), 'the stored answer went out when the cell came again');
    assert.equal(b.proto.row(A).answered.length, 1, 'one answer, stored once');
    assert.equal(b.proto.row(A).allowance, 0, 'charged once, for that answer');
    assert.equal(told(a, b, 'full'), 1);
    await assertEndState(w, [[a, b]], 1);
  });
}

// ── a result the consumer did not take stays owed ───────────────────────────────────────────────────

test(`FAULT, the result consumer throws once when the exchange completes: the result stays owed and is told again on the next call into the protocol (the cell handed over again), once [${STORE}]`, async () => {
  const { w, a, b } = await met();
  a.faults.consumer = 1;
  const m = await w.phase('the result arrives', () => a.have.has(B), 2 * HOUR_MS, async () => {
    assert.equal(await a.proto.start(B), 'started');
  });
  assert.equal(a.fired.consumerThrown, 1, 'the fault fired');
  assert.equal(m.reached, true, m.left);
  assert.equal(told(a, b, 'full'), 2, 'told twice: the throw, then the owed result');
  assert.equal(a.proto.row(B).owed.length, 0, 'nothing owed once the consumer returned');
  await assertEndState(w, [[a, b]], 1);
});

// ── a restore ───────────────────────────────────────────────────────────────────────

test(`RESTORE, the starter is restored and its protocol rows are lost too: it starts again, and the responder answers a second exchange because the carrier reported the restore [${STORE}]`, async () => {
  const { w, a, b } = await met();
  const m = await w.phase('restore, rows lost, start again', () => told(a, b, 'full') === 1 && a.have.has(B), undefined, async () => {
    assert.equal(await a.proto.start(B), 'started');
    await w.round(); // the responder answered the first exchange: its one answer for this contact is spent
    assert.equal(b.proto.row(A).allowance, 0);
    await w.restore(a, 'lost');
    assert.equal(await a.proto.start(B), 'started');
  });
  assert.ok(m.reached, `the second exchange is answered (${m.left})`);
  assert.ok(b.signals.restored >= 1, 'the carrier reported the restore to the responder');
  assert.deepEqual(b.signals.grants, ['granted']);
  assert.ok(!b.results.includes('capped'), 'no exchange was turned away');
  assert.equal(b.proto.row(A).answered.length, 2, 'two exchanges answered');
  await assertEndState(w, [[a, b]]);
});

test(`RESTORE, the starter is restored while one request cell the relay refused still waits in its row (protocol rows kept): restored() withdraws the open exchange, and a new one completes the same day [${STORE}]`, async () => {
  const { w, a, b } = await met();
  w.opt.perMinute = 2; // three request cells: the relay takes two and refuses the third for a minute
  await w.round(w.t.now + 2 * MINUTE_MS);
  let first = '';
  const m = await w.phase('restore with a refused cell waiting, then restored() and a new exchange', () => told(a, b, 'full') === 1 && a.have.has(B), 2 * HOUR_MS, async () => {
    assert.equal(await a.proto.start(B, 3), 'started');
    assert.equal(w.relay.count.refusedBulk, 1, 'the fault fired: one request cell was refused');
    first = a.proto.row(B).out!.id;
    await w.restore(a, 'kept');
    assert.equal(await a.proto.restored([B]), 1, 'the open exchange is withdrawn');
    assert.equal(a.proto.row(B).out, null);
    assert.equal(await a.proto.start(B, 3), 'started', 'a new exchange');
  });
  assert.ok(m.reached, m.left);
  assert.ok(m.msToGoal! < DAY_MS, 'the same day');
  assert.equal(told(a, b, 'withdrawn'), 1, 'the withdrawn exchange was reported once');
  assert.notEqual(a.have.get(B), first, 'the result is the new exchange');
  assert.equal(a.have.get(B), a.proto.row(B).out!.id);
});

// ── "do it again", handed over twice ────────────────────────────────────────────────────────────

test(`FAULT, a "do it again" whose phone ack the relay refused is still tracked when the pair's key set changes: handed over a second time on the new set, it is ignored, and the exchange it caused stands [${STORE}]`, async () => {
  const { w, a, b } = await met();
  for (const m of [await exchange(w, a, b), await exchange(w, b, a)]) assert.ok(m.reached && m.clean, m.left);
  b.auto = true;
  // The nudged phone's small cells are refused for a while, as when its minute is used up by its other contacts: its phone acks are lost.
  w.relay.rules.refuse = (from, sealed) => from === B && !isBulk(sealed);
  const first = await w.phase('do it again, and the new exchange, the acks refused', () => told(b, a, 'full') === 2, HOUR_MS, async () => {
    assert.equal(await a.proto.nudge(B), 'sent');
  });
  w.relay.rules.refuse = null;
  assert.ok(w.relay.count.refused > 0, 'the fault fired: acks were refused');
  assert.ok(first.reached, first.left);
  assert.match(first.left, /^a1>b2: \d+ unacked; b2>a1: ack owed$/, 'the cells the nudged phone could not ack are still tracked by their sender, and the refused ack is owed again');
  const before = b.results.filter((r) => r === 'ignored').length;
  const m = await w.phase('then a key-set change', async () => (await w.unsettled()) === '', 2 * HOUR_MS, async () => {
    await w.rekey(a, b);
  });
  assert.ok(m.reached, m.left);
  assert.ok(b.results.filter((r) => r === 'ignored').length > before, 'the "do it again" came a second time and was ignored');
  assert.equal(told(b, a, 'withdrawn'), 1, 'withdrawn once, by the first one');
  assert.equal(told(b, a, 'full'), 2, 'no third exchange');
  assert.equal(b.have.get(A), b.proto.row(A).out!.id);
});

// ── both at once ──────────────────────────────────────────────────────────────────────

for (const cold of [true, false]) {
  test(`BOTH AT ONCE, both phones start an exchange toward each other in the same tick, ${cold ? 'before any first contact' : 'after the first contact'}: each is told one result [${STORE}]`, async () => {
    const w0 = cold ? makeWorld() : null;
    const pair = w0 ? { w: w0, a: w0.phone(A), b: w0.phone(B) } : await met();
    const { w, a, b } = pair;
    if (w0) w0.link(a, b);
    const m = await w.phase('both at once', () => told(a, b, 'full') === 1 && told(b, a, 'full') === 1, undefined, async () => {
      assert.equal(await a.proto.start(B), 'started');
      assert.equal(await b.proto.start(A), 'started');
    });
    assert.ok(m.reached && m.clean, m.left);
    assert.ok(m.bulk >= 6, 'both exchanges crossed: two request cells and one answer cell each way');
    await assertEndState(w, [[a, b], [b, a]]);
  });
}

// ── a refused start ────────────────────────────────────────────────────────────────────

test(`A REFUSED START, the carrier refuses the send for a contact whose pair key this phone does not hold: the exchange is kept unsent, and the next start sends the same cells under the same id [${STORE}]`, async () => {
  const { w, a, b } = await met();
  const key = w.keys.get(`${B}>${A}`);
  w.keys.set(`${B}>${A}`, null);
  const offered = w.relay.count.offered;
  assert.equal(await b.proto.start(A), 'not-sent', 'a refused send is a refused start');
  assert.equal(w.relay.count.offered, offered, 'nothing left the phone');
  const kept = b.proto.row(A).out!;
  assert.deepEqual(kept.unsent, [0, 1], 'the exchange is kept, every cell unsent');
  const cells = kept.cells.map(digest);
  w.keys.set(`${B}>${A}`, key!);
  const m = await w.phase('once the key is back', () => told(b, a, 'full') === 1, undefined, async () => {
    assert.equal(await b.proto.start(A), 'started', 'the next start sends the kept exchange');
  });
  const sent = b.proto.row(A).out!;
  assert.equal(sent.id, kept.id, 'the same exchange, the same id');
  assert.deepEqual(sent.cells.map(digest), cells, 'the same cells');
  assert.deepEqual(sent.unsent, [], 'all of it recorded now');
  assert.ok(m.reached && m.clean, m.left);
  await assertEndState(w, [[b, a]]);
});

// ── the per-sender minute, traffic both ways ────────────────────────────────────────────────────────

for (const spentMinute of ['refused', 'deferred'] as const) {
  const fired = (w: World) => (spentMinute === 'refused' ? w.relay.count.refused : w.relay.count.deferred);
  const other = (w: World) => (spentMinute === 'refused' ? w.relay.count.deferred : w.relay.count.refused);

  test(`RATE, a spent minute answered as ${spentMinute}: the phone ack the responder owes is its fifth deposit of the minute; it goes when the minute frees, and no request cell is sent again [${STORE}]`, async () => {
    const { w, a, b } = await met({ spentMinute }, 4);
    w.opt.perMinute = 4; // the responder's four answer cells use its whole minute; the ack it owes for the request cells is its fifth deposit
    await w.round(w.t.now + 2 * MINUTE_MS);
    const m = await exchange(w, a, b, 3);
    assert.ok(fired(w) >= 1, `the fault fired: a deposit past the minute was ${spentMinute}`);
    assert.equal(other(w), 0, 'and only in that way');
    assert.ok(m.reached && m.clean, m.left);
    assert.equal(m.bulk, 3 + 4, 'three request cells and four answer cells: none went again');
    await assertEndState(w, [[a, b]]);
  });

  test(`RATE, a spent minute answered as ${spentMinute}, traffic both ways: both phones start in one tick with four deposits a minute each; each is told one result and the rows settle [${STORE}]`, async () => {
    const { w, a, b } = await met({ spentMinute }, 4);
    w.opt.perMinute = 4;
    await w.round(w.t.now + 2 * MINUTE_MS);
    const m = await w.phase('both ways under the rate', () => told(a, b, 'full') === 1 && told(b, a, 'full') === 1, 2 * HOUR_MS, async () => {
      assert.equal(await a.proto.start(B, 3), 'started');
      assert.equal(await b.proto.start(A, 3), 'started');
    });
    assert.ok(fired(w) >= 1, `the fault fired: a deposit past the minute was ${spentMinute}`);
    assert.equal(other(w), 0, 'and only in that way');
    assert.ok(m.reached && m.clean, m.left);
    assert.equal(m.bulk, 2 * (3 + 4), 'seven cells each way: none went again');
    await assertEndState(w, [[a, b], [b, a]]);
  });
}
