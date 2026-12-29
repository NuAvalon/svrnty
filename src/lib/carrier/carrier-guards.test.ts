// Bounds and refusals of the update carrier that hold on every path but are easy to lose unnoticed: what a received marker, ack or update
// may carry, what a take drops, who is answered and how often, and what a send or a receive leaves behind when calls overlap or a row
// write fails. Two phones and a relay that keeps every cell it carried. Where only the contact's own app could make a cell (it holds the
// pair key), the test seals one itself. Each test names the behaviour that must hold; none reads the carrier's source.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { CLASS_BODY_SIZE, frameBody, unframeBody } from './body-frame';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import { SLOT_BYTES, createSealCounter, decodeInner, deriveRestoreKey, deriveUpdateKey, encodeInner, openBlob, pairKeyId, sealCounted } from './update-seal';
import {
  ANSWERS_PER_ROW_PER_DAY,
  MAX_HELD_BYTES,
  MAX_MISSING_PER_ACK,
  carrierRowId,
  createUpdateCarrier,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeps,
  type CarrierDeviceStore,
  type CarrierIncoming,
  type CarrierKeySets,
  type CarrierStore,
  type ReceiveResult,
  type UpdateCarrier,
} from './update-carrier';
import { SEALED } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

const PAIR = new Uint8Array(32).fill(7);
const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const NO_EPOCH = '00'.repeat(16);
const ROW_OF = (peer: string, key: Uint8Array = PAIR) => carrierRowId(peer, pairKeyId(key));
const enc = (t: string) => new TextEncoder().encode(t);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

interface Cell {
  n: number;
  from: string;
  to: string;
  sealed: Uint8Array;
}

interface Phone {
  me: string;
  peer: string;
  c: UpdateCarrier;
  store: CarrierStore;
  device: CarrierDeviceStore;
  /** Every update handed to the feature, in order. */
  got: string[];
  /** onPeerRestored reports. */
  restored: number;
  /** Phone acks reported by ref. */
  acked: string[];
  /** One-shot: the next read of the break counter waits for this (a send that has read its row and is not through yet). */
  gate: { wait: Promise<void> | null };
  /** One-shot each: the next row write waits for `wait`; the next row write throws when `fail` is set. */
  writes: { wait: Promise<void> | null; fail: boolean };
}

interface PhoneOptions {
  /** Reuse another phone's stores and records: the same phone, started again. */
  over?: Phone;
  /** The sealed store (true) or the in-memory one (false), whatever CARRIER_STORE says. */
  sealed?: boolean;
  /** The phones this identity already has stay alive (one backup restored onto two devices). */
  alongside?: boolean;
  keys?: CarrierDeps['keys'];
}

/** A store whose row writes a test can hold back or fail, one at a time. */
function watched(store: CarrierStore, writes: Phone['writes']): CarrierStore {
  const before = async () => {
    if (writes.wait) {
      const wait = writes.wait;
      writes.wait = null;
      await wait;
    }
    if (writes.fail) {
      writes.fail = false;
      throw new Error('the row write failed');
    }
  };
  const out: CarrierStore = {
    getRow: (row) => store.getRow(row),
    putRow: async (row, state, dueAt) => {
      await before();
      return store.putRow(row, state, dueAt);
    },
    deleteRow: (row) => store.deleteRow(row),
    rows: () => store.rows(),
    getLastPhoneAckAt: () => store.getLastPhoneAckAt(),
    setLastPhoneAckAt: (at) => store.setLastPhoneAckAt(at),
    getRelink: (peer) => store.getRelink(peer),
    setRelink: (peer, passId) => store.setRelink(peer, passId),
  };
  if (store.putRows) {
    out.putRows = async (rows, oneStep) => {
      await before();
      return store.putRows!(rows, oneStep);
    };
  }
  if (store.rowsOf) out.rowsOf = (peer) => store.rowsOf!(peer);
  if (store.dueIndex) out.dueIndex = store.dueIndex;
  if (store.getSent) out.getSent = () => store.getSent!();
  if (store.putSent) out.putSent = (sent) => store.putSent!(sent);
  if (store.getEraFloor) out.getEraFloor = (peer) => store.getEraFloor!(peer);
  if (store.setEraFloor) out.setEraFloor = (peer, era) => store.setEraFloor!(peer, era);
  if (store.getParting) out.getParting = () => store.getParting!();
  if (store.putParting) out.putParting = (cells) => store.putParting!(cells);
  // A port this wrapper leaves out would run the carrier without it, unnoticed: refuse that here.
  for (const k of Object.keys(store)) if (!(k in out)) throw new Error(`the test store leaves out the port ${k}`);
  return out;
}

function world() {
  const t = { now: 2_000_000_000, mono: 0 };
  /** Everything ever deposited, in order: the relay keeps it all. */
  const wire: Cell[] = [];
  let cursor = 0;
  let made = 0;
  /** The phones alive for each identity. */
  const phones = new Map<string, Phone[]>();

  function makePhone(me: string, peer: string, opt: PhoneOptions = {}): Phone {
    let p: Phone;
    if (opt.over) p = opt.over;
    else {
      // CARRIER_STORE=sealed runs this whole file over the sealed store (carrier-store.ts), each phone under its own owner key.
      const side = (opt.sealed ?? SEALED) ? sealedSide(ownerOf(`${me}#${made++}`)) : null;
      const writes: Phone['writes'] = { wait: null, fail: false };
      p = {
        me,
        peer,
        c: undefined as unknown as UpdateCarrier,
        store: watched(side ? serialized(side.store) : memoryCarrierStore(), writes),
        device: side ? serialized(side.device) : memoryDeviceStore(),
        got: [],
        restored: 0,
        acked: [],
        gate: { wait: null },
        writes,
      };
    }
    p.c = createUpdateCarrier({
      me,
      keys: opt.keys ?? (async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] })),
      transport: { storedSize: testStoredSize,
        async depositBatch(cells) {
          for (const x of cells) wire.push({ n: wire.length, from: me, to: x.peer, sealed: x.sealed });
          return cells.map((x) => ({ peer: x.peer, mailboxAck: true }));
        },
      },
      store: p.store,
      device: p.device,
      gOf: async () => {
        if (p.gate.wait) {
          const wait = p.gate.wait;
          p.gate.wait = null;
          await wait;
        }
        return 0;
      },
      now: () => t.now,
      mono: () => t.mono,
    });
    p.c.onDeliver('know', async (m: CarrierIncoming) => {
      p.got.push(dec(m.body));
    });
    p.c.onPeerRestored(async () => {
      p.restored += 1;
    });
    p.c.onPhoneAcked(async (_peer, ref) => {
      p.acked.push(ref);
    });
    const others = opt.alongside || opt.over ? (phones.get(me) ?? []).filter((x) => x !== p) : [];
    phones.set(me, [...others, p]);
    return p;
  }

  /** Hands one cell to every phone alive for its recipient; the newest phone's answer is returned. */
  async function give(cell: Cell): Promise<ReceiveResult> {
    let last: ReceiveResult = 'refused';
    for (const p of phones.get(cell.to) ?? []) last = await p.c.receive(cell.from, cell.sealed, t.now);
    return last;
  }

  /** Ticks every phone and delivers every cell not yet handed over, in order, until nothing moves. */
  async function pump(): Promise<void> {
    for (let quiet = 0, round = 0; quiet < 3 && round < 60; round++) {
      t.now += 1_000;
      t.mono += 1_000;
      for (const list of phones.values()) for (const p of list) await p.c.tick(t.now);
      let moved = false;
      while (cursor < wire.length) {
        moved = true;
        await give(wire[cursor++]);
      }
      quiet = moved ? 0 : quiet + 1;
    }
  }

  /** Everything deposited so far and not yet handed over is never handed over by pump (the relay lost it, or a test hands it over itself). */
  const skip = () => {
    cursor = wire.length;
  };

  /** Hands cells the relay kept to their recipient again, in the given order. */
  async function replay(cells: readonly Cell[]): Promise<ReceiveResult[]> {
    const out: ReceiveResult[] = [];
    for (const cell of cells) out.push(await give(cell));
    return out;
  }

  /** Keys kept, rows gone: a new phone for this identity, which announces itself. */
  async function restore(me: string, opt: PhoneOptions = {}): Promise<Phone> {
    const old = phones.get(me)![0];
    const p = makePhone(me, old.peer, opt);
    await p.c.announce(old.peer, t.now);
    return p;
  }

  const send = (p: Phone, text: string, x: { ref?: string; breakKind?: boolean } = {}) => p.c.send({ peer: p.peer, kind: 'update', feature: 'know', body: enc(text), ...x });
  const from = (id: string, since = 0) => wire.filter((x) => x.from === id && x.n >= since);
  const row = async (p: Phone) => (await p.store.getRow(ROW_OF(p.peer)))!;
  /** The same phone started again over its stored rows (a stop and a start). */
  const reopen = (p: Phone) => makePhone(p.me, p.peer, { over: p });
  const later = (ms: number) => {
    t.now += ms;
    t.mono += ms;
  };

  return { t, wire, a: makePhone(A, B), b: makePhone(B, A), pump, skip, replay, restore, reopen, makePhone, send, from, row, give, later };
}

interface MarkerFields {
  epoch: string;
  echo: string;
  proof?: string;
  challenge?: string;
}

/** A marker with fields and a position of the test's choosing, sealed as the contact's own app could seal one (it holds the pair key). */
async function marker(sender: string, to: string, m: MarkerFields, position = BigInt(1)): Promise<Uint8Array> {
  const inner = encodeInner({
    type: 'restore',
    g: 0,
    seq: position,
    feature: 'carrier',
    slot: new Uint8Array(SLOT_BYTES).fill(2),
    body: frameBody(hexToBytes(m.epoch + m.echo + (m.proof ?? NO_EPOCH) + (m.challenge ?? NO_EPOCH)), 'update'),
  });
  return sealCounted(createSealCounter(memoryDeviceStore()), deriveRestoreKey(PAIR, sender, to), inner);
}

/** Opens a cell as a marker, as anyone holding that key set's pair key can: null when it is not one. */
async function readMarker(cell: Cell, key: Uint8Array = PAIR): Promise<Required<MarkerFields> | null> {
  const pt = await openBlob(deriveRestoreKey(key, cell.from, cell.to), cell.sealed);
  const inner = pt ? decodeInner(pt) : null;
  const p = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
  if (!p || p.length !== 64) return null;
  const part = (i: number) => bytesToHex(p.subarray(16 * i, 16 * (i + 1)));
  return { epoch: part(0), echo: part(1), proof: part(2), challenge: part(3) };
}

/** The markers among these cells, in order. */
async function markersIn(cells: readonly Cell[]): Promise<Required<MarkerFields>[]> {
  const out: Required<MarkerFields>[] = [];
  for (const cell of cells) {
    const m = await readMarker(cell);
    if (m) out.push(m);
  }
  return out;
}

/** An ack with a counter, a highest number and missing numbers of the test's choosing: sealed under the sender's epoch `under`, naming the epoch `acks`. */
async function ack(sender: string, to: string, a: { under: string; acks: string; counter: number; cumulative: bigint; missing: bigint[] }): Promise<Uint8Array> {
  const body = new Uint8Array(16 + 17 + 8 * a.missing.length);
  body.set(hexToBytes(a.acks));
  const v = new DataView(body.buffer);
  v.setBigUint64(16, BigInt(a.counter));
  v.setBigUint64(24, a.cumulative);
  body[32] = a.missing.length;
  a.missing.forEach((m, i) => v.setBigUint64(33 + 8 * i, m));
  const inner = encodeInner({ type: 'ack', g: 0, seq: BigInt(0), feature: 'carrier', slot: new Uint8Array(SLOT_BYTES).fill(1), body: frameBody(body, 'update') });
  return sealCounted(createSealCounter(memoryDeviceStore()), deriveUpdateKey(PAIR, sender, to, hexToBytes(a.under)), inner);
}

/** Opens a cell as an ack, as anyone holding the pair key and its sender's epoch can: null when it is not one. */
async function readAck(cell: Cell, under: string): Promise<{ cumulative: bigint; missing: bigint[] } | null> {
  const pt = await openBlob(deriveUpdateKey(PAIR, cell.from, cell.to, hexToBytes(under)), cell.sealed);
  const inner = pt ? decodeInner(pt) : null;
  const p = inner && inner.type === 'ack' ? unframeBody(inner.body) : null;
  if (!p) return null;
  const v = new DataView(p.buffer, p.byteOffset, p.byteLength);
  const missing: bigint[] = [];
  for (let i = 0; i < p[32]; i++) missing.push(v.getBigUint64(33 + 8 * i));
  return { cumulative: v.getBigUint64(24), missing };
}

// ── what a marker may carry ──────────────────────────────────────────────────────────────────────────────────────────────────────

test('a marker whose position is zero, or 2^63 or more, is refused even when it would otherwise be taken; the largest allowed position is taken', async () => {
  const w = world();
  await w.send(w.a, 'a0'); // my hello leaves: the row names my epoch
  const mine = (await w.row(w.a)).myEpoch!;
  const theirs = 'c1'.repeat(16);
  const top = BigInt(2) ** BigInt(63);
  const sentBefore = w.from(A).length;
  for (const position of [BigInt(0), top, top + BigInt(1), BigInt(2) ** BigInt(64) - BigInt(1)]) {
    assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: theirs, echo: mine }, position), w.t.now), 'refused', `position ${position}`);
  }
  assert.equal((await w.row(w.a)).recvEpoch, null, 'nothing was taken');
  assert.equal(w.from(A).length, sentBefore, 'and nothing left because of them');
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: theirs, echo: mine }, top - BigInt(1)), w.t.now), 'marker');
  assert.equal((await w.row(w.a)).recvEpoch, theirs);
});

test('the all-zero epoch is never a contact\'s epoch: a hello that names it gets no answer, and a marker that names it and echoes my epoch is not taken', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  const mine = (await w.row(w.a)).myEpoch!;
  const sentBefore = w.from(A).length;
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: NO_EPOCH, echo: NO_EPOCH }), w.t.now), 'refused');
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: NO_EPOCH, echo: mine }), w.t.now), 'refused');
  assert.equal(w.from(A).length, sentBefore, 'no answer, and my marker does not go again');
  assert.equal((await w.row(w.a)).recvEpoch, null);
  await w.pump(); // the contact's real phone is still taken, and my update arrives
  assert.deepEqual(w.b.got, ['a0']);
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(w.b)).myEpoch);
});

test('a marker from the epoch I took that does not echo my epoch (its hello, handed back) changes nothing: no ack is owed for it, my marker does not go again, and the contact\'s numbering stays where it is', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.send(w.b, 'b0'); // both say hello before either has heard the other
  await w.pump();
  const hello = w.from(B)[0];
  const live = (await w.row(w.b)).myEpoch!;
  assert.deepEqual(await readMarker(hello), { epoch: live, echo: NO_EPOCH, proof: NO_EPOCH, challenge: NO_EPOCH });
  const mark = w.wire.length;
  assert.deepEqual(await w.replay([hello, hello, hello]), ['duplicate', 'duplicate', 'duplicate']);
  // The same epoch again from the contact's own app: still no echo, with a position far ahead and a challenge.
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: live, echo: NO_EPOCH, challenge: 'd4'.repeat(16) }, BigInt(40)), w.t.now), 'duplicate');
  await w.a.c.tick((w.t.now += 1_000));
  assert.equal(w.from(A, mark).length, 0, 'nothing leaves: no ack, and my marker does not go again');
  await w.send(w.b, 'b1');
  await w.pump();
  assert.deepEqual(w.a.got, ['b0', 'b1'], 'the contact\'s next number is still the next one used');
});

test('a marker that carries a proof and reaches a row that has never drawn an epoch (it has no secret to check a proof against) is a candidate like any other: answered, not taken, and the receive does not fail', async () => {
  const w = world();
  const theirs = 'c1'.repeat(16);
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: theirs, echo: NO_EPOCH, proof: 'ee'.repeat(16) }), w.t.now), 'pending');
  const answers = (await markersIn(w.from(A))).filter((m) => m.echo !== NO_EPOCH); // beside the answer, the row's own hello
  assert.equal(answers.length, 1, 'one answer');
  assert.equal(answers[0].echo, theirs);
  assert.equal((await w.row(w.a)).recvEpoch, null, 'nothing is taken on a proof this row never asked for');
  await w.send(w.b, 'b0'); // the contact's real phone links as usual afterwards
  await w.pump();
  assert.deepEqual(w.a.got, ['b0']);
});

// ── what a take drops, and what a leaving set sends ──────────────────────────────────────────────────────────────────────────────

test('updates held past a gap are dropped when the contact\'s new epoch is taken: an update its lost phone sent is never used as a number of the new phone, whose own updates all arrive in order', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const mark = w.wire.length;
  await w.send(w.a, 'old two');
  await w.send(w.a, 'old three');
  assert.equal(await w.give(w.from(A, mark)[1]), 'held', 'number three waits for number two, which the relay never hands over');
  w.skip();
  const a2 = await w.restore(A);
  for (const text of ['new one', 'new two', 'new three']) await w.send(a2, text);
  await w.pump();
  assert.equal(w.b.restored, 1);
  assert.deepEqual(w.b.got, ['a0', 'new one', 'new two', 'new three']);
  assert.deepEqual((await w.row(w.b)).held, []);
});

test('a key set I am leaving takes a contact\'s new epoch but sends no marker of its own for it: a challenge that came with that epoch is not answered there, and no marker is queued on that set', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  const held: CarrierKeySets = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const a = w.makePhone(A, B, { keys: async () => held });
  await w.send(a, 'a0');
  await w.pump(); // linked on the first set, everything acked
  held.current = { key: K2, passId: 'p2' };
  held.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  await a.c.keysChanged(B);
  await a.c.tick((w.t.now += 1_000));
  assert.deepEqual((await w.row(a)).out, [], 'the set I am leaving has nothing queued');
  // A phone of the contact that holds only the first set's key says hello there, is answered, and returns the proof with a challenge of its own.
  const mine = (await w.row(a)).myEpoch!;
  const theirs = 'c1'.repeat(16);
  let mark = w.wire.length;
  assert.equal(await a.c.receive(B, await marker(B, A, { epoch: theirs, echo: NO_EPOCH }), w.t.now), 'pending');
  const answers = await markersIn(w.from(A, mark));
  assert.equal(answers.length, 1, 'a leaving set answers a hello');
  mark = w.wire.length;
  const proved = await marker(B, A, { epoch: theirs, echo: mine, proof: answers[0].challenge, challenge: 'd4'.repeat(16) });
  assert.equal(await a.c.receive(B, proved, w.t.now), 'marker', 'the set I am leaving takes the epoch');
  for (let i = 0; i < 3; i++) {
    w.later(DAY + HOUR);
    await a.c.tick(w.t.now);
  }
  for (const cell of w.from(A, mark)) assert.equal(await readMarker(cell), null, 'no marker leaves on the set I am leaving');
  assert.ok(!(await w.row(a)).out.some((e) => e.marker), 'and none is queued there');
});

// ── who is answered, and with what ───────────────────────────────────────────────────────────────────────────────────────────────

test('answers to hellos are bounded per row and day whatever the epochs: ANSWERS_PER_ROW_PER_DAY different epochs are answered, the next ones wait unanswered, and one is answered again when a day has passed', async () => {
  const w = world();
  const hello = (i: number) => marker(B, A, { epoch: (0x1000 + i).toString(16).padStart(32, 'c'), echo: NO_EPOCH });
  for (let i = 0; i < ANSWERS_PER_ROW_PER_DAY + 8; i++) {
    w.later(60_000);
    assert.equal(await w.a.c.receive(B, await hello(i), w.t.now), 'pending');
  }
  assert.equal((await markersIn(w.from(A))).filter((m) => m.echo !== NO_EPOCH).length, ANSWERS_PER_ROW_PER_DAY, 'each of the first ones was answered once, none after');
  assert.equal(w.from(A).length, ANSWERS_PER_ROW_PER_DAY + 1, 'and nothing else left but the row\'s own hello, once (an answer opens nothing)');
  w.later(23 * HOUR); // the first answer is still less than a day old
  assert.equal(await w.a.c.receive(B, await hello(100), w.t.now), 'pending');
  assert.equal(w.from(A).length, ANSWERS_PER_ROW_PER_DAY + 1);
  w.later(HOUR);
  assert.equal(await w.a.c.receive(B, await hello(101), w.t.now), 'pending');
  assert.equal(w.from(A).length, ANSWERS_PER_ROW_PER_DAY + 3, 'a day on, a hello is answered again (and the row\'s own unanswered hello goes again, as a marker does)');
});

test('a hello that carries a challenge is answered without it: a challenge is returned as a proof only to a marker that echoes my epoch', async () => {
  const w = world();
  const theirs = 'c1'.repeat(16);
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: theirs, echo: NO_EPOCH, challenge: 'd4'.repeat(16) }), w.t.now), 'pending');
  const answers = (await markersIn(w.from(A))).filter((m) => m.echo !== NO_EPOCH); // beside the answer, the row's own hello
  assert.equal(answers.length, 1);
  assert.deepEqual([answers[0].echo, answers[0].proof], [theirs, NO_EPOCH], 'addressed to that epoch, with no proof');
  assert.notEqual(answers[0].challenge, NO_EPOCH, 'my own challenge for that epoch goes with it');
});

test('a marker for an epoch I have not taken that echoes my epoch and carries a challenge is answered with that challenge as the proof, and nothing is taken', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const mine = (await w.row(w.a)).myEpoch!;
  const theirs = 'c1'.repeat(16);
  const asked = 'd4'.repeat(16);
  const mark = w.wire.length;
  assert.equal(await w.a.c.receive(B, await marker(B, A, { epoch: theirs, echo: mine, challenge: asked }), w.t.now), 'pending');
  const answers = await markersIn(w.from(A, mark));
  assert.equal(answers.length, 1);
  assert.deepEqual([answers[0].echo, answers[0].proof], [theirs, asked]);
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(w.b)).myEpoch, 'the epoch I took stays');
});

// ── bounds on what is held and asked for again ───────────────────────────────────────────────────────────────────────────────────

test('updates held past a gap are bounded in bytes as well as in number: large updates stop being held at MAX_HELD_BYTES, the rest are refused, and all of them arrive once the gap closes and their sender sends them again', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const fit = Math.floor(MAX_HELD_BYTES / CLASS_BODY_SIZE.bulk);
  const mark = w.wire.length;
  await w.send(w.a, 'the gap');
  for (let i = 0; i < fit + 2; i++) await w.a.c.send({ peer: B, kind: 'bulk', feature: 'know', body: new Uint8Array(8_000).fill(i + 1) });
  const cells = w.from(A, mark);
  assert.equal(cells.length, fit + 3);
  assert.deepEqual(await w.replay(cells.slice(1)), [...Array.from({ length: fit }, () => 'held'), 'refused', 'refused']);
  const st = await w.row(w.b);
  assert.equal(st.held.length, fit);
  assert.ok(st.held.reduce((n, h) => n + h.body.length / 2, 0) <= MAX_HELD_BYTES);
  w.skip();
  assert.equal(await w.give(cells[0]), 'delivered');
  await w.pump();
  assert.equal(w.b.got.length, 2 + fit, 'the gap closed: what was held is used');
  w.later(31 * DAY); // the two that were refused were never acked: their sender sends them again when its own hold runs out
  await w.pump();
  assert.equal(w.b.got.length, 4 + fit, 'and the two that were refused arrive too');
});

test('an ack that names more than MAX_MISSING_PER_ACK missing numbers is refused whole and moves nothing; one that names exactly that many is accepted and each of them goes again', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  for (let i = 0; i < 20; i++) await w.send(w.a, `u${i}`);
  w.skip();
  const under = (await w.row(w.b)).myEpoch!;
  const acks = (await w.row(w.a)).myEpoch!;
  const numbers = (n: number) => Array.from({ length: n }, (_, i) => BigInt(2 + i));
  const before = JSON.stringify(await w.row(w.a));
  const mark = w.wire.length;
  for (const n of [MAX_MISSING_PER_ACK + 1, MAX_MISSING_PER_ACK + 3]) {
    assert.equal(await w.a.c.receive(B, await ack(B, A, { under, acks, counter: 500 + n, cumulative: BigInt(1), missing: numbers(n) }), w.t.now), 'refused');
  }
  assert.equal(JSON.stringify(await w.row(w.a)), before, 'the row is as it was');
  assert.equal(w.from(A, mark).length, 0, 'and nothing goes again');
  assert.equal(await w.a.c.receive(B, await ack(B, A, { under, acks, counter: 900, cumulative: BigInt(1), missing: numbers(MAX_MISSING_PER_ACK) }), w.t.now), 'ack');
  assert.equal(w.from(A, mark).length, MAX_MISSING_PER_ACK);
});

test('a phone that is missing more than MAX_MISSING_PER_ACK numbers names the first MAX_MISSING_PER_ACK of them in its ack, no more', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const mark = w.wire.length;
  for (let i = 0; i < 22; i++) await w.send(w.a, `u${i}`);
  assert.equal(await w.give(w.from(A, mark)[21]), 'held'); // only the last one arrives: 21 numbers are missing before it
  w.skip();
  const ackMark = w.wire.length;
  await w.b.c.tick((w.t.now += 1_000));
  const under = (await w.row(w.b)).myEpoch!;
  const sent: { cumulative: bigint; missing: bigint[] }[] = [];
  for (const cell of w.from(B, ackMark)) {
    const a = await readAck(cell, under);
    if (a) sent.push(a);
  }
  assert.equal(sent.length, 1, 'one ack');
  assert.equal(sent[0].cumulative, BigInt(1));
  assert.deepEqual(sent[0].missing, Array.from({ length: MAX_MISSING_PER_ACK }, (_, i) => BigInt(2 + i)));
});

// ── an ended contact ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

test('an ended contact\'s row refuses every cell: an update that was on its way, everything the contact ever sent, and the hello of its restored phone; nothing is delivered, answered or acked', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.send(w.b, 'b0');
  await w.pump();
  const mark = w.wire.length;
  await w.send(w.b, 'on its way');
  w.skip();
  await w.a.c.endPeer(B);
  const before = JSON.stringify(await w.row(w.a));
  const sentBefore = w.from(A).length;
  const results = await w.replay(w.from(B));
  assert.ok(results.every((r) => r === 'refused'), results.join(','));
  assert.equal(await w.give(w.from(B, mark)[0]), 'refused');
  const helloMark = w.wire.length;
  await w.restore(B);
  assert.deepEqual(await w.replay(w.from(B, helloMark)), ['refused']);
  w.later(DAY + HOUR);
  await w.a.c.tick(w.t.now);
  assert.deepEqual(w.a.got, ['b0']);
  assert.equal(w.from(A).length, sentBefore, 'nothing leaves for an ended contact: no answer, no ack');
  assert.equal(JSON.stringify(await w.row(w.a)), before, 'and its row is as the end left it');
});

// ── an ack belongs to one phone's epoch ──────────────────────────────────────────────────────────────────────────────────────────

test('one backup restored onto two phones that both stay alive: an update reads as phone-acked on a phone, and its ref is reported there, only if the contact was handed that phone\'s update', async () => {
  const w = world();
  await w.send(w.a, 'before');
  await w.pump();
  const one = await w.restore(A);
  const two = await w.restore(A, { alongside: true });
  await w.pump();
  const sent = [
    { p: one, text: 'from phone one', ref: 'one', seq: (await w.send(one, 'from phone one', { breakKind: true, ref: 'one' })).seq },
    { p: two, text: 'from phone two', ref: 'two', seq: (await w.send(two, 'from phone two', { ref: 'two' })).seq },
  ];
  const check = async (when: string) => {
    for (const s of sent) {
      const arrived = w.b.got.includes(s.text);
      if ((await s.p.c.hop(B, s.seq)) === 'phone-acked') assert.ok(arrived, `${when}: "${s.text}" reads as phone-acked but the contact never had it`);
      if (s.p.acked.includes(s.ref)) assert.ok(arrived, `${when}: "${s.text}" was reported acked but the contact never had it`);
    }
  };
  await w.pump();
  await check('at once');
  for (let day = 1; day <= 3; day++) {
    w.later(DAY + HOUR);
    await w.pump();
    await check(`day ${day}`);
  }
  assert.notEqual((await w.row(one)).myEpoch, (await w.row(two)).myEpoch, 'each phone drew its own epoch');
  // Not an empty check: the contact follows one of the two phones, and that phone's update did arrive and reads as phone-acked.
  let through = 0;
  for (const s of sent) if (w.b.got.includes(s.text) && (await s.p.c.hop(B, s.seq)) === 'phone-acked') through += 1;
  assert.ok(through >= 1, `the contact has ${JSON.stringify(w.b.got)}`);
});

// ── calls that overlap ───────────────────────────────────────────────────────────────────────────────────────────────────────────

for (const sealed of [false, true]) {
  test(`a send and a receive for one contact that overlap (${sealed ? 'sealed' : 'in-memory'} store), in either order, both land: the received number, the owed ack and the sent update are all in the row, and the same cell again is a duplicate`, async () => {
    const w = world();
    const a = w.makePhone(A, B, { sealed });
    await w.send(a, 'a0');
    await w.send(w.b, 'b0');
    await w.pump();

    // A send that has read its row and is waiting on a port when a cell arrives.
    let mark = w.wire.length;
    const first = await w.send(w.b, 'from b, one');
    assert.equal(w.from(B, mark).length, 1);
    const cell1 = w.from(B, mark)[0];
    let release!: () => void;
    a.gate.wait = new Promise<void>((resolve) => {
      release = resolve;
    });
    const sending1 = w.send(a, 'from a, one');
    await pause(20);
    const receiving1 = w.give(cell1);
    await pause(20);
    release();
    const [sent1, got1] = await Promise.all([sending1, receiving1]);
    assert.equal(got1, 'delivered');
    let st = await w.row(a);
    assert.equal(st.recvHighest, first.seq.toString(), 'the received number is kept');
    assert.notEqual(st.ackOwedAt, null, 'the ack is still owed');
    assert.ok(st.out.some((e) => e.seq === sent1.seq.toString()), 'the sent update is tracked');
    assert.equal(await w.give(cell1), 'duplicate');
    assert.equal(a.got.filter((x) => x === 'from b, one').length, 1);

    // A receive whose row write is still under way when a send starts.
    mark = w.wire.length;
    const second = await w.send(w.b, 'from b, two');
    const cell2 = w.from(B, mark)[0];
    a.writes.wait = new Promise<void>((resolve) => {
      release = resolve;
    });
    const receiving2 = w.give(cell2);
    await pause(20);
    const sending2 = w.send(a, 'from a, two');
    await pause(20);
    release();
    const [got2, sent2] = await Promise.all([receiving2, sending2]);
    assert.equal(got2, 'delivered');
    st = await w.row(a);
    assert.equal(st.recvHighest, second.seq.toString());
    assert.ok(st.out.some((e) => e.seq === sent2.seq.toString()));
    assert.equal(await w.give(cell2), 'duplicate');
    await w.pump();
    assert.deepEqual(a.got, ['b0', 'from b, one', 'from b, two']);
    assert.deepEqual(w.b.got, ['a0', 'from a, one', 'from a, two']);
  });
}

// ── a row write that fails inside a send ─────────────────────────────────────────────────────────────────────────────────────────

test('the row write of a first send fails: the send fails, nothing is stored (no epoch without its marker) and nothing leaves; after a new start the next send says hello and arrives', async () => {
  const w = world();
  w.a.writes.fail = true;
  await assert.rejects(w.send(w.a, 'first'));
  assert.equal(await w.a.store.getRow(ROW_OF(B)), undefined, 'no row');
  assert.equal(w.from(A).length, 0, 'nothing left the phone');
  const a2 = w.reopen(w.a);
  const second = await w.send(a2, 'second');
  await w.pump();
  assert.deepEqual(w.b.got, ['second']);
  assert.equal(await a2.c.hop(B, second.seq), 'phone-acked');
});

test('the row write of a later send fails: the send fails and its update does not leave; the next send takes the same number and is the one that arrives', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const mark = w.wire.length;
  w.a.writes.fail = true;
  await assert.rejects(w.send(w.a, 'never recorded'));
  assert.equal(w.from(A, mark).length, 0, 'nothing left the phone');
  const again = await w.send(w.a, 'recorded');
  await w.pump();
  assert.deepEqual(w.b.got, ['a0', 'recorded']);
  assert.equal(await w.a.c.hop(B, again.seq), 'phone-acked');
});
