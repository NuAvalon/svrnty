// The carrier's DUE INDEX over the sealed store: a tick opens only the rows that are due, never a row late, and heals itself.
// Most tests start from contacts that are linked already (each side holds the other's epoch), so an update is deposited at once and the
// test is about timing and the index. The tests that are about a first contact or a contact's restore drive the real exchange.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ANSWERS_PER_EPOCH_PER_DAY,
  ANSWERS_PER_ROW_PER_DAY,
  BREAK_ACK_TIMEOUT_MS,
  RETRY_MS,
  TAKES_PER_DAY,
  carrierRowId,
  createUpdateCarrier,
  dueOf,
  memoryCarrierStore,
  memoryDeviceStore,
  resendDueOf,
  type PeerState,
  type ReceiveResult,
  type ResetHeld,
} from './update-carrier';
import { ownerOf, sealedSide } from './carrier-store-test-fixture';
import { decodeInner, deriveRestoreKey, openBlob, pairKeyId } from './update-seal';
import { testStoredSize } from './carrier-size-test-kit';

const DAY = 86_400_000;
const PAIR = new Uint8Array(32).fill(9);
const K2 = new Uint8Array(32).fill(5);
const ME = 'a1'.repeat(32);
const peerN = (i: number) => (i + 1).toString(16).padStart(4, '0').padStart(64, 'c');
const enc = (t: string) => new TextEncoder().encode(t);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const rowOf = (peer: string, key: Uint8Array = PAIR) => carrierRowId(peer, pairKeyId(key));
const MY_EPOCH = 'e1'.repeat(16);
const PEER_EPOCH = 'e2'.repeat(16);
/** A row as a first contact leaves it, with nothing waiting: I hold the contact's epoch and have addressed a marker to it. */
const linkedRow = (): PeerState => ({
  nextSeq: '1', myEpoch: MY_EPOCH, rowSecret: '5c'.repeat(16), opened: true, recvEpoch: PEER_EPOCH, takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0',
  out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false,
});

/**
 * One phone with N contacts over the sealed store; counts row reads and deposits and keeps every cell it uploaded. The contacts are
 * linked already unless `linked` is false (then each row starts with a hello). `mailboxUp` false = no mailbox acks.
 */
async function phone(n: number, opts: { mailboxUp?: boolean; linked?: boolean } = {}) {
  const side = sealedSide(ownerOf(ME));
  const P = await side.layout();
  // The clock starts far enough from zero that it stays a real (positive) time after it is moved back a month.
  const t = { now: 100_000_000_000, mono: 0 };
  const peers = Array.from({ length: n }, (_, i) => peerN(i));
  const keys = new Map<string, { current: { key: Uint8Array; passId: string } | null; others: Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }> }>();
  const count = { rowReads: 0, deposits: 0, cells: 0, rowsRead: new Set<string>() };
  /** `offline`: the upload itself fails (nothing reaches the relay, nothing is answered). */
  const net = { offline: false };
  const wire: { peer: string; sealed: Uint8Array }[] = [];
  if (opts.linked !== false) for (const peer of peers) await side.store.putRow(rowOf(peer), linkedRow(), Infinity);
  const get = side.kv.get.bind(side.kv);
  side.kv.get = async (k: string) => {
    if (k.startsWith(P.row)) { count.rowReads++; count.rowsRead.add(k); }
    return get(k);
  };
  const helds: ResetHeld[] = [];
  /** A carrier over this phone's stored state (called again: the app closed and started). */
  const start = () => {
    const c = createUpdateCarrier({
      me: ME,
      keys: async (peer) => keys.get(peer) ?? { current: { key: PAIR, passId: 'p1' }, others: [] },
      transport: { storedSize: testStoredSize,
        async depositBatch(cells) {
          if (net.offline) throw new Error('offline');
          count.deposits++;
          count.cells += cells.length;
          for (const x of cells) wire.push({ peer: x.peer, sealed: x.sealed });
          return cells.map((x) => (opts.mailboxUp === false ? { peer: x.peer, mailboxAck: false } : { peer: x.peer, mailboxAck: true, holdUntil: t.now + 30 * DAY }));
        },
      },
      store: side.store,
      device: side.device,
      repairs: side.repairs,
      gOf: async () => 0,
      now: () => t.now,
      mono: () => t.mono,
    });
    c.onResetHeld(async (why) => { helds.push(why); });
    return c;
  };
  const reset = () => { count.rowReads = 0; count.deposits = 0; count.cells = 0; count.rowsRead.clear(); };
  /** The cells uploaded for one contact and not yet handed over (they are taken off the wire). */
  const take = (peer: string) => {
    const out = wire.filter((x) => x.peer === peer).map((x) => x.sealed);
    for (let i = wire.length - 1; i >= 0; i--) if (wire[i].peer === peer) wire.splice(i, 1);
    return out;
  };
  const row = async (peer: string, key: Uint8Array = PAIR) => (await side.store.getRow(rowOf(peer, key)))!;
  return { side, P, t, peers, keys, count, c: start(), helds, reset, net, take, row, start };
}
type Phone = Awaited<ReturnType<typeof phone>>;
const shardKey = (P: { due: string }, shard: number) => `${P.due}${shard.toString(16)}`;
function tamper(map: Map<string, string>, key: string) {
  const v = map.get(key)!;
  map.set(key, v.slice(0, -4) + (v.endsWith('AAAA') ? 'BBBB' : 'AAAA'));
}

/**
 * The phone of one of p's contacts, on p's clock, over an in-memory store that starts empty: it holds the pair key and no row, as a new
 * contact does, or a contact that restored. What it uploads waits in `box` until the test hands it over.
 */
function contactOf(p: Phone, peer: string) {
  const box: Uint8Array[] = [];
  const got: string[] = [];
  const store = memoryCarrierStore();
  const c = createUpdateCarrier({
    me: peer,
    keys: async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] }),
    transport: { storedSize: testStoredSize,
      async depositBatch(cells) {
        for (const x of cells) box.push(x.sealed);
        return cells.map((x) => ({ peer: x.peer, mailboxAck: true }));
      },
    },
    store,
    device: memoryDeviceStore(),
    gOf: async () => 0,
    now: () => p.t.now,
    mono: () => p.t.mono,
  });
  c.onDeliver('know', async (m) => { got.push(dec(m.body)); });
  const epoch = async () => (await store.getRow(rowOf(ME)))?.myEpoch;
  return { peer, c, box, got, epoch };
}
type Contact = ReturnType<typeof contactOf>;

/** A contact's phone that restored (keys kept, rows gone) and announced itself: its hello waits in its box. */
async function restored(p: Phone, peer: string): Promise<Contact> {
  const k = contactOf(p, peer);
  await k.c.announce(ME, p.t.now);
  return k;
}

/**
 * Ticks both phones (a second apart) and hands every waiting cell over, both ways, until nothing moves. Returns each cell the phone
 * was handed with what it made of it, in order.
 */
async function exchange(p: Phone, k: Contact): Promise<{ cell: Uint8Array; result: ReceiveResult }[]> {
  const handed: { cell: Uint8Array; result: ReceiveResult }[] = [];
  for (let quiet = 0, round = 0; quiet < 2 && round < 40; round++) {
    p.t.now += 1_000;
    p.t.mono += 1_000;
    await p.c.tick(p.t.now);
    await k.c.tick(p.t.now);
    let moved = false;
    for (let again = true; again;) {
      again = false;
      for (const cell of p.take(k.peer)) {
        await k.c.receive(ME, cell, p.t.now);
        moved = again = true;
      }
      for (const cell of k.box.splice(0)) {
        handed.push({ cell, result: await p.c.receive(k.peer, cell, p.t.now) });
        moved = again = true;
      }
    }
    quiet = moved ? 0 : quiet + 1;
  }
  return handed;
}

/** Opens a cell the phone uploaded for a contact as that contact can: the position a marker carries, or null when it is not a marker. */
async function markerPosition(peer: string, sealed: Uint8Array): Promise<bigint | null> {
  const pt = await openBlob(deriveRestoreKey(PAIR, ME, peer), sealed);
  const inner = pt ? decodeInner(pt) : null;
  return inner && inner.type === 'restore' ? inner.seq : null;
}

const update = (peer: string, text = 'x') => ({ peer, kind: 'update' as const, feature: 'know', body: enc(text) });

test('D1 IDLE: after the first full pass, a tick with nothing due opens NO row and deposits nothing', async () => {
  const p = await phone(40);
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  assert.equal(p.count.cells, 40, 'every update was deposited (the mailbox holds them; no phone ack yet)');
  await p.c.tick(p.t.now); // the first tick is a full pass
  p.reset();
  for (let k = 0; k < 3; k++) {
    p.t.now += 5_000;
    p.t.mono += 5_000;
    await p.c.tick(p.t.now);
  }
  assert.equal(p.count.rowReads, 0, 'no row opened');
  assert.equal(p.count.deposits, 0, 'nothing sent');
});

test('D2 dueOf is the send rule: a row is visited and resends exactly at its due time (mailbox not acked: RETRY_MS)', async () => {
  const p = await phone(3, { mailboxUp: false });
  const t0 = p.t.now;
  await p.c.send(update(p.peers[0]));
  await p.c.tick(p.t.now); // full pass
  const st0 = await p.row(p.peers[0]);
  assert.equal(st0.out.length, 1, 'the row holds the one update the mailbox refused');
  const due = dueOf(st0, 'current');
  assert.equal(due, t0 + RETRY_MS);
  p.reset();
  p.t.now = due - 1;
  p.t.mono += 1;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'not yet due');
  assert.equal(p.count.rowReads, 0, 'and its row was not opened');
  p.t.now = due;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'resent at its due time, found through the index');
  assert.equal(p.count.rowsRead.size, 1, 'only the due row was opened');
});

test('D3 a break kind, mailbox acked but no phone ack, is visited and resent after 24 h through the index alone', async () => {
  const p = await phone(5);
  await p.c.send({ peer: p.peers[1], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  p.reset();
  p.t.now += BREAK_ACK_TIMEOUT_MS - 1;
  p.t.mono += 1_000; // well inside the day: an index tick, not a full pass
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'not before its 24 h');
  p.t.now += 1;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'the break went again');
  assert.equal(p.count.rowsRead.size, 1, 'and only its row was opened');
});

test('D4 an entry LOST (planted: removed by hand) is found at most one safety-pass period late, and the full pass repairs it', async () => {
  const p = await phone(5);
  await p.c.send({ peer: p.peers[2], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  const row = rowOf(p.peers[2]);
  await p.side.store.dueIndex!.clear(row);
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000;
  p.reset();
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'the index alone cannot see it');
  p.t.mono += DAY; // the next safety pass
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'the full pass found the break');
  p.reset();
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'and its entry is back: the next index tick finds it when due');
});

test('D5 the safety pass: the first tick, then once a MONOTONIC day; ticks between are index ticks', async () => {
  const p = await phone(10);
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  p.reset();
  await p.c.tick(p.t.now);
  assert.ok(p.count.rowReads >= 10, 'first tick: full pass');
  p.reset();
  p.t.mono += DAY - 1;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowReads, 0, 'within the day: index only');
  p.t.mono += 1;
  await p.c.tick(p.t.now);
  assert.ok(p.count.rowReads >= 10, 'a monotonic day later: full pass');
});

test('D6 the wall clock moved BACK 30 days: the next tick is a full pass and every entry is rewritten from dueOf', async () => {
  const p = await phone(6, { mailboxUp: false });
  await p.c.send(update(p.peers[0]));
  await p.c.tick(p.t.now);
  p.reset();
  p.t.now -= 30 * DAY;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.ok(p.count.rowReads >= 6, 'full pass: every stored row was opened although nothing is due on the moved-back clock');
  assert.equal(p.count.cells, 0, 'the jump itself sends nothing early');
  assert.equal(dueOf(await p.row(p.peers[0]), 'current'), p.t.now + RETRY_MS, 'the unacked update is measured from the new clock');
  assert.deepEqual((await p.side.store.dueIndex!.due(p.t.now + RETRY_MS)).rows, [rowOf(p.peers[0])], 'and so is its entry');
  // due one RETRY_MS after its rewrite, not 30 days away
  p.reset();
  p.t.now += RETRY_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'resent on the moved-back clock, not a month late');
});

test('D7 ONE unreadable shard: one full pass rebuilds it, the next tick is index-only again; no notice', async () => {
  const p = await phone(40);
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  await p.c.tick(p.t.now);
  const present = [...Array(16).keys()].filter((s) => p.side.kv.map.has(shardKey(p.P, s)));
  assert.ok(present.length >= 2);
  tamper(p.side.kv.map, shardKey(p.P, present[0]));
  p.reset();
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.ok(p.count.rowReads >= 40, 'a full pass');
  p.reset();
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowReads, 0, 'rebuilt: index only again');
  assert.deepEqual(p.helds, []);
  assert.equal(new Set((await p.side.store.dueIndex!.due(Infinity)).rows).size, 40, 'every row with an update waiting has its entry again');
});

test('D8 TWO unreadable shards, or the canary in doubt: nothing is rebuilt, one notice ("index"), every tick a full pass until it heals', async () => {
  const p = await phone(40);
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  await p.c.tick(p.t.now);
  const present = [...Array(16).keys()].filter((s) => p.side.kv.map.has(shardKey(p.P, s)));
  const bad = [shardKey(p.P, present[0]), shardKey(p.P, present[1])];
  for (const k of bad) tamper(p.side.kv.map, k);
  const bytes = bad.map((k) => p.side.kv.map.get(k));
  for (let k = 0; k < 2; k++) {
    p.reset();
    p.t.mono += 1_000;
    await p.c.tick(p.t.now);
    assert.ok(p.count.rowReads >= 40, 'a full pass while it is held');
  }
  assert.deepEqual(bad.map((k) => p.side.kv.map.get(k)), bytes, 'nothing rebuilt');
  assert.deepEqual(p.helds, ['index'], 'one notice for the episode');
  // the canary in doubt, one shard bad: still held
  const q = await phone(40);
  await q.c.sendBatch(q.peers.map((peer) => update(peer)));
  await q.c.tick(q.t.now);
  const qs = [...Array(16).keys()].find((s) => q.side.kv.map.has(shardKey(q.P, s)))!;
  tamper(q.side.kv.map, shardKey(q.P, qs));
  q.side.kv.map.delete(q.P.canary);
  q.t.mono += 1_000;
  await q.c.tick(q.t.now);
  assert.deepEqual(q.helds, ['index']);
});

test('D9 an entry for an ABSENT row of a contact whose key this phone holds (a key change before anything is stored) is visited without a full pass, and that row says hello: its entry becomes its marker\'s resend time', async () => {
  const p = await phone(10);
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  await p.c.tick(p.t.now);
  const ghost = rowOf(peerN(99));
  await p.side.store.dueIndex!.touch([ghost]);
  p.reset();
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowsRead.size, 1, 'only the absent row looked at');
  const st = (await p.side.store.getRow(ghost))!;
  assert.deepEqual([st.myEpoch !== undefined, st.recvEpoch, st.out.map((e) => e.seq)], [true, null, ['marker']], 'a row with a fresh epoch and its hello');
  assert.equal(p.count.cells, 1, 'one hello');
  assert.deepEqual((await p.side.store.dueIndex!.due(p.t.now)).rows, [], 'not due again now');
  assert.ok((await p.side.store.dueIndex!.due(p.t.now + BREAK_ACK_TIMEOUT_MS)).rows.includes(ghost), 'its entry is the hello\'s resend time');
});

test('D10 keysChanged(peer): that contact\'s new current set is visited on the next tick and takes over what the old set left unacked', async () => {
  const p = await phone(4, { mailboxUp: false });
  const peer = p.peers[3];
  await p.c.send(update(peer));
  await p.c.tick(p.t.now);
  assert.equal((await p.row(peer)).out.length, 1, 'the old set holds the update the mailbox refused');
  p.keys.set(peer, { current: { key: K2, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving', passId: 'p1' }] });
  await p.c.keysChanged(peer);
  p.t.mono += 1_000;
  p.reset();
  await p.c.tick(p.t.now);
  const st = await p.side.store.getRow(rowOf(peer, K2));
  assert.equal(st?.out.filter((e) => !e.marker).length, 1, 'the new current set holds the unacked update');
  assert.deepEqual((await p.row(peer)).out, [], 'and the old set holds it no longer');
  assert.equal(p.count.cells, 1, 'the new set says hello first: the update waits behind it');
  assert.ok(st?.out.some((e) => e.marker));
});

test('D11 every row write keeps its entry: after a batch to N contacts, each row with something due has an entry, and nothing else does', async () => {
  const p = await phone(35, { mailboxUp: false });
  const sentTo = p.peers.slice(0, 30);
  await p.c.sendBatch(sentTo.map((peer) => update(peer)));
  const due = await p.side.store.dueIndex!.due(Infinity);
  assert.equal(due.unreadable.length, 0);
  assert.deepEqual(new Set(due.rows), new Set(sentTo.map((peer) => rowOf(peer))));
  await p.c.tick(p.t.now); // a full pass writes every row, the five with nothing waiting too
  assert.deepEqual(new Set((await p.side.store.dueIndex!.due(Infinity)).rows), new Set(sentTo.map((peer) => rowOf(peer))), 'a linked row with nothing waiting has no entry');
});

test('D12 dueOf: ended = never; relink owed or a restore report owed = now; a waiting set owes no ack; a leaving set has no resends; behind a hello only the marker counts; a position owed waits on the answer caps', () => {
  const base: PeerState = { nextSeq: '2', recvEpoch: null, out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false };
  const linked: PeerState = { ...linkedRow(), nextSeq: '2' };
  const out = { seq: '1', inner: '00', breakKind: false, sentAt: 100, lastDepositAt: 100, mailboxAck: false };
  const marker = { seq: 'marker', marker: true as const, inner: '', breakKind: true, sentAt: 100, lastDepositAt: 100, mailboxAck: true };
  assert.equal(dueOf({ ...linked, ended: true, out: [out] }), Infinity);
  assert.equal(dueOf({ ...base, relinkOwed: true }), 0);
  assert.equal(dueOf({ ...base, ackOwedAt: 500 }, 'waiting'), Infinity);
  assert.equal(dueOf({ ...base, ackOwedAt: 500 }, 'leaving'), 500);
  assert.equal(dueOf({ ...linked, out: [out] }, 'leaving'), Infinity);
  assert.equal(dueOf({ ...linked, out: [out] }, 'current'), 100 + RETRY_MS);
  assert.equal(dueOf(linked), Infinity, 'acked updates leave the row: a linked row with nothing waiting is never due');
  // a restore report owed: now, for the set that reports it
  assert.equal(dueOf({ ...linked, restoredOwed: 2 }), 0);
  assert.equal(dueOf({ ...linked, restoredOwed: 2 }, 'current'), 0);
  assert.equal(dueOf({ ...linked, restoredOwed: 2 }, 'waiting'), Infinity, 'a waiting set\'s report waits until that set is current');
  // my marker is one tracked entry, resent like a break kind
  const hello: PeerState = { ...base, myEpoch: MY_EPOCH, rowSecret: '5c'.repeat(16) };
  assert.equal(dueOf({ ...hello, out: [marker] }, 'current'), 100 + BREAK_ACK_TIMEOUT_MS);
  assert.equal(dueOf({ ...hello, out: [{ ...marker, mailboxAck: false, refusals: 3 }] }, 'current'), 100 + 4 * RETRY_MS);
  assert.equal(dueOf({ ...hello, out: [{ ...marker, dueNow: true }] }, 'current'), 0);
  assert.equal(dueOf({ ...hello, out: [marker] }, 'leaving'), Infinity);
  // updates recorded behind a hello are not due; once a marker was addressed to the contact's epoch they are
  assert.equal(dueOf({ ...hello, out: [marker, out] }, 'current'), 100 + BREAK_ACK_TIMEOUT_MS, 'only the marker counts');
  assert.equal(dueOf({ ...hello, out: [marker, { ...out, dueNow: true }] }), 100 + BREAK_ACK_TIMEOUT_MS);
  assert.equal(dueOf({ ...linked, out: [marker, out] }, 'current'), 100 + RETRY_MS);
  // my position owed: one more marker to the contact's epoch, so it waits on the answer caps
  assert.equal(ANSWERS_PER_EPOCH_PER_DAY, 2, 'the cases below are written for two answers a day per epoch');
  const to = (epoch: string, at: number) => ({ epoch, at });
  assert.equal(dueOf({ ...linked, posOwed: true }), 0);
  assert.equal(dueOf({ ...linked, posOwed: true, answered: [to(PEER_EPOCH, 10)] }), 0);
  assert.equal(dueOf({ ...linked, posOwed: true, answered: [to(PEER_EPOCH, 10), to(PEER_EPOCH, 20)] }), 10 + DAY, 'the cap per epoch: due when the oldest answer leaves the day');
  assert.equal(dueOf({ ...linked, posOwed: true, answered: [to(PEER_EPOCH, 30), to(PEER_EPOCH, 10), to(PEER_EPOCH, 20)] }), 20 + DAY, 'due when few enough are left in the day');
  assert.equal(dueOf({ ...linked, posOwed: true, answered: [to(MY_EPOCH, 10), to(MY_EPOCH, 20)] }), 0, 'answers to another epoch do not count against this one');
  const many = Array.from({ length: ANSWERS_PER_ROW_PER_DAY }, (_, i) => to((i + 16).toString(16).repeat(16), 5 + i));
  assert.equal(dueOf({ ...linked, posOwed: true, answered: many }), 5 + DAY, 'the cap per row counts every epoch');
  assert.equal(dueOf({ ...linked, posOwed: true }, 'leaving'), Infinity, 'only the current set sends its position');
  assert.equal(dueOf({ ...hello, posOwed: true }), Infinity, 'no position is owed to a contact whose epoch was never taken');
});

test('D13 a batch writes each index shard ONCE per group: N linked rows write the index at most 16 + 16 times (record, then the deposit acks); a contact named twice keeps both', async () => {
  const p = await phone(60, { mailboxUp: false });
  const outs = p.peers.map((peer) => update(peer));
  await p.c.sendBatch(outs);
  // Shard writes, counted at the KV (the fixture's swap goes through swapAll, so count the ops on shard keys, not calls).
  let shardWrites = 0;
  const sa = p.side.kv.swapAll.bind(p.side.kv);
  p.side.kv.swapAll = async (ops) => { shardWrites += ops.filter((o) => o.key.startsWith(p.P.due)).length; return sa(ops); };
  p.reset();
  await p.c.sendBatch([...outs, { ...outs[0], body: enc('second') }]);
  assert.equal(p.count.cells, 61, 'every update of the batch was deposited');
  assert.ok(shardWrites >= 1 && shardWrites <= 32, `the batch wrote shards ${shardWrites} times (at most once per shard to record, once per shard for the acks)`);
  const due = await p.side.store.dueIndex!.due(Infinity);
  assert.equal(new Set(due.rows).size, 60);
  const st = await p.row(p.peers[0]);
  assert.deepEqual(st.out.map((e) => e.seq), ['1', '2', '3'], 'all three updates to the contact named twice (one in the first batch, two in the second) are recorded');
});

test('D14 a lost shard swap is retried on what is there now: a racing write to the same shard never drops either entry', async () => {
  const p = await phone(40, { mailboxUp: false });
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  await p.c.tick(p.t.now);
  const idx = p.side.store.dueIndex!;
  const target = rowOf(p.peers[0]);
  const shard = await idx.shardOf(target);
  // a contact whose entry lives in the SAME shard, not yet in the index
  let ghost = '';
  for (let i = 100; i < 400 && !ghost; i++) {
    const r = rowOf(peerN(i));
    if ((await idx.shardOf(r)) === shard) ghost = r;
  }
  assert.ok(ghost, 'found a contact in the same shard');
  // the fixture runs beforeSwap once, between this write's read and its swap: another write lands on that shard first
  p.side.kv.beforeSwap = async () => { await idx.touch([ghost]); };
  await p.side.store.putRow(target, (await p.side.store.getRow(target))!, 12345);
  const rows = (await idx.due(Infinity)).rows;
  assert.ok(rows.includes(ghost), 'the racing entry survived');
  assert.ok((await idx.due(12345)).rows.includes(target), 'and this write landed on a retry: its new due time is in the index');
});

test('D15 the full pass REPAIRS an entry for a row it visits but sends nothing for: lost entry, break not yet due -> found later by the index', async () => {
  const p = await phone(5);
  await p.c.send({ peer: p.peers[4], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  const row = rowOf(p.peers[4]);
  await p.side.store.dueIndex!.clear(row); // lost
  p.t.mono += DAY; // a safety pass, while nothing is due yet
  p.t.now += 1_000;
  p.reset();
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'the pass itself sent nothing');
  p.reset();
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000; // an index tick
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'the repaired entry found the break when due');
});

test('D16 PIN a reset row leaves its entry; the next index visit starts that contact\'s row over with a new epoch and a hello, and touches no other row key', async () => {
  const p = await phone(4, { mailboxUp: false });
  await p.c.sendBatch(p.peers.map((peer) => update(peer)));
  await p.c.tick(p.t.now);
  const P = await p.side.layout();
  const gone = rowOf(p.peers[0]);
  assert.equal(await p.side.repairs.resetRow(gone), 'reset');
  const entryOf = async () => {
    for (let s = 0; s < 16; s++) {
      const raw = p.side.kv.map.get(shardKey(P, s));
      if (raw !== undefined && raw.includes(gone)) return true;
    }
    return false;
  };
  const sealedHasId = (await p.side.store.dueIndex!.due(Number.MAX_SAFE_INTEGER)).rows.includes(gone);
  assert.ok(sealedHasId || (await entryOf()), 'the reset left the entry (nothing on the guard path touched the index)');
  const rowsBefore = new Map([...p.side.kv.map].filter(([k]) => k.startsWith(P.row)));
  assert.equal(await p.side.store.getRow(gone), undefined);
  p.t.now += 60 * 60_000;
  p.t.mono += 60 * 60_000;
  await p.c.tick(p.t.now);
  const again = (await p.side.store.getRow(gone))!;
  assert.deepEqual([again.myEpoch !== undefined, again.recvEpoch, again.out.map((e) => e.seq)], [true, null, ['marker']], 'the row starts over: a new epoch and its hello, nothing of the old row');
  const rowsAfter = [...p.side.kv.map].filter(([k]) => k.startsWith(P.row));
  assert.equal(rowsAfter.length, rowsBefore.size + 1, 'one row key more: the reset contact\'s');
  assert.equal(rowsAfter.filter(([k]) => !rowsBefore.has(k)).length, 1, 'every other row key existed before the visit');
});

test('D17 the clock moved back while NO carrier ran: a new instance\'s first tick rebases from the rows alone; a break is resent within 24 h of real time', async () => {
  const p = await phone(3);
  await p.c.send({ peer: p.peers[1], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  // the app closes; the clock is set back a month; a new tab or unlock starts a fresh carrier on the same store
  p.t.now -= 30 * DAY;
  p.t.mono = 0;
  p.c = p.start();
  p.reset();
  await p.c.tick(p.t.now);
  const row = await p.row(p.peers[1]);
  assert.equal(row.out.length, 1);
  assert.ok(row.out.every((e) => e.sentAt <= p.t.now && e.lastDepositAt <= p.t.now), 'the first tick pulled every stored time back to now');
  p.t.now += BREAK_ACK_TIMEOUT_MS - 60_000;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'not resent early');
  p.t.now += 120_000;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 1, 'resent a real day after the jump, not a month later');
});

// ── a first contact, a contact's restore, and the day caps ─────────────────────────────────────────────────────────────────

test('D18 IDLE after a FIRST CONTACT completed (hello, answer, marker with the proof, acks): a tick opens no row and deposits nothing', async () => {
  const p = await phone(3, { linked: false });
  const k = contactOf(p, p.peers[0]);
  const { seq } = await p.c.send(update(k.peer, 'first'));
  assert.equal(p.count.cells, 1, 'only the hello leaves');
  await exchange(p, k); // its first tick is the full pass
  assert.deepEqual(k.got, ['first'], 'the update arrived once the round trip was done');
  assert.equal(await p.c.hop(k.peer, seq), 'phone-acked');
  const st = await p.row(k.peer);
  assert.equal(st.recvEpoch, await k.epoch());
  assert.deepEqual(st.out, [], 'the marker and the update were acked: nothing waits in the row');
  assert.equal(dueOf(st, 'current'), Infinity);
  assert.deepEqual((await p.side.store.dueIndex!.due(Infinity)).rows, [], 'and it has no entry');
  p.reset();
  for (let i = 0; i < 3; i++) {
    p.t.now += 5_000;
    p.t.mono += 5_000;
    await p.c.tick(p.t.now);
  }
  assert.equal(p.count.rowReads, 0, 'no row opened');
  assert.equal(p.count.deposits, 0, 'nothing sent');
});

test('D19 updates behind an UNANSWERED hello: the row is due for its marker only (its entry is the marker\'s resend time), and it is due at once when the contact\'s answer is taken', async () => {
  const p = await phone(3, { linked: false });
  const [answers, silent] = p.peers;
  const k = contactOf(p, answers);
  const idx = p.side.store.dueIndex!;
  const t0 = p.t.now;
  await p.c.sendBatch([update(answers, 'waits'), update(silent, 'waits longer')]);
  assert.equal(p.count.cells, 2, 'only the two hellos left (the mailbox took them)');
  const unanswered = p.take(silent); // this hello sits in a mailbox nobody empties
  assert.equal(unanswered.length, 1);
  assert.notEqual(await markerPosition(silent, unanswered[0]), null);
  for (const peer of [answers, silent]) {
    const st = await p.row(peer);
    const marker = st.out.find((e) => e.marker)!;
    const waiting = st.out.find((e) => !e.marker)!;
    assert.equal(resendDueOf(waiting), t0 + RETRY_MS, 'by its own times the update would go again in a minute');
    assert.equal(resendDueOf(marker), t0 + BREAK_ACK_TIMEOUT_MS, 'the marker is resent like a break kind');
    assert.equal(dueOf(st, 'current'), t0 + BREAK_ACK_TIMEOUT_MS, 'the row is due for its marker only');
  }
  assert.deepEqual((await idx.due(t0 + BREAK_ACK_TIMEOUT_MS - 1)).rows, [], 'no entry before the markers\' resend time');
  assert.deepEqual(new Set((await idx.due(t0 + BREAK_ACK_TIMEOUT_MS)).rows), new Set([rowOf(answers), rowOf(silent)]), 'each entry is its marker\'s resend time');
  await p.c.tick(p.t.now); // the first tick is a full pass
  // Half a minute on, one contact's phone sees the hello and answers. The answer is taken while this phone cannot upload.
  p.t.now = t0 + 30_000;
  p.t.mono += 1_000;
  for (const cell of p.take(answers)) assert.equal(await k.c.receive(ME, cell, p.t.now), 'pending');
  assert.equal(k.box.length, 2, 'the contact answered the hello and said its own (an answer opens nothing)');
  p.reset();
  p.net.offline = true;
  assert.equal(await p.c.receive(answers, k.box.splice(0)[0], p.t.now), 'marker');
  p.net.offline = false;
  assert.equal(p.count.cells, 0);
  assert.equal(dueOf(await p.row(answers), 'current'), 0, 'the take makes everything waiting due at once');
  assert.deepEqual((await idx.due(p.t.now)).rows, [rowOf(answers)], 'and the entry says so, a day ahead of the marker\'s own time');
  p.reset();
  p.t.now += 1;
  p.t.mono += 1;
  await p.c.tick(p.t.now); // an index tick
  assert.equal(p.count.rowsRead.size, 1, 'the next index tick opens that row and no other');
  const results: ReceiveResult[] = [];
  for (const cell of p.take(answers)) results.push(await k.c.receive(ME, cell, p.t.now));
  assert.deepEqual(results, ['marker', 'ack', 'delivered'], 'my marker with the proof, the ack my take owed (kept for this tick), then the update behind it, before the update\'s own retry time');
  assert.deepEqual(k.got, ['waits']);
  // The other contact never answers: its update does not leave at its own retry time, and a day on only its hello goes again.
  p.reset();
  p.t.now = t0 + RETRY_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowReads, 0, 'an index tick a minute after the hello opens no row');
  assert.equal(p.count.cells, 0, 'the update does not leave: the contact could not open it');
  p.t.now = t0 + BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowsRead.size, 1, 'at the marker\'s resend time the index opens the silent contact\'s row');
  const again = p.take(silent);
  assert.equal(again.length, 1, 'one cell goes again');
  assert.notEqual(await markerPosition(silent, again[0]), null, 'the hello, not the update');
});

test('D20 a restore report that is OWED keeps its row due: with no subscriber every tick opens that one row and sends nothing; once a subscriber has had it the row is idle', async () => {
  const p = await phone(4);
  const k = await restored(p, p.peers[1]);
  const handed = await exchange(p, k);
  assert.deepEqual(handed.slice(0, 2).map((h) => h.result), ['pending', 'marker'], 'its hello was answered, its marker with the proof was taken');
  const st = await p.row(k.peer);
  assert.equal(st.recvEpoch, await k.epoch());
  assert.notEqual(st.restoredOwed, undefined, 'nobody was there to be told: the report is owed');
  assert.equal(dueOf(st, 'current'), 0);
  for (let i = 0; i < 2; i++) {
    p.reset();
    p.t.now += 5_000;
    p.t.mono += 5_000;
    await p.c.tick(p.t.now);
    assert.equal(p.count.rowsRead.size, 1, 'an index tick opens the row that owes the report, and no other');
    assert.equal(p.count.cells, 0, 'and sends nothing');
  }
  let told = 0;
  p.c.onPeerRestored(async () => { told += 1; });
  p.t.now += 5_000;
  p.t.mono += 5_000;
  await p.c.tick(p.t.now);
  assert.equal(told, 1, 'the next index tick gives the report');
  assert.equal((await p.row(k.peer)).restoredOwed, undefined);
  p.reset();
  p.t.now += 5_000;
  p.t.mono += 5_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowReads, 0, 'given: the row is idle again');
  assert.equal(told, 1);
});

test('D21 a POSITION owed waits on the answer caps through the index: not sent while the contact\'s epoch has had its answers for the day, sent by the index tick at which one frees', async () => {
  const p = await phone(3);
  const peer = p.peers[2];
  const t0 = p.t.now;
  // The contact asked for a number this row no longer holds, after this row sent its epoch the day's markers.
  const owing: PeerState = { ...linkedRow(), nextSeq: '8', peerHas: '7', posOwed: true, answered: Array.from({ length: ANSWERS_PER_EPOCH_PER_DAY }, () => ({ epoch: PEER_EPOCH, at: t0 })) };
  await p.side.store.putRow(rowOf(peer), owing, dueOf(owing));
  await p.c.tick(p.t.now); // full pass
  assert.equal(p.count.cells, 0, 'the cap holds it back');
  p.reset();
  p.t.now = t0 + DAY - 1;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowReads, 0, 'not due while the cap holds');
  p.t.now = t0 + DAY;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowsRead.size, 1);
  const cells = p.take(peer);
  assert.equal(cells.length, 1, 'sent when the cap frees');
  assert.equal(await markerPosition(peer, cells[0]), BigInt(8), 'a marker carrying my position');
  assert.equal((await p.row(peer)).posOwed, false);
  p.reset();
  p.t.now += 5_000;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.rowReads, 0, 'sent once: the row is idle again');
});

test('D22 the clock moved BACK a month with the day\'s TAKES used up: the jump does not free the cap, and it frees one real day after the jump, not a month later', async () => {
  const p = await phone(2);
  p.c.onPeerRestored(async () => undefined);
  const peer = p.peers[0];
  let k = await restored(p, peer);
  for (let i = 0; i < TAKES_PER_DAY; i++) {
    if (i > 0) k = await restored(p, peer);
    await exchange(p, k);
  }
  assert.equal((await p.row(peer)).takesAt?.length, TAKES_PER_DAY);
  const inUse = (await p.row(peer)).recvEpoch;
  assert.equal(inUse, await k.epoch());
  // One restore too many: its hello is answered and its proof arrives, but nothing is taken today.
  const late = await restored(p, peer);
  const handed = await exchange(p, late);
  // its hello (answered), its marker with the proof (it waits), and its ack, sealed under the epoch that was not taken (unopened)
  assert.deepEqual(handed.map((h) => h.result), ['pending', 'pending', 'refused']);
  const proof = handed[1].cell;
  assert.equal((await p.row(peer)).recvEpoch, inUse);
  p.t.now -= 30 * DAY;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now); // the clock went back: a full pass
  const back = p.t.now;
  assert.deepEqual((await p.row(peer)).takesAt, Array.from({ length: TAKES_PER_DAY }, () => back), 'every take still counts, from the moved-back now');
  p.t.now = back + DAY - 1;
  assert.equal(await p.c.receive(peer, proof, p.t.now), 'pending', 'the jump did not free the cap');
  assert.equal((await p.row(peer)).recvEpoch, inUse);
  p.t.now = back + DAY;
  assert.equal(await p.c.receive(peer, proof, p.t.now), 'marker', 'a real day after the jump the waiting phone is taken');
  assert.equal((await p.row(peer)).recvEpoch, await late.epoch());
});

test('D23 the clock moved BACK a month with an epoch\'s ANSWERS used up: the jump frees no answer, and one is free a real day after the jump, not a month later', async () => {
  const p = await phone(2);
  const peer = p.peers[0];
  const k = await restored(p, peer);
  const hello = k.box.splice(0)[0]; // handed over again and again: this restore never completes
  for (let i = 0; i < ANSWERS_PER_EPOCH_PER_DAY; i++) assert.equal(await p.c.receive(peer, hello, p.t.now), 'pending');
  assert.equal(p.count.cells, ANSWERS_PER_EPOCH_PER_DAY, 'each hello was answered at once');
  assert.equal(await p.c.receive(peer, hello, p.t.now), 'pending');
  assert.equal(p.count.cells, ANSWERS_PER_EPOCH_PER_DAY, 'the cap: no more answers to that epoch today');
  await p.c.tick(p.t.now);
  // the app closes; the clock is set back a month; a fresh carrier starts on the same store
  p.t.now -= 30 * DAY;
  p.t.mono = 0;
  p.c = p.start();
  await p.c.tick(p.t.now);
  const back = p.t.now;
  assert.deepEqual((await p.row(peer)).answered?.map((a) => a.at), Array.from({ length: ANSWERS_PER_EPOCH_PER_DAY }, () => back), 'every answer still counts, from the moved-back now');
  p.reset();
  p.t.now = back + DAY - 1;
  assert.equal(await p.c.receive(peer, hello, p.t.now), 'pending');
  assert.equal(p.count.cells, 0, 'the jump freed no answer');
  p.t.now = back + DAY;
  assert.equal(await p.c.receive(peer, hello, p.t.now), 'pending');
  assert.equal(p.count.cells, 1, 'a real day after the jump the hello is answered again');
});
