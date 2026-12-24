// The carrier's DUE INDEX over the sealed store: a tick opens only the rows that are due, never a row late, and heals itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { BREAK_ACK_TIMEOUT_MS, RETRY_MS, carrierRowId, createUpdateCarrier, dueOf, type PeerState, type ResetHeld } from './update-carrier';
import { ownerOf, sealedSide } from './carrier-store-test-fixture';
import { pairKeyId } from './update-seal';

const DAY = 86_400_000;
const PAIR = new Uint8Array(32).fill(9);
const K2 = new Uint8Array(32).fill(5);
const ME = 'a1'.repeat(32);
const peerN = (i: number) => (i + 1).toString(16).padStart(4, '0').padStart(64, 'c');
const enc = (t: string) => new TextEncoder().encode(t);

/** One phone with N contacts over the sealed store; counts row reads and deposits. `mailboxUp` false = no mailbox acks. */
async function phone(n: number, opts: { mailboxUp?: boolean } = {}) {
  const side = sealedSide(ownerOf(ME));
  const P = await side.layout();
  const t = { now: 1_000_000_000, mono: 0 };
  const peers = Array.from({ length: n }, (_, i) => peerN(i));
  const keys = new Map<string, { current: { key: Uint8Array; passId: string } | null; second: { key: Uint8Array; state: 'waiting' | 'leaving'; passId: string } | null }>();
  const count = { rowReads: 0, deposits: 0, cells: 0, rowsRead: new Set<string>() };
  const get = side.kv.get.bind(side.kv);
  side.kv.get = async (k: string) => {
    if (k.startsWith(P.row)) { count.rowReads++; count.rowsRead.add(k); }
    return get(k);
  };
  const helds: ResetHeld[] = [];
  const c = createUpdateCarrier({
    me: ME,
    keys: async (peer) => keys.get(peer) ?? { current: { key: PAIR, passId: 'p1' }, second: null },
    transport: {
      async depositBatch(cells) {
        count.deposits++;
        count.cells += cells.length;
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
  const reset = () => { count.rowReads = 0; count.deposits = 0; count.cells = 0; count.rowsRead.clear(); };
  return { side, P, t, peers, keys, count, c, helds, reset };
}
const shardKey = (P: { due: string }, shard: number) => `${P.due}${shard.toString(16)}`;
function tamper(map: Map<string, string>, key: string) {
  const v = map.get(key)!;
  map.set(key, v.slice(0, -4) + (v.endsWith('AAAA') ? 'BBBB' : 'AAAA'));
}

test('D1 IDLE: after the first full pass, a tick with nothing due opens NO row and deposits nothing', async () => {
  const p = await phone(40);
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  await p.c.tick(p.t.now); // the first tick is a full pass (S2)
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
  await p.c.send({ peer: p.peers[0], kind: 'update', feature: 'know', body: enc('x') });
  await p.c.tick(p.t.now); // full pass
  const row = carrierRowId(p.peers[0], pairKeyId(PAIR));
  const st0 = (await p.side.store.getRow(row))!;
  const due = dueOf(st0, 'current');
  const unacked = st0.out.filter((e) => !e.phoneAcked).length; // the update, and the fresh marker a first contact sends
  p.reset();
  p.t.now = due - 1;
  p.t.mono += 1;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'not yet due');
  p.t.now = due;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, unacked, 'resent at its due time, found through the index');
  assert.equal(p.count.rowsRead.size, 1, 'only the due row was opened');
});

test('D3 a break kind, mailbox acked but no phone ack, is visited and resent after 24 h through the index alone', async () => {
  const p = await phone(5);
  await p.c.send({ peer: p.peers[1], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  p.reset();
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000; // well inside the day: an index tick, not a full pass
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 2, 'the break went again (with the first-contact marker, a break kind too)');
});

test('D4 an entry LOST (planted: removed by hand) is found at most one safety-pass period late, and the full pass repairs it', async () => {
  const p = await phone(5);
  await p.c.send({ peer: p.peers[2], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  const row = carrierRowId(p.peers[2], pairKeyId(PAIR));
  await p.side.store.dueIndex!.clear(row);
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000;
  p.reset();
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 0, 'the index alone cannot see it');
  p.t.mono += DAY; // the next safety pass
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 2, 'the full pass found it (the break and its first-contact marker)');
  p.reset();
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 2, 'and its entry is back: the next index tick finds it when due');
});

test('D5 the safety pass: the first tick, then once a MONOTONIC day; ticks between are index ticks', async () => {
  const p = await phone(10);
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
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
  await p.c.send({ peer: p.peers[0], kind: 'update', feature: 'know', body: enc('x') });
  await p.c.tick(p.t.now);
  p.reset();
  p.t.now -= 30 * DAY;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.ok(p.count.rowReads >= 1, 'full pass: the stored row was opened although nothing is due on the moved-back clock');
  // the unacked update's entry is now measured from the new clock: due one RETRY_MS after its rewrite, not 30 days away
  p.reset();
  p.t.now += RETRY_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.ok(p.count.cells >= 1, 'resent on the moved-back clock, not a month late');
});

test('D7 ONE unreadable shard: one full pass rebuilds it, the next tick is index-only again; no notice', async () => {
  const p = await phone(40);
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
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
});

test('D8 TWO unreadable shards, or the canary in doubt: nothing is rebuilt, one notice ("index"), every tick a full pass until it heals', async () => {
  const p = await phone(40);
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  await p.c.tick(p.t.now);
  const present = [...Array(16).keys()].filter((s) => p.side.kv.map.has(shardKey(p.P, s)));
  const bad = [shardKey(p.P, present[0]), shardKey(p.P, present[1])];
  for (const k of bad) tamper(p.side.kv.map, k);
  const bytes = bad.map((k) => p.side.kv.map.get(k));
  for (let k = 0; k < 2; k++) {
    p.t.mono += 1_000;
    await p.c.tick(p.t.now);
  }
  assert.deepEqual(bad.map((k) => p.side.kv.map.get(k)), bytes, 'nothing rebuilt');
  assert.deepEqual(p.helds, ['index'], 'one notice for the episode');
  // the canary in doubt, one shard bad: still held
  const q = await phone(40);
  await q.c.sendBatch(q.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  await q.c.tick(q.t.now);
  const qs = [...Array(16).keys()].find((s) => q.side.kv.map.has(shardKey(q.P, s)))!;
  tamper(q.side.kv.map, shardKey(q.P, qs));
  q.side.kv.map.delete(q.P.canary);
  q.t.mono += 1_000;
  await q.c.tick(q.t.now);
  assert.deepEqual(q.helds, ['index']);
});

test('D9 an entry for an ABSENT row (a key change before anything is stored) is visited, never a full pass, and is spent after', async () => {
  const p = await phone(10);
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  await p.c.tick(p.t.now);
  const ghost = carrierRowId(peerN(99), pairKeyId(PAIR));
  await p.side.store.dueIndex!.touch([ghost]);
  p.reset();
  p.t.mono += 1_000;
  await p.c.tick(p.t.now);
  assert.ok(p.count.rowReads <= 2, 'only the absent row looked at');
  assert.deepEqual((await p.side.store.dueIndex!.due(p.t.now)).rows, [], 'its entry is spent');
});

test('D10 keysChanged(peer): that contact\'s new current set is visited on the next tick and takes over what the old set left unacked', async () => {
  const p = await phone(4, { mailboxUp: false });
  const peer = p.peers[3];
  await p.c.send({ peer, kind: 'update', feature: 'know', body: enc('x') });
  await p.c.tick(p.t.now);
  p.keys.set(peer, { current: { key: K2, passId: 'p2' }, second: { key: PAIR, state: 'leaving', passId: 'p1' } });
  await p.c.keysChanged(peer);
  p.t.mono += 1_000;
  p.reset();
  await p.c.tick(p.t.now);
  const newRow = carrierRowId(peer, pairKeyId(K2));
  const st = await p.side.store.getRow(newRow);
  assert.ok(st && st.out.length >= 1, 'the new current set holds the unacked update');
});

test('D11 every row write keeps its entry: after a batch to N contacts, each row with something due has an entry, and nothing else does', async () => {
  const p = await phone(30, { mailboxUp: false });
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  const due = await p.side.store.dueIndex!.due(Infinity);
  assert.equal(due.unreadable.length, 0);
  assert.deepEqual(new Set(due.rows), new Set(p.peers.map((peer) => carrierRowId(peer, pairKeyId(PAIR)))));
});

test('D12 dueOf: ended = never; relink owed = now; a waiting set owes no ack; a leaving set has no resends', () => {
  const base: PeerState = { nextSeq: '2', recvEpoch: null, seenEpochs: [], out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false };
  const out = { seq: '1', inner: '00', breakKind: false, sentAt: 100, lastDepositAt: 100, mailboxAck: false, phoneAcked: false };
  assert.equal(dueOf({ ...base, ended: true, out: [out] }), Infinity);
  assert.equal(dueOf({ ...base, relinkOwed: true }), 0);
  assert.equal(dueOf({ ...base, ackOwedAt: 500 }, 'waiting'), Infinity);
  assert.equal(dueOf({ ...base, ackOwedAt: 500 }, 'leaving'), 500);
  assert.equal(dueOf({ ...base, out: [out] }, 'leaving'), Infinity);
  assert.equal(dueOf({ ...base, out: [out] }, 'current'), 100 + RETRY_MS);
  assert.equal(dueOf({ ...base, out: [{ ...out, phoneAcked: true }] }), Infinity);
  assert.equal(dueOf({ ...base, answerOwed: true, answersAt: [10, 20] }), 10 + DAY, 'the daily cap: due when the oldest answer leaves the day');
  assert.equal(dueOf({ ...base, answerOwed: true, answersAt: [10] }), 0);
});

test('D13 a batch writes each index shard ONCE per group: after first contact, N rows write the index at most 16 + 16 times (record, then the deposit acks); a contact named twice keeps both', async () => {
  const p = await phone(60, { mailboxUp: false });
  const outs = p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') }));
  await p.c.sendBatch(outs); // first contact: each row draws its epoch and saves its marker once, ever
  // Shard writes, counted at the KV (the fixture's swap goes through swapAll, so count the ops on shard keys, not calls).
  let shardWrites = 0;
  const sa = p.side.kv.swapAll.bind(p.side.kv);
  p.side.kv.swapAll = async (ops) => { shardWrites += ops.filter((o) => o.key.startsWith(p.P.due)).length; return sa(ops); };
  await p.c.sendBatch([...outs, { ...outs[0], body: enc('second') }]);
  assert.ok(shardWrites <= 32, `the steady-state batch wrote shards ${shardWrites} times (at most once per shard to record, once per shard for the acks)`);
  const due = await p.side.store.dueIndex!.due(Infinity);
  assert.equal(new Set(due.rows).size, 60);
  const st = await p.side.store.getRow(carrierRowId(p.peers[0], pairKeyId(PAIR)));
  assert.equal(st!.out.filter((e) => !e.seq.startsWith('marker:')).length, 3, 'all three updates to the contact named twice (one in the first batch, two in the second) are recorded');
});

test('D14 a lost shard swap is retried on what is there now: a racing write to the same shard never drops either entry', async () => {
  const p = await phone(40, { mailboxUp: false });
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  await p.c.tick(p.t.now);
  const idx = p.side.store.dueIndex!;
  const target = carrierRowId(p.peers[0], pairKeyId(PAIR));
  const shard = await idx.shardOf(target);
  // a contact whose entry lives in the SAME shard, not yet in the index
  let ghost = '';
  for (let i = 100; i < 400 && !ghost; i++) {
    const r = carrierRowId(peerN(i), pairKeyId(PAIR));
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
  const row = carrierRowId(p.peers[4], pairKeyId(PAIR));
  await p.side.store.dueIndex!.clear(row); // lost
  p.t.mono += DAY; // a safety pass, while nothing is due yet
  p.t.now += 1_000;
  await p.c.tick(p.t.now);
  p.reset();
  p.t.now += BREAK_ACK_TIMEOUT_MS;
  p.t.mono += 1_000; // an index tick
  await p.c.tick(p.t.now);
  assert.equal(p.count.cells, 2, 'the repaired entry found the break (and its marker) when due');
});

test('D16 PIN a reset row leaves its entry; the next index visit clears it with the shard\'s own swap and never writes a row', async () => {
  const p = await phone(4, { mailboxUp: false });
  await p.c.sendBatch(p.peers.map((peer) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('x') })));
  await p.c.tick(p.t.now);
  const P = await p.side.layout();
  const gone = carrierRowId(p.peers[0], pairKeyId(PAIR));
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
  p.t.now += 60 * 60_000;
  p.t.mono += 60 * 60_000;
  await p.c.tick(p.t.now);
  assert.ok(!(await p.side.store.dueIndex!.due(Number.MAX_SAFE_INTEGER)).rows.includes(gone), 'the visit spent the entry');
  const rowsAfter = [...p.side.kv.map].filter(([k]) => k.startsWith(P.row));
  assert.equal(rowsAfter.length, rowsBefore.size, 'no row was written back for the reset contact');
  assert.ok(rowsAfter.every(([k]) => rowsBefore.has(k)), 'every row key after the visit existed before it');
});

test('D17 the clock moved back while NO carrier ran: a new instance\'s first tick rebases from the rows alone; a break is resent within 24 h of real time', async () => {
  const p = await phone(3);
  await p.c.send({ peer: p.peers[1], kind: 'update', breakKind: true, feature: 'trust', body: enc('block') });
  await p.c.tick(p.t.now);
  // the app closes; the clock is set back a month; a new tab or unlock starts a fresh carrier on the same store
  const t = { now: p.t.now - 30 * DAY, mono: 0 };
  let cells = 0;
  const c2 = createUpdateCarrier({
    me: ME,
    keys: async () => ({ current: { key: PAIR, passId: 'p1' }, second: null }),
    transport: { async depositBatch(cs) { cells += cs.length; return cs.map((x) => ({ peer: x.peer, mailboxAck: true, holdUntil: t.now + 30 * DAY })); } },
    store: p.side.store,
    device: p.side.device,
    repairs: p.side.repairs,
    gOf: async () => 0,
    now: () => t.now,
    mono: () => t.mono,
  });
  await c2.tick(t.now);
  const row = await p.side.store.getRow(carrierRowId(p.peers[1], pairKeyId(PAIR)));
  assert.ok(row && row.out.every((e) => e.sentAt <= t.now && e.lastDepositAt <= t.now), 'the first tick pulled every stored time back to now');
  t.now += BREAK_ACK_TIMEOUT_MS - 60_000;
  t.mono += 1_000;
  await c2.tick(t.now);
  assert.equal(cells, 0, 'not resent early');
  t.now += 120_000;
  t.mono += 1_000;
  await c2.tick(t.now);
  assert.ok(cells >= 1, 'resent a real day after the jump, not a month later');
});
