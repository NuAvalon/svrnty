// src/lib/carrier/carrier-review.test.ts
// Six sequences a code review reproduced against the carrier, each with its control: a late hello and the relink flag, a failed read in
// endSet, sendBatch all or nothing, an ack whose upload failed, a Block that meets a full inbox, and a clock moved back.
// Run: npx tsx --test src/lib/carrier/carrier-review.test.ts            (again with CARRIER_STORE=sealed)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type CarrierDeps, type CarrierKeySets, type CarrierStore, type PeerState } from './update-carrier';
import { sealedSide } from './carrier-store-test-fixture';
import { pairKeyId } from './update-seal';
import { A, B, C, D, E, DAY, HOUR, EPOCH, K2, PAIR, PID, R, cur, send, world } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

const linked = (): PeerState => ({ nextSeq: '1', myEpoch: bytesToHex(EPOCH), rowSecret: 'a5'.repeat(16), opened: true, recvEpoch: bytesToHex(EPOCH), takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });
const enc = (s: string) => new TextEncoder().encode(s);
const text = (x: Uint8Array) => new TextDecoder().decode(x);

/** One phone on its own, with a wire the test holds. */
function solo(me: string, peers: string[], over: Partial<CarrierDeps> = {}, store: CarrierStore = memoryCarrierStore()) {
  const t = { now: 0 };
  const net = { mode: 'up' as 'up' | 'throws' };
  const wire: { to: string; blob: Uint8Array }[] = [];
  const deps: CarrierDeps = {
    me, store, device: memoryDeviceStore(), now: () => t.now, gOf: async () => 0,
    keys: async () => ({ current: cur(PAIR), others: [] }),
    transport: { storedSize: testStoredSize, async depositBatch(cells) {
      if (net.mode === 'throws') throw new Error('offline');
      return cells.map((c) => { wire.push({ to: c.peer, blob: c.sealed }); return { peer: c.peer, mailboxAck: true, holdUntil: t.now + 30 * DAY }; });
    } },
    ...over,
  };
  const c = createUpdateCarrier(deps);
  const ready = (async () => { for (const p of peers) await store.putRow(R(p), linked(), Infinity); })();
  return { c, t, net, wire, store, ready };
}

for (const late of [false, true]) {
  test(`P1 ${late ? 'LATE' : 'control (never handed over)'}: a withheld hello on the new set, handed over after the contact restored an old backup, must not end the relink flag`, async () => {
    const t = { now: 0 };
    const w = world();
    let a = w.phone(A, () => t.now, () => 0, false);
    const b = w.phone(B, () => t.now, () => 0, false);
    const told: string[] = [];
    b.onRelinkNeeded(async (p) => { told.push(p); });
    const flow = async (n = 6) => { for (let i = 0; i < n; i++) { await a.tick((t.now += 61_000)); await w.fetch(B, A, t.now); await b.tick((t.now += 61_000)); await w.fetch(A, B, t.now); } };
    await send(a, B, 'a0'); await flow();
    assert.equal(w.delivered.get(B)!.at(-1)!.body, 'a0');
    // The new pass exchange: both hold K2; the relay withholds everything the contact sends on it.
    w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
    w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
    const mark = w.deposits.length;
    await a.tick((t.now += 1_000));
    const [hello] = w.deposits.slice(mark).filter((d) => d.from === A);
    assert.ok(hello, 'the contact said hello on the new set');
    w.boxes.set(B, []);
    // The contact's phone dies; its backup holds the old set only.
    w.keySets.set(`${A}>${B}`, { current: cur(PAIR), others: [] });
    a = w.phone(A, () => t.now, () => 0, false);
    await send(a, B, 'from the backup'); await flow();
    assert.equal(w.delivered.get(B)!.at(-1)!.body, 'from the backup');
    assert.equal(await b.linkState(A), 'relink', 'raised');
    assert.deepEqual([told, (await w.stores.get(B)!.getRow(R(A, K2)))?.proved], [[A], undefined], 'reported once; the new set was never proved here');
    if (late) assert.equal(await b.receive(A, hello.blob, (t.now += 1_000)), 'pending');
    assert.equal(await b.linkState(A), 'relink', 'the contact does not hold the new set: the flag must stand');
    await send(b, A, 'is anyone there'); await flow();
    assert.deepEqual([await b.linkState(A), told], ['relink', [A]], 'and still, after more traffic');
  });
}

for (const failing of [false, true]) {
  test(`P2 ${failing ? 'ONE FAILED READ' : 'control'}: endSet keeps an unacked Block`, async () => {
    let ks: CarrierKeySets = { current: cur(PAIR), others: [] };
    const s = solo(A, [], { keys: async () => ks });
    await s.store.putRow(R(B), linked());
    s.net.mode = 'throws';
    await send(s.c, B, 'BLOCK', true).catch(() => undefined);
    ks = { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] };
    if (failing) {
      const real = s.store.getRow.bind(s.store); let n = 0;
      s.store.getRow = async (id) => { if (id === R(B) && n++ === 0) throw new Error('disk'); return real(id); };
    }
    await s.c.endSet(B, pairKeyId(PAIR)).catch(() => undefined);
    const left = [];
    for (const id of await s.store.rows()) left.push(...((await s.store.getRow(id))!.out.filter((e) => !e.marker)));
    assert.equal(left.length, 1, 'the Block is still in one of the rows');
  });
}

test('P3 sendBatch is all or nothing: before anything is uploaded every contact is recorded in ONE write, and when that write fails nothing is recorded', async () => {
  for (const failing of [false, true]) {
    const side = sealedSide('f'.repeat(64));
    let uploaded = false;
    const s = solo(A, [B, C, D, E], { transport: { storedSize: testStoredSize, depositBatch: async (cells) => { uploaded = true; return cells.map((c) => ({ peer: c.peer, mailboxAck: true })); } } }, side.store);
    await s.ready;
    const real = side.kv.swapAll.bind(side.kv);
    const before: number[] = []; // per row write before the upload: how many rows it holds
    side.kv.swapAll = async (ops) => {
      const rows = ops.filter((o) => o.key.startsWith('carrier_row:')).length;
      if (rows > 0 && !uploaded) {
        before.push(rows);
        if (failing) throw new Error('disk');
      }
      return real(ops);
    };
    const sent = s.c.sendBatch([B, C, D, E].map((peer) => ({ peer, kind: 'update' as const, feature: 'line', body: enc('x') })));
    if (failing) await assert.rejects(sent, /disk/);
    else await sent;
    side.kv.swapAll = real;
    assert.deepEqual(before, [4], 'one write, holding all four rows');
    const out = []; for (const p of [B, C, D, E]) out.push((await side.store.getRow(R(p)))!.out.length);
    assert.deepEqual([out, uploaded], failing ? [[0, 0, 0, 0], false] : [[1, 1, 1, 1], true], failing ? 'nothing is recorded and nothing leaves' : 'all four are recorded and go');
  }
});

for (const mode of ['up', 'throws'] as const) {
  test(`P4 ${mode === 'up' ? 'control' : 'OFFLINE FOR ONE TICK'}: an ack whose upload failed goes again within a day`, async () => {
    const a = solo(A, [B]); const b = solo(B, [A]); await a.ready; await b.ready;
    b.c.onDeliver('line', async () => undefined);
    await send(a.c, B, 'hi');
    assert.equal(await b.c.receive(A, a.wire[0].blob, b.t.now), 'delivered');
    b.net.mode = mode;
    await b.c.tick((b.t.now += 1_000)).catch(() => undefined);
    b.net.mode = 'up';
    for (let i = 0; i < 24; i++) await b.c.tick((b.t.now += HOUR));
    assert.ok(b.wire.length >= 1, `acks that left in the next day: ${b.wire.length}`);
  });
}

test('P5 a Block that meets a full inbox is delivered once the inbox empties, without waiting for its sender', async () => {
  const a = solo(A, [B]); const b = solo(B, [A]); await a.ready; await b.ready;
  const got: string[] = [];
  b.c.onDeliver('line', async (m) => { got.push(text(m.body)); });
  for (let i = 0; i < 64; i++) await a.c.send({ peer: B, kind: 'update', feature: 'later', body: enc(`u${i}`) });
  await send(a.c, B, 'BLOCK', true);
  const said = []; for (const x of a.wire) said.push(await b.c.receive(A, x.blob, b.t.now));
  b.c.onDeliver('later', async () => undefined);
  for (let i = 0; i < 20; i++) await b.c.tick((b.t.now += 61_000));
  assert.equal((await b.store.getRow(R(A)))!.inbox, undefined, 'the inbox is empty');
  assert.deepEqual(got, ['BLOCK'], `the last cell was answered '${said.at(-1)}'`);
});

for (const back of [false, true]) {
  test(`P6 ${back ? 'ONE STEP BACK' : 'control'}: ten ticks do not each open every row`, async () => {
    const store = memoryCarrierStore(); let opened = 0;
    const get = store.getRow.bind(store); store.getRow = async (id) => { opened += 1; return get(id); };
    store.dueIndex = { due: async () => ({ rows: [], unreadable: [] }), shardOf: async () => 0, touch: async () => undefined, clear: async () => undefined, rebuild: async () => 'raced' };
    const s = solo(A, [B, C, D, E], { mono: () => 0 }, store); await s.ready;
    await s.c.tick(back ? 10 * DAY : HOUR);
    const per: number[] = [];
    for (let i = 0; i < 10; i++) { opened = 0; await s.c.tick(DAY + i * 60_000); per.push(opened); }
    assert.deepEqual(per.slice(1), Array(9).fill(0), `row reads per tick: ${per}`);
  });
}
