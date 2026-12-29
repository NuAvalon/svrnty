// The carrier's BACKOFF on refused deposits and its HEADROOM in the relay's hourly budget: a refusal waits longer each time (capped), a
// relay's come-back time is honoured only up to its budget window, and a bulk sync never crowds out a Block. The contacts are seeded as
// linked already (each side holds the other's epoch), so an update is deposited at once; the one test about a first contact's hello says so.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BACKOFF_CAP_MS,
  BUDGET_WINDOW_MS,
  RETRY_MS,
  carrierRowId,
  createUpdateCarrier,
  memoryCarrierStore,
  memoryDeviceStore,
  resendDueOf,
  type CarrierKind,
  type PeerState,
} from './update-carrier';
import { ownerOf, sealedSide } from './carrier-store-test-fixture';
import { CARRIER_STORE_KEY_FAMILIES, carrierStorePrefixes } from './carrier-store';
import { decodeInner, deriveRestoreKey, openBlob, pairKeyId } from './update-seal';
import { testStoredSize as storedBytes, testStoredSize } from './carrier-size-test-kit';

const PAIR = new Uint8Array(32).fill(9);
const ME = 'a1'.repeat(32);
const peerN = (i: number) => (i + 1).toString(16).padStart(4, '0').padStart(64, 'c');
const enc = (t: string) => new TextEncoder().encode(t);
const ROW = (peer: string) => carrierRowId(peer, pairKeyId(PAIR));
const MY_EPOCH = 'e1'.repeat(16);
const PEER_EPOCH = 'e2'.repeat(16);
/** A row as a first contact leaves it, with nothing waiting: `mine` is this side's epoch, `theirs` the contact's, which this side holds. */
const linkedRow = (mine = MY_EPOCH, theirs = PEER_EPOCH): PeerState => ({
  nextSeq: '1', myEpoch: mine, rowSecret: '5c'.repeat(16), opened: true, recvEpoch: theirs, takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0',
  out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false,
});
/** The sealed length of a bulk cell carrying the 8000-byte body these tests send (the budget tests size their budget in such cells). */
const BULK_SEALED = 8348;
type Reply = { mailboxAck: boolean; holdUntil?: number; remaining?: number; deferred?: boolean };

/** One phone over the memory store; `policy` answers each deposited cell. Records every deposit with its time and size. */
function phone(policy: (cell: { peer: string; sealed: Uint8Array }, now: number) => Reply, opts: { budget?: number; sealed?: boolean } = {}) {
  const t = { now: 1_000_000_000, mono: 0 };
  const deposits: { at: number; peer: string; bytes: number; sealed: Uint8Array }[] = [];
  const batches: number[] = []; // one entry per upload
  const side = opts.sealed ? sealedSide(ownerOf(ME)) : null;
  const store = side ? side.store : memoryCarrierStore();
  const c = createUpdateCarrier({
    me: ME,
    keys: async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] }),
    transport: { storedSize: testStoredSize,
      async depositBatch(cells) {
        batches.push(t.now);
        return cells.map((x) => {
          deposits.push({ at: t.now, peer: x.peer, bytes: x.sealed.length, sealed: x.sealed });
          return { peer: x.peer, ...policy(x, t.now) };
        });
      },
    },
    store,
    device: side ? side.device : memoryDeviceStore(),
    ...(side ? { repairs: side.repairs } : {}),
    gOf: async () => 0,
    now: () => t.now,
    mono: () => t.mono,
    ...(opts.budget !== undefined ? { hourlyBudgetBytes: opts.budget } : {}),
  });
  /** Tick every `step` ms until `until` ms from now. */
  const run = async (until: number, step = 5_000) => {
    const end = t.now + until;
    while (t.now < end) {
      t.now += step;
      t.mono += step;
      await c.tick(t.now);
    }
  };
  return { t, c, store, side, deposits, batches, run };
}
/** Seeds the phone's first `n` contacts as linked already, so what it sends them is deposited at once (no hello first). */
async function linked<T extends ReturnType<typeof phone>>(p: T, n = 1): Promise<T> {
  for (let i = 0; i < n; i++) await p.store.putRow(ROW(peerN(i)), linkedRow(), Infinity);
  return p;
}
/** Whether a cell this phone uploaded for a contact is a marker (opened as that contact can, under the pair's restore key). */
async function isMarker(peer: string, sealed: Uint8Array): Promise<boolean> {
  const pt = await openBlob(deriveRestoreKey(PAIR, ME, peer), sealed);
  return !!pt && decodeInner(pt)?.type === 'restore';
}
const send = (p: ReturnType<typeof phone>, peer: string, kind: CarrierKind, body: Uint8Array, breakKind = false) =>
  p.c.send({ peer, kind, feature: 'know', body, ...(breakKind ? { breakKind: true } : {}) });
const gaps = (ts: number[]) => ts.slice(1).map((x, i) => x - ts[i]);

// ── NEG first ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('B1 a refused deposit waits longer each time: 60 s, 2, 4, 8, then 15 min, 15 min (never fixed 60 s)', async () => {
  const p = await linked(phone(() => ({ mailboxAck: false })));
  const peer = peerN(0);
  await send(p, peer, 'update', enc('x'));
  await p.run(65 * 60_000);
  assert.deepEqual(gaps(p.batches).slice(0, 6), [RETRY_MS, 2 * RETRY_MS, 4 * RETRY_MS, 8 * RETRY_MS, BACKOFF_CAP_MS, BACKOFF_CAP_MS]);
  for (const d of p.deposits) assert.equal(await isMarker(peer, d.sealed), false, 'every deposit was the update');
  assert.equal((await p.store.getRow(ROW(peer)))!.out[0].refusals, p.batches.length, 'each refusal is counted on its entry');
});

test('B2 MAILBOX DOWN an hour: about 8 deposits of one update, not 60', async () => {
  const p = await linked(phone(() => ({ mailboxAck: false })));
  await send(p, peerN(0), 'update', enc('x'));
  await p.run(BUDGET_WINDOW_MS);
  assert.equal(p.batches.length, 8, 'at 0, 1, 3, 7, 15, 30, 45 and 60 min');
});

test('B3 any ack for the row starts the backoff over: an update refused 4 times waits 60 s again once the mailbox takes another', async () => {
  let accept = false;
  const p = await linked(phone((cell) => ({ mailboxAck: accept && cell.sealed.length > 0 })));
  const peer = peerN(0);
  await send(p, peer, 'update', enc('first'));
  await p.run(16 * 60_000); // refused at 0, 1, 3, 7, 15 min
  assert.equal(p.batches.length, 5);
  accept = true;
  await send(p, peer, 'update', enc('second')); // the mailbox takes it: the row was answered
  accept = false;
  const before = p.batches.length;
  await p.run(70_000);
  const after = p.batches.slice(before);
  assert.equal(after.length, 2, 'due at once (its 60 s since the last refusal had passed), then refused again');
  assert.deepEqual(gaps(after), [RETRY_MS], 'and the next wait is 60 s again, not 15 min');
});

test('B4 a phone ack also starts it over (receive path clears every refusal on the row)', () => {
  const e = { mailboxAck: false, lastDepositAt: 0, breakKind: false };
  assert.equal(resendDueOf({ ...e, refusals: 5 }), BACKOFF_CAP_MS);
  assert.equal(resendDueOf({ ...e }), RETRY_MS, 'no refusals counted = the first wait');
  assert.equal(resendDueOf({ ...e, refusals: 1 }), RETRY_MS);
  assert.equal(resendDueOf({ ...e, refusals: 40 }), BACKOFF_CAP_MS, 'a huge count never overflows past the cap');
});

test('B5 C1 a relay come-back time is honoured up to the budget window: 20 min waits 20 min; 30 days is retried within 1 h', async () => {
  const p = await linked(phone((_, now) => ({ mailboxAck: false, holdUntil: now + 20 * 60_000 })));
  await send(p, peerN(0), 'update', enc('x'));
  await p.run(21 * 60_000);
  assert.deepEqual(gaps(p.batches), [20 * 60_000]);
  const q = await linked(phone((_, now) => ({ mailboxAck: false, holdUntil: now + 30 * 86_400_000 })));
  await send(q, peerN(0), 'update', enc('block'), true);
  await q.run(BUDGET_WINDOW_MS + 60_000);
  assert.deepEqual(gaps(q.batches), [BUDGET_WINDOW_MS], 'a hostile relay cannot park a Block past its own window');
});

test('B6 C2 HEADROOM: a bulk sync stops short of the budget, and a Block still goes out the same hour', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  const cell = storedBytes(BULK_SEALED);
  const budget = 10 * cell; // floor = one cell's worth
  // all 12 linked already, so no hello rides with a held bulk cell (and nothing waits behind one)
  const p = await linked(phone(() => ({ mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER }), { budget }), 12);
  await p.c.sendBatch(Array.from({ length: 12 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  await p.c.sendBatch(Array.from({ length: 12 }, (_, i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk })));
  const bulkGone = p.deposits.filter((d) => d.bytes > 1024).length;
  assert.ok(p.deposits.filter((d) => d.bytes > 1024).every((d) => d.bytes === BULK_SEALED), 'a bulk cell is the size the budget was counted in');
  assert.ok(bulkGone <= 9 && bulkGone >= 1, `bulk stopped short of the last 10% (${bulkGone} of 12 went)`);
  const before = p.deposits.length;
  await send(p, peerN(0), 'update', enc('block'), true);
  assert.ok(p.deposits.slice(before).some((d) => d.bytes <= 1024), 'the Block deposited in the same hour');
  const held = (await Promise.all((await p.store.rows()).map((r) => p.store.getRow(r)))).flatMap((st) => st!.out);
  assert.ok(held.every((e) => e.refusals === undefined), 'waiting for our own headroom is not a refusal: the backoff does not grow');
  await p.run(30 * 60_000);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, bulkGone, 'the held bulk waits for the hour to free');
  await p.run(BUDGET_WINDOW_MS);
  assert.ok(p.deposits.filter((d) => d.bytes > 1024).length > bulkGone, 'and goes once it has');
});

test('B7 C3 the relay\'s remaining figure wins: a report of 5% left holds the next bulk batch although the local count is low', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  const budget = 100 * storedBytes(BULK_SEALED);
  let report: number | undefined = Math.floor(budget * 0.05);
  const p = await linked(phone(() => ({ mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER, ...(report !== undefined ? { remaining: report } : {}) }), { budget }), 3);
  await send(p, peerN(0), 'update', enc('hi')); // a small deposit carries the relay's report
  report = undefined;
  const before = p.deposits.length;
  await p.c.sendBatch([0, 1, 2].map((i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk })));
  assert.equal(p.deposits.slice(before).filter((d) => d.bytes > 1024).length, 0, 'held on the relay\'s figure (local count alone would send all 3)');
  // with no relay report, the local count decides
  const q = await linked(phone(() => ({ mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER }), { budget }), 3);
  await q.c.sendBatch([0, 1, 2].map((i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk })));
  assert.equal(q.deposits.filter((d) => d.bytes > 1024).length, 3);
});

test('B8 C4 the clock moved back an hour with a full hour logged: update-class still deposits; bulk waits at most one REAL hour', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  const budget = 4 * storedBytes(BULK_SEALED);
  const p = await linked(phone(() => ({ mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER }), { budget }), 7);
  await p.c.sendBatch([0, 1, 2].map((i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk }))); // fills to the floor
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 3);
  p.t.now -= BUDGET_WINDOW_MS;
  p.t.mono += 1_000;
  await p.c.tick(p.t.now); // a full pass on the moved-back clock pulls the record to now
  const sent = await p.store.getSent!();
  assert.ok(sent.every((e) => e.at <= p.t.now), 'every send time pulled back to now');
  const before = p.deposits.length;
  await send(p, peerN(5), 'update', enc('block'), true);
  assert.equal(p.deposits.length, before + 1, 'a Block still goes');
  await p.c.sendBatch([{ peer: peerN(6), kind: 'bulk', feature: 'know', body: bulk }]);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 3, 'bulk waits');
  await p.run(BUDGET_WINDOW_MS + 5 * 60_000);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 4, 'one real hour after the jump the bulk cell went (not two hours)');
});

test('B9 the sealed store keeps refusals and the send record, under carrier_sent, and refuses a malformed one', async () => {
  const p = await linked(phone(() => ({ mailboxAck: false }), { sealed: true }));
  await send(p, peerN(0), 'update', enc('x'));
  await p.run(70_000);
  const rows = await p.store.rows();
  const st = await p.store.getRow(rows[0]);
  assert.deepEqual(st!.out.map((e) => e.refusals), [2], 'two refusals stored in the sealed row');
  assert.ok((await p.store.getSent!()).length >= 2, 'the send record round-trips sealed');
  const P = await p.side!.layout();
  assert.ok([...p.side!.kv.map.keys()].some((k) => k === P.sent), 'stored under the carrier_sent family');
  await assert.rejects(p.store.putSent!([{ at: 1, bytes: -5 }]));
});

test('B10 a relay reporting 0 remaining holds bulk, never an update-class cell: the Block still deposits', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  let report: number | undefined = 0;
  const p = await linked(phone(() => ({ mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER, ...(report !== undefined ? { remaining: report } : {}) })), 2);
  await send(p, peerN(0), 'update', enc('hi')); // carries "0 remaining"
  report = undefined;
  const before = p.deposits.length;
  await send(p, peerN(0), 'update', enc('block'), true);
  assert.equal(p.deposits.length, before + 1, 'the Block went');
  await p.c.sendBatch([{ peer: peerN(1), kind: 'bulk', feature: 'know', body: bulk }]);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 0, 'bulk held');
});

test('B11 the relay figure already counts the batch it answered: exactly one bulk cell of room above the floor sends exactly one', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  const budget = 100 * storedBytes(BULK_SEALED);
  const room = budget * 0.1 + storedBytes(BULK_SEALED); // the floor plus one bulk cell
  let report: number | undefined = room;
  const p = await linked(phone(() => ({ mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER, ...(report !== undefined ? { remaining: report } : {}) }), { budget }));
  await send(p, peerN(0), 'update', enc('hi'));
  report = undefined;
  // both to the same linked contact
  await p.c.sendBatch([0, 0].map((i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk })));
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 1, 'one fits, the second waits (counting the answered batch again would send none)');
});

test('B12 a PHONE ack starts the backoff over: an update refused 4 times waits 60 s again once the contact\'s phone acks the row', async () => {
  const B = peerN(0);
  let acceptA = true;
  const a = await linked(phone(() => ({ mailboxAck: acceptA })));
  const t = a.t;
  // the contact's phone, linked the other way round, depositing straight into A's mailbox
  const boxA: Uint8Array[] = [];
  const storeB = memoryCarrierStore();
  await storeB.putRow(ROW(ME), linkedRow(PEER_EPOCH, MY_EPOCH));
  const b = createUpdateCarrier({
    me: B,
    keys: async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] }),
    transport: { storedSize: testStoredSize, async depositBatch(cells) { for (const c of cells) boxA.push(c.sealed); return cells.map((x) => ({ peer: x.peer, mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER })); } },
    store: storeB,
    device: memoryDeviceStore(),
    gOf: async () => 0,
    now: () => t.now,
    mono: () => t.mono,
  });
  await send(a, B, 'update', enc('u1')); // the mailbox takes it
  const first = a.deposits.map((d) => d.sealed);
  acceptA = false;
  await send(a, B, 'update', enc('u2')); // refused
  await a.run(16 * 60_000); // refused again at 1, 3, 7, 15 min
  assert.equal(a.batches.length, 6, 'u1 once, u2 five times');
  // B receives u1 and acks it; the ack lands in A's mailbox and A receives it
  for (const cell of first) assert.equal(await b.receive(ME, cell, t.now), 'delivered');
  t.now += 20_000;
  t.mono += 20_000;
  await b.tick(t.now);
  for (const cell of boxA.splice(0)) assert.equal(await a.c.receive(B, cell, t.now), 'ack');
  const before = a.batches.length;
  await a.run(70_000);
  assert.equal(a.batches.length - before, 2, 'u2 due at once, then 60 s later again (the phone ack reset its backoff; else it would wait 15 min)');
  assert.deepEqual(gaps(a.batches.slice(before)), [RETRY_MS]);
});

test('B13 every key family the store writes is in CARRIER_STORE_KEY_FAMILIES (a missing family is skipped silently by store-wide reads)', () => {
  const layout = carrierStorePrefixes('ab'.repeat(32), '0123456789abcdef');
  for (const [k, v] of Object.entries(layout)) {
    if (k === 'gen') continue;
    assert.ok(CARRIER_STORE_KEY_FAMILIES.some((f) => (v as string).startsWith(f)), `${k} -> ${v} has its family listed`);
  }
});

test('B14 F-D an UNREADABLE send record never reads as "nothing sent": bulk waits, a Block still goes, and bulk goes once it reads again', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  const p = await linked(phone(() => ({ mailboxAck: true })), 3);
  await p.c.sendBatch(Array.from({ length: 3 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  const getSent = p.store.getSent!.bind(p.store);
  p.store.getSent = async () => { throw new Error('unreadable'); };
  const before = p.deposits.length;
  await p.c.sendBatch(Array.from({ length: 3 }, (_, i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk })));
  await send(p, peerN(0), 'update', enc('block'), true);
  const after = p.deposits.slice(before);
  assert.equal(after.filter((d) => d.bytes > 1024).length, 0, 'no bulk on an unreadable record');
  assert.ok(after.some((d) => d.bytes <= 1024), 'the Block went');
  await p.run(10 * 60_000);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 0, 'still none while it stays unreadable');
  p.store.getSent = getSent;
  await p.run(5 * 60_000);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 3, 'all three go once the record reads');
});

test('B15 F-D a FAILED send-record write holds that batch\'s bulk and the next, a Block still goes, and bulk goes once a write lands', async () => {
  const bulk = new Uint8Array(8000).fill(1);
  const p = await linked(phone(() => ({ mailboxAck: true })), 3);
  await p.c.sendBatch(Array.from({ length: 3 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  const putSent = p.store.putSent!.bind(p.store);
  p.store.putSent = async () => { throw new Error('write failed'); };
  const before = p.deposits.length;
  await p.c.sendBatch(Array.from({ length: 2 }, (_, i) => ({ peer: peerN(i), kind: 'bulk' as const, feature: 'know', body: bulk })));
  await send(p, peerN(2), 'bulk', bulk);
  await send(p, peerN(0), 'update', enc('block'), true);
  const after = p.deposits.slice(before);
  assert.equal(after.filter((d) => d.bytes > 1024).length, 0, 'no bulk leaves on an uncounted upload, nor in the batches after it');
  assert.ok(after.some((d) => d.bytes <= 1024), 'the Block went');
  await p.run(10 * 60_000);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 0, 'still none while writes fail');
  p.store.putSent = putSent;
  await p.run(5 * 60_000);
  assert.equal(p.deposits.filter((d) => d.bytes > 1024).length, 3, 'the record heals although bulk is waiting, and all three go');
  assert.ok((await p.store.getSent!()).some((e) => e.bytes >= 3 * storedBytes(8000)), 'and they were counted');
});

test('B16 updates sent while the record was in doubt are counted when it heals (the record is never left low)', async () => {
  const p = await linked(phone(() => ({ mailboxAck: true })), 3);
  await p.c.sendBatch(Array.from({ length: 3 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  const getSent = p.store.getSent!.bind(p.store);
  const total = async () => (await getSent()).reduce((n, e) => n + e.bytes, 0);
  const base = await total();
  p.store.getSent = async () => { throw new Error('unreadable'); };
  const before = p.deposits.length;
  for (let i = 0; i < 3; i++) await send(p, peerN(i), 'update', enc('block'), true);
  const broken = p.deposits.slice(before).reduce((n, d) => n + storedBytes(d.bytes), 0);
  assert.ok(broken > 0);
  assert.equal(await total(), base, 'nothing written while it was unreadable');
  p.store.getSent = getSent;
  await send(p, peerN(0), 'update', enc('after'));
  const after = p.deposits.slice(before).reduce((n, d) => n + storedBytes(d.bytes), 0);
  assert.equal(await total(), base + after, 'the heal wrote what went while it was in doubt, then the new upload');
});

for (const sealed of [false, true]) {
  test(`B17 a refused HELLO backs off like any other cell (${sealed ? 'sealed' : 'in-memory'} store): 60 s, 2, 4, 8, then 15 min; the update behind it never leaves; a come-back time is honoured only up to the budget window`, async () => {
    const peer = peerN(0);
    const p = phone(() => ({ mailboxAck: false }), { sealed });
    await send(p, peer, 'update', enc('x')); // a first contact: the hello leaves, the update waits behind it
    await p.run(65 * 60_000);
    assert.deepEqual(gaps(p.batches).slice(0, 6), [RETRY_MS, 2 * RETRY_MS, 4 * RETRY_MS, 8 * RETRY_MS, BACKOFF_CAP_MS, BACKOFF_CAP_MS]);
    assert.equal(p.deposits.length, p.batches.length, 'one cell per upload');
    for (const d of p.deposits) assert.equal(await isMarker(peer, d.sealed), true, 'every one of them the hello');
    const st = (await p.store.getRow(ROW(peer)))!;
    assert.equal(st.out.find((e) => e.marker)!.refusals, p.batches.length, 'each refusal is counted on the marker entry');
    assert.deepEqual(st.out.filter((e) => !e.marker).map((e) => e.refusals), [undefined], 'the update behind it was never deposited');
    const q = phone((_, now) => ({ mailboxAck: false, holdUntil: now + 30 * 86_400_000 }), { sealed });
    await send(q, peer, 'update', enc('x'));
    await q.run(BUDGET_WINDOW_MS + 60_000);
    assert.deepEqual(gaps(q.batches), [BUDGET_WINDOW_MS], 'a relay cannot park a hello past its own window');
    assert.equal(q.deposits.length, 2);
  });
}

// ── a cell the transport kept back for its own window ('deferred') ──────────────────────────────────────────────────────────
/** A transport that posts at most `max` cells per `windowMs` and answers the rest at once with deferred: true and the window's end. */
const windowed = (max: number, windowMs: number) => {
  const used = new Map<number, number>();
  return (_cell: { peer: string }, now: number): Reply => {
    const w = Math.floor(now / windowMs);
    const n = used.get(w) ?? 0;
    if (n >= max) return { mailboxAck: false, deferred: true, holdUntil: (w + 1) * windowMs };
    used.set(w, n + 1);
    return { mailboxAck: true, holdUntil: Number.MAX_SAFE_INTEGER };
  };
};

test('B17 150 cells at 8 a window are gone in 19 windows, and a deferred cell is never counted as a refusal', async () => {
  const WINDOW = 60_000;
  const p = await linked(phone(windowed(8, WINDOW)), 150);
  await p.c.sendBatch(Array.from({ length: 150 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  await p.run(25 * WINDOW);
  const outs = (await Promise.all((await p.store.rows()).map((r) => p.store.getRow(r)))).flatMap((st) => st!.out);
  assert.equal(outs.length, 150);
  assert.ok(outs.every((e) => e.mailboxAck), 'every cell was posted in the end');
  assert.ok(outs.every((e) => e.refusals === undefined), 'deferred is not a refusal: no backoff grows');
  // a cell is posted in the window its reply said it was accepted in; count the windows that posted anything
  const posted = new Map<number, number>();
  const accept = windowed(8, WINDOW);
  for (const d of p.deposits) if (accept(d, d.at).mailboxAck) posted.set(Math.floor(d.at / WINDOW), (posted.get(Math.floor(d.at / WINDOW)) ?? 0) + 1);
  assert.equal([...posted.values()].reduce((a, b) => a + b, 0), 150);
  const windows = [...posted.keys()].sort((a, b) => a - b);
  assert.equal(windows.length, 19, `19 windows, got ${windows.length}`);
  assert.equal(windows[18] - windows[0], 18, 'one after the other: no window skipped, so the wait never grew');
});

test('B18 a deferred reply is never accepted, even one that also says mailboxAck; a plain refusal and a deferred reply for another recipient are refusals', async () => {
  let mode: 'both' | 'refused' | 'wrong-peer' = 'both';
  const p = await linked(phone((_c, now) => (mode === 'both'
    ? { mailboxAck: true, deferred: true, holdUntil: now + 30_000 }
    : mode === 'refused' ? { mailboxAck: false } : { mailboxAck: false, deferred: true, holdUntil: now + 30_000 })), 3);
  await send(p, peerN(0), 'update', enc('a'));
  const a = (await p.store.getRow(ROW(peerN(0))))!.out[0];
  assert.equal(a.mailboxAck, false, 'deferred wins over a mailboxAck in the same reply');
  assert.equal(a.refusals, undefined, 'and it is not a refusal');
  mode = 'refused';
  await send(p, peerN(1), 'update', enc('b'));
  assert.equal((await p.store.getRow(ROW(peerN(1))))!.out[0].refusals, 1, 'a refusal without deferred is counted');
  mode = 'wrong-peer';
  const q = await linked(phone((_c, now) => ({ peer: peerN(9), mailboxAck: false, deferred: true, holdUntil: now + 30_000 } as Reply)), 1);
  await send(q, peerN(0), 'update', enc('c'));
  assert.equal((await q.store.getRow(ROW(peerN(0))))!.out[0].refusals, 1, 'a deferred reply that names another recipient is a refusal');
});

test('B19 a deferred cell whose window ended (holdUntil now) waits the normal minute, never longer; one held for a resting box waits until the rest ends', async () => {
  const now0 = phone((_c, now) => ({ mailboxAck: false, deferred: true, holdUntil: now }));
  const p = await linked(now0, 1);
  await send(p, peerN(0), 'update', enc('a'));
  await p.run(4 * RETRY_MS);
  assert.deepEqual(gaps(p.batches).slice(0, 3), [RETRY_MS, RETRY_MS, RETRY_MS], 'the normal minute each time: the wait does not grow');
  assert.equal((await p.store.getRow(ROW(peerN(0))))!.out[0].refusals, undefined);
  const REST = 15 * 60_000;
  const q = await linked(phone((_c, now) => ({ mailboxAck: false, deferred: true, holdUntil: now + REST })), 1);
  await send(q, peerN(0), 'update', enc('b'));
  await q.run(2 * REST + 60_000);
  assert.deepEqual(gaps(q.batches).slice(0, 2), [REST, REST], 'a resting box: due when its rest ends');
});

// ── the hour's byte budget counts only what left: a deferred cell is charged before the upload and taken back after ────────────
const charged = async (p: ReturnType<typeof phone>) => (await p.store.getSent!()).reduce((n, e) => n + e.bytes, 0);
const postedBytes = (p: ReturnType<typeof phone>, ok: (d: { peer: string; at: number }) => boolean) =>
  p.deposits.filter(ok).reduce((n, d) => n + storedBytes(d.bytes), 0);

test('B20 a bulk run through a windowed transport: the budget holds exactly the bytes that were posted', async () => {
  const WINDOW = 60_000;
  const p = await linked(phone(windowed(8, WINDOW)), 40);
  await p.c.sendBatch(Array.from({ length: 40 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  await p.run(8 * WINDOW);
  const accept = windowed(8, WINDOW);
  assert.equal(await charged(p), postedBytes(p, (d) => accept(d, d.at).mailboxAck));
});

test('B21 a cell deferred every minute for an hour is charged nothing', async () => {
  const p = await linked(phone((_c, now) => ({ mailboxAck: false, deferred: true, holdUntil: now + RETRY_MS })), 1);
  await send(p, peerN(0), 'update', enc('a'));
  await p.run(60 * 60_000);
  assert.ok(p.batches.length >= 50, 'it was tried about once a minute');
  assert.equal(await charged(p), 0);
});

test('B22 one upload with a posted, a deferred and a refused cell charges the posted and the refused ones only', async () => {
  const p = await linked(phone((c, now) => (c.peer === peerN(0) ? { mailboxAck: true }
    : c.peer === peerN(1) ? { mailboxAck: false, deferred: true, holdUntil: now + 30 * 60_000 } : { mailboxAck: false })), 3);
  await p.c.sendBatch(Array.from({ length: 3 }, (_, i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  assert.equal(p.batches.length, 1);
  assert.equal(await charged(p), postedBytes(p, (d) => d.peer !== peerN(1)));
});

test('B23 the correction write fails: the first charge stays (too much counted is the safe side)', async () => {
  const p = await linked(phone((_c, now) => ({ mailboxAck: false, deferred: true, holdUntil: now + 30 * 60_000 })), 1);
  const putSent = p.store.putSent!.bind(p.store);
  let calls = 0;
  p.store.putSent = async (s) => { if (++calls > 1) throw new Error('write failed'); return putSent(s); };
  await send(p, peerN(0), 'update', enc('a'));
  assert.equal(calls, 2, 'the charge, then the correction that failed');
  assert.equal(await charged(p), postedBytes(p, () => true), 'the whole upload stays charged');
});

test('B24 a deferred cell in an upload made while the record was in doubt is not counted when the record heals', async () => {
  const p = await linked(phone((c, now) => (c.peer === peerN(0) ? { mailboxAck: false, deferred: true, holdUntil: now + 30 * 60_000 } : { mailboxAck: true })), 3);
  const putSent = p.store.putSent!.bind(p.store);
  p.store.putSent = async () => { throw new Error('write failed'); };
  await p.c.sendBatch([0, 1].map((i) => ({ peer: peerN(i), kind: 'update' as const, feature: 'know', body: enc('hi') })));
  p.store.putSent = putSent;
  await send(p, peerN(2), 'update', enc('heal'));
  assert.equal(await charged(p), postedBytes(p, (d) => d.peer !== peerN(0)), 'only what left: the in-doubt posted cell and the new one');
});

test('B25 two uploads at the same moment, the first all posted, the second all deferred: the correction finds its own entry, never one by time', async () => {
  const p = await linked(phone((c, now) => (c.peer === peerN(1) ? { mailboxAck: false, deferred: true, holdUntil: now + 30 * 60_000 } : { mailboxAck: true })), 2);
  await send(p, peerN(0), 'bulk', new Uint8Array(4000).fill(1));
  await send(p, peerN(1), 'update', enc('a'));
  assert.equal(new Set(p.batches).size, 1, 'both uploads at the same time');
  const sent = await p.store.getSent!();
  assert.deepEqual(sent.map((e) => e.bytes), [postedBytes(p, (d) => d.peer === peerN(0))], 'only the posted upload is left, whole');
});

for (const sealed of [false, true]) {
  test(`B26 the send record (${sealed ? 'sealed' : 'in-memory'} store): an entry without an id still reads; one with an id comes back with it`, async () => {
    const { store } = phone(() => ({ mailboxAck: true }), { sealed });
    await store.putSent!([{ at: 1_000_000_000, bytes: 300 }, { at: 1_000_000_001, bytes: 200, id: '0123456789abcdef' }]);
    assert.deepEqual(await store.getSent!(), [{ at: 1_000_000_000, bytes: 300 }, { at: 1_000_000_001, bytes: 200, id: '0123456789abcdef' }]);
  });
}
