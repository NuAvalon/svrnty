// The carrier counts each cell at the size the TRANSPORT says the relay will store (storedSize), never at a formula of its own. A size
// that is not a whole number at least the cell's length, or a throw, holds that one cell for a retry and is counted (sizeFaults); the
// other cells of the look still go. A held ack is owed again. The contacts are seeded as linked, so an update is deposited at once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { RETRY_MS, carrierRowId, createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type PeerState } from './update-carrier';
import { pairKeyId } from './update-seal';

const PAIR = new Uint8Array(32).fill(9);
const ME = 'a1'.repeat(32);
const peerN = (i: number) => (i + 1).toString(16).padStart(4, '0').padStart(64, 'c');
const enc = (t: string) => new TextEncoder().encode(t);
const ROW = (peer: string) => carrierRowId(peer, pairKeyId(PAIR));
const linkedRow = (more: Partial<PeerState> = {}): PeerState => ({
  nextSeq: '1', myEpoch: 'e1'.repeat(16), rowSecret: '5c'.repeat(16), opened: true, recvEpoch: 'e2'.repeat(16), takes: 1, era: 1, ackSeq: '0',
  peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false, ...more,
});
type Reply = { mailboxAck: boolean; holdUntil?: number; deferred?: boolean };
/** The size this suite's relay stores: neither the cell's length nor the old base64 formula, so a count by either shows. */
const SIZE = (n: number) => 2 * n + 7;

function phone(size: (n: number) => number, opts: { budget?: number; reply?: (peer: string) => Reply } = {}) {
  const t = { now: 1_000_000_000, mono: 0 };
  const deposits: { peer: string; bytes: number }[] = [];
  const store = memoryCarrierStore();
  const c = createUpdateCarrier({
    me: ME,
    keys: async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] }),
    transport: {
      async depositBatch(cells) {
        return cells.map((x) => {
          deposits.push({ peer: x.peer, bytes: x.sealed.length });
          return { peer: x.peer, ...(opts.reply ? opts.reply(x.peer) : { mailboxAck: true }) };
        });
      },
      storedSize: (n: number) => size(n),
    },
    store,
    device: memoryDeviceStore(),
    gOf: async () => 0,
    now: () => t.now,
    mono: () => t.mono,
    ...(opts.budget !== undefined ? { hourlyBudgetBytes: opts.budget } : {}),
  });
  return { t, c, store, deposits };
}
async function linked<T extends ReturnType<typeof phone>>(p: T, n = 1, more: Partial<PeerState> = {}): Promise<T> {
  for (let i = 0; i < n; i++) await p.store.putRow(ROW(peerN(i)), linkedRow(more), Infinity);
  return p;
}

test('S1 the send record counts what storedSize says, not the length and not a formula of the carrier', async () => {
  const p = await linked(phone(SIZE));
  await p.c.send({ peer: peerN(0), kind: 'update', feature: 'know', body: enc('hi') });
  assert.equal(p.deposits.length, 1);
  const sent = await p.store.getSent!();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].bytes, SIZE(p.deposits[0].bytes), 'counted at the transport\'s size');
});

test('S2 a size that is not a whole number at least the length, or a throw: that cell waits a minute and is counted; the others go', async () => {
  const bad: Array<[string, (n: number) => number]> = [
    ['NaN', () => NaN],
    ['a fraction', (n) => n + 0.5],
    ['below the length', (n) => n - 1],
    ['a throw', () => { throw new Error('no size'); }],
  ];
  for (const [name, f] of bad) {
    // which cell is bad is decided by its length: the bulk cell (> 1024) gets the bad size, the small update a good one
    const p = await linked(phone((n) => (n > 1024 ? f(n) : SIZE(n))), 2);
    await p.c.sendBatch([
      { peer: peerN(0), kind: 'update', feature: 'know', body: enc('small') },
      { peer: peerN(1), kind: 'bulk', feature: 'know', body: new Uint8Array(8000).fill(1) },
    ]);
    assert.deepEqual(p.deposits.map((d) => d.peer), [peerN(0)], `${name}: only the cell with a good size left`);
    assert.equal(p.c.sizeFaults(), 1, `${name}: the bad size is counted`);
    const e = (await p.store.getRow(ROW(peerN(1))))!.out[0];
    assert.equal(e.mailboxAck, false, `${name}: not accepted`);
    assert.equal(e.refusals, undefined, `${name}: not a refusal, so the backoff does not grow`);
    assert.equal(e.holdUntil, p.t.now + RETRY_MS, `${name}: tried again in a minute`);
    const sent = await p.store.getSent!();
    assert.equal(sent.reduce((n, x) => n + x.bytes, 0), SIZE(p.deposits[0].bytes), `${name}: only the cell that left is counted`);
  }
});

test('S3 an ack whose size is bad is not sent and is owed again a minute on', async () => {
  const p = phone(() => NaN);
  await linked(p, 1, { ackOwedAt: p.t.now - 1 });
  await p.c.tick(p.t.now);
  assert.equal(p.deposits.length, 0, 'the ack did not leave');
  assert.equal(p.c.sizeFaults(), 1);
  assert.equal((await p.store.getRow(ROW(peerN(0))))!.ackOwedAt, p.t.now + RETRY_MS, 'the ack is owed again');
});

test('S4 the headroom is judged in storedSize: a bulk cell the old formula would fit waits when the relay\'s size does not fit', async () => {
  // budget: one bulk cell at the old formula plus the 10% floor, but less than one at this relay's size
  const old = Math.ceil(8348 / 3) * 4;
  const budget = Math.ceil((old + 1) / 0.9);
  assert.ok(budget * 0.9 < SIZE(8348), 'the budget is too small for one cell at the relay\'s size');
  const p = await linked(phone(SIZE, { budget }));
  await p.c.sendBatch([{ peer: peerN(0), kind: 'bulk', feature: 'know', body: new Uint8Array(8000).fill(1) }]);
  assert.equal(p.deposits.length, 0, 'the bulk cell waits for headroom');
  assert.equal(p.c.sizeFaults(), 0, 'waiting for headroom is not a size fault');
});

test('S5 a cell the transport deferred is taken back off the record at the size it was counted at', async () => {
  const p = await linked(phone(SIZE, { reply: () => ({ mailboxAck: false, deferred: true, holdUntil: 1_000_000_000 + 30_000 }) }));
  await p.c.send({ peer: peerN(0), kind: 'update', feature: 'know', body: enc('hi') });
  assert.equal(p.deposits.length, 1);
  assert.deepEqual(await p.store.getSent!(), [], 'a deferred cell leaves nothing counted');
});

test('S6 no size formula is left in the carrier, and no app file uses the test size', () => {
  const src = readFileSync(join(process.cwd(), 'src/lib/carrier/update-carrier.ts'), 'utf8');
  assert.equal(/export const storedBytes\b/.test(src), false, 'update-carrier exports no size formula');
  assert.equal(/Math\.ceil\([^)]*\/ 3\) \* 4/.test(src), false, 'and computes none');
  const walk = (d: string): string[] => readdirSync(d).flatMap((f) => {
    const p = join(d, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
  const app = walk(join(process.cwd(), 'src')).filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && !/test-kit\.ts$/.test(f));
  const users = app.filter((f) => readFileSync(f, 'utf8').includes('testStoredSize'));
  assert.deepEqual(users, [], 'only tests and test kits name the test size');
});
