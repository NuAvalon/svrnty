// A failed answer to an ASK, and a row-reset report handed over inside a send: neither may stop the carrier, and a failed answer goes again by itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { createUpdateCarrier, memoryCarrierStore, memoryDeviceStore } from '@/lib/carrier/update-carrier';
import { A, B, C, EPOCH, R, cur, PAIR } from '@/lib/carrier/update-carrier-test-kit';
import { KNOW_LETTER_FIELD_BYTES, packKnowLetter } from './know-letter';
import { KNOW_FEATURE } from './know-wiring';
import { createKnowFiller, KNOW_DIGEST_ROUND_GAP_MS, type KnowFiller } from './know-filler';
import { entry, forge, phone } from './know-probe-kit';

const ASK = packKnowLetter({ kind: 2, field: new Uint8Array(KNOW_LETTER_FIELD_BYTES) });
const row = (over: Record<string, unknown> = {}) => ({ nextSeq: '1', myEpoch: bytesToHex(EPOCH), rowSecret: 'a5'.repeat(16), opened: true, recvEpoch: bytesToHex(EPOCH), takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false, ...over });
const wait = (ms: number) => new Promise<void>((r) => { setTimeout(r, ms); });

async function rig(resetOwed: boolean, slowFirst: boolean) {
  const t = { now: 1_000_000 };
  const store = memoryCarrierStore();
  await store.putRow(R(B), row(resetOwed ? { resetOwed: 1 } : {}) as never);
  await store.putRow(R(C), row() as never);
  let open!: () => void; const gate = new Promise<void>((r) => { open = r; });
  let entered!: () => void; const uploading = new Promise<void>((r) => { entered = r; });
  let calls = 0;
  const raw = createUpdateCarrier({
    me: A, keys: async () => ({ current: cur(PAIR), others: [] }), store, device: memoryDeviceStore(), gOf: async () => 0, now: () => t.now,
    transport: { storedSize: (n) => n, async depositBatch(cells) { if (slowFirst && ++calls === 1) { entered(); await gate; } return cells.map((c) => ({ peer: c.peer, mailboxAck: true })); } },
  });
  return { t, raw, open, uploading };
}

for (const reset of [false, true]) {
  test(`${reset ? 'RESET' : 'CONTROL (no reset owed)'}: a run whose own send settles the queue ends, and other contacts' letters still arrive`, { timeout: 20_000 }, async () => {
    const { t, raw, open, uploading } = await rig(reset, true);
    const x = phone(A, raw, new Map([[B, entry(B)], [C, entry(C)]]));
    let other = 0;
    raw.onDeliver('probe', async () => { other += 1; });
    // An ack owed to C gives the tick something to upload; the tick also finds the reset report owed in B's row.
    await raw.receive(C, await forge(C, A, { type: 'update', seq: 1, feature: 'probe', cls: 'update', body: new Uint8Array([1]) }), t.now);
    t.now += 61_000;
    const tick = raw.tick(t.now);
    const up = await Promise.race([uploading.then(() => 'uploading'), wait(3_000).then(() => 'no upload')]);
    assert.equal(up, 'uploading', 'CONTROL: the tick is in its slow upload');
    const said = await Promise.race([x.sender.run(B).then(() => 'ended'), wait(3_000).then(() => 'stuck')]);
    open();
    await tick;
    await raw.receive(C, await forge(C, A, { type: 'update', seq: 2, feature: 'probe', cls: 'update', body: new Uint8Array([2]) }), t.now);
    assert.deepEqual({ said, other }, { said: 'ended', other: 2 });
  });
}

test('RETRY: an ASK whose first answer fails once is answered by itself within a few minutes, without an unlock or an event', { timeout: 20_000 }, async () => {
  const { t, raw } = await rig(false, false);
  let fails = 1; const kinds: string[] = [];
  const carrier = {
    onDeliver: raw.onDeliver.bind(raw), onRowReset: raw.onRowReset.bind(raw), onPhoneAcked: raw.onPhoneAcked.bind(raw),
    async send(o: Parameters<typeof raw.send>[0]) { if (fails > 0) { fails -= 1; throw new Error('one passing fault'); } const r = await raw.send(o); kinds.push(`${o.peer === B ? 'B' : '?'}:${o.kind}`); return r; },
  };
  // The filler looks beside each tick, as the carrier's runtime calls it; a failed answer is handed to it through onOwed.
  const late: { filler?: KnowFiller } = {};
  const x = phone(A, carrier, new Map([[B, entry(B)], [C, entry(C)]]), undefined, (v, ask) => late.filler?.owe(v, ask));
  const filler = late.filler = createKnowFiller({
    sender: x.sender, receiver: x.receiver, unlocked: () => true, viewers: async () => [B, C], latched: async () => false,
    forgetRow: async (v) => { x.rows.delete(v); }, pause: async () => {},
  });
  await raw.receive(B, await forge(B, A, { type: 'update', seq: 1, feature: KNOW_FEATURE, cls: 'letter', body: ASK }), t.now);
  await wait(50);
  assert.equal(fails, 0, 'CONTROL: the first answer was tried and failed');
  assert.equal(kinds.length, 0, 'CONTROL: nothing went');
  for (let i = 0; i < 5; i++) { t.now += 61_000; await filler.look(); await raw.tick(t.now); await wait(20); }
  assert.ok(kinds.includes('B:bulk'), 'five minutes later the contact still has no table');
});

test('RETRY-ASK: a run owed for an ASK goes again WITH the ask; one owed for a reset goes again without it', async () => {
  const opts: Array<{ ask?: boolean } | undefined> = [];
  const filler = createKnowFiller({
    sender: { run: async (_v: string, o?: { ask?: boolean }) => { opts.push(o); return { waiting: false } as never; } },
    receiver: { openKnowRow: async () => 'open', forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} } as never,
    unlocked: () => true, viewers: async () => [], latched: async () => false, forgetRow: async () => {}, pause: async () => {},
  });
  filler.owe(B, true);
  assert.deepEqual(filler.marked(), [B], 'CONTROL: owed is marked');
  await filler.look();
  assert.equal(opts.length, 1, 'the next look runs the owed viewer once');
  assert.equal(opts[0]?.ask, true, 'an owed ASK is answered as an ASK');
  assert.deepEqual(filler.marked(), [], 'a run that ends clears the mark');
  filler.owe(C, false);
  await filler.look();
  assert.notEqual(opts[1]?.ask, true, 'a reset owes a plain run, not an ASK answer');
});

test('RETRY-ASK-DIGEST: an owed ASK that meets the 14-day round in the same look still goes as an ASK', async () => {
  const now = 10 * KNOW_DIGEST_ROUND_GAP_MS;
  const opts: Array<{ ask?: boolean; digest?: unknown } | undefined> = [];
  const filler = createKnowFiller({
    sender: { run: async (_v: string, o?: { ask?: boolean; digest?: unknown }) => { opts.push(o); return { waiting: false } as never; }, digestDue: async () => true },
    receiver: { openKnowRow: async () => 'open', forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} } as never,
    unlocked: () => true, viewers: async () => [B], latched: async () => false, forgetRow: async () => {}, pause: async () => {},
    digest: { clock: { read: async () => now - KNOW_DIGEST_ROUND_GAP_MS, write: async () => {} }, now: () => now, session: () => 1 },
  });
  filler.owe(B, true);
  await filler.look();
  assert.ok(opts.length >= 1 && opts[0]?.digest !== undefined, 'CONTROL: the round ran B with its window');
  assert.equal(opts[0]?.ask, true, 'the owed ASK goes with the round, not dropped by it');
});
