// After an unlock: the stored tables go back into the ties, and nothing old wins over something newer.
import test from 'node:test';
import assert from 'node:assert/strict';
import type { CarrierIncoming, CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { createKnowTies } from './know-ties';
import { encodeKnowTable } from './know-tables';
import type { KnowTablePosition, KnowTableStore } from './know-table-store';
import { KnowTableUnreadableError } from './know-table-store';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { KNOW_FULL_FEATURE, KNOW_WIRED_TABLE_PLACES, createKnowAskBudget, createKnowReceiver } from './know-wiring';

const me = 'ab'.repeat(32), A = '12'.repeat(32), B = 'fe'.repeat(32), C = '77'.repeat(32);
const K = new Uint8Array(32).fill(7);
const slotOf = (from: string, to: string) => myKnowSlot({ K, myFp: from, peerFp: to, viewerFp: me });
function table(edition: number, ...slots: Uint8Array[]): Uint8Array {
  const places = new Uint8Array(KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
  for (let i = 0; i < KNOW_WIRED_TABLE_PLACES; i++) for (const o of [0, 30]) places.set([i >> 8, i & 255], i * KNOW_SLOT_BYTES + o);
  slots.forEach((s, i) => places.set(s, i * KNOW_SLOT_BYTES));
  return encodeKnowTable({ edition: new Uint8Array(16).fill(edition), places });
}

type Row = { table: Uint8Array | null; at: KnowTablePosition | null };
/** One unlock over `rows`: new ties and a new receiver, as the app makes them. `onRead` runs before (0) and after (1) the row is taken. */
function unlock(rows: Map<string, Row>, onRead: (peer: string, when: 0 | 1) => Promise<void> = async () => {}) {
  const writes: string[] = [];
  const reads: string[] = [];
  const bad = new Set<string>();
  const tables = {
    async open(p: string) { writes.push('open'); if (rows.has(p)) return 'present'; rows.set(p, { table: null, at: null }); return 'opened'; },
    async take(p: string, t: Uint8Array, at: KnowTablePosition) { rows.set(p, { table: t, at }); return 'stored'; },
    async forget(p: string) { writes.push('forget'); rows.delete(p); },
    async reset(p: string) { rows.set(p, { table: null, at: null }); },
    async rowOf(p: string) {
      reads.push(p);
      await onRead(p, 0);
      if (bad.has(p)) throw new KnowTableUnreadableError();
      const row = rows.get(p) ?? null;
      await onRead(p, 1);
      return row;
    },
  } as unknown as KnowTableStore;
  const ties = createKnowTies();
  const sent: CarrierOutgoing[] = [];
  const handlers = new Map<string, (msg: CarrierIncoming) => Promise<void>>();
  let reset: (peer: string) => Promise<void> = async () => {};
  const receiver = createKnowReceiver({
    carrier: {
      onDeliver(feature: string, h: (msg: CarrierIncoming) => Promise<void>) { handlers.set(feature, h); },
      onRowReset(h: (peer: string) => Promise<void>) { reset = h; },
      async send(out: CarrierOutgoing) { sent.push(out); return { seq: BigInt(1) }; },
    },
    tables, ties,
    latched: async () => false,
    onTrustField: async () => {},
    onAsk: async () => {},
    fieldFor: async () => new Uint8Array(KNOW_LETTER_FIELD_BYTES),
    budget: createKnowAskBudget(),
    now: () => 1,
    newRef: () => 'r',
  });
  const run = { on: true, pauses: 0, going: () => run.on, pause: async () => { run.pauses += 1; } };
  const full = (peer: string, seq: number, body: Uint8Array) => handlers.get(KNOW_FULL_FEATURE)!({ peer, era: 0, seq: BigInt(seq), g: 0, cut: false, feature: KNOW_FULL_FEATURE, body });
  return { ties, receiver, run, sent, writes, reads, bad, full, reset: (p: string) => reset(p) };
}
const at = { era: 0, seq: BigInt(1) };
const stored = () => new Map<string, Row>([
  [A, { table: table(1, slotOf(A, B)), at }],
  [B, { table: table(2, slotOf(B, A)), at }],
  [C, { table: null, at: null }],
]);

test('the stored tables give the ties again, and nothing is sent or written', async () => {
  const w = unlock(stored());
  assert.deepEqual(w.ties.ties(), [], 'control: a new unlock starts empty');
  assert.deepEqual(await w.receiver.fillTies([A, B, C], w.run), []);
  assert.deepEqual(w.ties.ties(), [[A, B]]);
  assert.deepEqual([w.sent.length, w.writes.length], [0, 0]);
  assert.equal(w.run.pauses, 2, 'others get a turn between two people');
});

test('a Remove around the read of a row leaves no tie, before it or after it', async () => {
  for (const when of [0, 1] as const) {
    const w = unlock(stored(), async (p, now) => { if (p === B && now === when) await w.receiver.forgetKnowPeer(B); });
    assert.deepEqual(await w.receiver.fillTies([A, B], w.run), []);
    assert.deepEqual(w.ties.ties(), [], `when ${when}`);
  }
});

test('a reset around the read of a row leaves no tie', async () => {
  let did = false;
  const w = unlock(stored(), async (p, now) => { if (p === B && now === 1 && !did) { did = true; await w.reset(B); } });
  await w.receiver.fillTies([A, B], w.run);
  assert.deepEqual(w.ties.ties(), []);
});

test('a table that arrives around the read stays, not the one that was read', async () => {
  for (const when of [0, 1] as const) {
    let did = false;
    // B's stored table shows A; the newer one shows nobody.
    const w = unlock(stored(), async (p, now) => { if (p === B && now === when && !did) { did = true; await w.full(B, 2, table(3)); } });
    await w.receiver.fillTies([A, B], w.run);
    assert.equal(did, true);
    assert.deepEqual(w.ties.ties(), [], `when ${when}`);
  }
});

test('one row that cannot be read is named and left alone, and the others are in; the next try brings it in', async () => {
  const w = unlock(stored());
  w.bad.add(A);
  assert.deepEqual(await w.receiver.fillTies([A, B], w.run), [A]);
  assert.deepEqual(w.writes, [], 'not replaced here');
  assert.equal(w.ties.changesOf(B) > 0, true, 'B is in although A came first');
  w.bad.clear();
  w.reads.length = 0;
  assert.deepEqual(await w.receiver.fillTies([A], w.run), []);
  assert.deepEqual(w.reads, [A]);
  assert.deepEqual(w.ties.ties(), [[A, B]]);
});

test('a table that is damaged inside its row is named, and the others are in', async () => {
  const rows = stored();
  rows.set(C, { table: new Uint8Array(5), at });
  const w = unlock(rows);
  assert.deepEqual(await w.receiver.fillTies([C, A, B], w.run), [C]);
  assert.deepEqual(w.ties.ties(), [[A, B]]);
});

test('when the run ends in the middle nothing more is read or put in', async () => {
  const w = unlock(stored(), async (p, now) => { if (p === A && now === 1) w.run.on = false; });
  assert.equal(await w.receiver.fillTies([A, B], w.run), null);
  assert.deepEqual(w.reads, [A]);
  assert.equal(w.ties.changesOf(A), 0, 'the table just read is not put in either');
});

test('when the run ends between two people the next row is not even read', async () => {
  const w = unlock(stored());
  w.run.pause = async () => { w.run.on = false; };
  assert.equal(await w.receiver.fillTies([A, B], w.run), null);
  assert.deepEqual(w.reads, [A]);
});
