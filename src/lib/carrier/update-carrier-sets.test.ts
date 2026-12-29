// src/lib/carrier/update-carrier-sets.test.ts
// The carrier across key sets: a new pass exchange, a waiting and a leaving set, proofs, and what the current row takes over.
// Run: npx tsx --test src/lib/carrier/update-carrier-sets.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  SEQ_WINDOW,
  createUpdateCarrier,
  memoryDeviceStore,
  type PeerState,
  type UpdateCarrier,
} from './update-carrier';
import { frameBody } from './body-frame';
import {
  SLOT_BYTES,
  createSealCounter,
  decodeInner,
  deriveRestoreKey,
  deriveUpdateKey,
  encodeInner,
  openBlob,
  pairKeyId,
  sealCounted,
} from './update-seal';

import { A, B, PAIR, EPOCH, DAY, big, R, PID, cur, world, send, cellsFrom, K2, setKeys } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

type World = ReturnType<typeof world>;

/** Ticks the given phones and hands over everything waiting between them, until two rounds in a row deposit nothing. */
async function pump(w: World, phones: Record<string, UpdateCarrier>, at = 0): Promise<void> {
  const ids = Object.keys(phones);
  let quiet = 0;
  for (let round = 0; quiet < 2 && round < 40; round++) {
    const before = w.deposits.length;
    for (const id of ids) await phones[id].tick(at);
    for (const me of ids) for (const from of ids) if (me !== from) await w.fetch(me, from, at);
    quiet = w.deposits.length === before ? quiet + 1 : 0;
  }
  assert.equal(quiet, 2, 'the exchange settles');
}

/**
 * What `from` deposited for `to` since deposit number `since`, as far as it opens under `key`: 'marker' (the restore key), or, with the
 * epoch `from`'s row under that key holds, 'ack' or an update's number. Cells that do not open under `key` are left out.
 */
async function cellsUnder(w: World, from: string, to: string, key: Uint8Array, since = 0): Promise<string[]> {
  const epoch = (await w.stores.get(from)!.getRow(R(to, key)))?.myEpoch;
  const out: string[] = [];
  for (const d of w.deposits.slice(since).filter((x) => x.from === from && x.to === to)) {
    if (await openBlob(deriveRestoreKey(key, from, to), d.blob)) {
      out.push('marker');
      continue;
    }
    const pt = epoch ? await openBlob(deriveUpdateKey(key, from, to, hexToBytes(epoch)), d.blob) : null;
    const inner = pt && decodeInner(pt);
    if (inner) out.push(inner.type === 'update' ? inner.seq.toString() : inner.type);
  }
  return out;
}

const isUpdate = (cell: string) => cell !== 'marker' && cell !== 'ack';
const bodies = (w: World, me: string) => w.delivered.get(me)!.map((m) => m.body);

/** Two epochs for rows a test stores as linked already: each side's `recvEpoch` is the other side's `myEpoch`. */
const EPOCH_A = 'c3'.repeat(16);
const EPOCH_B = 'd4'.repeat(16);
/** A row as it stands after a first contact: its own epoch, the contact's epoch taken, a marker addressed to it. */
const linkedRow = (myEpoch: string, recvEpoch: string, more: Partial<PeerState> = {}): PeerState => ({
  nextSeq: '1', myEpoch, rowSecret: 'a5'.repeat(16), opened: true, recvEpoch, takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0',
  out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false, ...more,
});

test('KEY SETS: a new pass exchange starts a new row (its own epoch, its hello first) and the contact receives on it', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'old');
  await w.fetch(B, A);
  await b.tick(0);
  await w.fetch(A, B); // 'old' phone-acked before the new exchange
  setKeys(w, A, B, K2, PAIR);
  const from = w.deposits.length;
  await send(a, B, 'new');
  assert.deepEqual(await cellsUnder(w, A, B, K2, from), ['marker'], 'the new key says hello first; the update waits behind it');
  assert.equal(w.deposits.length, from + 1);
  const st = (await w.stores.get(A)!.getRow(R(B, K2)))!;
  assert.equal(st.out[0].marker, true, 'the new row holds its marker first');
  assert.ok(st.myEpoch && st.rowSecret, 'the new row drew its own epoch');
  assert.notEqual(st.myEpoch, bytesToHex(EPOCH));
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual(bodies(w, B), ['old', 'new']);
  const bRow = (await w.stores.get(B)!.getRow(R(A, K2)))!;
  assert.equal(bRow.recvEpoch, st.myEpoch, "the receiver's new row took the new row's epoch");
  assert.ok(bRow.myEpoch && bRow.myEpoch !== bytesToHex(EPOCH), "the receiver's new row has its own epoch too");
  assert.equal(bRow.recvHighest, '1', "the receiver's new row starts its own numbering");
  const bOld = (await w.stores.get(B)!.getRow(R(A)))!;
  assert.deepEqual([bOld.recvEpoch, bOld.recvHighest], [bytesToHex(EPOCH), '1'], 'the old row is as it was');
});

test('KEY SETS: an update still waiting for a phone ack under the old key moves to the new key, renumbered, and arrives', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'break', true);
  w.boxes.set(B, []); // lost on the way
  setKeys(w, A, B, K2, PAIR);
  await send(a, B, 'after');
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual(w.delivered.get(B)!.map((m) => [m.body, m.seq]), [['break', big(1)], ['after', big(2)]]);
  assert.deepEqual((await w.stores.get(A)!.getRow(R(B)))!.out, [], 'the old row sends nothing more');
  assert.equal((await w.stores.get(B)!.getRow(R(A)))!.recvHighest, '0', 'nothing arrived under the old key');
});

test('KEY SETS: frames on the second set are judged with its key and acked under it; the two numberings never mix', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] }); // B moved on; A still sends on the old set
  const { seq } = await send(a, B, 'on-old');
  await w.fetch(B, A);
  assert.deepEqual(bodies(w, B), ['on-old']);
  assert.equal((await w.stores.get(B)!.getRow(R(A)))!.recvHighest, '1');
  assert.equal(await w.stores.get(B)!.getRow(R(A, K2)), undefined, 'nothing touched the new set');
  const from = w.deposits.length;
  await b.tick(0);
  assert.deepEqual(await cellsUnder(w, B, A, PAIR, from), ['ack'], 'the ack is sealed under the set the update came in on');
  assert.deepEqual(await cellsUnder(w, B, A, K2, from), ['marker'], 'and the set that became current says hello');
  assert.equal(w.deposits.length, from + 2);
  await w.fetch(A, B);
  assert.equal(await a.hop(B, seq), 'phone-acked', 'the ack went out under the old key');
  // A moves to the new set too: its row there numbers from 1, and the old row's numbering stays where it was.
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  await send(a, B, 'on-new');
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual(w.delivered.get(B)!.map((m) => [m.body, m.seq]), [['on-old', big(1)], ['on-new', big(1)]]);
  const onOld = (await w.stores.get(B)!.getRow(R(A)))!;
  const onNew = (await w.stores.get(B)!.getRow(R(A, K2)))!;
  assert.deepEqual([onOld.recvHighest, onNew.recvHighest], ['1', '1'], 'each row counts for itself');
  assert.ok(onNew.era! > onOld.era!, 'the order handed to features does not go back when the new set starts at 1 again');
});

test('KEY SETS: a second set never resends; what it held goes again under the current key only, renumbered, and arrives once', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  const b = w.phone(B, () => now);
  await send(a, B, 'acked');
  await pump(w, { [A]: a, [B]: b });
  w.setMailbox(false);
  await send(a, B, 'stuck'); // number 2 under the old key, never stored by the mailbox
  w.setMailbox(true);
  setKeys(w, A, B, K2, PAIR);
  const from = w.deposits.length;
  now = 10 * DAY;
  await pump(w, { [A]: a, [B]: b }, now);
  assert.deepEqual(await cellsUnder(w, A, B, PAIR, from), [], 'nothing under the old key');
  const sent = (await cellsUnder(w, A, B, K2, from)).filter(isUpdate);
  assert.ok(sent.length > 0 && sent.every((n) => n === '1'), `the stuck update went again, as number 1 of the new row: ${JSON.stringify(sent)}`);
  assert.deepEqual(w.delivered.get(B)!.map((m) => [m.body, m.seq]), [['acked', big(1)], ['stuck', big(1)]], 'it arrives once');
  assert.deepEqual((await w.stores.get(A)!.getRow(R(B)))!.out, []);
  assert.deepEqual((await w.stores.get(A)!.getRow(R(B, K2)))!.out, [], 'and is phone-acked under the new key');
});

test('KEY SETS: an owner restore holds no pair key: the rows are deleted at the next tick, sending refuses, receiving refuses', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  await send(a, B, 'x');
  const cell = cellsFrom(w, A, B)[0];
  w.keySets.set(`${A}>${B}`, null);
  await a.tick(0);
  assert.equal(await w.stores.get(A)!.getRow(R(B)), undefined, 'the row is gone, and its epoch with it');
  await assert.rejects(send(a, B, 'y'), /no pair key/);
  assert.equal(await w.stores.get(A)!.getRow(R(B)), undefined, 'a refused send stores nothing');
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, null);
  assert.equal(await b.receive(A, cell, 0), 'refused');
  await b.tick(0);
  assert.equal(await w.stores.get(B)!.getRow(R(A)), undefined);
});

test('KEY SETS: keys that cannot be read right now leave the rows alone', async () => {
  const w = world();
  let locked = false;
  const a = w.phone(A, () => 0);
  await send(a, B, 'x');
  const store = w.stores.get(A)!;
  const orig = w.keySets.get(`${A}>${B}`);
  void orig;
  const c = createUpdateCarrier({
    me: A,
    keys: async () => {
      if (locked) throw new Error('locked');
      return { current: cur(PAIR), others: [] };
    },
    device: w.devices.get(A)!,
    transport: { storedSize: testStoredSize, depositBatch: async (cells) => cells.map((x) => ({ peer: x.peer, mailboxAck: true })) },
    store,
    gOf: async () => 0,
    now: () => 0,
  });
  locked = true;
  await c.tick(0);
  assert.ok(await store.getRow(R(B)), 'a locked store never deletes a row');
});

test('KEY SETS: endSet deletes the second set; it refuses the current one; frames on the ended set are refused', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  await send(a, B, 'one');
  const cell = cellsFrom(w, A, B)[0];
  await w.fetch(B, A);
  await assert.rejects(b.endSet(A, pairKeyId(K2)), /no longer current/);
  await b.endSet(A, pairKeyId(PAIR));
  assert.equal(await w.stores.get(B)!.getRow(R(A)), undefined, 'the row is gone, and its epoch with it');
  assert.equal(await b.receive(A, cell, 0), 'refused', 'the key is still listed, but the row that could open the frame is gone');
  assert.equal(await w.stores.get(B)!.getRow(R(A)), undefined, 'a refused frame brings no row back');
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [] });
  assert.equal(await b.receive(A, cell, 0), 'refused');
});

test('KEY SETS: the backed-up row id carries a labelled hash of the key, never the key', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  await send(a, B, 'x');
  for (const id of await w.stores.get(A)!.rows()) {
    assert.ok(!id.includes(bytesToHex(PAIR)));
    assert.match(id, /^[0-9a-f]+:[0-9a-f]{32}$/);
  }
});

test('KEY SETS: an update delivered but not yet phone-acked before a new exchange may arrive once more under the new key', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'state');
  await w.fetch(B, A); // delivered, B never acked
  setKeys(w, A, B, K2, PAIR);
  await send(a, B, 'next');
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual(bodies(w, B), ['state', 'state', 'next'], 'at most once more, in order');
});

test('WAITING SET: a joiner holding only a waiting set that is linked already receives on it, sends nothing (no ack, no update), and reports the proof once', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false); // the giver: K2 is current
  const b = w.phone(B, () => 0, () => 0, false); // the joiner: only the waiting set
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [] });
  w.keySets.set(`${B}>${A}`, { current: null, others: [{ key: K2, state: 'waiting', passId: PID(K2) }] });
  await w.stores.get(A)!.putRow(R(B, K2), linkedRow(EPOCH_A, EPOCH_B));
  await w.stores.get(B)!.putRow(R(A, K2), linkedRow(EPOCH_B, EPOCH_A));
  const { seq } = await send(a, B, 'hello');
  await send(a, B, 'again');
  const before = w.deposits.length;
  await w.fetch(B, A);
  assert.deepEqual(bodies(w, B), ['hello', 'again']);
  await b.tick(0);
  assert.equal(w.deposits.length, before, 'no ack on a waiting set');
  await assert.rejects(send(b, A, 'x'), /no pair key/, 'no update on a waiting set');
  assert.deepEqual(w.proved.filter((p) => p.me === B), [{ me: B, peer: A, passId: PID(K2) }], 'proved once');
  // promoted: the same key becomes current, the owed ack goes out under it
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [] });
  await b.tick(0);
  assert.deepEqual(await cellsUnder(w, B, A, K2, before), ['ack'], 'the owed ack leaves once the set is current');
  await w.fetch(A, B);
  assert.equal(await a.hop(B, seq), 'phone-acked');
  assert.equal(w.proved.filter((p) => p.me === B).length, 1, 'still once');
});

test('WAITING SET: a hello on a waiting set is not answered and takes nothing, and it proves the set (once); once the set is current this phone says hello itself, the first contact completes at once and each side reports the set once', async () => {
  const w = world();
  const now = 0;
  const a = w.phone(A, () => now, () => 0, false); // the giver: K2 is current
  const b = w.phone(B, () => now, () => 0, false); // the joiner: only the waiting set
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [] });
  w.keySets.set(`${B}>${A}`, { current: null, others: [{ key: K2, state: 'waiting', passId: PID(K2) }] });
  await send(a, B, 'hello');
  assert.deepEqual(await cellsUnder(w, A, B, K2), ['marker']);
  assert.equal(await b.receive(A, cellsFrom(w, A, B)[0], now), 'pending');
  w.boxes.set(B, []); // handed over just above
  await b.tick(now);
  assert.equal(w.deposits.filter((d) => d.from === B).length, 0, 'no answer from a waiting set');
  const stored = (await w.stores.get(B)!.getRow(R(A, K2)))!;
  assert.deepEqual([stored.proved, stored.myEpoch, stored.recvEpoch, stored.out.length], [true, undefined, null, 0], 'the row notes the proof and nothing else: no epoch is drawn or taken');
  assert.deepEqual(w.proved, [{ me: B, peer: A, passId: PID(K2) }], 'the hello shows the contact holds the set\'s key');
  assert.deepEqual(bodies(w, B), []);
  // The set becomes current (the pass exchange promotes it on that proof): this phone says hello on its next tick, so the pair does
  // not wait a day for the giver's hello to go again.
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [] });
  await pump(w, { [A]: a, [B]: b }, now);
  assert.deepEqual(bodies(w, B), ['hello']);
  assert.deepEqual(w.proved, [{ me: B, peer: A, passId: PID(K2) }, { me: A, peer: B, passId: PID(K2) }]);
});

test('PROOF: a frame that is refused proves nothing; the first cell that authenticates on the new current set, a hello included, is reported once, for the leaving set to end', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  setKeys(w, A, B, K2, PAIR);
  assert.equal(await b.receive(A, new Uint8Array(200).fill(1), 0), 'refused');
  assert.equal(w.proved.length, 0, 'a refused frame proves nothing');
  await send(a, B, 'on-new');
  assert.equal(await b.receive(A, cellsFrom(w, A, B)[0], 0), 'pending');
  w.boxes.set(B, []); // handed over just above
  assert.deepEqual(w.proved, [{ me: B, peer: A, passId: PID(K2) }], 'a hello shows the contact holds that set\'s key');
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual(bodies(w, B), ['on-new']);
  assert.deepEqual(w.proved.map((p) => [p.me, p.passId]), [[B, PID(K2)], [A, PID(K2)]], 'once on each phone, however many frames follow');
});

test('PROOF: a frame that authenticates but is refused (numbered past the window) proves nothing', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  const counter = createSealCounter(memoryDeviceStore());
  const sealed = (seq: bigint) =>
    sealCounted(counter, deriveUpdateKey(PAIR, A, B, EPOCH), encodeInner({ type: 'update', g: 0, seq, feature: 'line', slot: new Uint8Array(SLOT_BYTES).fill(1), body: frameBody(new Uint8Array([1]), 'update') }));
  assert.equal(await b.receive(A, await sealed(SEQ_WINDOW + big(5)), 0), 'refused');
  assert.equal(w.proved.length, 0);
  assert.equal(await b.receive(A, await sealed(big(1)), 0), 'delivered', 'the same key and epoch with a number in the window: the frame above did authenticate');
  assert.deepEqual(w.proved, [{ me: B, peer: A, passId: PID(PAIR) }]);
});

test('ADOPT ON PROMOTION: joiner side, a pending break on the old set survives promotion of the waiting set', async () => {
  const w = world();
  let T = 0;
  const a = w.phone(A, () => T); // the giver
  const b = w.phone(B, () => T); // the joiner, who has a pending break
  await send(b, A, 'break', true);
  w.boxes.set(A, []); // that deposit is lost before A fetches
  // a fresh pass exchange: giver's new K2 current (PAIR leaving); joiner's K2 waiting (PAIR still current)
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  w.keySets.set(`${B}>${A}`, { current: cur(PAIR), others: [{ key: K2, state: 'waiting', passId: PID(K2) }] });
  await send(a, B, 'hi');
  await w.fetch(B, A); // the giver's hello on K2 reaches the waiting set, which sends nothing
  // the pass exchange promotes: K2 current, PAIR leaving
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  for (let i = 1; i <= 40; i++) { T = i * 6 * 60 * 60 * 1000; await b.tick(T); await w.fetch(A, B, T); await a.tick(T); await w.fetch(B, A, T); }
  assert.deepEqual(bodies(w, A), ['break'], 'the pending break reached the giver without a new send, once');
  assert.deepEqual(bodies(w, B), ['hi']);
});

test('ADOPT ON PROMOTION: joiner side, then a new send: the pending break goes ahead of what the joiner sends next', async () => {
  const w = world();
  let T = 0;
  const a = w.phone(A, () => T);
  const b = w.phone(B, () => T);
  await send(b, A, 'break', true);
  w.boxes.set(A, []);
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  w.keySets.set(`${B}>${A}`, { current: cur(PAIR), others: [{ key: K2, state: 'waiting', passId: PID(K2) }] });
  await send(a, B, 'hi');
  await w.fetch(B, A);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  await send(b, A, 'next');
  for (let i = 1; i <= 40; i++) { T = i * 6 * 60 * 60 * 1000; await b.tick(T); await w.fetch(A, B, T); await a.tick(T); await w.fetch(B, A, T); }
  assert.deepEqual(bodies(w, A), ['break', 'next'], 'the pending break reached the giver, once and first');
});

test('ADOPT: giver side (control), the new set is current with no stored row, and adoption carries the break', async () => {
  const w = world();
  let T = 0;
  const a = w.phone(A, () => T);
  const b = w.phone(B, () => T);
  await send(a, B, 'break', true);
  w.boxes.set(B, []);
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  await send(a, B, 'next');
  for (let i = 1; i <= 40; i++) { T = i * 6 * 60 * 60 * 1000; await a.tick(T); await w.fetch(B, A, T); await b.tick(T); await w.fetch(A, B, T); }
  assert.deepEqual(bodies(w, B), ['break', 'next']);
});

test('ADOPT: the old row\'s queue is empty after the first tick past promotion, and adoption is idempotent', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await send(b, A, 'break', true);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  await b.tick(0);
  assert.deepEqual((await w.stores.get(B)!.getRow(R(A)))!.out, []);
  const moved = (await w.stores.get(B)!.getRow(R(A, K2)))!.out.filter((e) => !e.marker);
  assert.equal(moved.length, 1);
  await b.tick(1);
  const row = (await w.stores.get(B)!.getRow(R(A, K2)))!;
  assert.deepEqual(row.out.filter((e) => !e.marker).map((e) => e.seq), ['1'], 'a second tick adopts nothing more');
  assert.equal(row.nextSeq, '2', 'and numbers nothing again');
});

test('ADOPT: on promotion the adopted update waits behind the new row\'s hello, then goes once with the marker that carries the proof, never twice', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  const b = w.phone(B, () => now);
  await send(b, A, 'break', true);
  w.boxes.set(A, []); // lost on the way
  setKeys(w, A, B, K2, PAIR);
  now = 10 * DAY;
  let from = w.deposits.length;
  await b.tick(now);
  assert.deepEqual(await cellsUnder(w, B, A, K2, from), ['marker'], 'only the hello leaves: the contact could not open the update yet');
  assert.equal(w.deposits.length, from + 1);
  await w.fetch(A, B, now); // the contact answers the hello
  from = w.deposits.length;
  await w.fetch(B, A, now); // the answer is taken: the marker with the proof and what waited behind the hello leave in one upload
  const upload = await cellsUnder(w, B, A, K2, from);
  assert.equal(upload.length, w.deposits.length - from, 'the whole upload is under the new key');
  assert.equal(upload[0], 'marker', 'the marker goes first, so the contact can open what follows');
  assert.deepEqual(upload.filter(isUpdate), ['1'], `one copy of the adopted update: ${JSON.stringify(upload)}`);
  await pump(w, { [A]: a, [B]: b }, now);
  assert.deepEqual(bodies(w, A), ['break']);
});

test('ADOPT: a current row that has already addressed a marker sends the adopted update in the same upload, once', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await send(b, A, 'break', true);
  await w.stores.get(B)!.putRow(R(A, K2), linkedRow(EPOCH_B, EPOCH_A)); // the current row is linked already
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  const from = w.deposits.length;
  await b.tick(10 * DAY);
  assert.deepEqual(await cellsUnder(w, B, A, K2, from), ['1'], 'sent at once and once, not left for a later retry');
  assert.equal(w.deposits.length, from + 1);
});

test('ADOPT: a current row that answers the contact\'s hello sends its answer and its own hello, nothing else; the adopted update leaves once this phone has taken the contact\'s epoch', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(b, A, 'break', true);
  w.boxes.set(A, []); // lost on the way
  setKeys(w, A, B, K2, PAIR);
  await send(a, B, 'hi'); // the contact's hello on the new set
  const from = w.deposits.length;
  await w.fetch(B, A); // answered at once; the adopted update waits in the new row until the contact's epoch is taken
  assert.deepEqual(await cellsUnder(w, B, A, K2, from), ['marker', 'marker']); // the answer, and the row's own hello (an answer opens nothing)
  assert.equal(w.deposits.length, from + 2);
  assert.deepEqual((await w.stores.get(B)!.getRow(R(A, K2)))!.out.filter((e) => !e.marker).map((e) => e.seq), ['1'], 'adopted, renumbered, not sent yet');
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual([bodies(w, A), bodies(w, B)], [['break'], ['hi']]);
});

test('FIRST CONTACT IN A TICK: two updates that waited behind a hello each go once in the upload that carries the proof, after its marker', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'one');
  await send(a, B, 'two');
  assert.deepEqual(await cellsUnder(w, A, B, PAIR), ['marker'], 'one hello; both updates wait behind it');
  await w.fetch(B, A); // the contact answers the hello
  const from = w.deposits.length;
  await w.fetch(A, B); // the answer is taken
  const upload = await cellsUnder(w, A, B, PAIR, from);
  assert.equal(upload[0], 'marker', 'the marker goes first');
  assert.deepEqual(upload.filter(isUpdate), ['1', '2'], `each pending update once, in order: ${JSON.stringify(upload)}`);
  await pump(w, { [A]: a, [B]: b });
  assert.deepEqual(bodies(w, B), ['one', 'two']);
});

for (const state of ['waiting', 'leaving'] as const) {
  const sends = state === 'waiting' ? 'sends nothing at all' : 'sends the ack it owes and nothing else';
  test(`ADOPT: only the current row adopts; a ${state} second set never takes the current row's queue, and ${sends}`, async () => {
    const w = world();
    let now = 0;
    const b = w.phone(B, () => now);
    w.setMailbox(false);
    await send(b, A, 'pending', true);
    w.setMailbox(true);
    w.keySets.set(`${B}>${A}`, { current: cur(PAIR), others: [{ key: K2, state, passId: PID(K2) }] });
    // the second set's row exists and is linked (frames arrived on it): it owes an ack, and a marker of its own was never acked
    const marker = { seq: 'marker', marker: true as const, inner: '', breakKind: true, sentAt: 0, lastDepositAt: 0, mailboxAck: false };
    await w.stores.get(B)!.putRow(R(A, K2), linkedRow(EPOCH_B, EPOCH_A, { recvHighest: '1', ackOwedAt: 0, out: [marker] }));
    const from = w.deposits.length;
    for (let i = 1; i <= 4; i++) {
      now = i * DAY;
      await b.tick(now);
    }
    const onCurrent = await cellsUnder(w, B, A, PAIR, from);
    assert.ok(onCurrent.length > 0 && onCurrent.every((n) => n === '1'), `the current row resends its update: ${JSON.stringify(onCurrent)}`);
    const onSecond = await cellsUnder(w, B, A, K2, from);
    assert.deepEqual(onSecond, state === 'waiting' ? [] : ['ack'], 'no marker and no update from the second set');
    assert.equal(w.deposits.length - from, onCurrent.length + onSecond.length);
    assert.equal((await w.stores.get(B)!.getRow(R(A)))!.out.filter((e) => !e.marker).length, 1, 'the current row still holds it');
    const second = (await w.stores.get(B)!.getRow(R(A, K2)))!;
    assert.deepEqual(second.out, [marker], "the second row's queue is as it was");
    assert.deepEqual([second.nextSeq, second.myEpoch], ['1', EPOCH_B], 'it numbered nothing and kept its epoch');
    assert.equal(second.ackOwedAt, state === 'waiting' ? 0 : null, 'a waiting set still owes its ack');
  });
}

test('ADOPT: an adopted entry that cannot be decoded is skipped, and only the adopted updates go (nothing earlier is resent)', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await send(b, A, 'good', true);
  const old = (await w.stores.get(B)!.getRow(R(A)))!;
  const good = old.out[old.out.length - 1];
  old.out = [{ ...good, seq: '0', inner: '00' }, good];
  await w.stores.get(B)!.putRow(R(A), old);
  // the new current row is linked and has sent before: one update, stored by the mailbox and not due again yet
  await w.stores.get(B)!.putRow(R(A, K2), linkedRow(EPOCH_B, EPOCH_A, { nextSeq: '2', out: [{ ...good, seq: '1' }] }));
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  const from = w.deposits.length;
  await b.tick(1);
  assert.deepEqual(await cellsUnder(w, B, A, K2, from), ['2'], 'only the decodable adopted update, renumbered');
  assert.equal(w.deposits.length, from + 1);
  const row = (await w.stores.get(B)!.getRow(R(A, K2)))!;
  assert.deepEqual([row.out.map((e) => e.seq), row.nextSeq], [['1', '2'], '3']);
  assert.deepEqual((await w.stores.get(B)!.getRow(R(A)))!.out, [], 'the entry that could not be read is dropped with the old queue');
});
