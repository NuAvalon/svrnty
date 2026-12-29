// src/lib/carrier/carrier-move.test.ts
// What a key set's row still holds when the set goes. An update of mine that is still waiting for a phone ack moves to the contact's
// current row before its row is deleted (the set ends, a tick finds the key gone, a spent row is dropped); a moved update is stamped
// anew when it first leaves under the new key; a tag named in diesWithSet ends with its set; and a tag's order holds across key sets.
// Run: npx tsx --test src/lib/carrier/carrier-move.test.ts   (CARRIER_STORE=sealed runs it over the sealed store)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  RETRY_MS,
  createUpdateCarrier,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeps,
  type CarrierKeySets,
  type CarrierStore,
  type PeerState,
  type UpdateCarrier,
} from './update-carrier';
import { unframeBody } from './body-frame';
import { SLOT_BYTES, decodeInner, deriveRestoreKey, deriveUpdateKey, openBlob, pairKeyId } from './update-seal';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import { A, B, PAIR, EPOCH, DAY, HOUR, K2, R, PID, SEALED, cur, world, send } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

type World = ReturnType<typeof world>;
type Clock = { now: number };

const enc = (text: string) => new TextEncoder().encode(text);
const dec = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
/** The ids of the two key sets every test here uses: the shared key the phones are linked under, and the next pass exchange's. */
const OLD = pairKeyId(PAIR);
const NEW = pairKeyId(K2);
const leaving = (key: Uint8Array) => ({ key, state: 'leaving' as const, passId: PID(key) });
const waiting = (key: Uint8Array) => ({ key, state: 'waiting' as const, passId: PID(key) });

/** Two epochs for rows a test stores as linked already: each side's `recvEpoch` is the other side's `myEpoch`. */
const EPOCH_A = 'c3'.repeat(16);
const EPOCH_B = 'd4'.repeat(16);
/** A row as it stands after a first contact: its own epoch, the contact's epoch taken, a marker addressed to it. */
const linkedRow = (myEpoch: string, recvEpoch: string, more: Partial<PeerState> = {}): PeerState => ({
  nextSeq: '1', myEpoch, rowSecret: 'a5'.repeat(16), opened: true, recvEpoch, takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0',
  out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false, ...more,
});

/**
 * A phone of the kit's world with carrier options the kit's own phones do not take (a slot hook, a break counter the test moves, the
 * tags that end with their set): its own stores (the sealed store under CARRIER_STORE=sealed), linked with the other phone under the
 * shared key as the kit's phones are, on the same relay.
 */
function phoneWith(w: World, me: string, now: () => number, more: Partial<CarrierDeps>): UpdateCarrier {
  const sealed = SEALED ? sealedSide(ownerOf(`${me}:own-options`)) : null;
  const store = sealed ? serialized(sealed.store) : memoryCarrierStore();
  const device = sealed ? serialized(sealed.device) : memoryDeviceStore();
  void store.putRow(R(me === A ? B : A), linkedRow(bytesToHex(EPOCH), bytesToHex(EPOCH)));
  w.stores.set(me, store);
  w.devices.set(me, device);
  return createUpdateCarrier({
    me,
    keys: async (peer) => (w.keySets.has(`${me}>${peer}`) ? (w.keySets.get(`${me}>${peer}`) ?? null) : { current: cur(PAIR), others: [] }),
    transport: { storedSize: testStoredSize,
      async depositBatch(cells) {
        return cells.map((c) => {
          w.deposits.push({ from: me, to: c.peer, blob: c.sealed });
          w.boxes.set(c.peer, [...(w.boxes.get(c.peer) ?? []), c.sealed]);
          return { peer: c.peer, mailboxAck: true, holdUntil: now() + 30 * DAY };
        });
      },
    },
    store,
    device,
    gOf: async () => 0,
    now,
    onSetProved: async (peer, passId) => {
      w.proved.push({ me, peer, passId });
    },
    ...more,
  });
}

/** One phone's key sets for the other, told to its carrier as the pass exchange tells it. */
async function keys(w: World, c: UpdateCarrier, me: string, peer: string, sets: CarrierKeySets | null): Promise<void> {
  w.keySets.set(`${me}>${peer}`, sets);
  await c.keysChanged(peer);
}

/** Hands everything waiting in a phone's box to its carrier (two phones a world here, so all of it comes from the other one). */
async function hand(w: World, c: UpdateCarrier, me: string, from: string, at: number): Promise<void> {
  const box = w.boxes.get(me) ?? [];
  w.boxes.set(me, []);
  for (const blob of box) await c.receive(from, blob, at);
}

/** Ticks both phones and hands over everything waiting between them, until two rounds in a row deposit nothing. */
async function pump(w: World, a: UpdateCarrier, b: UpdateCarrier, at: number): Promise<void> {
  let quiet = 0;
  for (let round = 0; quiet < 2 && round < 40; round++) {
    const before = w.deposits.length;
    await a.tick(at);
    await b.tick(at);
    await hand(w, b, B, A, at);
    await hand(w, a, A, B, at);
    quiet = w.deposits.length === before ? quiet + 1 : 0;
  }
  assert.equal(quiet, 2, 'the exchange settles');
}

/** The exchange again at later times, six hours apart: every resend that is still owed goes, and what arrives twice would show. */
async function later(w: World, t: Clock, a: UpdateCarrier, b: UpdateCarrier, days = 3): Promise<void> {
  for (let i = 0; i < days * 4; i++) {
    t.now += 6 * HOUR;
    await pump(w, a, b, t.now);
  }
}

const rowOf = (w: World, me: string, peer: string, key: Uint8Array) => w.stores.get(me)!.getRow(R(peer, key));
/** A phone's own updates still waiting for a phone ack in one of its rows (never the marker); none when the row is absent. */
const queued = async (w: World, me: string, peer: string, key: Uint8Array) => ((await rowOf(w, me, peer, key))?.out ?? []).filter((e) => !e.marker);
const tagsOf = (entries: { inner: string }[]) => entries.map((e) => decodeInner(hexToBytes(e.inner))?.feature);
const bodies = (w: World, me: string) => w.delivered.get(me)!.map((m) => m.body);

/**
 * The updates `from` deposited for `to` since deposit number `since` that open under `key`, in order, as they were sealed. The epoch
 * is the one `from`'s row under that key holds, or `epoch` when that row is gone.
 */
async function updatesUnder(w: World, from: string, to: string, key: Uint8Array, since = 0, epoch?: string) {
  const sealedUnder = epoch ?? (await rowOf(w, from, to, key))?.myEpoch;
  const out: { seq: string; g: number; slot: string; feature: string; text: string }[] = [];
  if (!sealedUnder) return out;
  for (const d of w.deposits.slice(since).filter((x) => x.from === from && x.to === to)) {
    const pt = await openBlob(deriveUpdateKey(key, from, to, hexToBytes(sealedUnder)), d.blob);
    const inner = pt && decodeInner(pt);
    if (!inner || inner.type !== 'update') continue;
    out.push({ seq: inner.seq.toString(), g: inner.g, slot: bytesToHex(inner.slot), feature: inner.feature, text: dec(unframeBody(inner.body) ?? new Uint8Array()) });
  }
  return out;
}

/** How many markers `from` deposited for `to` under `key` since deposit number `since`. */
async function markersUnder(w: World, from: string, to: string, key: Uint8Array, since = 0): Promise<number> {
  let n = 0;
  for (const d of w.deposits.slice(since).filter((x) => x.from === from && x.to === to)) {
    if (await openBlob(deriveRestoreKey(key, from, to), d.blob)) n += 1;
  }
  return n;
}

/** Makes a store list one row first, so a tick that visits every stored row visits that one before the others. */
function listFirst(store: CarrierStore, id: string): void {
  const rows = store.rows.bind(store);
  store.rows = async () => {
    const all = await rows();
    return [...all.filter((x) => x === id), ...all.filter((x) => x !== id)];
  };
}

/**
 * The joiner's side of a new pass exchange, up to the proof. The contact (the giver) holds the new set as current and has said hello
 * on it; this phone holds it as WAITING and has received that hello: the new set is proved here, and nothing else has happened. This
 * phone has neither ticked nor sent since, so whatever it holds unacked under the old key is still in the old row.
 */
async function provedWhileWaiting(w: World, t: Clock, a: UpdateCarrier, b: UpdateCarrier): Promise<void> {
  const sent = w.deposits.filter((d) => d.from === A).length;
  await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
  await keys(w, a, A, B, { current: cur(PAIR), others: [waiting(K2)] });
  await b.tick(t.now); // the giver's new row says hello
  await hand(w, a, A, B, t.now);
  assert.deepEqual(w.proved.filter((p) => p.me === A), [{ me: A, peer: B, passId: PID(K2) }], 'the new set is proved on the side that holds it waiting');
  assert.equal(w.deposits.filter((d) => d.from === A).length, sent, 'and that side has sent nothing on the way: a waiting set answers no hello');
}

// ── an unacked update moves before its row goes ─────────────────────────────────────────────────────────────────────────────

test('SET END: an update of mine still unacked under the old key when its set ends, before this phone has ticked or sent again, moves to the current row in that call and arrives once, under the new key', async () => {
  const t: Clock = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  await send(a, B, 'break', true);
  w.boxes.set(B, []); // lost on the way
  await provedWhileWaiting(w, t, a, b);
  // The pass exchange promotes the proved set and ends the old one in the same breath.
  await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
  const from = w.deposits.length;
  await a.endSet(B, OLD);
  await keys(w, a, A, B, { current: cur(K2), others: [] });
  assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the old row is gone');
  assert.deepEqual((await queued(w, A, B, K2)).map((e) => [e.seq, e.breakKind]), [['1', true]], 'and its update is in the current row, renumbered, still a break');
  assert.equal(await markersUnder(w, A, B, K2, from), 1, 'the current row was ticked by that call: its hello has left already');
  await pump(w, a, b, t.now);
  await later(w, t, a, b);
  assert.deepEqual(bodies(w, B), ['break'], 'it arrives, once');
  assert.deepEqual(await updatesUnder(w, A, B, PAIR, from, bytesToHex(EPOCH)), [], 'nothing more left under the old key');
  assert.ok((await updatesUnder(w, A, B, K2, from)).every((u) => u.seq === '1' && u.text === 'break'), 'what left, left under the new key');
  assert.deepEqual([(await rowOf(w, B, A, K2))!.recvHighest, (await rowOf(w, B, A, PAIR))!.recvHighest], ['1', '0'], 'the contact used it on the new set');
  assert.deepEqual(await queued(w, A, B, K2), [], 'and it is phone-acked there');
});

test('SET END, AT ONCE: the update moved to the current row when its set ends leaves as soon as that row may send, in the same moment: it does not wait out a retry time first', async () => {
  const t: Clock = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  await send(a, B, 'break', true);
  w.boxes.set(B, []); // lost on the way
  await provedWhileWaiting(w, t, a, b);
  await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
  await a.endSet(B, OLD);
  await keys(w, a, A, B, { current: cur(K2), others: [] });
  await pump(w, a, b, t.now); // the clock does not move
  assert.deepEqual(bodies(w, B), ['break'], 'it arrived without the clock moving');
  assert.deepEqual(await queued(w, A, B, K2), [], 'and it is phone-acked');
});

for (const first of ['the old row', 'the current row'] as const) {
  test(`KEY GONE: the old key is simply gone from the key provider and a tick visits ${first} first: the unacked update moves, the old row goes in that tick, and the update arrives once under the new key`, async () => {
    const t: Clock = { now: 0 };
    const w = world();
    const a = w.phone(A, () => t.now);
    const b = w.phone(B, () => t.now);
    await send(a, B, 'break', true);
    w.boxes.set(B, []); // lost on the way
    await provedWhileWaiting(w, t, a, b);
    await keys(w, a, A, B, { current: cur(K2), others: [] }); // promoted, and the old key dropped without a word to the carrier
    assert.ok(await rowOf(w, A, B, K2), 'the current row is stored already (it noted the proof), so the store lists both rows');
    listFirst(w.stores.get(A)!, first === 'the old row' ? R(B) : R(B, K2));
    const from = w.deposits.length;
    await a.tick(t.now);
    assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the old row is gone');
    assert.deepEqual((await queued(w, A, B, K2)).map((e) => [e.seq, e.breakKind]), [['1', true]], 'its update is in the current row');
    assert.equal(await markersUnder(w, A, B, K2, from), 1, 'and the current row said hello in the same tick');
    await pump(w, a, b, t.now);
    await later(w, t, a, b);
    assert.deepEqual(bodies(w, B), ['break'], 'it arrives, once');
    assert.deepEqual([(await rowOf(w, B, A, K2))!.recvHighest, (await rowOf(w, B, A, PAIR))!.recvHighest], ['1', '0'], 'on the new set');
    assert.deepEqual(await queued(w, A, B, K2), []);
  });
}

for (const how of ['a tick finds the old key gone', 'endSet is called for the old set'] as const) {
  test(`NEW SET STILL WAITING: the contact's only other set is waiting when ${how}: the old row is kept with its update, nothing is sent, and once the waiting set is current the update arrives once`, async () => {
    const t: Clock = { now: 0 };
    const w = world();
    const a = w.phone(A, () => t.now);
    const b = w.phone(B, () => t.now);
    await send(a, B, 'break', true);
    w.boxes.set(B, []); // lost on the way
    await provedWhileWaiting(w, t, a, b);
    await keys(w, a, A, B, { current: null, others: [waiting(K2)] }); // the old key goes; the new set is not promoted yet
    const from = w.deposits.length;
    if (how === 'a tick finds the old key gone') await a.tick(t.now);
    else await a.endSet(B, OLD);
    await a.tick(t.now); // and a second visit changes nothing
    assert.deepEqual((await queued(w, A, B, PAIR)).map((e) => e.seq), ['1'], 'the old row is kept: no current row could take its update over');
    assert.deepEqual(await queued(w, A, B, K2), [], 'a waiting set takes nothing over');
    assert.equal(w.deposits.length, from, 'and nothing was sent');
    await keys(w, a, A, B, { current: cur(K2), others: [] }); // promoted
    await pump(w, a, b, t.now);
    assert.deepEqual(await queued(w, A, B, PAIR), [], 'the current row took it over');
    await later(w, t, a, b);
    assert.deepEqual(bodies(w, B), ['break'], 'it arrives, once');
    assert.deepEqual(await updatesUnder(w, A, B, PAIR, from, bytesToHex(EPOCH)), [], 'never again under the old key');
    assert.deepEqual([(await rowOf(w, B, A, K2))!.recvHighest, await queued(w, A, B, K2)], ['1', []], 'used and phone-acked on the new set');
    await a.endSet(B, OLD);
    assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the emptied row goes when its set is ended');
  });
}

for (const how of ['a tick visits it', 'endSet is called for it'] as const) {
  test(`NEW SET STILL WAITING: a row whose key is gone hands its last kept update to the feature when ${how}, and is still not dropped while it holds an unacked update that no current row can take over`, async () => {
    const t: Clock = { now: 0 };
    const w = world();
    const a = w.phone(A, () => t.now);
    const b = w.phone(B, () => t.now);
    // An update for a tag whose handler is not registered yet stays in this phone's old row (it is acked: this phone holds it).
    await b.send({ peer: A, kind: 'update', feature: 'note', body: enc('kept for the feature') });
    await pump(w, a, b, t.now);
    assert.equal((await rowOf(w, A, B, PAIR))!.inbox?.length, 1);
    assert.deepEqual(await queued(w, B, A, PAIR), [], 'the contact has its phone ack');
    await send(a, B, 'break', true);
    w.boxes.set(B, []); // lost on the way
    await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
    await keys(w, a, A, B, { current: null, others: [waiting(K2)] });
    const notes: string[] = [];
    a.onDeliver('note', async (m) => {
      notes.push(dec(m.body));
    });
    if (how === 'a tick visits it') await a.tick(t.now);
    else await a.endSet(B, OLD);
    assert.deepEqual(notes, ['kept for the feature'], 'the kept update is handed over');
    const old = (await rowOf(w, A, B, PAIR))!;
    assert.ok(old, 'the row is kept although it owes its features nothing more');
    assert.deepEqual([old.inbox, old.out.filter((e) => !e.marker).map((e) => e.seq)], [undefined, ['1']], 'it still holds the unacked update');
    await keys(w, a, A, B, { current: cur(K2), others: [] }); // promoted
    await pump(w, a, b, t.now);
    await later(w, t, a, b);
    assert.deepEqual(bodies(w, B), ['break'], 'which arrives, once, when the waiting set is current');
  });
}

test('SPENT ROW: a row whose key goes while its feature handler runs moves its unacked update to the current row before it is dropped, and the current row says hello at once', async () => {
  const t: Clock = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  await send(a, B, 'break', true);
  w.boxes.set(B, []); // lost on the way
  await b.send({ peer: A, kind: 'update', feature: 'note', body: enc('ends the old set') }); // waits in this phone's box
  await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
  await keys(w, a, A, B, { current: cur(PAIR), others: [waiting(K2)] });
  const notes: string[] = [];
  a.onDeliver('note', async (m) => {
    // The feature's own work promotes the new set and drops the old key while the old row is still handing this update over.
    if (notes.length === 0) w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [] });
    notes.push(dec(m.body));
  });
  const from = w.deposits.length;
  await hand(w, a, A, B, t.now);
  assert.deepEqual(notes, ['ends the old set']);
  assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the old row was dropped once it had handed its update over');
  assert.deepEqual((await queued(w, A, B, K2)).map((e) => [e.seq, e.breakKind]), [['1', true]], 'its unacked update moved to the current row first');
  assert.equal(await markersUnder(w, A, B, K2, from), 1, 'and the current row said hello in the same call');
  await pump(w, a, b, t.now);
  await later(w, t, a, b);
  assert.deepEqual(bodies(w, B), ['break'], 'it arrives, once');
});

for (const none of ['no key sets at all', 'neither a current nor a second set'] as const) {
  for (const how of ['a tick finds the key gone', 'endSet is called for it'] as const) {
    test(`NO OTHER SET: this phone holds ${none} for the contact and ${how}: the row goes with what it held, nothing is sent and nothing throws`, async () => {
      const t: Clock = { now: 0 };
      const w = world();
      const a = w.phone(A, () => t.now);
      await send(a, B, 'break', true);
      await keys(w, a, A, B, none === 'no key sets at all' ? null : { current: null, others: [] });
      const from = w.deposits.length;
      if (how === 'a tick finds the key gone') await a.tick(t.now);
      else await a.endSet(B, OLD);
      assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the row is gone');
      t.now += 2 * DAY;
      await a.tick(t.now);
      assert.equal(w.deposits.length, from, 'nothing was sent for it');
      assert.deepEqual((await w.stores.get(A)!.rows()).filter((id) => id.startsWith(`${B}:`)), [], 'and no row came back');
    });
  }
}

// ── a stop in the middle of the move ────────────────────────────────────────────────────────────────────────────────────────

/**
 * From its n-th write on, a store refuses every write: the app stopped there. A list written without `oneStep` is written a row at a
 * time, as a store may write it, so each of its rows is a write of its own; a list written in one step is one write. `stopped` tells
 * whether the n-th write was reached; `resume` puts the store back as it was.
 */
function stopAtWrite(store: CarrierStore, n: number, onStop: () => void) {
  let asked = 0;
  const write = () => {
    asked += 1;
    if (asked === n) onStop();
    if (asked >= n) throw new Error('stopped');
  };
  const index = store.dueIndex;
  const real = {
    putRow: store.putRow.bind(store),
    putRows: store.putRows!.bind(store),
    deleteRow: store.deleteRow.bind(store),
    setRelink: store.setRelink.bind(store),
    setLastPhoneAckAt: store.setLastPhoneAckAt.bind(store),
    putSent: store.putSent?.bind(store),
    setEraFloor: store.setEraFloor?.bind(store),
    putParting: store.putParting?.bind(store),
    touch: index?.touch.bind(index),
    clear: index?.clear.bind(index),
  };
  store.putRow = async (row, state, dueAt) => {
    write();
    return real.putRow(row, state, dueAt);
  };
  store.putRows = async (rows, oneStep) => {
    if (oneStep) {
      write();
      return real.putRows(rows, true);
    }
    for (const r of rows) {
      write();
      await real.putRow(r.row, r.state, r.dueAt);
    }
  };
  store.deleteRow = async (row) => {
    write();
    return real.deleteRow(row);
  };
  store.setRelink = async (peer, passId) => {
    write();
    return real.setRelink(peer, passId);
  };
  store.setLastPhoneAckAt = async (at) => {
    write();
    return real.setLastPhoneAckAt(at);
  };
  if (real.putSent) {
    store.putSent = async (sent) => {
      write();
      return real.putSent!(sent);
    };
  }
  if (real.setEraFloor) {
    store.setEraFloor = async (peer, era) => {
      write();
      return real.setEraFloor!(peer, era);
    };
  }
  if (real.putParting) {
    store.putParting = async (cells) => {
      write();
      return real.putParting!(cells);
    };
  }
  if (index) {
    index.touch = async (rows) => {
      write();
      return real.touch!(rows);
    };
    index.clear = async (row) => {
      write();
      return real.clear!(row);
    };
  }
  return {
    stopped: () => asked >= n,
    resume() {
      store.putRow = real.putRow;
      store.putRows = real.putRows;
      store.deleteRow = real.deleteRow;
      store.setRelink = real.setRelink;
      store.setLastPhoneAckAt = real.setLastPhoneAckAt;
      if (real.putSent) store.putSent = real.putSent;
      if (real.setEraFloor) store.setEraFloor = real.setEraFloor;
      if (real.putParting) store.putParting = real.putParting;
      if (index) {
        index.touch = real.touch!;
        index.clear = real.clear!;
      }
    },
  };
}

/** Each way an unacked update moves to the current row: what the key sets are when it happens (`joiner`: this phone held the new set waiting), and the call that moves it. */
const MOVES: { name: string; joiner: boolean; after: CarrierKeySets; move: (a: UpdateCarrier, at: number) => Promise<unknown> }[] = [
  { name: 'endSet for the old set', joiner: true, after: { current: cur(K2), others: [leaving(PAIR)] }, move: (a) => a.endSet(B, OLD) },
  { name: 'a tick that finds the old key gone', joiner: true, after: { current: cur(K2), others: [] }, move: (a, at) => a.tick(at) },
  { name: "the current row's own adoption at a tick", joiner: false, after: { current: cur(K2), others: [leaving(PAIR)] }, move: (a, at) => a.tick(at) },
  { name: "the current row's own adoption at a send", joiner: false, after: { current: cur(K2), others: [leaving(PAIR)] }, move: (a) => send(a, B, 'next') },
];

for (const m of MOVES) {
  test(`A STOP DURING THE MOVE (${m.name}): after a stop at any of the store's writes the unacked update is in exactly one row's queue, never in none, and it arrives once when the carrier runs again`, async () => {
    let stops = 0;
    for (let n = 1; ; n++) {
      assert.ok(n < 60, 'the move ends after a bounded number of writes');
      const t: Clock = { now: 0 };
      const w = world();
      const a = w.phone(A, () => t.now);
      const b = w.phone(B, () => t.now);
      await send(a, B, 'break', true);
      w.boxes.set(B, []); // lost on the way
      if (m.joiner) await provedWhileWaiting(w, t, a, b);
      else await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
      await keys(w, a, A, B, m.after);
      const store = w.stores.get(A)!;
      listFirst(store, R(B)); // a tick meets the old row first
      // The update that moves is the one break-kind update: how many copies of it each row's queue holds (old row, current row).
      const holds = async () => [(await queued(w, A, B, PAIR)).filter((e) => e.breakKind).length, (await queued(w, A, B, K2)).filter((e) => e.breakKind).length];
      assert.deepEqual(await holds(), [1, 0]);
      const stop = stopAtWrite(store, n, () => w.setMailbox(false)); // a stopped phone deposits nothing more either
      await m.move(a, t.now).catch(() => undefined);
      const held = await holds();
      assert.equal(held[0] + held[1], 1, `a stop at write ${n} leaves the update in exactly one row's queue (old row, current row): ${JSON.stringify(held)}`);
      stop.resume();
      w.setMailbox(true);
      // The app starts again over the same stores.
      const again = w.phone(A, () => t.now, () => 0, true, true);
      await keys(w, again, A, B, { current: cur(K2), others: [] });
      await pump(w, again, b, t.now);
      await later(w, t, again, b);
      assert.deepEqual(bodies(w, B).filter((x) => x === 'break'), ['break'], `after a stop at write ${n} it arrives, once`);
      assert.deepEqual(await holds(), [0, 0], 'and is phone-acked');
      if (!stop.stopped()) break; // the whole move ran: every write before this one has been the stop
      stops += 1;
    }
    assert.ok(stops >= 2, `the move made writes that could be the stop: ${stops}`);
  });
}

// ── a moved update is stamped anew ──────────────────────────────────────────────────────────────────────────────────────────

const slotOf = (fill: number) => bytesToHex(new Uint8Array(SLOT_BYTES).fill(fill));

/**
 * A sender whose break counter and slot are what the test says they are now, with every slotFor question about an update kept, and
 * a receiver that keeps each update's text with the counter it arrived with.
 */
function stampedPair(w: World, t: Clock) {
  const s = { g: 3, fill: 0x33, asks: [] as { keyId: string; keySet: string; g: number }[] };
  const a = phoneWith(w, A, () => t.now, {
    gOf: async () => s.g,
    slotFor: async (ctx) => {
      if (ctx.kind === 'update') s.asks.push({ keyId: ctx.keyId, keySet: ctx.keySet, g: ctx.g });
      return new Uint8Array(SLOT_BYTES).fill(s.fill);
    },
  });
  const b = w.phone(B, () => t.now);
  const got: [string, number][] = [];
  b.onDeliver('line', async (m) => {
    got.push([dec(m.body), m.g]);
  });
  return { a, b, s, got };
}

test('STAMPED ANEW: an update that first left under the old key with break counter 3 is moved when its set ends; it leaves the new key with the counter as it is then (5) and a slot asked for again, never the ones it first left with', async () => {
  const t: Clock = { now: 0 };
  const w = world();
  const { a, b, s, got } = stampedPair(w, t);
  await send(a, B, 'break', true);
  assert.deepEqual((await updatesUnder(w, A, B, PAIR)).map((u) => [u.text, u.g, u.slot]), [['break', 3, slotOf(0x33)]], 'it first left with counter 3 and the slot of that moment');
  w.boxes.set(B, []); // lost on the way
  await provedWhileWaiting(w, t, a, b);
  s.g = 5;
  s.fill = 0x55;
  await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
  const from = w.deposits.length;
  await a.endSet(B, OLD);
  await keys(w, a, A, B, { current: cur(K2), others: [] });
  await pump(w, a, b, t.now);
  await later(w, t, a, b);
  const left = await updatesUnder(w, A, B, K2, from);
  assert.ok(left.length > 0, 'it left under the new key');
  for (const u of left) assert.deepEqual([u.seq, u.text, u.g, u.slot], ['1', 'break', 5, slotOf(0x55)], 'every copy carries the counter and the slot of the new key');
  assert.deepEqual(s.asks, [{ keyId: OLD, keySet: 'current', g: 3 }, { keyId: NEW, keySet: 'current', g: 5 }], 'slotFor was asked again for it, once, with the counter as it is now');
  assert.deepEqual(got, [['break', 5]], 'and the contact is handed it with that counter');
});

for (const linked of [false, true]) {
  const when = linked ? 'the new row is linked already, so it leaves in the same upload' : 'it waits behind the new row\'s hello and leaves after the first contact';
  test(`STAMPED ANEW: an update moved by the current row's own adoption at a send (${when}) carries the counter and the slot of the new key, and slotFor is asked again for it`, async () => {
    const t: Clock = { now: 0 };
    const w = world();
    const { a, b, s, got } = stampedPair(w, t);
    await send(a, B, 'break', true);
    assert.deepEqual((await updatesUnder(w, A, B, PAIR)).map((u) => [u.text, u.g, u.slot]), [['break', 3, slotOf(0x33)]]);
    w.boxes.set(B, []); // lost on the way
    if (linked) {
      await w.stores.get(A)!.putRow(R(B, K2), linkedRow(EPOCH_A, EPOCH_B));
      await w.stores.get(B)!.putRow(R(A, K2), linkedRow(EPOCH_B, EPOCH_A));
    }
    await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
    await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
    s.g = 5;
    s.fill = 0x55;
    const from = w.deposits.length;
    await send(a, B, 'next');
    const upload = await updatesUnder(w, A, B, K2, from);
    const stamped = [['1', 'break', 5, slotOf(0x55)], ['2', 'next', 5, slotOf(0x55)]];
    if (linked) assert.deepEqual(upload.map((u) => [u.seq, u.text, u.g, u.slot]), stamped, 'the adopted update leaves in the send\'s own upload, stamped anew, ahead of the new one');
    else assert.deepEqual(upload, [], 'nothing leaves before the first contact');
    await pump(w, a, b, t.now);
    await later(w, t, a, b);
    const left = await updatesUnder(w, A, B, K2, from);
    assert.ok(left.some((u) => u.seq === '1') && left.some((u) => u.seq === '2'), 'both left under the new key');
    for (const u of left) assert.deepEqual([u.seq, u.text, u.g, u.slot], stamped[u.seq === '1' ? 0 : 1], 'every copy carries the counter and the slot of the new key');
    assert.deepEqual(await updatesUnder(w, A, B, PAIR, from, bytesToHex(EPOCH)), [], 'nothing more left under the old key');
    assert.deepEqual(s.asks, [{ keyId: OLD, keySet: 'current', g: 3 }, { keyId: NEW, keySet: 'current', g: 5 }, { keyId: NEW, keySet: 'current', g: 5 }], 'slotFor was asked once more for the moved update, and once for the new one');
    assert.deepEqual(got, [['break', 5], ['next', 5]]);
  });
}

// ── a tag that ends with its key set ────────────────────────────────────────────────────────────────────────────────────────

/** A sender for which the tag 'trial' ends with its key set, and a receiver that keeps what arrives under that tag. */
function trialPair(w: World, t: Clock) {
  const a = phoneWith(w, A, () => t.now, { diesWithSet: ['trial'] });
  const b = w.phone(B, () => t.now);
  const trials: string[] = [];
  b.onDeliver('trial', async (m) => {
    trials.push(dec(m.body));
  });
  return { a, b, trials };
}
const sendTrial = (a: UpdateCarrier) => a.send({ peer: B, kind: 'update', feature: 'trial', breakKind: true, body: enc('ends with its set') });

for (const how of ['its set ends', "the current row's own adoption at a tick"] as const) {
  test(`DIES WITH ITS SET: with one tag named in diesWithSet, when the unacked updates move (${how}) that tag's update is dropped and never arrives, another tag's moves and arrives once, and the old row is still cleaned up`, async () => {
    const t: Clock = { now: 0 };
    const w = world();
    const { a, b, trials } = trialPair(w, t);
    await sendTrial(a);
    await send(a, B, 'moves', true);
    assert.deepEqual(tagsOf(await queued(w, A, B, PAIR)), ['trial', 'line'], 'both are unacked under the old key');
    w.boxes.set(B, []); // both lost on the way
    const from = w.deposits.length;
    if (how === 'its set ends') {
      await provedWhileWaiting(w, t, a, b);
      await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
      await a.endSet(B, OLD);
      await keys(w, a, A, B, { current: cur(K2), others: [] });
      assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the old row is gone, the dropped update with it');
    } else {
      await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
      await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
      await a.tick(t.now);
      assert.deepEqual((await rowOf(w, A, B, PAIR))!.out, [], 'the old row holds nothing more: the dropped update is not left in it');
    }
    const moved = await queued(w, A, B, K2);
    assert.deepEqual([tagsOf(moved), moved.map((e) => e.seq)], [['line'], ['1']], 'only the other tag\'s update is in the current row');
    await pump(w, a, b, t.now);
    await later(w, t, a, b);
    assert.deepEqual(bodies(w, B), ['moves'], 'the other tag\'s update arrives, once');
    assert.deepEqual(trials, [], 'the tag that ends with its set never arrives');
    assert.deepEqual((await updatesUnder(w, A, B, K2, from)).filter((u) => u.feature !== 'line'), [], 'and was never sealed under the new key');
    assert.deepEqual(await updatesUnder(w, A, B, PAIR, from, bytesToHex(EPOCH)), [], 'nor again under the old one');
    const row = (await rowOf(w, A, B, K2))!;
    assert.deepEqual([row.nextSeq, row.out.filter((e) => !e.marker)], ['2', []], 'the current row numbered one update and it is phone-acked');
    if (how !== 'its set ends') {
      await a.endSet(B, OLD);
      assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the emptied row goes when its set is ended');
    }
  });
}

for (const how of ['endSet is called for the old set', 'a tick finds the old key gone'] as const) {
  test(`DIES WITH ITS SET: a row whose only unacked update ends with its set is still cleaned up when ${how}, and nothing of it is moved or sent`, async () => {
    const t: Clock = { now: 0 };
    const w = world();
    const { a, b, trials } = trialPair(w, t);
    await sendTrial(a);
    w.boxes.set(B, []); // lost on the way
    await provedWhileWaiting(w, t, a, b);
    const from = w.deposits.length;
    if (how === 'endSet is called for the old set') {
      await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
      await a.endSet(B, OLD);
    }
    await keys(w, a, A, B, { current: cur(K2), others: [] });
    listFirst(w.stores.get(A)!, R(B));
    await a.tick(t.now);
    assert.equal(await rowOf(w, A, B, PAIR), undefined, 'the old row is gone');
    assert.deepEqual(await queued(w, A, B, K2), [], 'nothing moved to the current row');
    await pump(w, a, b, t.now);
    await later(w, t, a, b);
    assert.deepEqual(trials, [], 'it never arrives');
    assert.deepEqual([await updatesUnder(w, A, B, K2, from), (await rowOf(w, A, B, K2))!.nextSeq], [[], '1'], 'and the current row numbered and sealed nothing for it');
  });
}

// ── a tag's order across key sets ───────────────────────────────────────────────────────────────────────────────────────────

/**
 * The receiver's side of a key-set change with one tag's update still in the old row. The handler of 'line' throws for 'first', which
 * was used (and phone-acked) under the old key and so stays in the old row; then both phones move to the new set and 'second' (the
 * same tag) and 'beside' (another tag) arrive under it. `tries` is every call of the 'line' handler, `lines` and `notes` what the
 * handlers took.
 */
async function firstKeptInTheOldRow(t: Clock) {
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  const f = { failing: true, tries: [] as string[], lines: [] as string[], notes: [] as string[] };
  b.onDeliver('line', async (m) => {
    const text = dec(m.body);
    f.tries.push(text);
    if (f.failing && text === 'first') throw new Error('feature');
    f.lines.push(text);
  });
  b.onDeliver('note', async (m) => {
    f.notes.push(dec(m.body));
  });
  await send(a, B, 'first');
  await pump(w, a, b, t.now);
  assert.deepEqual([f.tries, f.lines], [['first'], []], 'the handler threw');
  assert.deepEqual((await rowOf(w, B, A, PAIR))!.inbox?.map((x) => x.seq), ['1'], 'the update stays in the old row');
  assert.deepEqual(await queued(w, A, B, PAIR), [], 'its sender has the phone ack: it will not come again under the new key');
  await keys(w, a, A, B, { current: cur(K2), others: [leaving(PAIR)] });
  await keys(w, b, B, A, { current: cur(K2), others: [leaving(PAIR)] });
  await send(a, B, 'second');
  await a.send({ peer: B, kind: 'update', feature: 'note', body: enc('beside') });
  await pump(w, a, b, t.now);
  const [onOld, onNew] = [(await rowOf(w, B, A, PAIR))!, (await rowOf(w, B, A, K2))!];
  assert.deepEqual([onOld.inbox?.map((x) => x.feature), onNew.inbox?.map((x) => x.feature), onNew.recvHighest], [['line'], ['line'], '2'], 'both of the new set\'s updates were used; the same tag\'s waits in the new row');
  assert.ok(onNew.inbox![0].era > onOld.inbox![0].era, 'the new row\'s order is above the old row\'s');
  return { w, a, b, f };
}

test('ORDER ACROSS KEY SETS: an update that arrives under the new set does not reach its handler while the old set\'s row still holds an earlier update of the same tag; another tag\'s update in the new row is not held back; once the first is handed over the second follows', async () => {
  const t: Clock = { now: 0 };
  const { w, a, b, f } = await firstKeptInTheOldRow(t);
  assert.deepEqual(f.notes, ['beside'], 'the other tag\'s update is handed over at once');
  assert.deepEqual([f.lines, f.tries.filter((x) => x !== 'first')], [[], []], 'the second update of the tag has not reached its handler');
  // Later visits while the first still fails change nothing.
  t.now += RETRY_MS + 1;
  await pump(w, a, b, t.now);
  assert.deepEqual([f.lines, f.tries.filter((x) => x !== 'first'), f.notes], [[], [], ['beside']]);
  assert.ok(f.tries.length >= 2, 'the first was offered again and threw again');
  f.failing = false;
  t.now += RETRY_MS + 1;
  await pump(w, a, b, t.now);
  assert.deepEqual(f.lines, ['first', 'second'], 'the first is handed over, then the second');
  assert.equal(f.tries.indexOf('second'), f.tries.length - 1, 'the second reached the handler once, after every try of the first');
  assert.deepEqual([(await rowOf(w, B, A, PAIR))!.inbox, (await rowOf(w, B, A, K2))!.inbox], [undefined, undefined], 'both rows are drained');
  await later(w, t, a, b, 1);
  assert.deepEqual([f.lines, f.notes], [['first', 'second'], ['beside']], 'each once');
});

for (const how of ['its key is gone from the key provider', 'endSet is called for it and then its key is gone'] as const) {
  test(`ORDER ACROSS KEY SETS: the old row still holds the first update when ${how}: the row is kept until it has handed the first over, then it goes, and only then the new row's update of that tag follows`, async () => {
    const t: Clock = { now: 0 };
    const { w, a, b, f } = await firstKeptInTheOldRow(t);
    t.now += RETRY_MS + 1;
    if (how !== 'its key is gone from the key provider') await b.endSet(A, OLD);
    await keys(w, b, B, A, { current: cur(K2), others: [] });
    await pump(w, a, b, t.now);
    assert.deepEqual((await rowOf(w, B, A, PAIR))?.inbox?.map((x) => x.seq), ['1'], 'the row is kept: it still owes the feature its update');
    assert.deepEqual([f.lines, f.tries.filter((x) => x !== 'first')], [[], []], 'and the new row\'s update of that tag still waits behind it');
    f.failing = false;
    t.now += RETRY_MS + 1;
    await pump(w, a, b, t.now);
    assert.deepEqual(f.lines, ['first', 'second'], 'the first is handed over from the row whose key is gone, then the second');
    assert.equal(f.tries.indexOf('second'), f.tries.length - 1, 'the second reached the handler once, after every try of the first');
    assert.equal(await rowOf(w, B, A, PAIR), undefined, 'the drained row is gone');
    await later(w, t, a, b, 1);
    assert.deepEqual([f.lines, f.notes], [['first', 'second'], ['beside']], 'each once');
  });
}
