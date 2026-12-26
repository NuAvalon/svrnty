// src/lib/carrier/update-carrier-key-list.test.ts
// The carrier with SEVERAL other key sets per contact (up to 4 waiting and 4 leaving): every one of them receives, the order
// across them holds, a set the provider stops naming ends, a Block ends them all, a longer list is refused, and a waiting set
// that is proved stays waiting until the provider makes it current.
// Run: npx tsx --test src/lib/carrier/update-carrier-key-list.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hexToBytes } from '@noble/hashes/utils.js';
import { CARRIER_SETS_PER_STATE, type CarrierKeySets } from './update-carrier';
import { decodeInner, deriveRestoreKey, deriveUpdateKey, openBlob } from './update-seal';
import { A, B, PAIR, PID, R, cur, world, send, K2 } from './update-carrier-test-kit';

type World = ReturnType<typeof world>;
type Other = CarrierKeySets['others'][number];

/** A key set nobody has a row for yet. */
const KEY = (n: number) => new Uint8Array(32).fill(0x40 + n);
const NEW = KEY(9);
const set = (key: Uint8Array, state: Other['state']): Other => ({ key, state, passId: PID(key) });
const bodies = (w: World, me: string) => w.delivered.get(me)!.map((m) => m.body);

/** What `from` deposited for `to` since deposit `since` that opens under `key`: 'marker', 'ack' or an update's number. */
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

/** Bo's list: 3 leaving and 2 waiting sets, newest first, with PAIR (the set Ann still sends on) at position `at`. */
function listWithPairAt(at: number): Other[] {
  const list = [set(KEY(5), 'leaving'), set(KEY(4), 'leaving'), set(KEY(3), 'leaving'), set(KEY(7), 'waiting'), set(KEY(6), 'waiting')];
  list[at] = set(PAIR, list[at].state);
  return list;
}

test('KEY LIST: 3 leaving and 2 waiting sets all receive; a leaving one acks under its own key, a waiting one sends nothing', async () => {
  for (let at = 0; at < 5; at++) {
    const w = world();
    const a = w.phone(A, () => 0);
    const b = w.phone(B, () => 0);
    const list = listWithPairAt(at);
    w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: list });
    await send(a, B, `on ${at}`);
    await w.fetch(B, A);
    assert.deepEqual(bodies(w, B), [`on ${at}`], `the set at position ${at} (${list[at].state}) opens it`);
    const from = w.deposits.length;
    await b.tick(0);
    const want = list[at].state === 'leaving' ? ['ack'] : [];
    assert.deepEqual(await cellsUnder(w, B, A, PAIR, from), want, `position ${at}: ${list[at].state}`);
  }
});

test('KEY LIST: a letter under the second-oldest leaving set opens, beside a newer and an older leaving set', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(KEY(5), 'leaving'), set(PAIR, 'leaving'), set(KEY(3), 'leaving')] });
  await send(a, B, 'second-oldest');
  await w.fetch(B, A);
  assert.deepEqual(bodies(w, B), ['second-oldest']);
});

test('KEY LIST: the order holds across two leaving eras: once the newer leaving set has used an update, a late cell on the older set is refused and nothing arrives twice', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  // A late update on the old set, held back on the way. Ann's carrier moves it to K2 (it was never acked), where it arrives once.
  await send(a, B, 'late');
  const late = w.boxes.get(B)!.slice();
  w.boxes.set(B, []);
  // Both move to K2 and use it once.
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [set(PAIR, 'leaving')] });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [set(PAIR, 'leaving')] });
  await send(a, B, 'on K2');
  for (let i = 0; i < 6; i++) {
    await a.tick(0);
    await w.fetch(B, A);
    await b.tick(0);
    await w.fetch(A, B);
  }
  assert.ok(bodies(w, B).includes('on K2'), JSON.stringify(bodies(w, B)));
  // Bo moves on again: K2 and PAIR are BOTH leaving now, beside a new current set.
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(K2, 'leaving'), set(PAIR, 'leaving')] });
  assert.equal(bodies(w, B).filter((x) => x === 'late').length, 1, 'it came once, under K2');
  for (const blob of late) assert.equal(await b.receive(A, blob, 0), 'refused', 'nothing older reaches a feature after something newer');
  assert.equal(bodies(w, B).filter((x) => x === 'late').length, 1, 'the old cell does not bring it a second time');
});

test('KEY LIST: a set the provider stops naming stops: no late ack, nothing more opens under it, and the other sets go on', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(KEY(5), 'leaving'), set(PAIR, 'leaving')] });
  await send(a, B, 'one');
  await w.fetch(B, A);
  assert.deepEqual(bodies(w, B), ['one']);
  // Dropped before the ack went out.
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(KEY(5), 'leaving')] });
  await send(a, B, 'two');
  const two = w.boxes.get(B)!.slice();
  w.boxes.set(B, []);
  for (const blob of two) assert.equal(await b.receive(A, blob, 0), 'refused');
  const from = w.deposits.length;
  for (let i = 0; i < 3; i++) await b.tick(0);
  assert.deepEqual(await cellsUnder(w, B, A, PAIR, from), [], 'no ack, no resend under the dropped set');
  assert.deepEqual(bodies(w, B), ['one']);
  assert.equal(await w.stores.get(B)!.getRow(R(A, PAIR)), undefined, 'its row is gone');
});

test('KEY LIST: a Block ends EVERY row of the contact: current, each leaving and each waiting set', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  const others = [set(KEY(5), 'leaving'), set(KEY(4), 'leaving'), set(PAIR, 'leaving'), set(KEY(7), 'waiting'), set(KEY(6), 'waiting')];
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others });
  await b.endPeer(A);
  for (const key of [NEW, ...others.map((o) => o.key)]) {
    assert.equal((await w.stores.get(B)!.getRow(R(A, key)))?.ended, true, 'every row is ended');
  }
  await send(a, B, 'after the block');
  const from = w.deposits.length;
  await w.fetch(B, A);
  await b.tick(0);
  assert.deepEqual(bodies(w, B), [], 'nothing is delivered on any set');
  assert.equal(w.deposits.slice(from).filter((d) => d.from === B).length, 0, 'and nothing goes back');
});

test('KEY LIST: 4 leaving and 4 waiting sets are taken; a fifth of either state is refused, never cut', async () => {
  const full = (leaving: number, waiting: number): Other[] => [
    ...Array.from({ length: leaving }, (_, i) => set(KEY(10 + i), 'leaving')),
    ...Array.from({ length: waiting }, (_, i) => set(KEY(20 + i), 'waiting')),
  ];
  assert.equal(CARRIER_SETS_PER_STATE, 4);
  {
    const w = world();
    const a = w.phone(A, () => 0);
    w.phone(B, () => 0);
    const others = full(4, 4);
    others[7] = set(PAIR, 'waiting');
    w.keySets.set(`${B}>${A}`, { current: cur(NEW), others });
    await send(a, B, 'eight');
    await w.fetch(B, A);
    assert.deepEqual(bodies(w, B), ['eight'], 'the eighth set, the oldest waiting one, still receives');
  }
  for (const [l, wt] of [[5, 0], [0, 5], [5, 4], [4, 5]]) {
    const w = world();
    const a = w.phone(A, () => 0);
    const b = w.phone(B, () => 0);
    w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [...full(l, wt), set(PAIR, 'leaving')].slice(0, l + wt) });
    await send(a, B, 'x');
    const blobs = w.boxes.get(B)!.slice();
    await assert.rejects(b.receive(A, blobs[0], 0), /more key sets than a contact may hold/, `${l} leaving, ${wt} waiting`);
  }
});

test('KEY LIST: a waiting set that completes as the LOSER keeps receiving, is proved once, and does not become current', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(PAIR, 'waiting'), set(KEY(4), 'leaving')] });
  await send(a, B, 'w1');
  await w.fetch(B, A);
  await send(a, B, 'w2');
  await w.fetch(B, A);
  assert.deepEqual(bodies(w, B), ['w1', 'w2'], 'it keeps receiving');
  assert.deepEqual(w.proved.filter((p) => p.me === B).map((p) => p.passId), [PID(PAIR)], 'proved once');
  const from = w.deposits.length;
  await send(b, A, 'from Bo');
  for (let i = 0; i < 3; i++) await b.tick(0);
  assert.deepEqual(await cellsUnder(w, B, A, PAIR, from), [], 'the waiting set sends nothing, not even an ack');
  assert.ok((await cellsUnder(w, B, A, NEW, from)).length > 0, 'what Bo sends goes under the current set');
});

// THE ORDER COMES FROM THE PROVIDER'S LIST, NOT FROM THE ERA. An era counts takes: a set this phone never used takes last and would
// look newest. A holder of an old key of the pair must not get updates delivered once a newer set has been used.
async function rounds(w: World, a: ReturnType<World['phone']>, b: ReturnType<World['phone']>, n = 8): Promise<void> {
  for (let i = 0; i < n; i++) {
    await a.tick(0);
    await w.fetch(B, A);
    await b.tick(0);
    await w.fetch(A, B);
  }
}
const OLD = KEY(15);
const onlyKey = (key: Uint8Array) => ({ current: cur(key), others: [] });

test('ORDER BY LIST: once the current set is used, an old key speaking on a never-used leaving set gets nothing delivered; the current set goes on', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${A}>${B}`, onlyKey(K2));
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [set(OLD, 'leaving')] });
  await send(a, B, 'cur-1');
  await rounds(w, a, b);
  assert.deepEqual(bodies(w, B), ['cur-1']);
  w.keySets.set(`${A}>${B}`, onlyKey(OLD)); // somebody who holds only the old key
  await send(a, B, 'old-1');
  await rounds(w, a, b);
  await send(a, B, 'old-2');
  await rounds(w, a, b);
  assert.deepEqual(bodies(w, B), ['cur-1'], 'nothing on the old set is delivered');
  // Back on the current set. This test's one phone really holds K2, so its carrier moves the two never-acked updates there and they
  // arrive through the current set, once each. A separate holder of only the old key could not do that.
  w.keySets.set(`${A}>${B}`, onlyKey(K2));
  await send(a, B, 'cur-2');
  await rounds(w, a, b);
  assert.ok(bodies(w, B).includes('cur-2'), JSON.stringify(bodies(w, B)));
  for (const body of ['old-1', 'old-2']) assert.ok(bodies(w, B).filter((x) => x === body).length <= 1, `${body} at most once`);
  assert.equal((await w.stores.get(B)!.getRow(R(A, OLD)))?.recvHighest ?? '0', '0', 'the old set itself used nothing');
});

test('ORDER BY LIST: among leaving sets, a used NEWER set closes a never-used older one, whatever the eras say', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${A}>${B}`, onlyKey(K2));
  w.keySets.set(`${B}>${A}`, onlyKey(K2));
  await send(a, B, 'on K2');
  await rounds(w, a, b);
  assert.deepEqual(bodies(w, B), ['on K2']);
  // Bo moves on: a new current set nobody has used yet, K2 leaving (newer), OLD leaving (older, never used).
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(K2, 'leaving'), set(OLD, 'leaving')] });
  w.keySets.set(`${A}>${B}`, onlyKey(OLD));
  await send(a, B, 'old');
  await rounds(w, a, b);
  assert.deepEqual(bodies(w, B), ['on K2'], 'the older leaving set uses nothing after the newer one was used');
});

test('ORDER BY LIST: an end that stopped halfway (a used waiting row ended, the leaving row before it not yet) leaves the never-used leaving set closed', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  // Bo's list: a current set nobody has used, OLD leaving (never used), PAIR waiting (seeded, so Ann's cells on it open). A cell is
  // opened row by row in this order and refused at the first ENDED row, so an ended waiting row after OLD does not stop a cell on
  // OLD: only the order guard does.
  w.keySets.set(`${B}>${A}`, { current: cur(NEW), others: [set(OLD, 'leaving'), set(PAIR, 'waiting')] });
  await send(a, B, 'on waiting');
  await w.fetch(B, A);
  assert.deepEqual(bodies(w, B), ['on waiting'], 'setup: the waiting set delivers');
  // The stop: Bo's end wrote the waiting row and stopped before the others.
  const store = w.stores.get(B)!;
  const row = (await store.getRow(R(A, PAIR)))!;
  assert.notEqual(row.recvHighest, '0', 'setup: the waiting row has used an update');
  await store.putRow(R(A, PAIR), { ...row, ended: true, out: [], held: [] });
  w.keySets.set(`${A}>${B}`, onlyKey(OLD)); // somebody who holds only the old key
  await send(a, B, 'old-1');
  await rounds(w, a, b);
  assert.deepEqual(bodies(w, B), ['on waiting'], 'GUARD: nothing on the old set is delivered');
  assert.equal((await store.getRow(R(A, OLD)))?.recvHighest ?? '0', '0', 'GUARD: the old set used nothing');
});
