// src/lib/carrier/update-carrier-restore.test.ts
// A contact's restore as the carrier reports it, the restored phone's announce, the relink flag, and the link state after this phone's own restore.
// What a restore's round trip is made of (a hello, an answer with a challenge, a marker with the proof), its caps and its owed report are pinned in
// carrier-epoch.test.ts; this suite holds what surrounds it: announce, a waiting and a leaving set, the standing relink flag, subscribers that throw (told again later).
// Run: npx tsx --test src/lib/carrier/update-carrier-restore.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  CarrierRowUnreadableError,
  RETRY_MS,
  createUpdateCarrier,
  type CarrierRepairPorts,
  type UpdateCarrier,
} from './update-carrier';
import { unframeBody } from './body-frame';
import { decodeInner, deriveRestoreKey, openBlob, pairKeyId } from './update-seal';

import { A, B, C, D, PAIR, HOUR, DAY, R, PID, cur, world, send, cellsFrom, K2 } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

type World = ReturnType<typeof world>;

/** A marker field that says "none": the echo of a hello, the proof of a marker that returns no challenge, the challenge of one that asks for none. */
const NONE = '00'.repeat(16);

/** Every marker `from` deposited for `to` under `key`, oldest first: its four fields, and the cell that carried it. */
async function markersFrom(w: World, from: string, to: string, key: Uint8Array = PAIR) {
  const out: { cell: Uint8Array; epoch: string; echo: string; proof: string; challenge: string }[] = [];
  for (const cell of cellsFrom(w, from, to)) {
    const pt = await openBlob(deriveRestoreKey(key, from, to), cell);
    const inner = pt && decodeInner(pt);
    const p = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
    if (!p || p.length !== 64) continue;
    const field = (i: number) => bytesToHex(p.subarray(16 * i, 16 * i + 16));
    out.push({ cell, epoch: field(0), echo: field(1), proof: field(2), challenge: field(3) });
  }
  return out;
}

/**
 * Ticks these phones and hands over what waits between A and B, a second at a time, until nothing more is deposited. An exchange that
 * never comes to rest fails here.
 */
async function flow(w: World, t: { now: number }, ...phones: UpdateCarrier[]) {
  let quiet = 0;
  for (let round = 0; quiet < 2 && round < 40; round++) {
    const before = w.deposits.length;
    t.now += 1000;
    for (const c of phones) await c.tick(t.now);
    await w.fetch(B, A, t.now);
    await w.fetch(A, B, t.now);
    quiet = w.deposits.length === before ? quiet + 1 : 0;
  }
  assert.equal(quiet, 2, 'the exchange comes to rest');
}

/** A and B have talked: the first contact's round trip is done, each side's first update delivered and phone-acked. */
async function talked(t: { now: number }) {
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const restored: string[] = [];
  b.onPeerRestored(async (peer) => { restored.push(peer); });
  await send(a, B, 'one');
  await flow(w, t, a, b);
  await send(b, A, 'hello');
  await flow(w, t, a, b);
  assert.deepEqual([w.delivered.get(B)!.map((m) => m.body), w.delivered.get(A)!.map((m) => m.body)], [['one'], ['hello']]);
  return { w, a, b, restored };
}

/** A's phone is restored: the pair key is kept, the carrier rows (each with its epoch) are not (the vault carries keys only). It has said nothing yet. */
function restoreA(w: World, t: { now: number }) {
  const a2 = w.phone(A, () => t.now, () => 0, false);
  const restored: string[] = [];
  a2.onPeerRestored(async (peer) => { restored.push(peer); });
  return { a2, restored };
}

/**
 * The same phone started again over the rig's stores for `me`, with a repairs port (the rig's own phones have none). Its mailbox always
 * stores; the rig's fetch does not know this carrier, so what waits for it is handed over with handOver.
 */
function started(w: World, me: string, t: { now: number }, repairs: Partial<CarrierRepairPorts>): UpdateCarrier {
  return createUpdateCarrier({
    me,
    keys: async (peer) => (w.keySets.has(`${me}>${peer}`) ? w.keySets.get(`${me}>${peer}`)! : { current: cur(PAIR), others: [] }),
    transport: { storedSize: testStoredSize,
      async depositBatch(cells) {
        return cells.map((x) => {
          w.deposits.push({ from: me, to: x.peer, blob: x.sealed });
          w.boxes.set(x.peer, [...(w.boxes.get(x.peer) ?? []), x.sealed]);
          return { peer: x.peer, mailboxAck: true };
        });
      },
    },
    store: w.stores.get(me)!,
    device: w.devices.get(me)!,
    repairs: {
      canaryOpens: async () => true,
      resetRow: async () => 'absent',
      resetsAt: async () => [],
      noteReset: async () => undefined,
      rebaseResets: async () => undefined,
      restoredAt: async () => null,
      ...repairs,
    },
    gOf: async () => 0,
    now: () => t.now,
  });
}

/** Hands a phone built by `started` everything waiting in its box. */
async function handOver(w: World, c: UpdateCarrier, me: string, from: string, now: number) {
  const waiting = w.boxes.get(me) ?? [];
  w.boxes.set(me, []);
  for (const cell of waiting) await c.receive(from, cell, now);
}

// ── a contact's restore ──────────────────────────────────────────────────────────────────────────────────────────────────────

test('P2 a restore costs one round trip and then rests: a hello, one answer, one marker with the proof; the restored phone reports no restore of its own', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const [fromA, fromB] = [(await markersFrom(w, A, B)).length, (await markersFrom(w, B, A)).length];
  const r = restoreA(w, t);
  await send(r.a2, B, 'r1');
  await flow(w, t, r.a2, b);
  const mine = (await markersFrom(w, A, B)).slice(fromA);
  const theirs = (await markersFrom(w, B, A)).slice(fromB);
  assert.equal(mine.length, 2, 'the restored phone: its hello, then its marker with the proof');
  assert.equal(theirs.length, 1, 'the contact: one answer, and nothing after the proof');
  assert.equal(mine[0].echo, NONE, 'a hello is addressed to no epoch');
  assert.deepEqual([theirs[0].echo, theirs[0].challenge !== NONE], [mine[0].epoch, true], 'the answer is addressed to the new epoch and puts a challenge to it');
  assert.deepEqual([mine[1].echo, mine[1].proof], [theirs[0].epoch, theirs[0].challenge], 'the proof is that challenge, returned');
  assert.deepEqual(restored, [A], 'the contact is told once');
  assert.deepEqual(r.restored, [], 'taking an epoch while holding none is not the contact\'s restore');
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'r1');
  assert.deepEqual([(await w.stores.get(A)!.getRow(R(B)))!.out, (await w.stores.get(B)!.getRow(R(A)))!.out], [[], []], 'both markers and the update are acked: nothing is waiting');
  const sent = w.deposits.length;
  t.now += 2 * DAY;
  await r.a2.tick(t.now); await b.tick(t.now);
  assert.equal(w.deposits.length, sent, 'and nothing more is sent, days later either');
});

test('P5 a marker changed in transit fails to open and changes nothing; the same marker unchanged is taken', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'r1'); // its hello
  await w.fetch(B, A, t.now); // my answer
  await w.fetch(A, B, t.now); // its marker with the proof is deposited
  const marker = (await markersFrom(w, A, B)).at(-1)!;
  assert.notEqual(marker.proof, NONE, 'the marker that takes the restore');
  const before = JSON.stringify(await w.stores.get(B)!.getRow(R(A)));
  const sent = w.deposits.length;
  for (const at of [0, 40, Math.floor(marker.cell.length / 2), marker.cell.length - 17, marker.cell.length - 1]) {
    const bent = marker.cell.slice(); bent[at] ^= 0x01;
    assert.equal(await b.receive(A, bent, t.now), 'refused');
  }
  assert.equal(JSON.stringify(await w.stores.get(B)!.getRow(R(A))), before);
  assert.deepEqual(restored, []);
  assert.equal(w.deposits.length, sent, 'nothing is sent for it either');
  assert.equal(await b.receive(A, marker.cell, t.now), 'marker', 'every field is inside the seal: only the cell as it was sealed is taken');
  assert.deepEqual(restored, [A]);
});

test('P8 the markers of a restore that was taken, handed over again, are acked again only: no second report, no marker back', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'r1');
  await flow(w, t, a2, b);
  assert.deepEqual(restored, [A]);
  const [hello, proving] = (await markersFrom(w, A, B)).slice(-2);
  assert.ok(hello.echo === NONE && proving.proof !== NONE);
  const row = (await w.stores.get(B)!.getRow(R(A)))!;
  const markers = (await markersFrom(w, B, A)).length;
  const sent = cellsFrom(w, B, A).length;
  assert.equal(await b.receive(A, proving.cell, t.now), 'duplicate');
  assert.equal(await b.receive(A, hello.cell, t.now), 'duplicate');
  await b.tick((t.now += 1000));
  await b.tick((t.now += 1000));
  assert.deepEqual(restored, [A], 'no second report');
  assert.equal((await markersFrom(w, B, A)).length, markers, 'no marker back');
  assert.equal(cellsFrom(w, B, A).length, sent + 1, 'one ack, nothing else');
  const after = (await w.stores.get(B)!.getRow(R(A)))!;
  assert.deepEqual([after.recvEpoch, after.era, after.takes], [row.recvEpoch, row.era, row.takes], 'nothing was taken again');
});

// ── the restored phone's announce ────────────────────────────────────────────────────────────────────────────────────────────

test('P9 ANNOUNCE: a restored phone with nothing to send announces itself at once; the contact answers and its unacked updates reach it, in order', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  await send(b, A, 'before-i-knew'); // sealed under an epoch the restored phone no longer holds
  await w.fetch(A, B, t.now);
  assert.deepEqual(w.delivered.get(A)!.map((m) => m.body), [], 'the restored phone can open nothing');
  let sent = w.deposits.length;
  assert.equal(await a2.announce(B, t.now), true);
  assert.equal(w.deposits.length, sent + 1, 'one cell, at once: no tick, no update needed');
  const hello = (await markersFrom(w, A, B)).at(-1)!;
  assert.deepEqual([hello.cell, hello.echo], [cellsFrom(w, A, B).at(-1), NONE], 'that cell is its hello');
  sent = w.deposits.length;
  assert.equal(await a2.announce(B, t.now), false, 'once: its row names an epoch now');
  assert.equal(w.deposits.length, sent, 'nothing deposited');
  await w.fetch(B, A, t.now);
  const answer = (await markersFrom(w, B, A)).at(-1)!;
  assert.deepEqual([answer.echo, answer.challenge !== NONE], [hello.epoch, true], 'the contact answers the hello');
  assert.deepEqual(restored, [], 'a hello alone takes nothing and reports nothing');
  await flow(w, t, a2, b);
  assert.deepEqual(restored, [A]);
  assert.deepEqual(w.delivered.get(A)!.map((m) => m.body), ['before-i-knew'], 'what it never acked goes again when its restore is taken, with nothing newer to show the gap');
  await send(b, A, 'after');
  await flow(w, t, a2, b);
  assert.deepEqual(w.delivered.get(A)!.map((m) => m.body), ['before-i-knew', 'after']);
  sent = w.deposits.length;
  const kept = w.phone(C, () => t.now, () => 0);
  assert.equal(await kept.announce(A, t.now), false, 'a phone whose row names an epoch has nothing to announce');
  w.keySets.set(`${A}>${D}`, null);
  assert.equal(await a2.announce(D, t.now), false, 'no key held: nothing');
  assert.equal(w.deposits.length, sent, 'nothing deposited in either case');
});

test('P10 ANNOUNCE is safe: keys not readable yet = false and nothing sent; a hello the mailbox missed is not announced twice, the row sends it again itself', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  let sent = w.deposits.length;
  w.keysLocked.add(A);
  assert.equal(await a2.announce(B, t.now), false, 'unreadable keys: false, never a throw');
  assert.equal(w.deposits.length, sent, 'nothing sent');
  assert.equal(await w.stores.get(A)!.getRow(R(B)), undefined, 'and nothing stored');
  w.keysLocked.delete(A);
  w.setMailbox(false);
  assert.equal(await a2.announce(B, t.now), true);
  w.setMailbox(true);
  sent = w.deposits.length;
  assert.equal(await a2.announce(B, t.now), false, 'the row names its epoch already: not announced again');
  assert.equal(w.deposits.length, sent, 'nothing deposited');
  await w.fetch(B, A, t.now);
  assert.deepEqual(restored, [], 'the first hello never reached the contact');
  await a2.tick((t.now += RETRY_MS));
  assert.equal(w.deposits.length, sent + 1, 'the row\'s own resend carries the hello');
  const [first, again] = (await markersFrom(w, A, B)).slice(-2);
  assert.deepEqual([again.epoch, again.echo], [first.epoch, NONE], 'the same epoch: nothing new was drawn');
  await flow(w, t, a2, b);
  assert.deepEqual(restored, [A]);
});

test('P12 an ended contact gets no hello after the owner restores: announce on an ended row = false, nothing deposited', async () => {
  const t = { now: 0 };
  const { w } = await talked(t);
  const { a2 } = restoreA(w, t);
  await a2.endPeer(B);
  const row = (await w.stores.get(A)!.getRow(R(B)))!;
  assert.deepEqual([row.ended, row.myEpoch], [true, undefined], 'the row is ended and names no epoch: only its end stops the hello');
  const before = w.deposits.length;
  assert.equal(await a2.announce(B, t.now), false);
  await a2.tick((t.now += DAY));
  assert.equal(w.deposits.length, before, 'nothing deposited');
});

// ── a restore in the middle of a key change ──────────────────────────────────────────────────────────────────────────────────

test('P13 MID KEY CHANGE: a restore whose proof lands on a set I hold as WAITING is taken there, sends nothing while waiting, and is reported once that set is current', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  assert.equal(await a2.announce(B, t.now), true);
  await w.fetch(B, A, t.now); // answered while this set is still my current one (a waiting set answers nothing)
  await w.fetch(A, B, t.now); // the restored phone takes my epoch: its marker with the proof is on its way
  // By the time it arrives I hold that set only as a waiting one.
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'waiting', passId: PID(PAIR) }] });
  await b.tick(t.now); // the set that became current says hello: not what this test counts
  const sent = () => w.deposits.filter((d) => d.from === B).length;
  const before = sent();
  await w.fetch(B, A, t.now);
  const row = (await w.stores.get(B)!.getRow(R(A)))!;
  assert.equal(row.recvEpoch, (await w.stores.get(A)!.getRow(R(B)))!.myEpoch, 'taken on the waiting set');
  assert.notEqual(row.ackOwedAt, null, 'an ack is owed for it');
  await b.tick((t.now += 1000));
  await b.tick((t.now += HOUR));
  assert.equal(sent(), before, 'a waiting set sends nothing at all: no ack, no marker');
  assert.deepEqual(restored, [], 'and its report waits');
  w.keySets.set(`${B}>${A}`, { current: cur(PAIR), others: [] });
  await b.tick((t.now += 1000));
  assert.deepEqual(restored, [A], 'reported once the set is current');
  assert.equal(sent(), before + 1, 'and the ack it owed goes');
  await b.tick((t.now += 1000));
  await flow(w, t, a2, b);
  assert.deepEqual(restored, [A], 'once');
  await send(b, A, 'after');
  await flow(w, t, a2, b);
  assert.equal(w.delivered.get(A)!.at(-1)!.body, 'after', 'the pair works on');
});

test('P14 a restore onto the key I am LEAVING (backup older than our last pass exchange): reported once as relink-needed, never as a restore', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const relink: string[] = [];
  b.onRelinkNeeded(async (peer) => { relink.push(peer); });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  for (let i = 0; i < 2; i++) {
    const { a2 } = restoreA(w, t); // its backup holds only PAIR
    await send(a2, B, `old-key-${i}`);
    await flow(w, t, a2, b);
    assert.equal((await w.stores.get(B)!.getRow(R(A, PAIR)))!.recvEpoch, (await w.stores.get(A)!.getRow(R(B)))!.myEpoch, 'taken on the leaving set: that key is all it holds');
    assert.equal(w.delivered.get(B)!.at(-1)!.body, `old-key-${i}`);
  }
  assert.deepEqual(relink, [A], 'once, however many such restores');
  assert.deepEqual(restored, [], 'not a restore the features can serve: nothing sent under my current key reaches it');
  assert.notEqual((await w.stores.get(B)!.getRow(R(A, PAIR)))!.relinkOwed, true, 'no report left owed on the leaving row');
  assert.equal(await b.linkState(A), 'relink');
  await b.tick((t.now += DAY));
  assert.deepEqual([relink, restored], [[A], []], 'and a day later still once');
  assert.ok((await markersFrom(w, B, A, K2)).every((m) => m.echo === NONE), 'nothing under my current key is addressed to it: only that set\'s own hello');
});

// ── the relink flag ──────────────────────────────────────────────────────────────────────────────────────────────────────────

test('P15 RELINK NEEDED is standing: survives a restart and the leaving set ending; an old-set proof never clears it; a hello under another key does not; a take under it does; a failed read = true', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  assert.equal(await b.relinkNeeded(A), false);
  const { a2 } = restoreA(w, t); // holds only PAIR
  await send(a2, B, 'old-key'); // its hello; the update waits behind it
  await w.fetch(B, A, t.now); // answered on the leaving set
  assert.equal(await b.relinkNeeded(A), false, 'a hello alone strands nothing');
  await w.fetch(A, B, t.now);
  await w.fetch(B, A, t.now); // its marker with the proof, then the update, under the old set
  assert.equal(await b.relinkNeeded(A), true, 'set when the restore is taken, before any tick');
  await send(a2, B, 'old-key-2');
  await flow(w, t, a2, b);
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'old-key-2');
  assert.equal(await b.relinkNeeded(A), true, 'more under the old set never clears it');
  const b2 = w.phone(B, () => t.now, () => 0, false, true);
  assert.equal(await b2.relinkNeeded(A), true, 'survives a restart');
  await b2.endSet(A, pairKeyId(PAIR));
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [] });
  assert.equal(await b2.relinkNeeded(A), true, 'survives the leaving set ending');
  const store = w.stores.get(B)!;
  const real = store.getRelink;
  store.getRelink = async () => { throw new Error('unreadable'); };
  assert.equal(await b2.relinkNeeded(A), true, 'a failed read = true (fail closed)');
  store.getRelink = real;
  // A new pass exchange: both now hold K3; the contact's first proved frame under it proves the new set.
  const K3 = new Uint8Array(32).fill(0x0b); // distinct from PAIR (9) and K2 (7)
  w.keySets.set(`${B}>${A}`, { current: cur(K3), others: [] });
  w.keySets.set(`${A}>${B}`, { current: cur(K3), others: [] });
  await send(a2, B, 'new-key');
  await w.fetch(B, A, t.now);
  assert.equal(await b2.relinkNeeded(A), true, 'a hello under the new key ends nothing: a relay could have held it back');
  await flow(w, t, a2, b2);
  assert.equal(await b2.relinkNeeded(A), false, 'cleared by a take under the new key');
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'new-key');
});

test('P16 ending a contact clears its relink flag: nothing is left behind, and a later re-add starts clean', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'old-key');
  await flow(w, t, a2, b);
  assert.equal(await b.relinkNeeded(A), true);
  assert.equal(await w.stores.get(B)!.getRelink(A), PID(PAIR), 'the flag names the pass the contact is stranded on');
  await b.endPeer(A);
  assert.equal(await b.relinkNeeded(A), false);
  assert.equal(await w.stores.get(B)!.getRelink(A), null, 'no stored flag for the ended contact');
});

test('P18 noting a proof reads no relink state: with every relink read failing, the hello is proved at once, once, and what follows arrives', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const store = w.stores.get(B)!;
  store.getRelink = async () => { throw new Error('unreadable'); };
  const proofs = () => w.proved.filter((p) => p.me === B && p.peer === A).length;
  await send(a, B, 'one'); // its hello
  const [hello] = w.boxes.get(B)!;
  w.boxes.set(B, []);
  await b.receive(A, hello, t.now);
  assert.equal((await store.getRow(R(A)))!.proved, true, 'noted by the hello');
  assert.equal(proofs(), 1);
  assert.equal(cellsFrom(w, B, A).length, 2, 'and the answer left, with the row\'s own hello (an answer opens nothing)');
  await w.fetch(A, B, t.now);
  await w.fetch(B, A, t.now);
  await send(a, B, 'two');
  await flow(w, t, a, b);
  assert.equal(proofs(), 1, 'once');
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'two']);
});

test('P19 a restore stranded on a leaving key raises the flag, and more under that key ends nothing', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const proofs = () => w.proved.filter((p) => p.me === B && p.peer === A && p.passId === PID(PAIR)).length;
  await send(a, B, 'one');
  await flow(w, t, a, b);
  assert.equal(proofs(), 1, 'PAIR is proved by the first contact');
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  const { a2 } = restoreA(w, t); // A's backup holds only PAIR
  await send(a2, B, 'old-key');
  await flow(w, t, a2, b);
  assert.equal(await b.relinkNeeded(A), true, 'stranded on the leaving key');
  await send(a2, B, 'old-key-2');
  await flow(w, t, a2, b);
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'old-key-2');
  assert.equal(await b.relinkNeeded(A), true, 'the flag stands');
  assert.equal(proofs(), 1, 'a set is proved once');
});

// ── subscribers that throw ───────────────────────────────────────────────────────────────────────────────────────────────────

test('P17 a restore subscriber that throws stops nothing: the next subscriber is told and another contact still gets its update in that tick; the report stays owed, the one that threw is told again once the retry time has passed, and the one that returned is not', async () => {
  const t = { now: 0 };
  const w = world();
  const b = w.phone(B, () => t.now); // linked with every contact already
  w.phone(C, () => t.now);
  const a2 = w.phone(A, () => t.now, () => 0, false); // A's phone after a restore: keys kept, rows gone
  await send(a2, B, 'r1');
  await flow(w, t, a2, b);
  const owed = async () => (await w.stores.get(B)!.getRow(R(A)))!.restoredOwed !== undefined;
  assert.equal(await owed(), true, 'taken with nobody subscribed: the report is owed');
  let calls = 0;
  let broken = true;
  const told: string[] = [];
  b.onPeerRestored(async () => { calls += 1; if (broken) throw new Error('feature broken'); });
  b.onPeerRestored(async (peer) => { told.push(peer); });
  w.setMailbox(false);
  await send(b, C, 'to-c'); // another contact's update: the mailbox missed it, so it is due again in the same tick as the report
  w.setMailbox(true);
  const toC = () => cellsFrom(w, B, C).length;
  const before = toC();
  await b.tick((t.now += HOUR));
  assert.deepEqual([calls, told], [1, [A]], 'both subscribers had the report');
  assert.equal(toC(), before + 1, 'the tick ran to the end: the other contact\'s resend went');
  await w.fetch(C, B, t.now);
  assert.deepEqual(w.delivered.get(C)!.map((m) => m.body), ['to-c']);
  assert.equal(await owed(), true, 'still owed: one subscriber has not returned');
  await b.tick((t.now += 1000));
  assert.deepEqual([calls, told], [1, [A]], 'not told again before the retry time');
  await b.tick((t.now += RETRY_MS));
  assert.deepEqual([calls, told, await owed()], [2, [A], true], 'told again later: the one that threw only, and the report is still owed');
  broken = false;
  await b.tick((t.now += RETRY_MS));
  assert.deepEqual([calls, told, await owed()], [3, [A], false], 'once every subscriber has returned nothing is left owed');
  await b.tick((t.now += HOUR));
  assert.deepEqual([calls, told], [3, [A]], 'and nothing is reported after that');
});

test('P20 a relink subscriber that throws stops nothing: the hand-over that takes the restore still succeeds, the next subscriber is told, another contact still gets its update; the report stays owed, the one that threw is told again once the retry time has passed, and the one that returned is not', async () => {
  const t = { now: 0 };
  const w = world();
  const b = w.phone(B, () => t.now); // linked with every contact already
  w.phone(C, () => t.now);
  const restored: string[] = [];
  let calls = 0;
  let broken = true;
  const told: string[] = [];
  b.onPeerRestored(async (peer) => { restored.push(peer); });
  b.onRelinkNeeded(async () => { calls += 1; if (broken) throw new Error('feature broken'); });
  b.onRelinkNeeded(async (peer) => { told.push(peer); });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  w.setMailbox(false);
  await send(b, C, 'to-c'); // due again at the next tick
  w.setMailbox(true);
  const a2 = w.phone(A, () => t.now, () => 0, false); // A's phone after a restore; its backup holds only PAIR
  await send(a2, B, 'old-key');
  await w.fetch(B, A, t.now);
  await w.fetch(A, B, t.now);
  const [proving, ...rest] = w.boxes.get(B)!;
  w.boxes.set(B, []);
  assert.equal(await b.receive(A, proving, t.now), 'marker', 'taken, whatever the subscriber does');
  assert.deepEqual([calls, told], [1, [A]], 'both subscribers had the report');
  for (const cell of rest) await b.receive(A, cell, t.now);
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'old-key', 'what followed the marker still arrives');
  const owed = async () => (await w.stores.get(B)!.getRow(R(A)))!.relinkOwed === true;
  assert.deepEqual([calls, told, await owed()], [1, [A], true], 'still owed: one subscriber has not returned, and it is not told again before the retry time');
  const toC = () => cellsFrom(w, B, C).length;
  const before = toC();
  await b.tick((t.now += HOUR));
  assert.equal(toC(), before + 1, 'the other contact\'s resend went');
  await w.fetch(C, B, t.now);
  assert.deepEqual(w.delivered.get(C)!.map((m) => m.body), ['to-c']);
  assert.deepEqual([calls, told, await owed()], [2, [A], true], 'told again later: the one that threw only, and the report is still owed');
  await b.tick((t.now += 1000));
  assert.deepEqual([calls, told], [2, [A]], 'not told again before the retry time');
  broken = false;
  await b.tick((t.now += RETRY_MS));
  assert.deepEqual([calls, told, await owed()], [3, [A], false], 'once every subscriber has returned nothing is left owed');
  await b.tick((t.now += HOUR));
  assert.deepEqual([calls, told, restored], [3, [A], []], 'nothing is reported after that, and never as a restore');
  assert.equal(await b.relinkNeeded(A), true, 'the flag stands whatever became of its report');
});

test('P21 a row-reset subscriber that throws stops nothing: the tick that resets the row still sends another contact its update and the next subscriber is told; the report stays owed in the row that replaced the reset one, the one that threw is told again once the retry time has passed, the one that returned is not, and nothing is reset twice', async () => {
  const t = { now: 0 };
  const w = world();
  const first = w.phone(B, () => t.now); // linked with every contact already
  w.phone(C, () => t.now);
  w.setMailbox(false);
  await send(first, C, 'to-c'); // the mailbox missed it: due again at the next tick
  w.setMailbox(true);
  // The phone starts again and finds its row for A stored but unreadable.
  const store = w.stores.get(B)!;
  const real = store.getRow;
  let unreadable = true;
  store.getRow = async (row) => { if (unreadable && row === R(A)) throw new CarrierRowUnreadableError(row); return real(row); };
  const resets: string[] = [];
  const b = started(w, B, t, {
    resetRow: async (row) => {
      resets.push(row);
      await store.deleteRow(row);
      unreadable = false;
      return 'reset';
    },
  });
  let calls = 0;
  let broken = true;
  const told: string[] = [];
  b.onRowReset(async () => { calls += 1; if (broken) throw new Error('feature broken'); });
  b.onRowReset(async (peer) => { told.push(peer); });
  const toC = () => cellsFrom(w, B, C).length;
  const before = toC();
  await b.tick((t.now += HOUR));
  assert.deepEqual(resets, [R(A)], 'the one unreadable row was reset');
  assert.deepEqual([calls, told], [1, [A]], 'both subscribers had the report');
  assert.equal(toC(), before + 1, 'the tick ran to the end: the other contact\'s resend went');
  await w.fetch(C, B, t.now);
  assert.deepEqual(w.delivered.get(C)!.map((m) => m.body), ['to-c']);
  const owed = async () => (await store.getRow(R(A)))?.resetOwed !== undefined;
  assert.equal(await owed(), true, 'the row that replaced the reset one carries the report: still owed, one subscriber has not returned');
  await b.tick((t.now += 1000));
  assert.deepEqual([resets.length, calls, told], [1, 1, [A]], 'not told again before the retry time');
  await b.tick((t.now += RETRY_MS));
  assert.deepEqual([resets.length, calls, told, await owed()], [1, 2, [A], true], 'told again later: the one that threw only, and the report is still owed');
  broken = false;
  await b.tick((t.now += RETRY_MS));
  assert.deepEqual([resets.length, calls, told, await owed()], [1, 3, [A], false], 'once every subscriber has returned nothing is left owed');
  await b.tick((t.now += HOUR));
  assert.deepEqual([resets.length, calls, told], [1, 3, [A]], 'nothing is reset twice, and nothing is reported after that');
});

// ── the link state after this phone's own restore ────────────────────────────────────────────────────────────────────────────

test('P22 LINK STATE after my own restore: reconnecting until the contact\'s CURRENT set has authenticated something; a hello, or a proof on the set I am leaving, does not count', async () => {
  const t = { now: 0 };
  const w = world();
  const b = w.phone(B, () => t.now, () => 0, false); // the contact: it holds only the older key so far
  w.phone(A, () => t.now, () => 0, false); // my stores after a restore: keys kept, rows gone
  w.keySets.set(`${A}>${B}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  assert.equal(await started(w, A, t, {}).linkState(B), 'ok', 'a phone that was never restored has nothing to wait for');
  assert.equal(await started(w, A, t, { restoredAt: async () => { throw new Error('unreadable'); } }).linkState(B), 'reconnecting', 'a restore mark that cannot be read counts as set');
  const a2 = started(w, A, t, { restoredAt: async () => 1 });
  const got: string[] = [];
  a2.onDeliver('line', async (m) => { got.push(new TextDecoder().decode(m.body)); });
  const pump = async () => {
    for (let i = 0; i < 6; i++) {
      t.now += 1000;
      await a2.tick(t.now); await b.tick(t.now);
      await w.fetch(B, A, t.now);
      await handOver(w, a2, A, B, t.now);
    }
  };
  assert.equal(await a2.linkState(B), 'reconnecting');
  assert.equal(await a2.relinkNeeded(B), true, 'never shown as linked while reconnecting');
  assert.equal(await a2.announce(B, t.now), true);
  assert.equal(await a2.linkState(B), 'reconnecting', 'my own hello authenticates nothing');
  // The contact talks to me on the set I am leaving: the whole round trip, and its update arrives.
  await send(b, A, 'on the old key');
  await pump();
  assert.deepEqual(got, ['on the old key']);
  assert.equal((await w.stores.get(A)!.getRow(R(B, PAIR)))!.proved, true, 'the leaving set is proved');
  assert.equal(await a2.linkState(B), 'reconnecting', 'which says nothing about the key I send under');
  // The contact moves to my current key.
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  await send(b, A, 'on the new key');
  await handOver(w, a2, A, B, t.now);
  assert.equal(await a2.linkState(B), 'reconnecting', 'its hello on my current set proves nothing: nothing shows when it was made');
  await pump();
  assert.deepEqual(got, ['on the old key', 'on the new key']);
  assert.equal(await a2.linkState(B), 'ok');
  assert.equal(await a2.relinkNeeded(B), false);
});

test('P23 the row write of a take fails once while a restore lands on the key I am leaving: handed over again it is taken, and the relink is still reported, once', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  const relink: string[] = [];
  b.onRelinkNeeded(async (peer) => { relink.push(peer); });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'old-key');
  await w.fetch(B, A, t.now); // answered on the leaving set
  await w.fetch(A, B, t.now); // its marker with the proof is on its way
  const [proving, ...rest] = w.boxes.get(B)!;
  w.boxes.set(B, []);
  const store = w.stores.get(B)!;
  const real = store.putRow;
  let fail = true;
  store.putRow = async (...args) => { if (fail) { fail = false; throw new Error('disk'); } return real(...args); };
  await assert.rejects(b.receive(A, proving, t.now), /disk/);
  store.putRow = real;
  assert.deepEqual([await store.getRelink(A), relink], [null, []], 'nothing of the take is stored, so no flag stands for it');
  assert.equal(await b.receive(A, proving, t.now), 'marker');
  for (const cell of rest) await b.receive(A, cell, t.now);
  assert.deepEqual([await store.getRelink(A), relink], [PID(PAIR), [A]], 'taken, flagged and reported');
  await flow(w, t, a2, b);
  await b.tick((t.now += DAY));
  assert.deepEqual(relink, [A], 'once');
  assert.notEqual((await store.getRow(R(A)))!.relinkOwed, true, 'nothing left owed');
});

test('P24 a relink report is owed until a subscriber has had it: with none it stays owed and the flag stands; the next start gives it once', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: PID(PAIR) }] });
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'old-key');
  await flow(w, t, a2, b); // b has no relink subscriber
  const store = w.stores.get(B)!;
  assert.deepEqual([await store.getRelink(A), (await store.getRow(R(A)))!.relinkOwed, await b.linkState(A)], [PID(PAIR), true, 'relink']);
  const b2 = w.phone(B, () => t.now, () => 0, false, true); // the same phone, started again
  const relink: string[] = [];
  b2.onRelinkNeeded(async (peer) => { relink.push(peer); });
  await b2.tick((t.now += 1000));
  await b2.tick((t.now += 1000));
  assert.deepEqual([relink, (await store.getRow(R(A)))!.relinkOwed === true], [[A], false], 'given once, then no longer owed');
});
