// src/lib/carrier/update-carrier-markers.test.ts
// The carrier's markers on the wire: a first contact's round trip, cell lengths, a restore, replays, re-deliveries and a key's seal limit.
// Run: npx tsx --test src/lib/carrier/update-carrier-markers.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { BACKOFF_CAP_MS, memoryDeviceStore, resendDueOf, type UpdateCarrier } from './update-carrier';
import { CLASS_BODY_SIZE, frameBody, unframeBody } from './body-frame';
import {
  MAX_SEALS_PER_KEY,
  SLOT_BYTES,
  createSealCounter,
  decodeInner,
  deriveRestoreKey,
  deriveUpdateKey,
  encodeInner,
  openBlob,
  sealCounted,
  sealKeyId,
} from './update-seal';

import { A, B, C, PAIR, EPOCH, big, R, world, send, cellsFrom } from './update-carrier-test-kit';

type World = ReturnType<typeof world>;

const NO_EPOCH = '00'.repeat(16);
const enc = (t: string) => new TextEncoder().encode(t);

/** A phone that holds the pair key and nothing else: no row, no epoch (a first contact, or the same identity after a restore). */
const fresh = (w: World, me: string, now: () => number = () => 0) => w.phone(me, now, () => 0, false);

/** The same phone started again over its stored rows. */
const restarted = (w: World, me: string) => w.phone(me, () => 0, () => 0, false, true);

/** What `me` has stored for its contact. */
const rowOf = async (w: World, me: string, peer: string) => (await w.stores.get(me)!.getRow(R(peer)))!;

/** What a phone's features were handed, in order: each update's text and number. */
const got = (w: World, me: string) => w.delivered.get(me)!.map((m) => [m.body, m.seq]);

/**
 * Ticks both phones and hands every waiting cell over, both ways, until nothing moves: a first contact's round trip (hello, answer, the
 * marker with the proof) and every ack after it. The clock stands still, so whatever leaves here was due at once.
 */
async function flow(w: World, a: UpdateCarrier, b: UpdateCarrier, at = 0) {
  for (let quiet = 0, round = 0; quiet < 2 && round < 40; round++) {
    const before = w.deposits.length;
    await a.tick(at);
    await b.tick(at);
    await w.fetch(B, A, at);
    await w.fetch(A, B, at);
    quiet = w.deposits.length === before ? quiet + 1 : 0;
  }
}

/** Opens a cell as a marker, as anyone holding the pair key can: its four fields, its position and its inner payload; null if it is not one. */
async function readMarker(from: string, to: string, blob: Uint8Array) {
  const pt = await openBlob(deriveRestoreKey(PAIR, from, to), blob);
  const inner = pt ? decodeInner(pt) : null;
  const p = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
  if (!inner || !p || p.length !== 64) return null;
  const field = (i: number) => bytesToHex(p.subarray(16 * i, 16 * i + 16));
  return { inner, epoch: field(0), echo: field(1), proof: field(2), challenge: field(3), position: inner.seq };
}

/** A recorded cell's plaintext, opened as the pair's phones can: under the sender's restore key, else under its stored epoch's update key. */
async function plainOf(w: World, d: { from: string; to: string; blob: Uint8Array }): Promise<Uint8Array | null> {
  const marker = await openBlob(deriveRestoreKey(PAIR, d.from, d.to), d.blob);
  if (marker) return marker;
  const epoch = (await w.stores.get(d.from)!.getRow(R(d.to)))?.myEpoch;
  return epoch ? openBlob(deriveUpdateKey(PAIR, d.from, d.to, hexToBytes(epoch)), d.blob) : null;
}

/** The marker cells among these, oldest first. */
async function markersIn(from: string, to: string, cells: Uint8Array[]): Promise<Uint8Array[]> {
  const out: Uint8Array[] = [];
  for (const cell of cells) if (await readMarker(from, to, cell)) out.push(cell);
  return out;
}

test('FIRST CONTACT: the first upload carries the hello alone; once the contact has answered, the marker with the proof goes ahead of the update in one upload, and both arrive', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'hi');
  const [hello, ...more] = cellsFrom(w, A, B);
  assert.deepEqual(more, [], 'the update waits behind the hello: the contact could not open it yet');
  assert.equal(await b.receive(A, hello, 0), 'pending', 'a hello takes nothing: it is answered');
  assert.deepEqual(got(w, B), []);
  const [answer] = cellsFrom(w, B, A);
  assert.equal(await a.receive(B, answer, 0), 'marker', 'the answer echoes my epoch: I take the contact\'s');
  const [marker, ...behind] = cellsFrom(w, A, B).slice(1);
  assert.ok((await readMarker(A, B, marker))!.proof !== NO_EPOCH, 'the first cell of the upload is my marker, now with the proof');
  assert.equal(await b.receive(A, marker, 0), 'marker');
  const results: string[] = [];
  for (const cell of behind) results.push(await b.receive(A, cell, 0));
  assert.ok(!results.includes('refused'), `everything behind the marker opens: ${results.join(',')}`);
  assert.equal(results.at(-1), 'delivered');
  assert.deepEqual(got(w, B), [['hi', big(1)]]);
});

test('LENGTH: a marker, an update and an ack of the small class are the same length on the wire', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'x');
  await flow(w, a, b);
  assert.deepEqual(got(w, B), [['x', big(1)]]);
  const kinds = new Set<string>();
  const markers = new Set<string>();
  for (const d of w.deposits) {
    const pt = await plainOf(w, d);
    const inner = pt && decodeInner(pt);
    assert.ok(inner, 'every recorded cell opens under its sender\'s restore key or epoch');
    kinds.add(inner.type);
    assert.equal(inner.body.length, CLASS_BODY_SIZE.update, `${inner.type}: the small class`);
    const m = await readMarker(d.from, d.to, d.blob);
    if (m) markers.add(m.echo === NO_EPOCH ? 'hello' : m.challenge !== NO_EPOCH ? 'answer' : m.proof !== NO_EPOCH ? 'proof' : 'plain');
    else assert.notEqual(inner.type, 'restore', 'a marker is four 16-byte fields');
  }
  assert.deepEqual([...kinds].sort(), ['ack', 'restore', 'update'], 'the three kinds all travelled');
  // 'plain': the answering row's own marker once it has taken the contact's epoch (an answer opens nothing, so it says its own).
  assert.deepEqual([...markers].sort(), ['answer', 'hello', 'plain', 'proof'], 'and every marker a first contact needs');
  assert.equal(new Set(w.deposits.map((d) => d.blob.length)).size, 1);
});

test('MARKER LATE: an update that arrives before its marker is refused, then sent again at once when the marker is acked, and arrives once', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'early');
  await w.fetch(B, A); // my hello; B answers
  await w.fetch(A, B); // its answer: I take its epoch, and my marker with the proof and 'early' leave in one upload
  const upload = cellsFrom(w, A, B).slice(1);
  const [marker, update] = [upload[0], upload.at(-1)!];
  w.boxes.set(B, []);
  assert.equal(await b.receive(A, update, 0), 'refused');
  assert.equal(await b.receive(A, marker, 0), 'marker');
  await b.tick(0); // the ack B owes for the take leaves with its next tick
  await w.fetch(A, B); // A reads B's ack (which covers the marker) and sends 'early' again right away
  await w.fetch(B, A);
  assert.deepEqual(got(w, B), [['early', big(1)]]);
  await flow(w, a, b);
  assert.deepEqual(got(w, B), [['early', big(1)]], 'once');
  assert.equal(await a.hop(B, big(1)), 'phone-acked');
});

test('MARKER THEN A GAP: updates lost from the upload that carried my marker still arrive afterwards, in order and once (the marker names my lowest unacked number, so the numbering does not jump)', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  for (const text of ['one', 'two', 'three']) await send(a, B, text);
  await w.fetch(B, A); // my hello; B answers
  await w.fetch(A, B); // its answer: my marker, then one, two and three in one upload
  const upload = cellsFrom(w, A, B).slice(1);
  w.boxes.set(B, []); // the upload is lost, but for its first and last cells
  assert.equal(await b.receive(A, upload[0], 0), 'marker');
  assert.equal(await b.receive(A, upload.at(-1)!, 0), 'held', '\'three\' waits behind the gap');
  assert.deepEqual(got(w, B), []);
  await flow(w, a, b);
  assert.deepEqual(got(w, B), [['one', big(1)], ['two', big(2)], ['three', big(3)]]);
});

test('RESTORE: a phone that lost its rows draws a new epoch and is taken again; its next update arrives, and a cell sealed under the lost epoch is refused from then on', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'one');
  await flow(w, a, b);
  const lost = (await rowOf(w, A, B)).myEpoch;
  await send(a, B, 'two'); // deposited, then the phone is lost before B fetches it
  const oldTwo = cellsFrom(w, A, B).at(-1)!;
  w.boxes.set(B, []);
  // The restore: the keys come back, the rows do not. 'two' went with the lost row: it is its feature's to send again, not the carrier's.
  const restored = fresh(w, A);
  await send(restored, B, 'three');
  assert.equal(await readMarker(A, B, cellsFrom(w, A, B).at(-1)!).then((m) => m?.echo), NO_EPOCH, 'it holds no epoch of the contact: it says hello');
  await flow(w, restored, b);
  const mine = await rowOf(w, A, B);
  assert.match(mine.myEpoch!, /^[0-9a-f]{32}$/);
  assert.notEqual(mine.myEpoch, lost);
  assert.equal((await rowOf(w, B, A)).recvEpoch, mine.myEpoch, 'the contact opens under the new epoch');
  assert.deepEqual(got(w, B), [['one', big(1)], ['three', big(1)]]);
  assert.equal(await b.receive(A, oldTwo, 0), 'refused', 'a cell under the lost epoch never opens after the new one is taken');
  assert.deepEqual(got(w, B), [['one', big(1)], ['three', big(1)]]);
});

test('RESTORE: an update the contact\'s lost phone never acked keeps its number, goes again as soon as the restored phone is taken, and is delivered without a wait (my marker says where my numbering stands)', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  let reports = 0;
  a.onPeerRestored(async () => {
    reports += 1;
  });
  await send(a, B, 'one');
  await flow(w, a, b);
  await send(a, B, 'two');
  await flow(w, a, b);
  assert.deepEqual((await rowOf(w, A, B)).out, [], 'both are phone-acked: they have left my row');
  await send(a, B, 'three'); // deposited; the phone it was for is lost before fetching it
  w.boxes.set(B, []);
  const restored = fresh(w, B);
  assert.equal(await restored.announce(A, 0), true);
  await w.fetch(A, B); // its hello; I answer with my position
  await w.fetch(B, A); // it takes my epoch and sends its marker with the proof
  const before = cellsFrom(w, A, B).length;
  await w.fetch(A, B); // I take its new epoch: what it never acked goes again at once
  const again = cellsFrom(w, A, B).slice(before);
  w.boxes.set(B, []);
  assert.equal(await restored.receive(A, again.at(-1)!, 0), 'delivered', 'not held: it does not wait for numbers its lost phone acked');
  assert.deepEqual(got(w, B), [['three', big(3)]]);
  await flow(w, a, restored);
  assert.deepEqual(got(w, B), [['three', big(3)]], 'once');
  assert.equal(await a.hop(B, big(3)), 'phone-acked');
  assert.equal(reports, 1, 'the contact\'s restore is reported once');
});

test('STORED EPOCH: a row names its own epoch and secret, the secret never travels, and the same phone started again over its stored rows keeps both (no new epoch, no new hello)', async () => {
  const w = world();
  let a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'x');
  const first = await rowOf(w, A, B);
  assert.match(first.myEpoch!, /^[0-9a-f]{32}$/);
  assert.match(first.rowSecret!, /^[0-9a-f]{32}$/);
  assert.notEqual(first.rowSecret, first.myEpoch);
  assert.equal((await readMarker(A, B, cellsFrom(w, A, B)[0]))!.epoch, first.myEpoch, 'the hello announces the stored epoch');
  // Started again before the contact answered.
  a = restarted(w, A);
  assert.equal(await a.announce(B, 0), false, 'a stored row that names an epoch has said hello already');
  await send(a, B, 'y');
  assert.equal(cellsFrom(w, A, B).length, 1, 'still the one hello; both updates wait behind it');
  await flow(w, a, b);
  assert.deepEqual(got(w, B), [['x', big(1)], ['y', big(2)]]);
  // Started again once linked.
  a = restarted(w, A);
  const before = cellsFrom(w, A, B).length;
  assert.equal(await a.announce(B, 0), false);
  await send(a, B, 'z');
  const sent = cellsFrom(w, A, B).slice(before);
  assert.equal(sent.length, 1, 'the update alone');
  assert.equal(await readMarker(A, B, sent[0]), null, 'not a hello');
  await flow(w, a, b);
  assert.deepEqual(got(w, B), [['x', big(1)], ['y', big(2)], ['z', big(3)]]);
  const last = await rowOf(w, A, B);
  assert.deepEqual([last.myEpoch, last.rowSecret], [first.myEpoch, first.rowSecret]);
  const theirs = await rowOf(w, B, A);
  assert.deepEqual([theirs.recvEpoch, theirs.takes], [first.myEpoch, 1], 'the contact took my epoch once and still opens under it');
  // Neither phone's secret is in any cell it sent (B's answer carried a challenge computed from B's), nor in the other phone's row.
  for (const d of w.deposits) {
    const pt = await plainOf(w, d);
    assert.ok(pt, 'every cell opens under its sender\'s restore key or its one epoch');
    const secret = d.from === A ? first.rowSecret! : theirs.rowSecret!;
    assert.equal(bytesToHex(pt).includes(secret), false, 'the secret is in no cell');
  }
  assert.match(theirs.rowSecret!, /^[0-9a-f]{32}$/);
  assert.equal(JSON.stringify(theirs).includes(first.rowSecret!), false);
  assert.equal(JSON.stringify(last).includes(theirs.rowSecret!), false);
});

test('SEAL LIMIT: at the restore key\'s seal limit a first send rejects, no hello and no update leave, and the pair reads as needing a relink; other contacts are not touched', async () => {
  const w = world();
  const a = fresh(w, A);
  let told = 0;
  a.onRelinkNeeded(async () => {
    told += 1;
  });
  const count = sealKeyId(deriveRestoreKey(PAIR, A, B)); // the key my markers to B are sealed under
  await w.devices.get(A)!.set(count, MAX_SEALS_PER_KEY);
  assert.equal(await a.linkState(B), 'ok');
  await assert.rejects(send(a, B, 'one'), { name: 'RekeyRequiredError' });
  assert.equal(told, 1, 'reported by the send that found it, not a tick later');
  await assert.rejects(send(a, B, 'two'), { name: 'RekeyRequiredError' });
  assert.equal(await a.announce(B, 0), false, 'an announce there sends nothing and says so');
  assert.equal(cellsFrom(w, A, B).length, 0);
  assert.equal(await a.linkState(B), 'relink');
  assert.equal(await a.relinkNeeded(B), true);
  assert.equal(await w.devices.get(A)!.get(count), MAX_SEALS_PER_KEY, 'the count does not pass the limit');
  await a.tick(0);
  assert.equal(cellsFrom(w, A, B).length, 0);
  assert.equal(told, 1, 'reported once');
  await send(a, C, 'hi'); // another contact's restore key is another key
  assert.equal(cellsFrom(w, A, C).length, 1);
  assert.equal(await a.linkState(C), 'ok');
});

test('SEAL LIMIT IN A RESEND: an update that comes due again at the update key\'s seal limit does not leave; it stays tracked under the same epoch and the pair reads as needing a relink', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  w.setMailbox(false);
  const { seq } = await send(a, B, 'one'); // the mailbox never stores it
  now = 60_000;
  await a.tick(now);
  assert.equal(cellsFrom(w, A, B).length, 2, 'under the limit it goes again');
  await w.devices.get(A)!.set(sealKeyId(deriveUpdateKey(PAIR, A, B, EPOCH)), MAX_SEALS_PER_KEY);
  now = 180_000;
  await a.tick(now); // the resend hits the limit inside the tick: the pair is flagged, and the tick is not failed by it
  assert.equal(cellsFrom(w, A, B).length, 2, 'nothing more leaves');
  const st = await rowOf(w, A, B);
  assert.deepEqual(st.out.map((e) => e.seq), ['1'], 'the update is still tracked, and no marker was made for it');
  assert.equal(resendDueOf(st.out[0]), now + BACKOFF_CAP_MS, 'and it waits out the longest backoff before the key is tried again');
  assert.equal(await a.hop(B, seq), 'queued');
  assert.equal(st.myEpoch, bytesToHex(EPOCH), 'no new epoch under a living row');
  assert.equal(await a.linkState(B), 'relink');
});

test('SEAL LIMIT IN A RESEND: a hello that comes due again at the restore key\'s seal limit does not leave; it and the update behind it stay tracked under the same epoch and the pair reads as needing a relink', async () => {
  const w = world();
  let now = 0;
  const a = fresh(w, A, () => now);
  w.setMailbox(false);
  await send(a, B, 'one'); // the hello leaves; the mailbox never stores it
  const epoch = (await rowOf(w, A, B)).myEpoch;
  now = 60_000;
  await a.tick(now);
  assert.equal(cellsFrom(w, A, B).length, 2, 'under the limit the hello goes again');
  await w.devices.get(A)!.set(sealKeyId(deriveRestoreKey(PAIR, A, B)), MAX_SEALS_PER_KEY);
  now = 180_000;
  await a.tick(now); // the resend hits the limit inside the tick: the pair is flagged, and the tick is not failed by it
  assert.equal(cellsFrom(w, A, B).length, 2, 'nothing more leaves');
  const st = await rowOf(w, A, B);
  assert.deepEqual(st.out.map((e) => e.seq), ['marker', '1'], 'the hello and the update behind it are still tracked');
  assert.equal(resendDueOf(st.out[0]), now + BACKOFF_CAP_MS, 'and it waits out the longest backoff before the key is tried again');
  assert.equal(st.myEpoch, epoch, 'no new epoch under a living row');
  assert.equal(await a.linkState(B), 'relink');
});

test('WRONG KEY: a marker sealed under the update key, or an update sealed under the restore key, is refused, even one that is taken or delivered under its own key', async () => {
  const w = world();
  const b = w.phone(B, () => 0); // linked: it opens A's updates under EPOCH
  const a = fresh(w, A); // A after a restore: B has to take its new epoch
  await a.announce(B, 0);
  await w.fetch(B, A); // B answers the hello with a challenge
  await w.fetch(A, B); // A takes B's epoch and sends its marker with the proof
  const genuine = cellsFrom(w, A, B)[1];
  w.boxes.set(B, []);
  const marker = (await readMarker(A, B, genuine))!.inner;
  const update = { type: 'update' as const, g: 0, seq: big(1), feature: 'line', slot: new Uint8Array(SLOT_BYTES).fill(1), body: frameBody(enc('real'), 'update') };
  const counter = createSealCounter(memoryDeviceStore());
  const updateKey = deriveUpdateKey(PAIR, A, B, EPOCH);
  const restoreKey = deriveRestoreKey(PAIR, A, B);
  const before = JSON.stringify(await rowOf(w, B, A));
  const sent = w.deposits.length;
  assert.equal(await b.receive(A, await sealCounted(counter, updateKey, encodeInner(marker)), 0), 'refused', 'that very marker, under the update key');
  assert.equal(await b.receive(A, await sealCounted(counter, restoreKey, encodeInner(update)), 0), 'refused', 'an update, under the restore key');
  assert.equal(await b.receive(A, await sealCounted(counter, restoreKey, encodeInner({ ...marker, type: 'update' })), 0), 'refused', 'an update whose body reads as that marker, under the restore key');
  assert.equal(JSON.stringify(await rowOf(w, B, A)), before, 'nothing is taken');
  assert.equal(w.deposits.length, sent, 'nothing is answered or acked');
  assert.deepEqual(got(w, B), []);
  // Each under its own key is good.
  assert.equal(await b.receive(A, await sealCounted(counter, updateKey, encodeInner(update)), 0), 'delivered');
  assert.equal(await b.receive(A, genuine, 0), 'marker');
});

test('MARKER CHANGED IN TRANSIT: a marker with one bit flipped anywhere, cut short or made longer does not open and changes nothing; the untouched marker is then taken', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'x');
  const hello = cellsFrom(w, A, B)[0];
  const flipped = (cell: Uint8Array, i: number) => {
    const c = cell.slice();
    c[i] ^= 1 << (i % 8);
    return c;
  };
  w.boxes.set(B, []);
  for (const i of [0, 12, hello.length - 1]) assert.equal(await b.receive(A, flipped(hello, i), 0), 'refused');
  assert.equal(await w.stores.get(B)!.getRow(R(A)), undefined, 'a hello that does not open leaves no row behind');
  assert.equal(cellsFrom(w, B, A).length, 0, 'and is not answered');
  assert.equal(await b.receive(A, hello, 0), 'pending');
  await w.fetch(A, B); // B's answer: my marker with the proof leaves
  const marker = cellsFrom(w, A, B)[1];
  assert.ok((await readMarker(A, B, marker))!.proof !== NO_EPOCH);
  w.boxes.set(B, []);
  const before = JSON.stringify(await rowOf(w, B, A));
  const sent = w.deposits.length;
  const changed: Uint8Array[] = [...marker.keys()].map((i) => flipped(marker, i)); // the nonce, the sealed payload and the tag, byte by byte
  changed.push(marker.slice(0, -1), marker.slice(1), concatBytes(marker, new Uint8Array(1)), new Uint8Array(0));
  for (const cell of changed) assert.equal(await b.receive(A, cell, 0), 'refused');
  assert.equal(JSON.stringify(await rowOf(w, B, A)), before, 'the row is as it was');
  assert.equal(w.deposits.length, sent, 'nothing is answered or acked');
  assert.deepEqual(got(w, B), []);
  assert.equal(await b.receive(A, marker, 0), 'marker');
  assert.equal((await rowOf(w, B, A)).recvEpoch, (await rowOf(w, A, B)).myEpoch);
});

test('MARKER REPLAY: the markers of an epoch that was replaced, delivered again, take nothing and do not move the key back', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'one');
  await flow(w, a, b);
  const old = await markersIn(A, B, cellsFrom(w, A, B)); // the lost phone's hello and its marker with the proof
  assert.equal(old.length, 2);
  const restored = fresh(w, A);
  await send(restored, B, 'two');
  await flow(w, restored, b);
  const taken = await rowOf(w, B, A);
  assert.equal(taken.recvEpoch, (await rowOf(w, A, B)).myEpoch);
  const mark = cellsFrom(w, B, A).length;
  for (const cell of old) assert.equal(await b.receive(A, cell, 0), 'pending', 'a candidate at most: nothing is taken or opened under it');
  // What B answered is addressed to the epoch that was lost: the phone that replaced it refuses it.
  const answers = cellsFrom(w, B, A).slice(mark);
  w.boxes.set(A, []);
  assert.ok(answers.length >= 1);
  const mine = JSON.stringify(await rowOf(w, A, B));
  for (const cell of answers) assert.equal(await restored.receive(B, cell, 0), 'refused');
  assert.equal(JSON.stringify(await rowOf(w, A, B)), mine);
  await flow(w, restored, b);
  const after = await rowOf(w, B, A);
  assert.deepEqual([after.recvEpoch, after.takes, after.era, after.recvHighest], [taken.recvEpoch, taken.takes, taken.era, taken.recvHighest]);
  await send(restored, B, 'three');
  await flow(w, restored, b);
  assert.deepEqual(got(w, B), [['one', big(1)], ['two', big(1)], ['three', big(2)]]);
});

test('GAP: a resend asked for as missing updates that update\'s hop (mailbox ack recorded)', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.setMailbox(false);
  const { seq } = await send(a, B, 'one'); // first deposit not stored
  w.setMailbox(true);
  await send(a, B, 'two');
  const two = cellsFrom(w, A, B).at(-1)!;
  w.boxes.set(B, []);
  await b.receive(A, two, 0);
  await b.tick(0); // ack asks for 1
  assert.equal(await a.hop(B, seq), 'queued');
  await w.fetch(A, B); // A resends 1; the mailbox stores it
  assert.equal(await a.hop(B, seq), 'mailbox-acked');
});

test('RESTORE TWICE: a phone restored twice reaches the contact both times although its numbering starts over each time (a marker is judged by its epoch and proof, not its number); the first restore\'s cells delivered again afterwards take nothing', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  let reports = 0;
  b.onPeerRestored(async () => {
    reports += 1;
  });
  await send(a, B, 'one');
  await send(a, B, 'two');
  await flow(w, a, b); // B's numbering for A stands at 2
  const mark = cellsFrom(w, A, B).length;
  const r1 = fresh(w, A);
  await send(r1, B, 'r1');
  await flow(w, r1, b);
  const r1Cells = cellsFrom(w, A, B).slice(mark);
  const r1Markers = await markersIn(A, B, r1Cells);
  assert.equal(r1Markers.length, 2);
  const r2 = fresh(w, A);
  await send(r2, B, 'r2');
  await flow(w, r2, b);
  assert.deepEqual(got(w, B), [['one', big(1)], ['two', big(2)], ['r1', big(1)], ['r2', big(1)]]);
  assert.equal(reports, 2);
  const live = await rowOf(w, B, A);
  assert.deepEqual([live.recvEpoch, live.takes], [(await rowOf(w, A, B)).myEpoch, 3]);
  for (const cell of r1Cells) {
    const expected = r1Markers.includes(cell) ? 'pending' : 'refused';
    assert.equal(await b.receive(A, cell, 0), expected, 'the first restore\'s cells after the second was taken');
  }
  await flow(w, r2, b);
  const after = await rowOf(w, B, A);
  assert.deepEqual([after.recvEpoch, after.takes, after.era, after.recvHighest], [live.recvEpoch, live.takes, live.era, live.recvHighest]);
  assert.equal(got(w, B).length, 4, 'nothing is delivered again');
  assert.equal(reports, 2);
});

test('MARKER RE-DELIVERED: the current marker arriving again is acked again (its first ack may have been lost) and takes nothing a second time', async () => {
  const w = world();
  const a = fresh(w, A);
  const b = fresh(w, B);
  await send(a, B, 'x');
  await w.fetch(B, A); // my hello; B answers
  await w.fetch(A, B); // its answer: my marker with the proof and 'x' leave
  const marker = cellsFrom(w, A, B)[1];
  await w.fetch(B, A); // B takes the marker and delivers 'x'
  await b.tick(0);
  w.boxes.set(A, []); // every ack B has sent so far is lost
  assert.ok((await rowOf(w, A, B)).out.some((e) => e.marker), 'my marker is still waiting for its ack');
  const taken = await rowOf(w, B, A);
  assert.equal(taken.takes, 1);
  assert.equal(await b.receive(A, marker, 0), 'duplicate');
  const before = cellsFrom(w, B, A).length;
  await b.tick(0);
  const again = cellsFrom(w, B, A).slice(before);
  assert.equal(again.length, 1, 'a fresh ack goes out');
  const st = await rowOf(w, B, A);
  assert.deepEqual(
    [st.recvEpoch, st.takes, st.takesAt, st.era, st.recvHighest],
    [taken.recvEpoch, 1, taken.takesAt, taken.era, '1'],
    'nothing is taken again, and the numbering does not go back to the marker\'s position',
  );
  assert.deepEqual(got(w, B), [['x', big(1)]]);
  assert.equal(await a.receive(B, again[0], 0), 'ack', 'and it is an ack my phone accepts');
  assert.deepEqual((await rowOf(w, A, B)).out, [], 'my marker and \'x\' are acked');
});
