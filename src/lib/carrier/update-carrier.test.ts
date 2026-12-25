// src/lib/carrier/update-carrier.test.ts
// Gate for the update carrier's sequencing: numbered per pair, delivered in order and once, acked by the phone,
// resent by hop tracking (a mailbox ack pauses, only the phone's sealed ack ends), with hostile-contact bounds.
// Run: npx tsx --test src/lib/carrier/update-carrier.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { BREAK_ACK_TIMEOUT_MS, MAX_HELD_PER_PEER, RELAY_NOTICE_MIN_RECIPIENTS, SEQ_WINDOW } from './update-carrier';
import { decodeInner, deriveUpdateKey, openBlob } from './update-seal';
import { A, B, C, D, E, PAIR, EPOCH, DAY, big, R, world, send, cellsFrom } from './update-carrier-test-kit';

test('SEQ: numbered from 1 per contact, independently for each contact', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  assert.equal((await send(a, B, 'x')).seq, big(1));
  assert.equal((await send(a, B, 'y')).seq, big(2));
  assert.equal((await send(a, C, 'z')).seq, big(1));
});
test('DELIVER: in order and once, even when blobs arrive out of order or twice', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'one');
  await send(a, B, 'two');
  await send(a, B, 'three');
  const blobs = w.deposits.filter((d) => d.to === B).map((d) => d.blob);
  await b.receive(A, blobs[2], 0);
  await b.receive(A, blobs[0], 0);
  assert.equal(await b.receive(A, blobs[0], 0), 'duplicate', 'a repeat of a delivered update is a duplicate, never held');
  await b.receive(A, blobs[1], 0);
  assert.equal(await b.receive(A, blobs[2], 0), 'duplicate');
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'two', 'three']);
});
test('ACK: the phone acks what it holds, and the sender stops tracking it (phone ack ENDS)', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  const b = w.phone(B, () => now);
  const { seq } = await send(a, B, 'hi');
  await w.fetch(B, A);
  await b.tick(now); // the owed ack goes out at once by default
  await w.fetch(A, B);
  assert.equal(await a.hop(B, seq), 'phone-acked');
  now += 60 * DAY;
  const before = w.deposits.length;
  await a.tick(now);
  assert.equal(w.deposits.length, before, 'nothing resent after the phone ack');
});
test('ACK: acks are never acked (no ping-pong between two quiet phones)', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'hi');
  await w.fetch(B, A);
  await b.tick(0);
  await w.fetch(A, B);
  const n = w.deposits.length;
  await a.tick(0);
  await b.tick(0);
  assert.equal(w.deposits.length, n);
});
test('HOP: a mailbox ack PAUSES resends until the hold runs out; then it goes again, re-sealed (new bytes, same update)', async () => {
  const w = world(30 * DAY);
  let now = 0;
  const a = w.phone(A, () => now);
  const { seq } = await send(a, B, 'hi');
  assert.equal(await a.hop(B, seq), 'mailbox-acked');
  const first = w.deposits.filter((d) => d.from === A).map((d) => bytesToHex(d.blob));
  now = 29 * DAY;
  await a.tick(now);
  assert.equal(w.deposits.filter((d) => d.from === A).length, 1, 'no re-deposit while the mailbox holds it');
  now = 30 * DAY + 1;
  await a.tick(now);
  const after = w.deposits.filter((d) => d.from === A).map((d) => bytesToHex(d.blob));
  assert.equal(after.length, 2);
  assert.notEqual(after[1], first[0], 'a resend is sealed afresh, so the relay cannot link it to the first deposit');
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  const [one, two] = await Promise.all(after.map(async (h) => decodeInner((await openBlob(k, hexToBytes(h)))!)));
  assert.deepEqual(one, two, 'both deposits carry the same inner update');
});
test('HOP: no mailbox ack means the next tick resends', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  w.setMailbox(false);
  const { seq } = await send(a, B, 'hi');
  assert.equal(await a.hop(B, seq), 'queued');
  w.setMailbox(true);
  now = 60_000;
  await a.tick(now);
  assert.equal(await a.hop(B, seq), 'mailbox-acked');
});
test('HOP: a relay hold-until later than the default never delays a resend (it is only a hint)', async () => {
  const w = world(365 * DAY);
  let now = 0;
  const a = w.phone(A, () => now);
  await send(a, B, 'hi');
  now = 30 * DAY + 1;
  await a.tick(now);
  assert.equal(w.deposits.filter((d) => d.from === A).length, 2);
});
test('BREAK: no phone ack within the break timeout resends even though the mailbox acked', async () => {
  const w = world(30 * DAY);
  let now = 0;
  const a = w.phone(A, () => now);
  await send(a, B, 'cut', true);
  now = BREAK_ACK_TIMEOUT_MS - 1;
  await a.tick(now);
  assert.equal(w.deposits.filter((d) => d.from === A).length, 1);
  now = BREAK_ACK_TIMEOUT_MS + 1;
  await a.tick(now);
  assert.equal(w.deposits.filter((d) => d.from === A).length, 2);
});
test('GAP: a missing number is asked for in the ack, and the sender resends it', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'one');
  await send(a, B, 'two');
  const blobs = w.deposits.filter((d) => d.to === B).map((d) => d.blob);
  w.boxes.set(B, []); // the relay lost both; B only ever sees #2 below
  await b.receive(A, blobs[1], 0);
  assert.deepEqual(w.delivered.get(B), [], '#2 is held until #1 arrives');
  await b.tick(0);
  await w.fetch(A, B); // A reads B's ack, which asks for #1
  await w.fetch(B, A); // the resent #1 arrives
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'two']);
});
test('BOUND: a number far past the window is refused, not held', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  const a = w.phone(A, () => 0);
  for (let i = 0; i < 2; i++) await send(a, B, `m${i}`);
  const st = (await w.stores.get(A)!.getRow(R(B)))!;
  st.nextSeq = (SEQ_WINDOW + big(10)).toString();
  await w.stores.get(A)!.putRow(R(B), st);
  await send(a, B, 'far');
  const far = w.deposits.filter((d) => d.to === B).at(-1)!.blob;
  assert.equal(await b.receive(A, far, 0), 'refused');
});
test('BOUND: at most MAX_HELD_PER_PEER updates are held behind a gap', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  for (let i = 0; i <= MAX_HELD_PER_PEER + 1; i++) await send(a, B, `m${i}`);
  const blobs = w.deposits.filter((d) => d.to === B).map((d) => d.blob);
  const results: string[] = [];
  for (let i = 1; i < blobs.length; i++) results.push(await b.receive(A, blobs[i], 0)); // #1 never arrives
  assert.equal(results.filter((r) => r === 'held').length, MAX_HELD_PER_PEER);
  assert.equal(results.at(-1), 'refused');
});
test('BOUND: a blob that does not open, or comes from the wrong direction, is refused', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'hi');
  const blob = w.deposits[0].blob.slice();
  assert.equal(await a.receive(B, blob, 0), 'refused', 'A cannot open its own blob as if B sent it');
  blob[20] ^= 1;
  assert.equal(await b.receive(A, blob, 0), 'refused');
});
test('END: removing or blocking a contact stops tracking and resends for them', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  const { seq } = await send(a, B, 'hi');
  await a.endPeer(B);
  assert.equal(await a.hop(B, seq), 'stopped');
  now = 400 * DAY;
  await a.tick(now);
  assert.equal(w.deposits.length, 1);
});
test('RELAY NOTICE: a break that no phone acks at the timeout, sent to enough people, raises it; one ack clears it', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  w.phone(B, () => now);
  for (const p of [B, C, D]) await send(a, p, 'cut', true);
  assert.equal(RELAY_NOTICE_MIN_RECIPIENTS, 3);
  now = BREAK_ACK_TIMEOUT_MS + 1;
  assert.equal(await a.relayHealthNotice(now), true);
});
test('RELAY NOTICE: a break to fewer than the minimum, all offline, raises nothing', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  await send(a, B, 'cut', true);
  await send(a, C, 'cut', true);
  now = BREAK_ACK_TIMEOUT_MS + 1;
  assert.equal(await a.relayHealthNotice(now), false);
});
test('RELAY NOTICE: one phone ack anywhere clears it', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  const b = w.phone(B, () => now);
  for (const p of [B, C, D, E]) await send(a, p, 'cut', true); // C, D, E alone would still reach the minimum
  await w.fetch(B, A);
  await b.tick(now);
  await w.fetch(A, B);
  now = BREAK_ACK_TIMEOUT_MS + 1;
  assert.equal(await a.relayHealthNotice(now), false);
});
test('BREAK COUNTER: the carrier never judges a body by it: an update sealed before the pair\'s break still reaches its handler, with the counter it was sealed with, and later updates still flow', async () => {
  const w = world();
  let gA = 0;
  const a = w.phone(A, () => 0, () => gA);
  const b = w.phone(B, () => 0, () => 1); // B broke first
  const got: [string, number][] = [];
  b.onDeliver('line', async (m) => { got.push([new TextDecoder().decode(m.body), m.g]); }); // in place of the rig's handler: this one keeps the counter
  await send(a, B, 'stale'); // seq 1 at g 0, crossing the break
  assert.equal(await b.receive(A, cellsFrom(w, A, B)[0], 0), 'delivered');
  assert.deepEqual(got, [['stale', 0]], 'handed to the feature with the counter it left with, below the one this phone reads now: what that means is the feature\'s rule');
  gA = 1;
  await send(a, B, 'after'); // seq 2 at g 1
  await w.fetch(B, A);
  assert.deepEqual(got, [['stale', 0], ['after', 1]], 'each body once, in order, each with its own counter');
  await b.tick(0);
  await w.fetch(A, B);
  assert.equal(await a.hop(B, big(1)), 'phone-acked', 'the crossed update is acked, never resent forever');
});
test('BREAK COUNTER: an update held behind a gap when a break lands is still delivered once the gap closes, with the counter it was sealed with', async () => {
  const w = world();
  let gB = 0;
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0, () => gB);
  const got: [string, number][] = [];
  b.onDeliver('line', async (m) => { got.push([new TextDecoder().decode(m.body), m.g]); });
  await send(a, B, 'one');
  await send(a, B, 'two');
  const [one, two] = cellsFrom(w, A, B);
  assert.equal(await b.receive(A, two, 0), 'held');
  gB = 1; // B breaks while 'two' waits
  assert.equal(await b.receive(A, one, 0), 'delivered');
  assert.deepEqual(got, [['one', 0], ['two', 0]], 'both reach the handler, each marked as sealed before the break');
});
test('GAP: a resend asked for as missing is also re-sealed, never the first deposit bytes', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'one');
  await send(a, B, 'two');
  const blobs = w.deposits.filter((d) => d.to === B).map((d) => d.blob);
  w.boxes.set(B, []);
  await b.receive(A, blobs[1], 0);
  await b.tick(0);
  await w.fetch(A, B);
  const resent = w.deposits.filter((d) => d.from === A).at(-1)!.blob;
  assert.notEqual(bytesToHex(resent), bytesToHex(blobs[0]));
});
// ---- epochs: first contact, restore, re-key ----