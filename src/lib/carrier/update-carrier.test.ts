// src/lib/carrier/update-carrier.test.ts
// Gate for the update carrier's sequencing: numbered per pair, delivered in order and once, acked by the phone,
// resent by hop tracking (a mailbox ack pauses, only the phone's sealed ack ends), with hostile-contact bounds.
// Run: npx tsx --test src/lib/carrier/update-carrier.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  BREAK_ACK_TIMEOUT_MS,
  MAX_HELD_PER_PEER,
  RELAY_NOTICE_MIN_RECIPIENTS,
  RESTORE_ANSWERS_PER_DAY,
  SEQ_WINDOW,
  carrierRowId,
  createUpdateCarrier,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeps,
  type CarrierOutgoing,
  type UpdateCarrier,
} from './update-carrier';
import { frameBody, unframeBody } from './body-frame';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import {
  MAX_SEALS_PER_KEY,
  createSealCounter,
  decodeInner,
  deriveRestoreKey,
  deriveUpdateKey,
  encodeInner,
  openBlob,
  pairKeyId,
  sealCounted,
  sealKeyId,
} from './update-seal';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);
const D = 'd'.repeat(64);
const E = 'e'.repeat(64);
const PAIR = new Uint8Array(32).fill(9);
const EPOCH = new Uint8Array(16).fill(2);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** CARRIER_STORE=sealed runs this whole suite over the sealed store (carrier-store.ts) instead of the in-memory one. */
const SEALED = process.env.CARRIER_STORE === 'sealed';
const big = (n: number) => BigInt(n);
/** The carrier row of a contact under the shared test key. */
const R = (peer: string, key: Uint8Array = PAIR) => carrierRowId(peer, pairKeyId(key));
/** A key set's pass id in the tests (any 32-hex label the pass exchange would hold). */
const PID = (key: Uint8Array) => bytesToHex(key).slice(0, 32);
const cur = (key: Uint8Array) => ({ key, passId: PID(key) });

/** Two or more phones wired through an in-memory relay; every deposit is recorded so tests can drop or replay. */
function world(holdMs = 30 * DAY) {
  const boxes = new Map<string, Uint8Array[]>(); // recipient -> blobs waiting
  const deposits: { from: string; to: string; blob: Uint8Array }[] = [];
  let mailboxUp = true;
  const phones = new Map<string, UpdateCarrier>();
  const stores = new Map<string, ReturnType<typeof memoryCarrierStore>>();
  const devices = new Map<string, ReturnType<typeof memoryDeviceStore>>();
  const delivered = new Map<string, { peer: string; seq: bigint; body: string }[]>();
  /**
   * Per phone and contact ('me>peer'): the key sets that phone holds; unset = the shared PAIR key only; null = none. Setting one tells
   * that phone's carrier (keysChanged), as the pass exchange will: a carrier with a due index only visits a contact whose keys moved.
   */
  type KeySets = { current: { key: Uint8Array; passId: string } | null; second: { key: Uint8Array; state: 'waiting' | 'leaving'; passId: string } | null } | null;
  const keySets = new (class extends Map<string, KeySets> {
    set(k: string, v: KeySets) {
      super.set(k, v);
      const [x, y] = k.split('>');
      void phones?.get(x)?.keysChanged(y);
      return this;
    }
  })();
  const proved: { me: string; peer: string; passId: string }[] = [];
  /** Phones whose key reads throw (the vault restore has not finished). */
  const keysLocked = new Set<string>();
  /** seeded = both directions already share EPOCH (no markers); unseeded = a phone meeting contacts for the first time. */
  function phone(me: string, now: () => number, g: () => number = () => 0, seeded = true, restart = false) {
    // restart = the same phone's stored state under a new carrier (an app restart)
    const sealed = !restart && SEALED ? sealedSide(ownerOf(me)) : null;
    const store = restart ? stores.get(me)! : sealed ? serialized(sealed.store) : memoryCarrierStore();
    const device = restart ? devices.get(me)! : sealed ? serialized(sealed.device) : memoryDeviceStore();
    if (seeded && !restart) {
      for (const p of [A, B, C, D, E].filter((x) => x !== me)) {
        void device.setEpoch(R(p), EPOCH);
        void store.putRow(R(p), { nextSeq: '1', recvEpoch: bytesToHex(EPOCH), seenEpochs: [], out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });
      }
    }
    const deps: CarrierDeps = {
      me,
      keys: async (peer) => {
        if (keysLocked.has(me)) throw new Error('keys locked');
        return keySets.has(`${me}>${peer}`) ? keySets.get(`${me}>${peer}`)! : { current: cur(PAIR), second: null };
      },
      device,
      transport: {
        async depositBatch(cells) {
          return cells.map((c) => {
            deposits.push({ from: me, to: c.peer, blob: c.sealed });
            if (!mailboxUp) return { peer: c.peer, mailboxAck: false };
            const q = boxes.get(c.peer) ?? [];
            q.push(c.sealed);
            boxes.set(c.peer, q);
            return { peer: c.peer, mailboxAck: true, holdUntil: now() + holdMs };
          });
        },
      },
      store,
      gOf: async () => g(),
      now,
      onSetProved: async (peer, passId) => {
        proved.push({ me, peer, passId });
      },
    };
    stores.set(me, store);
    devices.set(me, device);
    const c = createUpdateCarrier(deps);
    const log: { peer: string; seq: bigint; body: string }[] = [];
    delivered.set(me, log);
    c.onDeliver('line', async (m) => {
      log.push({ peer: m.peer, seq: m.seq, body: new TextDecoder().decode(m.body) });
    });
    phones.set(me, c);
    return c;
  }
  /** The phone fetches its box: every waiting blob is handed to receive(from). */
  async function fetch(me: string, from: string, at = 0) {
    const q = boxes.get(me) ?? [];
    boxes.set(me, []);
    const sender = deposits.filter((d) => d.to === me && d.from === from).map((d) => bytesToHex(d.blob));
    for (const b of q) if (sender.includes(bytesToHex(b))) await phones.get(me)!.receive(from, b, at);
    boxes.set(me, q.filter((b) => !sender.includes(bytesToHex(b))));
  }
  return {
    phone,
    fetch,
    stores,
    devices,
    deposits,
    delivered,
    boxes,
    keySets,
    keysLocked,
    proved,
    setMailbox(up: boolean) {
      mailboxUp = up;
    },
  };
}

const send = (c: UpdateCarrier, peer: string, text: string, breakKind = false) =>
  c.send({ peer, kind: 'update', feature: 'line', breakKind, body: new TextEncoder().encode(text) });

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

test('BREAK COUNTER: an update from before the break uses up its number, delivers nothing, and later updates still flow', async () => {
  const w = world();
  let gA = 0;
  const a = w.phone(A, () => 0, () => gA);
  const b = w.phone(B, () => 0, () => 1); // B broke first
  await send(a, B, 'stale'); // seq 1 at g 0, crossing the break
  assert.equal(await b.receive(A, cellsFrom(w, A, B)[0], 0), 'delivered');
  gA = 1;
  await send(a, B, 'after'); // seq 2 at g 1
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['after']);
  await b.tick(0);
  await w.fetch(A, B);
  assert.equal(await a.hop(B, big(1)), 'phone-acked', 'the crossed update is acked, never resent forever');
});

test('BREAK COUNTER: an update held behind a gap when a break lands is not delivered', async () => {
  const w = world();
  let gB = 0;
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0, () => gB);
  await send(a, B, 'one');
  await send(a, B, 'two');
  const [one, two] = cellsFrom(w, A, B);
  await b.receive(A, two, 0); // held
  gB = 1; // B breaks while 'two' waits
  await b.receive(A, one, 0);
  assert.deepEqual(w.delivered.get(B), []);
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

const cellsFrom = (w: ReturnType<typeof world>, from: string, to: string) =>
  w.deposits.filter((d) => d.from === from && d.to === to).map((d) => d.blob);

test('FIRST CONTACT: the first upload carries the restore marker ahead of the update; both arrive and deliver', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'hi');
  const [marker, update] = cellsFrom(w, A, B);
  assert.equal(await b.receive(A, marker, 0), 'marker');
  assert.equal(await b.receive(A, update, 0), 'delivered');
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['hi']);
});

test('LENGTH: a marker, an update and an ack of the small class are the same length on the wire', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'x');
  await w.fetch(B, A);
  await b.tick(0); // B's first send to A: its own marker + the ack
  const lengths = new Set(w.deposits.map((d) => d.blob.length));
  assert.equal(w.deposits.length, 4);
  assert.equal(lengths.size, 1);
});

test('MARKER LATE: an update that arrives before its marker is refused, then resent at once when the marker is acked', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'early');
  const [marker, update] = cellsFrom(w, A, B);
  w.boxes.set(B, []);
  assert.equal(await b.receive(A, update, 0), 'refused');
  assert.equal(await b.receive(A, marker, 0), 'marker');
  await b.tick(0);
  await w.fetch(A, B); // A reads B's ack (which covers the marker) and resends 'early' right away
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['early']);
});

test('RESTORE: a fresh device state draws a new epoch; pending updates are renumbered and still arrive; old-epoch bytes are refused', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'one');
  await w.fetch(B, A);
  await b.tick(0);
  await w.fetch(A, B); // 'one' phone-acked
  const backup = JSON.stringify(await w.stores.get(A)!.getRow(R(B)));
  await send(a, B, 'two'); // sent after the backup, then the phone is lost before any ack
  const oldTwo = cellsFrom(w, A, B).at(-1)!;
  w.boxes.set(B, []);
  // restore: the backed-up part comes back, the device part is new
  const restored = w.phone(A, () => 0, () => 0, false);
  await w.stores.get(A)!.putRow(R(B), JSON.parse(backup));
  await restored.send({ peer: B, kind: 'update', feature: 'line', body: new TextEncoder().encode('three') });
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'three']);
  assert.equal(await b.receive(A, oldTwo, 0), 'refused', 'a blob under the old epoch never opens after the marker');
});

test('RESTORE: the backed-up store never holds this phone\'s epoch', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  await send(a, B, 'x');
  const epoch = await w.devices.get(A)!.getEpoch(R(B));
  assert.ok(epoch);
  const backedUp = JSON.stringify(await w.stores.get(A)!.getRow(R(B)));
  assert.equal(backedUp.includes(bytesToHex(epoch!)), false);
});

test('RE-KEY: at the seal limit a re-key marker goes first and the numbering continues (no jump, delivered once)', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'one');
  await w.devices.get(A)!.set(sealKeyId(deriveUpdateKey(PAIR, A, B, EPOCH)), MAX_SEALS_PER_KEY);
  const { seq } = await send(a, B, 'two');
  assert.equal(seq, big(2));
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => [m.body, m.seq]), [['one', big(1)], ['two', big(2)]]);
  assert.notEqual(bytesToHex((await w.devices.get(A)!.getEpoch(R(B)))!), bytesToHex(EPOCH));
});

test('F2: a marker sealed under the update key, or an update under the restore key, is refused', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  const counter = createSealCounter(memoryDeviceStore());
  const body = frameBody(new Uint8Array(17), 'update');
  const asMarker = encodeInner({ type: 'restore', g: 0, seq: big(5), feature: 'carrier', body });
  const asUpdate = encodeInner({ type: 'update', g: 0, seq: big(1), feature: 'line', body });
  assert.equal(await b.receive(A, await sealCounted(counter, deriveUpdateKey(PAIR, A, B, EPOCH), asMarker), 0), 'refused');
  assert.equal(await b.receive(A, await sealCounted(counter, deriveRestoreKey(PAIR, A, B), asUpdate), 0), 'refused');
  assert.deepEqual(w.delivered.get(B), []);
});

test('MARKER REPLAY: an older marker delivered again is refused and does not move the key back', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'one');
  const firstMarker = cellsFrom(w, A, B)[0];
  await w.fetch(B, A);
  await w.devices.get(A)!.set(sealKeyId(deriveUpdateKey(PAIR, A, B, (await w.devices.get(A)!.getEpoch(R(B)))!)), MAX_SEALS_PER_KEY);
  await send(a, B, 'two'); // re-key marker + 'two'
  await w.fetch(B, A);
  assert.equal(await b.receive(A, firstMarker, 0), 'refused');
  await send(a, B, 'three');
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'two', 'three']);
});

test('RE-KEY: updates missing at the receiver before a re-key still arrive afterwards (the numbering does not jump)', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'one');
  await send(a, B, 'two');
  w.boxes.set(B, []); // both lost
  await w.devices.get(A)!.set(sealKeyId(deriveUpdateKey(PAIR, A, B, EPOCH)), MAX_SEALS_PER_KEY);
  await send(a, B, 'three'); // re-key marker + 'three'
  await w.fetch(B, A); // 'three' is held behind the gap
  await b.tick(0); // B's ack asks for 1 and 2
  await w.fetch(A, B);
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'two', 'three']);
});

test('RESTORE: an update in the backup that was never phone-acked is renumbered after the marker and arrives', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'one');
  const [firstMarker] = cellsFrom(w, A, B);
  assert.equal(await b.receive(A, firstMarker, 0), 'marker');
  const backup = JSON.stringify(await w.stores.get(A)!.getRow(R(B))); // 'one' pending in the backup
  w.boxes.set(B, []); // 'one' itself never arrived
  const restored = w.phone(A, () => 0, () => 0, false);
  await w.stores.get(A)!.putRow(R(B), JSON.parse(backup));
  await restored.send({ peer: B, kind: 'update', feature: 'line', body: new TextEncoder().encode('three') });
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'three']);
});

test('RE-KEY IN A RESEND: the marker a resend creates is kept in the tracked state', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  w.setMailbox(false);
  await send(a, B, 'one');
  w.setMailbox(true);
  await w.devices.get(A)!.set(sealKeyId(deriveUpdateKey(PAIR, A, B, EPOCH)), MAX_SEALS_PER_KEY);
  now = 60_000;
  await a.tick(now); // the resend hits the cap: re-key inside tick
  assert.ok((await w.stores.get(A)!.getRow(R(B)))!.out.some((e) => e.marker === 'rekey'));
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

test('RESTORE TWICE: the same backup restored twice still reaches the contact (replays judged by epoch, not number)', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'one');
  await w.fetch(B, A);
  await b.tick(0);
  await w.fetch(A, B);
  const backup = JSON.stringify(await w.stores.get(A)!.getRow(R(B)));
  const r1 = w.phone(A, () => 0, () => 0, false);
  await w.stores.get(A)!.putRow(R(B), JSON.parse(backup));
  await r1.send({ peer: B, kind: 'update', feature: 'line', body: new TextEncoder().encode('r1') });
  const r1Marker = cellsFrom(w, A, B).at(-2)!;
  await w.fetch(B, A);
  const r2 = w.phone(A, () => 0, () => 0, false);
  await w.stores.get(A)!.putRow(R(B), JSON.parse(backup));
  await r2.send({ peer: B, kind: 'update', feature: 'line', body: new TextEncoder().encode('r2') });
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['one', 'r1', 'r2']);
  assert.equal(await b.receive(A, r1Marker, 0), 'refused', 'the first restore\'s marker replayed after the second is refused');
});

test('MARKER RE-DELIVERED: the current marker arriving again is acked again (its first ack may have been lost)', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false);
  const b = w.phone(B, () => 0, () => 0, false);
  await send(a, B, 'x');
  const [marker] = cellsFrom(w, A, B);
  await w.fetch(B, A);
  await b.tick(0); // first ack: lost
  w.boxes.set(A, []);
  assert.equal(await b.receive(A, marker, 0), 'duplicate');
  const before = w.deposits.filter((d) => d.from === B).length;
  await b.tick(0);
  assert.equal(w.deposits.filter((d) => d.from === B).length, before + 1, 'a fresh ack goes out');
});

const K2 = new Uint8Array(32).fill(7);
/** Both phones of a pair hold `current` (and optionally a second set) for each other. */
function setKeys(w: ReturnType<typeof world>, x: string, y: string, current: Uint8Array, leaving: Uint8Array | null = null) {
  const second = leaving && { key: leaving, state: 'leaving' as const, passId: PID(leaving) };
  w.keySets.set(`${x}>${y}`, { current: cur(current), second });
  w.keySets.set(`${y}>${x}`, { current: cur(current), second });
}

test('KEY SETS: a new pass exchange starts a new row (fresh epoch, marker first) and the contact receives on it', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'old');
  await w.fetch(B, A);
  await b.tick(0);
  await w.fetch(A, B); // 'old' phone-acked before the new exchange
  setKeys(w, A, B, K2, PAIR);
  await send(a, B, 'new');
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['old', 'new']);
  const st = (await w.stores.get(A)!.getRow(R(B, K2)))!;
  assert.equal(st.out[0].marker, 'fresh', 'the new key sends its marker first');
  assert.ok(await w.devices.get(A)!.getEpoch(R(B, K2)));
  assert.notEqual(bytesToHex((await w.devices.get(A)!.getEpoch(R(B, K2)))!), bytesToHex(EPOCH));
  const bRow = (await w.stores.get(B)!.getRow(R(A, K2)))!;
  assert.equal(bRow.seenEpochs.length, 0, "the receiver's new row starts with its own replay memory");
});

test('KEY SETS: an update still waiting for a phone ack under the old key moves to the new key, renumbered, and arrives', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await send(a, B, 'break', true);
  w.boxes.set(B, []); // lost on the way
  setKeys(w, A, B, K2, PAIR);
  await send(a, B, 'after');
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['break', 'after']);
  assert.deepEqual((await w.stores.get(A)!.getRow(R(B)))!.out, [], 'the old row sends nothing more');
});

test('KEY SETS: frames on the second set are judged with its key and acked under it; the two numberings never mix', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } }); // B moved on; A still sends on the old set
  const { seq } = await send(a, B, 'on-old');
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['on-old']);
  assert.equal((await w.stores.get(B)!.getRow(R(A)))!.recvHighest, '1');
  assert.equal(await w.stores.get(B)!.getRow(R(A, K2)), undefined, 'nothing touched the new set');
  await b.tick(0);
  await w.fetch(A, B);
  assert.equal(await a.hop(B, seq), 'phone-acked', 'the ack went out under the old key');
});

test('KEY SETS: a second set never resends; what it held goes again under the current key only', async () => {
  const w = world();
  let now = 0;
  const a = w.phone(A, () => now);
  w.setMailbox(false);
  await send(a, B, 'stuck');
  w.setMailbox(true);
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  const before = w.deposits.length;
  now = 10 * DAY;
  await a.tick(now);
  const fresh = w.deposits.slice(before).filter((d) => d.from === A && d.to === B);
  assert.ok(fresh.length > 0, 'the stuck update went again');
  for (const d of fresh) assert.equal(await openBlob(deriveUpdateKey(PAIR, A, B, EPOCH), d.blob), null, 'nothing under the old key');
  assert.deepEqual((await w.stores.get(A)!.getRow(R(B)))!.out, []);
});

test('KEY SETS: an owner restore holds no pair key: rows and device epochs are deleted, sending refuses, receiving refuses', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  await send(a, B, 'x');
  const cell = cellsFrom(w, A, B)[0];
  w.keySets.set(`${A}>${B}`, null);
  await a.tick(0);
  assert.equal(await w.stores.get(A)!.getRow(R(B)), undefined);
  assert.equal(await w.devices.get(A)!.getEpoch(R(B)), undefined);
  await assert.rejects(send(a, B, 'y'), /no pair key/);
  const b = w.phone(B, () => 0);
  w.keySets.set(`${B}>${A}`, null);
  assert.equal(await b.receive(A, cell, 0), 'refused');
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
      return { current: cur(PAIR), second: null };
    },
    device: w.devices.get(A)!,
    transport: { depositBatch: async (cells) => cells.map((x) => ({ peer: x.peer, mailboxAck: true })) },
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
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  await send(a, B, 'one');
  const cell = cellsFrom(w, A, B)[0];
  await w.fetch(B, A);
  await assert.rejects(b.endSet(A, pairKeyId(K2)), /no longer current/);
  await b.endSet(A, pairKeyId(PAIR));
  assert.equal(await w.stores.get(B)!.getRow(R(A)), undefined);
  assert.equal(await w.devices.get(B)!.getEpoch(R(A)), undefined);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: null });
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
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['state', 'state', 'next'], 'at most once more, in order');
});

test('WAITING SET: a joiner holding only a waiting set receives on it, sends nothing (no ack, no update), and reports the proof once', async () => {
  const w = world();
  const a = w.phone(A, () => 0, () => 0, false); // the giver: K2 is current
  const b = w.phone(B, () => 0, () => 0, false); // the joiner: only the waiting set
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: null });
  w.keySets.set(`${B}>${A}`, { current: null, second: { key: K2, state: 'waiting', passId: PID(K2) } });
  await send(a, B, 'hello');
  await send(a, B, 'again');
  const before = w.deposits.filter((d) => d.from === B).length;
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['hello', 'again']);
  await b.tick(0);
  assert.equal(w.deposits.filter((d) => d.from === B).length, before, 'no ack on a waiting set');
  await assert.rejects(send(b, A, 'x'), /no pair key/, 'no update on a waiting set');
  assert.deepEqual(w.proved.filter((p) => p.me === B), [{ me: B, peer: A, passId: PID(K2) }], 'proved once');
  // promoted: the same key becomes current, the owed ack goes out under it
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: null });
  await b.tick(0);
  assert.equal(w.deposits.filter((d) => d.from === B).length > before, true, 'the owed ack leaves once the set is current');
});

test('PROOF: a frame that is refused proves nothing; a frame on the new current set is reported for the leaving set to end', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  setKeys(w, A, B, K2, PAIR);
  assert.equal(await b.receive(A, new Uint8Array(200).fill(1), 0), 'refused');
  assert.equal(w.proved.length, 0, 'a refused frame proves nothing');
  await send(a, B, 'on-new');
  await w.fetch(B, A);
  assert.deepEqual(w.proved.map((p) => [p.me, p.passId]), [[B, PID(K2)]]);
});

test('PROOF: a frame that authenticates but is refused (numbered past the window) proves nothing', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  const inner = encodeInner({ type: 'update', g: 0, seq: SEQ_WINDOW + big(5), feature: 'line', body: frameBody(new Uint8Array([1]), 'update') });
  const blob = await sealCounted(createSealCounter(memoryDeviceStore()), deriveUpdateKey(PAIR, A, B, EPOCH), inner);
  assert.equal(await b.receive(A, blob, 0), 'refused');
  assert.equal(w.proved.length, 0);
});

test('ADOPT ON PROMOTION: joiner side, joiner side road d, a pending break on the old set survives promotion of the waiting set', async () => {
  const w = world();
  let T = 0;
  const a = w.phone(A, () => T); // the giver
  const b = w.phone(B, () => T); // the joiner, who has a pending break
  await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('break'), kind: 'update', breakKind: true } as CarrierOutgoing);
  w.boxes.set(A, []); // that deposit is lost before A fetches
  // a fresh pass exchange: giver's new K2 current (PAIR leaving); joiner's K2 waiting (PAIR still current)
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  w.keySets.set(`${B}>${A}`, { current: cur(PAIR), second: { key: K2, state: 'waiting', passId: PID(K2) } });
  await send(a, B, 'hi');
  await w.fetch(B, A); // proves K2 at the joiner
  // the pass exchange promotes: K2 current, PAIR leaving
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  for (let i = 1; i <= 40; i++) { T = i * 6 * 60 * 60 * 1000; await b.tick(T); await w.fetch(A, B, T); await a.tick(T); await w.fetch(B, A, T); }
  const gotA = w.delivered.get(A)!.map((m) => m.body);
  assert.ok(gotA.includes('break'), `the pending break reached the giver without a new send: got ${JSON.stringify(gotA)}`);
});

test('ADOPT ON PROMOTION: joiner side, then a new send: same, but the joiner then sends something new', async () => {
  const w = world();
  let T = 0;
  const a = w.phone(A, () => T);
  const b = w.phone(B, () => T);
  await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('break'), kind: 'update', breakKind: true } as CarrierOutgoing);
  w.boxes.set(A, []);
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  w.keySets.set(`${B}>${A}`, { current: cur(PAIR), second: { key: K2, state: 'waiting', passId: PID(K2) } });
  await send(a, B, 'hi');
  await w.fetch(B, A);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  await send(b, A, 'next');
  for (let i = 1; i <= 40; i++) { T = i * 6 * 60 * 60 * 1000; await b.tick(T); await w.fetch(A, B, T); await a.tick(T); await w.fetch(B, A, T); }
  const gotA = w.delivered.get(A)!.map((m) => m.body);
  assert.ok(gotA.includes('break'), `the pending break reached the giver: got ${JSON.stringify(gotA)}`);
});

test('ADOPT: giver side (control), giver side, new set current with no stored row, adoption carries the break', async () => {
  const w = world();
  let T = 0;
  const a = w.phone(A, () => T);
  const b = w.phone(B, () => T);
  await a.send({ peer: B, feature: 'line', body: new TextEncoder().encode('break'), kind: 'update', breakKind: true } as CarrierOutgoing);
  w.boxes.set(B, []);
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  await send(a, B, 'next');
  for (let i = 1; i <= 40; i++) { T = i * 6 * 60 * 60 * 1000; await a.tick(T); await w.fetch(B, A, T); await b.tick(T); await w.fetch(A, B, T); }
  assert.ok(w.delivered.get(B)!.map((m) => m.body).includes('break'));
});

test('ADOPT: the old row\'s queue is empty after the first tick past promotion, and adoption is idempotent', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('break'), kind: 'update', breakKind: true });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  await b.tick(0);
  assert.deepEqual((await w.stores.get(B)!.getRow(R(A)))!.out, []);
  const moved = (await w.stores.get(B)!.getRow(R(A, K2)))!.out.filter((e) => !e.marker);
  assert.equal(moved.length, 1);
  await b.tick(1);
  assert.equal((await w.stores.get(B)!.getRow(R(A, K2)))!.out.filter((e) => !e.marker).length, 1, 'a second tick adopts nothing more');
});

/** The update numbers in A's deposits to B since `from`, opened with A's current epoch under `key`. */
async function updateSeqsSent(w: ReturnType<typeof world>, a: string, b: string, key: Uint8Array, from: number): Promise<string[]> {
  const epoch = (await w.devices.get(a)!.getEpoch(R(b, key)))!;
  const seqs: string[] = [];
  for (const d of w.deposits.slice(from).filter((x) => x.from === a && x.to === b)) {
    const pt = await openBlob(deriveUpdateKey(key, a, b, epoch), d.blob);
    const inner = pt && decodeInner(pt);
    if (inner && inner.type === 'update') seqs.push(inner.seq.toString());
  }
  return seqs;
}

test('ADOPT: on promotion the adopted update goes once in that upload, never twice', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('break'), kind: 'update', breakKind: true });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  const from = w.deposits.length;
  await b.tick(10 * DAY);
  const seqs = await updateSeqsSent(w, B, A, K2, from);
  assert.equal(seqs.length, 1, `one copy of the adopted update: ${JSON.stringify(seqs)}`);
});

test('ADOPT: a current row that already has its epoch sends the adopted update in the same upload', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('break'), kind: 'update', breakKind: true });
  await w.devices.get(B)!.setEpoch(R(A, K2), EPOCH); // the current row has sent before
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  const from = w.deposits.length;
  await b.tick(1);
  assert.equal((await updateSeqsSent(w, B, A, K2, from)).length, 1, 'sent at once, not left for a later retry');
});

test('RESTORE IN A TICK: a restored phone with two pending updates resends each once in that upload, after its marker', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  w.setMailbox(false);
  await send(a, B, 'one');
  await send(a, B, 'two');
  w.setMailbox(true);
  const backup = JSON.stringify(await w.stores.get(A)!.getRow(R(B)));
  const restored = w.phone(A, () => 0);
  await w.devices.get(A)!.deleteEpoch(R(B)); // the device part did not come back
  await w.stores.get(A)!.putRow(R(B), JSON.parse(backup));
  const from = w.deposits.length;
  await restored.tick(10 * DAY);
  const seqs = await updateSeqsSent(w, A, B, PAIR, from);
  assert.equal(seqs.length, 2, `each pending update once: ${JSON.stringify(seqs)}`);
  assert.equal(new Set(seqs).size, 2);
});

for (const state of ['waiting', 'leaving'] as const) {
  test(`ADOPT: only the current row adopts; a ${state} second set never takes the current row's queue or sends`, async () => {
    const w = world();
    let now = 0;
    const b = w.phone(B, () => now);
    w.setMailbox(false);
    await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('pending'), kind: 'update', breakKind: true });
    w.setMailbox(true);
    w.keySets.set(`${B}>${A}`, { current: cur(PAIR), second: { key: K2, state, passId: PID(K2) } });
    // the second set's row exists (a frame already arrived on it), so tick visits it
    await w.stores.get(B)!.putRow(R(A, K2), { nextSeq: '1', recvEpoch: bytesToHex(EPOCH), seenEpochs: [], out: [], recvHighest: '1', held: [], ackOwedAt: null, ended: false });
    const from = w.deposits.length;
    for (let i = 1; i <= 4; i++) {
      now = i * DAY;
      await b.tick(now);
    }
    const sent = w.deposits.slice(from).filter((d) => d.from === B && d.to === A);
    assert.ok(sent.length > 0, 'the current row resends its update');
    for (const d of sent) {
      assert.equal(await openBlob(deriveRestoreKey(K2, B, A), d.blob), null, 'no marker from the second set');
    }
    assert.equal((await w.stores.get(B)!.getRow(R(A)))!.out.filter((e) => !e.marker && !e.phoneAcked).length, 1, 'the current row still holds it');
    const second = await w.stores.get(B)!.getRow(R(A, K2));
    assert.ok(!second || second.out.length === 0, "the second row's queue stays empty");
    assert.equal(await w.devices.get(B)!.getEpoch(R(A, K2)), undefined, 'no epoch drawn for the second set');
  });
}

test('ADOPT: an adopted entry that cannot be decoded is skipped, and only the adopted updates go (nothing earlier is resent)', async () => {
  const w = world();
  const b = w.phone(B, () => 0);
  await b.send({ peer: A, feature: 'line', body: new TextEncoder().encode('good'), kind: 'update', breakKind: true });
  const old = (await w.stores.get(B)!.getRow(R(A)))!;
  const good = old.out[old.out.length - 1];
  old.out = [{ ...good, seq: '0', inner: '00' }, good];
  await w.stores.get(B)!.putRow(R(A), old);
  // the new current row has sent before: one update, already phone-acked
  await w.devices.get(B)!.setEpoch(R(A, K2), EPOCH);
  await w.stores.get(B)!.putRow(R(A, K2), { nextSeq: '2', recvEpoch: null, seenEpochs: [], out: [{ ...good, seq: '1', phoneAcked: true }], recvHighest: '0', held: [], ackOwedAt: null, ended: false });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  const from = w.deposits.length;
  await b.tick(1);
  assert.deepEqual(await updateSeqsSent(w, B, A, K2, from), ['2'], 'only the decodable adopted update, renumbered');
});

/** The mode byte of every marker `from` deposited for `to` (0 re-key, 1 fresh, 2 answer), oldest first. */
async function markerModes(w: ReturnType<typeof world>, from: string, to: string, key: Uint8Array = PAIR): Promise<number[]> {
  const out: number[] = [];
  for (const blob of cellsFrom(w, from, to)) {
    const pt = await openBlob(deriveRestoreKey(key, from, to), blob);
    const inner = pt && decodeInner(pt);
    const body = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
    if (body) out.push(body[16]);
  }
  return out;
}

/** A and B have talked (first contact done, each side's first update delivered and phone-acked). */
async function talked(t: { now: number }) {
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const restored: string[] = [];
  b.onPeerRestored(async (peer) => { restored.push(peer); });
  await send(a, B, 'one');
  await w.fetch(B, A);
  await send(b, A, 'hello');
  await w.fetch(A, B);
  await a.tick(t.now); await b.tick(t.now);
  await w.fetch(A, B); await w.fetch(B, A);
  return { w, a, b, restored };
}

/** A's phone is restored: the pair key is kept, the carrier rows and device epochs are not (the vault carries keys only). */
function restoreA(w: ReturnType<typeof world>, t: { now: number }) {
  const a2 = w.phone(A, () => t.now, () => 0, false);
  const restored: string[] = [];
  a2.onPeerRestored(async (peer) => { restored.push(peer); });
  return { a2, restored };
}

test('P1 RESTORE ANSWERED: a restored phone (keys kept, rows gone) gets my answer, then my updates, including one sent before I knew', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  assert.deepEqual(restored, [], 'P3: a first contact is not a restore');
  assert.deepEqual(await markerModes(w, B, A), [1], 'B\'s own first marker only');
  const { a2 } = restoreA(w, t);
  await send(b, A, 'before-i-knew'); // sealed under B's epoch, which the restored phone no longer knows
  await w.fetch(A, B);
  assert.deepEqual(w.delivered.get(A)!.map((m) => m.body), [], 'the restored phone can open nothing');
  await send(a2, B, 'r1');
  await w.fetch(B, A);
  assert.deepEqual(restored, [], 'not reported on arrival');
  assert.equal((await w.stores.get(B)!.getRow(R(A)))!.answerOwed, true);
  await b.tick(t.now);
  assert.deepEqual(restored, [A], 'reported once, with its answer');
  assert.deepEqual(await markerModes(w, B, A), [1, 2], 'one answer, mode 2');
  await w.fetch(A, B);
  await send(b, A, 'after');
  await w.fetch(A, B);
  assert.deepEqual(w.delivered.get(A)!.map((m) => m.body), ['before-i-knew', 'after']);
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'r1');
});

test('P2 an answer is never answered back and is never a restore', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  const { a2, restored } = restoreA(w, t);
  await send(a2, B, 'r1');
  await w.fetch(B, A);
  await b.tick(t.now);
  await w.fetch(A, B);
  await a2.tick(t.now);
  assert.deepEqual(restored, [], 'the restored phone sees an answer, not a restore');
  assert.notEqual((await w.stores.get(A)!.getRow(R(B)))!.answerOwed, true);
  assert.deepEqual(await markerModes(w, A, B), [1, 1], 'A\'s markers: its first contact and its restore; no answer from A');
});

test('P4 BOTH RESTORE AT ONCE: no loop, and both directions deliver', async () => {
  const t = { now: 0 };
  const { w } = await talked(t);
  const a2 = w.phone(A, () => t.now, () => 0, false);
  const b2 = w.phone(B, () => t.now, () => 0, false);
  await send(a2, B, 'from-a'); await send(b2, A, 'from-b');
  for (let i = 0; i < 3; i++) {
    await w.fetch(B, A); await w.fetch(A, B);
    await a2.tick(t.now); await b2.tick(t.now);
  }
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'from-a');
  assert.equal(w.delivered.get(A)!.at(-1)!.body, 'from-b');
  assert.ok(!(await markerModes(w, A, B)).includes(2) && !(await markerModes(w, B, A)).slice(1).includes(2), 'neither holds the other\'s old epoch: no answers, no ping-pong');
});

test('P5 a marker whose mode byte is changed in transit fails to open and changes nothing (the byte is inside the seal)', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'r1');
  const blobs = cellsFrom(w, A, B);
  const marker = blobs.at(-2)!;
  const before = JSON.stringify(await w.stores.get(B)!.getRow(R(A)));
  for (const at of [marker.length - 17, Math.floor(marker.length / 2), 40]) {
    const bent = marker.slice(); bent[at] ^= 0x01;
    assert.equal(await b.receive(A, bent, t.now), 'refused');
  }
  assert.equal(JSON.stringify(await w.stores.get(B)!.getRow(R(A))), before);
  assert.deepEqual(restored, []);
});

test('P6 at most RESTORE_ANSWERS_PER_DAY answers a day per contact; the next one waits and goes when the day allows', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  let last = restoreA(w, t);
  for (let i = 0; i < RESTORE_ANSWERS_PER_DAY + 1; i++) {
    t.now += 1000;
    last = restoreA(w, t);
    const { a2 } = last;
    await send(a2, B, `r${i}`);
    await w.fetch(B, A);
    await b.tick(t.now);
  }
  assert.equal(restored.length, RESTORE_ANSWERS_PER_DAY, 'reports follow answers: two today, not three');
  assert.deepEqual((await markerModes(w, B, A)).filter((m) => m === 2).length, RESTORE_ANSWERS_PER_DAY, 'two answers today');
  assert.equal((await w.stores.get(B)!.getRow(R(A)))!.answerOwed, true, 'the third waits');
  t.now += DAY;
  await b.tick(t.now);
  assert.equal((await markerModes(w, B, A)).filter((m) => m === 2).length, RESTORE_ANSWERS_PER_DAY + 1, 'and goes the next day');
  assert.equal(restored.length, RESTORE_ANSWERS_PER_DAY + 1, 'reported with it');
  assert.notEqual((await w.stores.get(B)!.getRow(R(A)))!.answerOwed, true);
  // The last restored phone takes every answer: after the first it holds B's epoch, so each later answer replaces an epoch it held.
  await w.fetch(A, B);
  await last.a2.tick(t.now);
  assert.deepEqual(last.restored, [], 'an answer replacing an epoch I held is still not a restore');
  assert.ok(!(await markerModes(w, A, B)).includes(2), 'no answer back: no ping-pong');
});

test('P8 a re-delivered restore marker is acked again only: no second answer, no second notice', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'r1');
  const marker = cellsFrom(w, A, B).at(-2)!;
  await w.fetch(B, A);
  await b.tick(t.now);
  assert.equal(await b.receive(A, marker, t.now), 'duplicate');
  await b.tick(t.now);
  assert.deepEqual(restored, [A]);
  assert.equal((await markerModes(w, B, A)).filter((m) => m === 2).length, 1);
});

test('P3 a re-key marker replaces an epoch I held, but it is not a restore: no answer, no notice', async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  const restored: string[] = [];
  b.onPeerRestored(async (peer) => { restored.push(peer); });
  await send(a, B, 'one');
  await w.devices.get(A)!.set(sealKeyId(deriveUpdateKey(PAIR, A, B, EPOCH)), MAX_SEALS_PER_KEY);
  await send(a, B, 'two');
  await w.fetch(B, A);
  await b.tick(0);
  assert.deepEqual(await markerModes(w, A, B), [0], 'A re-keyed');
  assert.deepEqual(restored, []);
  assert.deepEqual(await markerModes(w, B, A), [], 'B did not answer');
  assert.notEqual((await w.stores.get(B)!.getRow(R(A)))!.answerOwed, true);
});

test('P9 ANNOUNCE: a restored phone with nothing to send announces itself at once; the contact answers and its updates reach it', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  assert.equal(await a2.announce(B, t.now), true);
  assert.equal(await a2.announce(B, t.now), false, 'once: it holds an epoch now');
  assert.deepEqual(await markerModes(w, A, B), [1, 1]);
  await w.fetch(B, A);
  await b.tick(t.now);
  assert.deepEqual(restored, [A]);
  await w.fetch(A, B);
  await send(b, A, 'welcome back');
  await w.fetch(A, B);
  assert.deepEqual(w.delivered.get(A)!.map((m) => m.body), ['welcome back']);
  const fresh = w.phone(C, () => t.now, () => 0);
  assert.equal(await fresh.announce(A, t.now), false, 'a phone that kept its epoch sends nothing');
  w.keySets.set(`${A}>${D}`, null);
  assert.equal(await a2.announce(D, t.now), false, 'no key held: nothing');
});

test('P10 ANNOUNCE is safe: keys not readable yet = false and nothing sent (N2); a crash after the epoch but before the row re-announces (N3)', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const { a2 } = restoreA(w, t);
  const sentBefore = w.deposits.length;
  w.keysLocked.add(A);
  assert.equal(await a2.announce(B, t.now), false, 'unreadable keys: false, never a throw');
  assert.equal(w.deposits.length, sentBefore, 'nothing sent');
  w.keysLocked.delete(A);
  assert.equal(await a2.announce(B, t.now), true);
  await w.stores.get(A)!.deleteRow(R(B)); // crash: the epoch was saved, the row never was
  assert.equal(await a2.announce(B, t.now), true, 'drawn again, so a marker leaves');
  assert.equal(await a2.announce(B, t.now), false, 'and no third');
  await w.fetch(B, A);
  await b.tick(t.now);
  // Here the first marker did leave before the row was dropped, so two fresh markers arrive before one answer: they wait
  // together and are answered (and reported) once.
  assert.deepEqual(restored, [A]);
});

test('P11 FIVE fresh markers in a day = two answers and two reports, not five (a contact cannot make every feature resend at will)', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  for (let i = 0; i < 5; i++) {
    t.now += 1000;
    const { a2 } = restoreA(w, t);
    await send(a2, B, `r${i}`);
    await w.fetch(B, A);
    await b.tick(t.now);
  }
  assert.equal(restored.length, 2);
  assert.equal((await markerModes(w, B, A)).filter((m) => m === 2).length, 2);
});

test('P12 an ended contact never gets a fresh marker after the owner restores: announce on an ended row = false, nothing deposited', async () => {
  const t = { now: 0 };
  const { w } = await talked(t);
  const { a2 } = restoreA(w, t);
  await w.stores.get(A)!.putRow(R(B), { nextSeq: '1', recvEpoch: null, seenEpochs: [], out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });
  await a2.endPeer(B);
  assert.equal((await w.stores.get(A)!.getRow(R(B)))?.ended ?? true, true, 'the row is ended (or gone)');
  await w.devices.get(A)!.deleteEpoch(R(B));
  const before = w.deposits.length;
  assert.equal(await a2.announce(B, t.now), false);
  assert.equal(w.deposits.length, before, 'nothing deposited');
});

test('P13 MID KEY CHANGE: a restore that lands on my WAITING set is answered (and reported) once that set becomes current', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  // The contact restored onto a new key K2; I hold K2 only as a waiting set so far.
  w.keySets.set(`${B}>${A}`, { current: cur(PAIR), second: { key: K2, state: 'waiting', passId: PID(K2) } });
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: null });
  const { a2 } = restoreA(w, t);
  // A has never talked under K2: give its K2 row an epoch history on my side by a first marker, then restore again.
  await send(a2, B, 'k2-first');
  await w.fetch(B, A);
  const { a2: a3 } = restoreA(w, t);
  w.keySets.set(`${A}>${B}`, { current: cur(K2), second: null });
  await send(a3, B, 'k2-restored');
  await w.fetch(B, A);
  await b.tick(t.now);
  assert.deepEqual(restored, [], 'a waiting set sends nothing, so no answer yet');
  assert.equal((await w.stores.get(B)!.getRow(R(A, K2)))!.answerOwed, true, 'the flag waits on that row');
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  await b.tick(t.now);
  assert.deepEqual(restored, [A], 'answered and reported once the set is current');
  assert.ok((await markerModes(w, B, A, K2)).includes(2), 'the answer is sealed under K2');
});

test('P14 a restore onto the key I am LEAVING (backup older than our last pass exchange): reported once as relink-needed, never answered', async () => {
  const t = { now: 0 };
  const { w, b, restored } = await talked(t);
  const relink: string[] = [];
  b.onRelinkNeeded(async (peer) => { relink.push(peer); });
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  for (let i = 0; i < 2; i++) {
    const { a2 } = restoreA(w, t); // its backup holds only PAIR
    await send(a2, B, `old-key-${i}`);
    await w.fetch(B, A);
    await b.tick(t.now);
  }
  assert.deepEqual(relink, [A], 'once, however many such restores');
  assert.notEqual((await w.stores.get(B)!.getRow(R(A, PAIR)))!.answerOwed, true, 'no answer left owed on the leaving row');
  assert.deepEqual(restored, [], 'not a restore the features can serve');
  assert.ok(!(await markerModes(w, B, A, PAIR)).slice(1).includes(2) && !(await markerModes(w, B, A, K2)).includes(2), 'no answer under either key');
});

test('P15 RELINK NEEDED is standing: survives a restart and the leaving set ending; an old-set proof never clears it; a proof under another key does; a failed read = true', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  assert.equal(await b.relinkNeeded(A), false);
  const { a2 } = restoreA(w, t); // holds only PAIR
  await send(a2, B, 'old-key'); // its marker AND an update under the old set
  await w.fetch(B, A);
  assert.equal(await b.relinkNeeded(A), true, 'set on arrival, before any tick');
  await send(a2, B, 'old-key-2');
  await w.fetch(B, A);
  assert.equal(await b.relinkNeeded(A), true, 'more under the old set never clears it');
  const b2 = w.phone(B, () => t.now, () => 0, false, true);
  assert.equal(await b2.relinkNeeded(A), true, 'survives a restart');
  await b2.endSet(A, pairKeyId(PAIR));
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: null });
  assert.equal(await b2.relinkNeeded(A), true, 'survives the leaving set ending');
  const store = w.stores.get(B)!;
  const real = store.getRelink;
  store.getRelink = async () => { throw new Error('unreadable'); };
  assert.equal(await b2.relinkNeeded(A), true, 'a failed read = true (fail closed)');
  store.getRelink = real;
  // A new pass exchange: both now hold K3; the contact's first frame under it proves the new set.
  const K3 = new Uint8Array(32).fill(0x0b); // distinct from PAIR (9) and K2 (7)
  w.keySets.set(`${B}>${A}`, { current: cur(K3), second: null });
  w.keySets.set(`${A}>${B}`, { current: cur(K3), second: null });
  await send(a2, B, 'new-key');
  await w.fetch(B, A);
  assert.equal(await b2.relinkNeeded(A), false, 'cleared by a proof under another key');
  assert.equal(w.delivered.get(B)!.at(-1)!.body, 'new-key');
});

test('P16 ending a contact clears its relink flag: nothing is left behind, and a later re-add starts clean', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'old-key');
  await w.fetch(B, A);
  assert.equal(await b.relinkNeeded(A), true);
  await b.endPeer(A);
  assert.equal(await b.relinkNeeded(A), false);
  assert.equal(await w.stores.get(B)!.getRelink(A), null, 'no stored flag for the ended contact');
});

test('P17 a subscriber that throws stops nothing: other contacts still get their updates in that tick, the answer goes once, and nothing is left owed', async () => {
  const t = { now: 0 };
  const { w, b } = await talked(t);
  b.onPeerRestored(async () => { throw new Error('feature broken'); });
  b.onRelinkNeeded(async () => { throw new Error('feature broken'); });
  const { a2 } = restoreA(w, t);
  await send(a2, B, 'r1');
  await w.fetch(B, A);
  w.setMailbox(false);
  await send(b, C, 'to-c'); // another contact's update: the mailbox missed it, so it is due again in the same tick
  w.setMailbox(true);
  const toC = () => w.deposits.filter((d) => d.from === B && d.to === C).length;
  const before = toC();
  await b.tick(t.now + 60 * 60 * 1000);
  assert.ok(toC() > before, 'the tick ran to the end: the other contact\'s resend went');
  assert.equal((await markerModes(w, B, A)).filter((m) => m === 2).length, 1, 'the answer went');
  const row = (await w.stores.get(B)!.getRow(R(A)))!;
  assert.notEqual(row.answerOwed, true, 'nothing left owed');
  assert.equal(row.out.filter((e) => e.marker === 'answer').length, 1, 'the stored row holds the answer marker (sealed from the device epoch)');
  assert.equal(row.answersAt?.length, 1, 'the daily cap counted it');
  const epoch = bytesToHex((await w.devices.get(B)!.getEpoch(R(A)))!);
  await b.tick(t.now + 2 * 60 * 60 * 1000);
  assert.equal(bytesToHex((await w.devices.get(B)!.getEpoch(R(A)))!), epoch, 'a second tick draws no new epoch');
  assert.equal((await markerModes(w, B, A)).filter((m) => m === 2).length, 1, 'and sends no second answer');
});

test('P18 a relink read that throws during a proof does not lose the proof: it is noted on the next frame', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  w.phone(B, () => t.now, () => 0, false);
  const store = w.stores.get(B)!;
  const real = store.getRelink;
  let fail = true;
  store.getRelink = async (peer) => { if (fail) { fail = false; throw new Error('unreadable'); } return real(peer); };
  await send(a, B, 'one');
  await w.fetch(B, A).catch(() => undefined); // the first frame's proof read throws
  await send(a, B, 'two');
  await w.fetch(B, A);
  assert.equal(w.proved.filter((p) => p.me === B && p.peer === A).length, 1, 'proved once, on the next frame');
});

test('P19 a restore stranded on a leaving key whose first proof was lost (read failed): the restore frame proves the key but never clears the flag', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const store = w.stores.get(B)!;
  const real = store.getRelink;
  let fail = true;
  store.getRelink = async (peer) => { if (fail) { fail = false; throw new Error('unreadable'); } return real(peer); };
  await send(a, B, 'one');
  await w.fetch(B, A).catch(() => undefined); // B holds A's epoch on PAIR, but the proof read threw: PAIR is not yet proved
  w.keySets.set(`${B}>${A}`, { current: cur(K2), second: { key: PAIR, state: 'leaving', passId: PID(PAIR) } });
  const { a2 } = restoreA(w, t); // A's backup holds only PAIR
  await send(a2, B, 'old-key');
  await w.fetch(B, A);
  await b.tick(t.now);
  assert.equal(await b.relinkNeeded(A), true, 'the frame that stranded the contact proves PAIR, and must not clear the flag it set');
});
