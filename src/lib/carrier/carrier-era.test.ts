// src/lib/carrier/carrier-era.test.ts
// The order a contact's updates reach a feature in, (era, seq), across what deletes or ends a row: a key set that ends before the next
// set's row has taken anything, and a contact removed and added again. The era a contact's rows have taken is kept per contact (the era
// floor), so a new row starts above it; a floor that can't be read stops only that contact's take, never another's, and is counted.
// Run: npx tsx --test src/lib/carrier/carrier-era.test.ts   (CARRIER_STORE=sealed runs it over the sealed store)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pairKeyId } from './update-seal';
import { CarrierEraFloorUnreadableError, CarrierRowUnreadableError, FLOOR_FAILS_BEFORE_NOTICE, type CarrierKeySets, type ResetHeld, type UpdateCarrier } from './update-carrier';
import { A, B, C, PAIR, K2, R, cur, world } from './update-carrier-test-kit';

type World = ReturnType<typeof world>;

const enc = (text: string) => new TextEncoder().encode(text);
const dec = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const OLD = pairKeyId(PAIR);

/** What a phone's 'note' handler was handed, in order: the text with its (era, seq). */
function notes(c: UpdateCarrier): { text: string; era: number; seq: bigint; peer: string }[] {
  const got: { text: string; era: number; seq: bigint; peer: string }[] = [];
  c.onDeliver('note', async (m) => {
    got.push({ text: dec(m.body), era: m.era, seq: m.seq, peer: m.peer });
  });
  return got;
}
const note = (c: UpdateCarrier, peer: string, text: string) => c.send({ peer, kind: 'update', feature: 'note', body: enc(text) });

async function keys(w: World, c: UpdateCarrier, me: string, peer: string, sets: CarrierKeySets | null): Promise<void> {
  w.keySets.set(`${me}>${peer}`, sets);
  await c.keysChanged(peer);
}

/**
 * Hands a phone every cell waiting in its box, each with its sender. A cell whose row is in doubt stays in the box, as an unacked cell stays at the
 * relay, and the other cells are still handed over (the kit's fetch would drop the rest of the box on the first throw).
 */
async function fetchAll(w: World, me: string, c: UpdateCarrier, at: number): Promise<void> {
  const kept: Uint8Array[] = [];
  for (const blob of w.boxes.get(me) ?? []) {
    const from = w.deposits.find((d) => d.to === me && d.blob === blob)!.from;
    try {
      await c.receive(from, blob, at);
    } catch (e) {
      if (!(e instanceof CarrierRowUnreadableError)) throw e;
      kept.push(blob);
    }
  }
  w.boxes.set(me, kept);
}

/** Ticks every phone and hands over what waits between them, until two rounds in a row deposit nothing; then once more a day later. */
async function pump(w: World, phones: [string, UpdateCarrier][], t: { now: number }): Promise<void> {
  for (const step of [0, 61_000, 24 * 3_600_000]) {
    t.now += step;
    let quiet = 0;
    for (let round = 0; quiet < 2 && round < 40; round++) {
      const before = w.deposits.length;
      for (const [, c] of phones) await c.tick(t.now);
      for (const [me, c] of phones) await fetchAll(w, me, c, t.now);
      quiet = w.deposits.length === before ? quiet + 1 : 0;
    }
  }
}

/** True when (era, seq) of `later` is above that of `earlier`: the order a feature may rely on. */
const above = (later: { era: number; seq: bigint }, earlier: { era: number; seq: bigint }) => later.era > earlier.era || (later.era === earlier.era && later.seq > earlier.seq);

test('E-SET a key set that ends BEFORE the next set\'s row has taken anything: what the contact sends under the new set reaches the feature above everything the ended row handed over, never at the same or a lower (era, seq)', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const got = notes(b);
  await note(a, B, 'one');
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['one']);
  // A pass exchange: both phones move to the new key, and the old set ends on the receiving phone before its new row takes anything.
  await keys(w, b, B, A, { current: cur(K2), second: null });
  await b.endSet(A, OLD);
  assert.equal(await w.stores.get(B)!.getRow(R(A)), undefined, 'the ended set\'s row is gone');
  await keys(w, a, A, B, { current: cur(K2), second: null });
  await a.endSet(B, OLD);
  await note(a, B, 'two');
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['one', 'two'], 'it arrives');
  assert.ok(above(got[1], got[0]), `"two" at (${got[1].era}, ${got[1].seq}) is above "one" at (${got[0].era}, ${got[0].seq})`);
  assert.ok((await w.stores.get(B)!.getEraFloor!(A)) >= got[1].era, 'the floor covers the era the new row took');
});

test('E-REMOVE a contact removed and added again (a new pass exchange): the order does not go back, and the floor outlives the Remove', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const got = notes(b);
  await note(a, B, 'before');
  await pump(w, [[A, a], [B, b]], t);
  const floor = await w.stores.get(B)!.getEraFloor!(A);
  assert.ok(floor >= got[0].era && floor > 0);
  await b.endPeer(A); // removed
  assert.equal(await w.stores.get(B)!.getEraFloor!(A), floor, 'a Remove keeps the floor');
  // Added again: a new pass exchange; the removed link's key is gone on both phones.
  await keys(w, b, B, A, { current: cur(K2), second: null });
  await keys(w, a, A, B, { current: cur(K2), second: null });
  await a.endSet(B, OLD);
  await note(a, B, 'after');
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['before', 'after'], 'what is sent after the new link arrives');
  assert.ok(above(got[1], got[0]), `"after" at (${got[1].era}, ${got[1].seq}) is above "before" at (${got[0].era}, ${got[0].seq})`);
});

test('E-UNREADABLE a floor that can\'t be read stops ONLY that contact\'s take: another contact\'s take on the same phone runs, the fault is counted, nothing is read as 0, and the contact\'s update arrives once the floor reads again', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const c = w.phone(C, () => t.now, () => 0, false);
  const got = notes(b);
  const store = w.stores.get(B)!;
  const real = store.getEraFloor!.bind(store);
  let broken = true;
  store.getEraFloor = async (peer) => {
    if (broken && peer === A) throw new CarrierEraFloorUnreadableError();
    return real(peer);
  };
  await note(a, B, 'from a');
  await note(c, B, 'from c');
  await pump(w, [[A, a], [B, b], [C, c]], t);
  assert.deepEqual(got.map((x) => x.text), ['from c'], 'the other contact\'s update arrives; this one waits');
  assert.ok(b.eraFloorFaults() > 0, 'the fault is counted');
  assert.equal((await store.getRow(R(A)))?.recvEpoch ?? null, null, 'nothing of the take was stored for the contact whose floor failed');
  broken = false;
  await pump(w, [[A, a], [B, b], [C, c]], t);
  assert.deepEqual(got.map((x) => x.text).sort(), ['from a', 'from c'], 'once it reads, the waiting update arrives');
});

test('E-WRITE-FAILS a floor that cannot be RAISED (the write fails, the floor itself reads) stops only that take: the row keeps its own epoch, nothing is reset or told to forget, and the update arrives when the marker is handed over again', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const got = notes(b);
  const told: string[] = [];
  b.onRowReset(async (peer) => {
    told.push(peer);
  });
  const store = w.stores.get(B)!;
  const real = store.setEraFloor!.bind(store);
  let fails = 1;
  store.setEraFloor = async (peer, era) => {
    if (fails > 0 && peer === A) {
      fails -= 1;
      throw new Error('disk');
    }
    return real(peer, era);
  };
  await note(a, B, 'from a');
  let threw = false;
  for (let round = 0; round < 10 && fails > 0; round++) {
    t.now += 1_000;
    await a.tick(t.now);
    await b.tick(t.now);
    for (const [me, c] of [[A, a], [B, b]] as const) {
      try {
        await fetchAll(w, me, c, t.now); // a throw leaves the whole box at the relay
      } catch (e) {
        if (!(e instanceof Error) || e.message !== 'disk') throw e;
        threw = true;
      }
    }
  }
  assert.ok(threw && fails === 0, 'the floor write failed once, inside a take');
  const row = (await store.getRow(R(A)))!;
  assert.ok(row.myEpoch, 'the row keeps its own epoch');
  assert.equal(row.recvEpoch, null, 'nothing of the take was stored');
  assert.deepEqual(told, [], 'nothing was reset, no feature was told to forget');
  assert.ok(b.eraFloorFaults() > 0, 'the fault is counted');
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['from a'], 'the update arrives once the marker is handed over again');
  assert.equal((await store.getRow(R(A)))!.myEpoch, row.myEpoch, 'under the epoch the row always had');
});

test('E-ABSENT a floor that reads as ABSENT while the contact\'s row lives (storage evicted it, or it was deleted by hand) is never taken as the order: after the contact restores, the row\'s next take is above its own era', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const got = notes(b);
  await note(a, B, 'before');
  await pump(w, [[A, a], [B, b]], t);
  const store = w.stores.get(B)!;
  const before = (await store.getRow(R(A)))!.era ?? 0;
  store.getEraFloor = async () => 0; // the floor is gone; the row is not
  const a2 = w.phone(A, () => t.now, () => 0, false); // the contact's phone restored: keys kept, rows gone
  await note(a2, B, 'after');
  await pump(w, [[A, a2], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['before', 'after']);
  assert.ok(got[1].era > before, `the take after the restore is above the row's own era: ${got[1].era} after ${before}`);
  assert.ok(above(got[1], got[0]), 'and above everything handed over before it');
});

test('E-NOTICE a take that keeps failing on the floor write is told once through onResetHeld (\'floor\'), never only counted; once a take goes through, a later run of failures is told again', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now, () => 0, false);
  const b = w.phone(B, () => t.now, () => 0, false);
  const got = notes(b);
  const helds: ResetHeld[] = [];
  b.onResetHeld(async (why) => {
    helds.push(why);
  });
  const store = w.stores.get(B)!;
  const real = store.setEraFloor!.bind(store);
  let broken = true;
  store.setEraFloor = async (peer, era) => {
    if (broken) throw new Error('disk');
    return real(peer, era);
  };
  await note(a, B, 'waits');
  for (let round = 0; round < 3 * FLOOR_FAILS_BEFORE_NOTICE; round++) {
    t.now += 1_000;
    await a.tick(t.now);
    await b.tick(t.now);
    for (const [me, c] of [[A, a], [B, b]] as const) await fetchAll(w, me, c, t.now).catch(() => undefined);
  }
  assert.ok(b.eraFloorFaults() >= FLOOR_FAILS_BEFORE_NOTICE, `the take failed at least ${FLOOR_FAILS_BEFORE_NOTICE} times: ${b.eraFloorFaults()}`);
  assert.deepEqual(helds, ['floor'], 'told once for the run of failures');
  broken = false;
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['waits'], 'the take goes through once the write does');
  // The contact restores: its new epoch needs a new take, and that take fails again, as many times.
  broken = true;
  const a2 = w.phone(A, () => t.now, () => 0, false);
  await note(a2, B, 'after the restore');
  for (let round = 0; round < 3 * FLOOR_FAILS_BEFORE_NOTICE; round++) {
    t.now += 1_000;
    await a2.tick(t.now);
    await b.tick(t.now);
    for (const [me, c] of [[A, a2], [B, b]] as const) await fetchAll(w, me, c, t.now).catch(() => undefined);
  }
  assert.deepEqual(helds, ['floor', 'floor'], 'a new run of failures after one went through is told again');
  broken = false;
  await pump(w, [[A, a2], [B, b]], t);
  assert.deepEqual(got.map((x) => x.text), ['waits', 'after the restore']);
});
