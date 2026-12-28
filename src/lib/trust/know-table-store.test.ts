import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import type { KnowKV, KnowSealer } from './know-session-store';
import { createSealedKnowTableStore, KnowTableError, KnowTableUnreadableError } from './know-table-store';
import { KNOW_SLOT_BYTES, KnowSlotError, myKnowSlot } from './know-slot';
import { createKnowTies } from './know-ties';
import { decodeKnowTable, encodeKnowTable } from './know-tables';

const owner = 'ab'.repeat(32), low = '12'.repeat(32), high = 'fe'.repeat(32);
const rowIdOf = async (contact: string) => createHmac('sha256', 'fixture').update(contact).digest('hex');
const at = (seq: number, era = 0) => ({ era, seq: BigInt(seq) });
// Every place differs in its first and its last bytes, as halves and padding do.
const placesOf = (fill: number, places = 240) => {
  const bytes = new Uint8Array(places * KNOW_SLOT_BYTES).fill(fill);
  for (let i = 0; i < places; i++) for (const at of [0, 30]) bytes.set([i >> 8, i & 255], i * KNOW_SLOT_BYTES + at);
  return bytes;
};
const edition = new Uint8Array(16).fill(0xed);
// The one byte form the store keeps: edition | size | places.
const table = (fill: number, places = 240) => encodeKnowTable({ edition, places: placesOf(fill, places) });
// Tables are compared by length and digest: a failing deepEqual over this many bytes can stall the runner.
const same = (a: Uint8Array | null, b: Uint8Array | null) => a === null || b === null ? a === b
  : a.length === b.length && createHmac('sha256', 'cmp').update(a).digest('hex') === createHmac('sha256', 'cmp').update(b).digest('hex');

async function world() {
  const rows = new Map<string, string>();
  let swaps = 0;
  const kv: KnowKV = {
    async get(key) { return rows.get(key); },
    async swap(key, expected, next) {
      swaps++;
      if (rows.get(key) !== expected) return false;
      if (next === undefined) rows.delete(key);
      else rows.set(key, next);
      return true;
    },
    async keys() { return [...rows.keys()]; }, // even a wider listing cannot widen a wipe
  };
  const secret = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const encode = (s: string) => new TextEncoder().encode(s);
  const state = { locked: false, onRefuse: null as null | (() => void), onOpen: null as null | (() => void) };
  const sealer: KnowSealer = {
    async seal(aad, value) {
      const iv = randomBytes(12);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(aad) }, secret, encode(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(cipher)]).toString('base64');
    },
    async open(aad, blob) {
      state.onOpen?.();
      if (state.locked) { state.onRefuse?.(); throw new Error('locked'); }
      const bytes = Buffer.from(blob, 'base64');
      const plain = await crypto.subtle.decrypt({
        name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encode(aad),
      }, secret, bytes.subarray(12));
      return JSON.parse(new TextDecoder().decode(plain));
    },
  };
  const deps = { owner, kv, sealer, rowIdOf, unlocked: () => !state.locked };
  return { rows, deps, state, store: createSealedKnowTableStore(deps), swaps: () => swaps };
}

test('only a higher carrier position writes, including a newer unchanged table', async () => {
  const { store, swaps, rows } = await world();
  const a = table(1), b = table(2);
  assert.equal(await store.open(low), 'opened');
  assert.equal(await store.take(low, a, at(9, 1)), 'stored');
  const before = [...rows];
  assert.equal(await store.take(low, b, at(999)), 'ignored');
  assert.equal(await store.take(low, b, at(8, 1)), 'ignored');
  assert.equal(await store.take(low, a, at(9, 1)), 'again');
  assert.equal(await store.take(low, b, at(9, 1)), 'ignored');
  assert.equal(swaps(), 2);
  assert.deepEqual([...rows], before);
  assert.equal(await store.take(low, a, at(10, 1)), 'same');
  assert.equal(await store.take(low, b, at(10, 1)), 'ignored');
  const big = BigInt('18446744073709551616');
  assert.equal(await store.take(low, b, { era: 1, seq: big }), 'stored');
  assert.equal(await store.take(low, a, { era: 1, seq: big + BigInt(1) }), 'stored');
  assert.equal(await store.take(low, b, at(0, 2)), 'stored');
  assert.equal(swaps(), 6);
  const [none, held] = await store.all([high, low]);
  assert.ok(none === null && same(held, b));
  await store.forgetOrder(low);
  assert.ok(same(await store.tableOf(low), b));
  await store.forgetOrder(low);
  await store.forgetOrder(high);
  assert.equal(swaps(), 7);
  assert.equal(await store.take(low, a, at(0)), 'stored');
  assert.ok(same(await store.tableOf(low), a));
});

test('racing takes retry against the exact blob and the newer position wins in either order', async () => {
  for (const first of [2, 3]) {
    const { store, deps, rows, swaps } = await world();
    const second = 5 - first;
    await store.open(low);
    await store.take(low, table(1), at(1));
    const held = [...rows.values()][0];
    const swap = deps.kv.swap;
    const seen: (string | undefined)[] = [];
    deps.kv.swap = async (key, expected, next) => {
      seen.push(expected);
      if (seen.length === 1) await store.take(low, table(second), at(second));
      return swap(key, expected, next);
    };
    const result = await store.take(low, table(first), at(first));
    assert.deepEqual(seen.slice(0, 2), [held, held]);
    assert.equal(result, first === 3 ? 'stored' : 'ignored');
    assert.equal(swaps(), first === 3 ? 5 : 4);
    assert.ok(same(await store.tableOf(low), table(3)));
    deps.kv.swap = async () => false;
    await assert.rejects(store.take(low, table(4), at(4)), { code: 'contention' });
    await assert.rejects(store.forgetOrder(low), { code: 'contention' });
    await assert.rejects(store.forget(low), { code: 'contention' });
  }
});

test('unreadable rows stop reads and updates but can always be forgotten or wiped', async () => {
  const { store, rows, deps, swaps } = await world();
  await store.open(low);
  await store.take(low, table(1), at(1));
  const [key] = rows.keys();
  const aad = 'know-table:' + owner + ':' + await rowIdOf(low);
  const valid = { v: 1, table: Buffer.from(table(1)).toString('hex'), at: { era: 0, seq: '1' } };
  for (const row of [null, { ...valid, v: 2 }, { ...valid, table: 'aa' }, { ...valid, table: Buffer.from(placesOf(1)).toString('hex') }, { ...valid, extra: 1 },
    { ...valid, at: { era: 1, seq: '01' } }, { ...valid, at: { era: -1, seq: '1' } }]) {
    rows.set(key, await deps.sealer.seal(aad, row));
    await assert.rejects(store.tableOf(low), KnowTableUnreadableError);
  }
  rows.set(key, 'unreadable');
  await assert.rejects(store.all([high, low]), KnowTableUnreadableError);
  await assert.rejects(store.take(low, table(2), at(2)), KnowTableUnreadableError);
  await assert.rejects(store.forgetOrder(low), KnowTableUnreadableError);
  await assert.rejects(store.open(low), KnowTableUnreadableError);
  await assert.rejects(store.drop(low, at(2)), KnowTableUnreadableError);
  await assert.rejects(store.reset(low), KnowTableUnreadableError);
  await assert.rejects(store.rowOf(low), KnowTableUnreadableError);
  assert.equal(swaps(), 2);
  await store.forget(low);
  assert.equal(await store.tableOf(low), null);
  await store.open(high);
  await store.take(high, table(3), at(3));
  rows.set(key, 'still unreadable');
  const elsewhere = ['know_held:' + owner + ':other', 'know_table:' + high + ':other'];
  for (const k of elsewhere) rows.set(k, 'outside');
  deps.sealer.open = async () => { throw new Error('locked'); };
  await store.wipeAll();
  assert.deepEqual([...rows.keys()], elsewhere);
});

test('a sealed table cannot move to another contact or owner', async () => {
  const { store, rows, deps } = await world();
  await store.open(low);
  await store.take(low, table(0xab), at(1));
  const [[key, blob]] = rows;
  assert.equal(key, 'know_table:' + owner + ':' + await rowIdOf(low));
  assert.ok(!key.includes(low) && !blob.includes(low));
  const aad = 'know-table:' + owner + ':' + await rowIdOf(low);
  assert.ok(await deps.sealer.open(aad, blob));
  assert.ok(!Buffer.from(blob, 'base64').toString('hex').includes('ab'.repeat(16)));
  rows.set('know_table:' + owner + ':' + await rowIdOf(high), blob);
  await assert.rejects(store.tableOf(high), KnowTableUnreadableError);
  rows.set('know_table:' + high + ':' + await rowIdOf(low), blob);
  await assert.rejects(createSealedKnowTableStore({ ...deps, owner: high }).tableOf(low), KnowTableUnreadableError);
});

test('only the five complete table sizes are accepted, invalid input leaves the previous state intact', async () => {
  const { store, swaps } = await world();
  const index = createKnowTies();
  await store.open(low);
  for (const places of [240, 480, 960, 1920, 3840]) {
    const bytes = table(1, places);
    assert.equal(await store.take(low, bytes, at(places)), 'stored');
    assert.ok(same(await store.tableOf(low), bytes));
    index.setTable(low, decodeKnowTable(bytes).places);
  }
  const repeated = placesOf(2);
  repeated.copyWithin(KNOW_SLOT_BYTES, 0, KNOW_SLOT_BYTES);
  // A head with any size in it, in front of places that are not a table of that size.
  const headed = (places: Uint8Array, size = places.length / KNOW_SLOT_BYTES) => {
    const out = new Uint8Array(18 + places.length);
    out.set(edition);
    new DataView(out.buffer).setUint16(16, size, false);
    out.set(places, 18);
    return out;
  };
  for (const bad of [repeated, placesOf(2, 0), placesOf(2, 239), placesOf(2, 241), placesOf(2, 256), placesOf(2, 1921), placesOf(2, 3841), placesOf(2, 7680), placesOf(2).slice(1),
    new Uint8Array(KNOW_SLOT_BYTES * 480 + 1), new Uint16Array(KNOW_SLOT_BYTES * 240) as never, null as never]) {
    const form = bad instanceof Uint8Array ? headed(bad) : bad;
    await assert.rejects(store.take(low, form, at(3000)), { name: 'KnowTableError', code: 'bad-table' });
    assert.throws(() => index.setTable(low, bad), KnowTableError);
  }
  // The bare places without their head, a head that names another size, and a cut form are no table either.
  for (const bad of [placesOf(2), headed(placesOf(2), 480), table(2).slice(0, -1), table(2).slice(1)]) {
    await assert.rejects(store.take(low, bad, at(3000)), { name: 'KnowTableError', code: 'bad-table' });
  }
  for (const bad of [at(-1), at(0, -1), at(0, 1.5), { era: 0, seq: 1 } as never]) {
    await assert.rejects(store.take(low, table(2), bad), { code: 'bad-position' });
  }
  assert.equal(swaps(), 6);
  assert.ok(same(await store.tableOf(low), table(1, 3840)));
});

test('validation and adapter failures disclose no inputs in errors or logs', async t => {
  const { store, deps } = await world();
  const index = createKnowTies();
  const logs = (['log', 'debug', 'info', 'warn', 'error'] as const).map(level => t.mock.method(console, level, () => {}));
  const bad = high.toUpperCase();
  const invalid = (err: unknown) => err instanceof KnowSlotError && err.message === 'know-slot: bad-fingerprint';
  assert.throws(() => index.setTable(bad, table(1)), invalid);
  assert.throws(() => index.tiesOf(high.slice(1)), invalid);
  assert.throws(() => index.removeTable('0x' + high), invalid);
  await assert.rejects(store.tableOf(bad), invalid);
  await assert.rejects(store.take(bad, table(1), at(1)), invalid);
  await assert.rejects(store.open(bad), invalid);
  await assert.rejects(store.drop(bad, at(1)), invalid);
  await assert.rejects(store.reset(bad), invalid);
  assert.throws(() => createSealedKnowTableStore({ ...deps, owner: bad }), invalid);
  const id = await rowIdOf(low);
  const fail = async () => { throw new Error([owner, low, id, ...table(0xae)].join(',')); };
  const hidden = (err: unknown) => err instanceof KnowTableError && err.message === 'know-table: storage';
  await assert.rejects(createSealedKnowTableStore({ ...deps, rowIdOf: fail }).tableOf(low), hidden);
  await assert.rejects(createSealedKnowTableStore({ ...deps, rowIdOf: async () => low }).tableOf(low), { code: 'bad-row-id' });
  await store.open(low);
  await store.take(low, table(1), at(1));
  deps.sealer.open = fail;
  await assert.rejects(store.tableOf(low), { name: 'KnowTableUnreadableError', message: 'know-table: unreadable' });
  deps.sealer.seal = fail;
  await assert.rejects(store.open(high), hidden);
  deps.kv.swap = fail;
  await assert.rejects(store.forget(low), hidden);
  deps.kv.get = fail;
  await assert.rejects(store.tableOf(low), hidden);
  deps.kv.keys = fail;
  await assert.rejects(store.wipeAll(), hidden);
  for (const log of logs) assert.equal(log.mock.callCount(), 0);
});

test('reads and matcher inputs are independent copies, including views onto shared buffers', async () => {
  const { store } = await world();
  const K = new Uint8Array(32).fill(7);
  const pPlaces = Buffer.from(placesOf(0));
  const v = placesOf(0);
  pPlaces.set(myKnowSlot({ K, myFp: low, peerFp: high, viewerFp: owner }));
  v.set(myKnowSlot({ K, myFp: high, peerFp: low, viewerFp: owner }));
  const p = Buffer.from(encodeKnowTable({ edition, places: pPlaces }));
  const original = new Uint8Array(p);
  await store.open(low);
  const pending = store.take(low, p, at(1));
  const index = createKnowTies();
  index.setTable(low, pPlaces);
  p.fill(99);
  pPlaces.fill(99);
  await pending;
  const copy = await store.tableOf(low);
  assert.ok(same(copy, original));
  copy!.fill(88);
  const [a, b] = await store.all([low, low]);
  a!.fill(77);
  assert.ok(same(b, original));
  assert.ok(same(await store.tableOf(low), original));
  index.setTable(high, v);
  assert.deepEqual(index.ties(), [[low, high]]);
});

test('only open makes a row: a take or a drop for a contact without one writes nothing', async () => {
  const { store, rows, swaps } = await world();
  assert.equal(await store.take(low, table(1), at(1)), 'ignored');
  assert.equal(await store.drop(low, at(1)), 'ignored');
  await store.reset(low);
  await store.forgetOrder(low);
  assert.equal(rows.size, 0);
  assert.equal(swaps(), 0);
  assert.equal(await store.rowOf(low), null);
  assert.equal(await store.open(low), 'opened');
  assert.equal(rows.size, 1);
  assert.equal(await store.tableOf(low), null, 'an empty row holds no table');
  assert.deepEqual(await store.rowOf(low), { table: null, at: null });
  assert.equal(await store.open(low), 'present');
  assert.equal(swaps(), 1, 'opening a row that exists writes nothing');
  assert.equal(await store.take(low, table(1), at(1)), 'stored');
  assert.equal(await store.open(low), 'present');
  assert.ok(same(await store.tableOf(low), table(1)), 'open never empties a row that holds a table');
  // After a forget the row is gone again, and a letter still on its way brings nothing back.
  await store.forget(low);
  assert.equal(await store.take(low, table(2), at(2)), 'ignored');
  assert.equal(rows.size, 0);
});

test('a drop empties the table, keeps the row and its position, and nothing at or below it is taken later', async () => {
  const { store, rows } = await world();
  await store.open(low);
  assert.equal(await store.take(low, table(1), at(4)), 'stored');
  assert.equal(await store.drop(low, at(3)), 'ignored', 'a letter below the row is a repeat: the table stays');
  assert.equal(await store.drop(low, at(4)), 'ignored', 'so is the letter the row stands at');
  assert.ok(same(await store.tableOf(low), table(1)));
  assert.equal(await store.drop(low, at(6)), 'dropped');
  assert.equal(await store.tableOf(low), null);
  assert.deepEqual(await store.rowOf(low), { table: null, at: at(6) });
  assert.equal(rows.size, 1, 'the row stays');
  // The FULL that was sent before the letter that caused the drop arrives late: it is not taken.
  assert.equal(await store.take(low, table(2), at(5)), 'ignored');
  assert.equal(await store.take(low, table(2), at(6)), 'ignored');
  assert.equal(await store.tableOf(low), null);
  // The FULL that answers the ask is newer: the table is back.
  assert.equal(await store.take(low, table(3), at(7)), 'stored');
  assert.ok(same(await store.tableOf(low), table(3)));
  const standing = await store.rowOf(low);
  assert.ok(standing && same(standing.table, table(3)) && standing.at?.era === 0 && standing.at.seq === BigInt(7));
  // An empty row takes a drop too, so a letter that came with no table held still moves the position: the same late FULL 5 after a
  // drop at 6, with no table held before.
  const { store: bare, rows: bareRows } = await world();
  await bare.open(low);
  assert.equal(await bare.drop(low, at(6)), 'dropped');
  assert.equal(await bare.take(low, table(2), at(5)), 'ignored');
  assert.equal(await bare.take(low, table(2), at(6)), 'ignored');
  assert.equal(await bare.tableOf(low), null);
  assert.equal(bareRows.size, 1);
  assert.equal(await bare.take(low, table(3), at(7)), 'stored');
  assert.ok(same(await bare.tableOf(low), table(3)));
  await store.open(high);
  assert.equal(await store.drop(high, at(2, 1)), 'dropped');
  assert.equal(await store.take(high, table(4), at(9)), 'ignored', 'an older era');
  assert.equal(await store.take(high, table(4), at(3, 1)), 'stored');
  for (const bad of [at(-1), at(0, -1), { era: 0, seq: 1 } as never, null as never]) await assert.rejects(store.drop(low, bad), { code: 'bad-position' });
});

test('a reset empties the table and forgets the order in one write, and keeps the row', async () => {
  const { store, rows, swaps } = await world();
  await store.open(low);
  await store.take(low, table(1), at(9, 3));
  const before = swaps();
  await store.reset(low);
  assert.equal(swaps(), before + 1);
  assert.equal(rows.size, 1);
  assert.equal(await store.tableOf(low), null);
  await store.reset(low);
  assert.equal(swaps(), before + 1, 'an empty row with no order is left as it is');
  assert.equal(await store.take(low, table(2), at(0)), 'stored', 'the order starts over');
});

test('a forget or a wipe that lands between a write\'s read and its swap leaves no row', async () => {
  for (const verb of ['take', 'drop', 'reset', 'forgetOrder'] as const) {
    for (const rival of ['forget', 'wipeAll'] as const) {
      for (const withTable of [false, true]) {
        const { store, deps, rows } = await world();
        await store.open(low);
        if (withTable) await store.take(low, table(1), at(1));
        else if (verb === 'forgetOrder' || verb === 'reset') await store.drop(low, at(1)); // so that these two have something to write
        const seal = deps.sealer.seal;
        let rivals = 0;
        deps.sealer.seal = async (aad, value) => {
          // The rival's write lands while this write seals: after it read the row, before its swap, and before any second read just
          // ahead of the swap (a write that reads again there would see no row and put one back).
          if (rivals++ === 0) await (rival === 'forget' ? store.forget(low) : store.wipeAll());
          return seal(aad, value);
        };
        const label = `${verb} against ${rival}, ${withTable ? 'with' : 'without'} a table`;
        if (verb === 'take') assert.equal(await store.take(low, table(2), at(2)), 'ignored', label);
        else if (verb === 'drop') assert.equal(await store.drop(low, at(2)), 'ignored', label);
        else await store[verb](low);
        assert.equal(rivals, 1, `${label}: the write sealed once, lost its swap and wrote nothing after it`);
        assert.equal(rows.size, 0, `${label}: no row`);
        assert.equal(await store.tableOf(low), null, label);
      }
    }
  }
});

test('an open that loses to another open, or to a take after it, never empties what the winner wrote', async () => {
  const { store, deps } = await world();
  const seal = deps.sealer.seal;
  let first = true;
  deps.sealer.seal = async (aad, value) => {
    if (first) { first = false; await store.open(low); await store.take(low, table(1), at(1)); }
    return seal(aad, value);
  };
  assert.equal(await store.open(low), 'present');
  assert.ok(same(await store.tableOf(low), table(1)));
});

test('a locked session is a storage fault, never a damaged row: every read and update says so, nothing is written, and the row is whole after the unlock', async () => {
  const { store, rows, state, swaps } = await world();
  await store.open(low);
  await store.take(low, table(1), at(1));
  const before = [...rows.entries()].join();
  const written = swaps();
  state.locked = true;
  const storage = { name: 'KnowTableError', code: 'storage' };
  await assert.rejects(store.tableOf(low), storage);
  await assert.rejects(store.rowOf(low), storage);
  await assert.rejects(store.all([low]), storage);
  await assert.rejects(store.take(low, table(2), at(2)), storage);
  await assert.rejects(store.drop(low, at(2)), storage);
  await assert.rejects(store.open(low), storage);
  await assert.rejects(store.reset(low), storage);
  await assert.rejects(store.forgetOrder(low), storage);
  assert.equal(swaps(), written, 'nothing was written while locked');
  assert.equal([...rows.entries()].join(), before);
  // The session unlocks while the sealer is refusing: still a storage fault, not a damaged row.
  state.onRefuse = () => { state.locked = false; };
  await assert.rejects(store.tableOf(low), storage);
  state.onRefuse = null;
  assert.equal(state.locked, false, 'the unlock happened inside that call');
  assert.equal([...rows.entries()].join(), before);
  assert.ok(same(await store.tableOf(low), table(1)));
  // The session locks after the call began, so the store saw it unlocked first: still a storage fault, and the row is whole after the unlock.
  state.onOpen = () => { state.locked = true; };
  await assert.rejects(store.tableOf(low), storage);
  state.onOpen = null;
  assert.equal(state.locked, true, 'the lock landed inside that call');
  state.locked = false;
  assert.equal([...rows.entries()].join(), before);
  assert.ok(same(await store.tableOf(low), table(1)));
  assert.equal(await store.take(low, table(2), at(2)), 'stored');
  // A row that can't be opened while UNLOCKED is still a damaged row.
  rows.set([...rows.keys()][0], 'unreadable');
  await assert.rejects(store.tableOf(low), KnowTableUnreadableError);
  assert.throws(() => createSealedKnowTableStore({ owner, kv: {} as KnowKV, sealer: {} as KnowSealer, rowIdOf } as never), { code: 'storage' }, 'a store made without the unlocked port is refused');
});
