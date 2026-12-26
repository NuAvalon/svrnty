import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import type { KnowKV, KnowSealer } from './know-session-store';
import { createSealedKnowTableStore, KnowTableError, KnowTableUnreadableError } from './know-table-store';
import { KNOW_SLOT_BYTES, KnowSlotError, myKnowSlot } from './know-slot';
import { createKnowTies } from './know-ties';

const owner = 'ab'.repeat(32), low = '12'.repeat(32), high = 'fe'.repeat(32);
const rowIdOf = async (contact: string) => createHmac('sha256', 'fixture').update(contact).digest('hex');
const at = (seq: number, era = 0) => ({ era, seq: BigInt(seq) });
// Every place differs in its first and its last bytes, as halves and padding do.
const table = (fill: number, places = 240) => {
  const bytes = new Uint8Array(places * KNOW_SLOT_BYTES).fill(fill);
  for (let i = 0; i < places; i++) for (const at of [0, 30]) bytes.set([i >> 8, i & 255], i * KNOW_SLOT_BYTES + at);
  return bytes;
};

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
  const sealer: KnowSealer = {
    async seal(aad, value) {
      const iv = randomBytes(12);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(aad) }, secret, encode(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(cipher)]).toString('base64');
    },
    async open(aad, blob) {
      const bytes = Buffer.from(blob, 'base64');
      const plain = await crypto.subtle.decrypt({
        name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encode(aad),
      }, secret, bytes.subarray(12));
      return JSON.parse(new TextDecoder().decode(plain));
    },
  };
  const deps = { owner, kv, sealer, rowIdOf };
  return { rows, deps, store: createSealedKnowTableStore(deps), swaps: () => swaps };
}

test('only a higher carrier position writes, including a newer unchanged table', async () => {
  const { store, swaps, rows } = await world();
  const a = table(1), b = table(2);
  assert.equal(await store.take(low, a, at(9, 1)), 'stored');
  const before = [...rows];
  assert.equal(await store.take(low, b, at(999)), 'ignored');
  assert.equal(await store.take(low, b, at(8, 1)), 'ignored');
  assert.equal(await store.take(low, a, at(9, 1)), 'again');
  assert.equal(await store.take(low, b, at(9, 1)), 'ignored');
  assert.equal(swaps(), 1);
  assert.deepEqual([...rows], before);
  assert.equal(await store.take(low, a, at(10, 1)), 'same');
  assert.equal(await store.take(low, b, at(10, 1)), 'ignored');
  const big = BigInt('18446744073709551616');
  assert.equal(await store.take(low, b, { era: 1, seq: big }), 'stored');
  assert.equal(await store.take(low, a, { era: 1, seq: big + BigInt(1) }), 'stored');
  assert.equal(await store.take(low, b, at(0, 2)), 'stored');
  assert.equal(swaps(), 5);
  assert.deepEqual(await store.all([high, low]), [null, b]);
  await store.forgetOrder(low);
  assert.deepEqual(await store.tableOf(low), b);
  await store.forgetOrder(low);
  await store.forgetOrder(high);
  assert.equal(swaps(), 6);
  assert.equal(await store.take(low, a, at(0)), 'stored');
  assert.deepEqual(await store.tableOf(low), a);
});

test('racing takes retry against the exact blob and the newer position wins in either order', async () => {
  for (const first of [2, 3]) {
    const { store, deps, rows, swaps } = await world();
    const second = 5 - first;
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
    assert.equal(swaps(), first === 3 ? 4 : 3);
    assert.deepEqual(await store.tableOf(low), table(3));
    deps.kv.swap = async () => false;
    await assert.rejects(store.take(low, table(4), at(4)), { code: 'contention' });
    await assert.rejects(store.forgetOrder(low), { code: 'contention' });
    await assert.rejects(store.forget(low), { code: 'contention' });
  }
});

test('unreadable rows stop reads and updates but can always be forgotten or wiped', async () => {
  const { store, rows, deps, swaps } = await world();
  await store.take(low, table(1), at(1));
  const [key] = rows.keys();
  const aad = 'know-table:' + owner + ':' + await rowIdOf(low);
  const valid = { v: 1, table: Buffer.from(table(1)).toString('hex'), at: { era: 0, seq: '1' } };
  for (const row of [null, { ...valid, v: 2 }, { ...valid, table: 'aa' }, { ...valid, extra: 1 },
    { ...valid, at: { era: 1, seq: '01' } }, { ...valid, at: { era: -1, seq: '1' } }]) {
    rows.set(key, await deps.sealer.seal(aad, row));
    await assert.rejects(store.tableOf(low), KnowTableUnreadableError);
  }
  rows.set(key, 'unreadable');
  await assert.rejects(store.all([high, low]), KnowTableUnreadableError);
  await assert.rejects(store.take(low, table(2), at(2)), KnowTableUnreadableError);
  await assert.rejects(store.forgetOrder(low), KnowTableUnreadableError);
  assert.equal(swaps(), 1);
  await store.forget(low);
  assert.equal(await store.tableOf(low), null);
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
  for (const places of [240, 480, 960, 1920, 3840]) {
    const bytes = table(1, places);
    assert.equal(await store.take(low, bytes, at(places)), 'stored');
    assert.deepEqual(await store.tableOf(low), bytes);
    index.setTable(low, bytes);
  }
  const repeated = table(2);
  repeated.copyWithin(KNOW_SLOT_BYTES, 0, KNOW_SLOT_BYTES);
  for (const bad of [repeated, table(2, 0), table(2, 239), table(2, 241), table(2, 256), table(2, 1921), table(2, 3841), table(2, 7680), table(2).slice(1),
    new Uint8Array(KNOW_SLOT_BYTES * 480 + 1), new Uint16Array(KNOW_SLOT_BYTES * 240) as never, null as never]) {
    await assert.rejects(store.take(low, bad, at(3000)), { name: 'KnowTableError', code: 'bad-table' });
    assert.throws(() => index.setTable(low, bad), KnowTableError);
  }
  for (const bad of [at(-1), at(0, -1), at(0, 1.5), { era: 0, seq: 1 } as never]) {
    await assert.rejects(store.take(low, table(2), bad), { code: 'bad-position' });
  }
  assert.equal(swaps(), 5);
  assert.deepEqual(await store.tableOf(low), table(1, 3840));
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
  assert.throws(() => createSealedKnowTableStore({ ...deps, owner: bad }), invalid);
  const id = await rowIdOf(low);
  const fail = async () => { throw new Error([owner, low, id, ...table(0xae)].join(',')); };
  const hidden = (err: unknown) => err instanceof KnowTableError && err.message === 'know-table: storage';
  await assert.rejects(createSealedKnowTableStore({ ...deps, rowIdOf: fail }).tableOf(low), hidden);
  await assert.rejects(createSealedKnowTableStore({ ...deps, rowIdOf: async () => low }).tableOf(low), { code: 'bad-row-id' });
  await store.take(low, table(1), at(1));
  deps.sealer.open = fail;
  await assert.rejects(store.tableOf(low), { name: 'KnowTableUnreadableError', message: 'know-table: unreadable' });
  deps.sealer.seal = fail;
  await assert.rejects(store.take(high, table(2), at(2)), hidden);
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
  const p = Buffer.from(table(0));
  const v = table(0);
  p.set(myKnowSlot({ K, myFp: low, peerFp: high, viewerFp: owner }));
  v.set(myKnowSlot({ K, myFp: high, peerFp: low, viewerFp: owner }));
  const original = new Uint8Array(p);
  const pending = store.take(low, p, at(1));
  const index = createKnowTies();
  index.setTable(low, p);
  p.fill(99);
  await pending;
  const copy = await store.tableOf(low);
  assert.deepEqual(copy, original);
  copy!.fill(88);
  const [a, b] = await store.all([low, low]);
  a!.fill(77);
  assert.deepEqual(b, original);
  assert.deepEqual(await store.tableOf(low), original);
  index.setTable(high, v);
  assert.deepEqual(index.ties(), [[low, high]]);
});
