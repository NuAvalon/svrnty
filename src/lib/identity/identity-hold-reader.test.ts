// src/lib/identity/identity-hold-reader.test.ts
// The hold's one read, over the app's own settings store (the real client-store against fake-indexeddb, a test double).
// Run: npx tsx --test src/lib/identity/identity-hold-reader.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '@/lib/identity/client-store';
import { HoldReaderError, keyUnsettled, keysUnsettled, keysUnsettledWith } from '@/lib/identity/identity-hold-reader';
import { HoldStoreError, holdIndexKey, holdRowPrefix, planHoldWrite, readHold, readHoldIndex, type HoldDeps, type HoldRecord } from '@/lib/identity/identity-hold-store';
import { H2, start } from './identity-hold-test-kit';

const PASS = 'identity-hold-reader-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ab`.repeat(16);
const person = (i: number) => `did:svrnty:r${i}`;

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function putRaw(key: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function deleteRaw(key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction('settings', 'readwrite'); t.objectStore('settings').delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
const rowKey = async (o: string, did: string) => holdRowPrefix(o) + (await store.createIdentityHoldPorts(o).deps.rowIdOf(did));

// A left-out hash is a claim the VIEW can't see: holdView(...).wait is false for this record, holdWaits is true.
const waits = (did: string): HoldRecord => ({ did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false });
// The same record once the owner has compared: the mark is true, nothing is unsettled.
const compared = (did: string): HoldRecord => ({ did, input: start({ mark: true }), owesAsk: false, leftOut: [H2], leftOutMore: false });
const settled = (did: string): HoldRecord => ({ did, input: start(), owesAsk: false, leftOut: [], leftOutMore: false });

async function write(o: string, ...records: HoldRecord[]): Promise<void> {
  const ports = store.createIdentityHoldPorts(o);
  const index = await readHoldIndex(ports.deps);
  const reads = [];
  for (const r of records) reads.push({ read: await readHold(ports.deps, r.did, index), record: r });
  assert.equal(await ports.commit(await planHoldWrite(ports.deps, index, reads)), true);
}
const storage = (e: unknown) => e instanceof HoldStoreError && e.why === 'storage';

test('1 nobody has a record: settled; a person the index does not name beside one it names: settled', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  assert.equal(await keyUnsettled(o, person(1)), false, 'no index, no row');
  await write(o, settled(person(2)));
  assert.deepEqual(await keysUnsettled(o, [person(1), person(2)]), [false, false], 'absent beside a settled record');
});

test('2 a record that waits is unsettled, also when only a left-out hash says so; after the compare it is settled', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  await write(o, waits(person(1)));
  assert.equal(await keyUnsettled(o, person(1)), true, 'the left-out claim counts');
  await write(o, compared(person(1)));
  assert.equal(await keyUnsettled(o, person(1)), false, 'the mark settles it');
});

test('3 what can not be read is unsettled: a damaged row, a row the index does not name, a damaged index, a missing index', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  await write(o, settled(person(1)), settled(person(2)));
  await putRaw(await rowKey(o, person(1)), 'not a sealed row');
  assert.deepEqual(await keysUnsettled(o, [person(1), person(2)]), [true, false], 'a damaged row is that person only');
  await putRaw(await rowKey(o, person(3)), 'a row nobody named');
  assert.equal(await keyUnsettled(o, person(3)), true, 'present but not named');
  const o2 = owner();
  await write(o2, settled(person(1)));
  await putRaw(holdIndexKey(o2), { iv: 'AAAA', ciphertext: 'AAAA' });
  assert.deepEqual(await keysUnsettled(o2, [person(1), person(9)]), [true, true], 'a damaged index: everybody, also one without a row');
  await deleteRaw(holdIndexKey(o2));
  assert.deepEqual(await keysUnsettled(o2, [person(1), person(9)]), [true, true], 'rows without an index: everybody');
});

test('4 a locked session throws, with and without records; a store that fails throws; a lock on the way throws', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner(), empty = owner();
  await write(o, waits(person(1)));
  const real = store.createIdentityHoldPorts(o).deps;
  const failing: HoldDeps = { ...real, get: async () => { throw new Error('the database is gone'); } };
  await assert.rejects(keysUnsettledWith(failing, [person(1)]), storage, 'a storage fault is never an answer');
  let looks = 0;
  const locksOnTheWay: HoldDeps = { ...store.createIdentityHoldPorts(empty).deps, unlocked: () => ++looks === 1 };
  await assert.rejects(keysUnsettledWith(locksOnTheWay, [person(1)]), storage, 'an absent row read while the session locked says nothing');
  store.lockSession();
  await assert.rejects(keyUnsettled(o, person(1)), storage, 'locked, a record exists');
  await assert.rejects(keyUnsettled(empty, person(1)), storage, 'locked, nothing stored: still no answer');
  await store.initSessionKey(PASS);
  assert.equal(await keyUnsettled(o, person(1)), true, 'unlocked again: the answer is back');
});

test('5 one person unsettled changes nothing for another; the index is read once for many; the same person twice is refused', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  await write(o, waits(person(1)), settled(person(2)));
  const real = store.createIdentityHoldPorts(o).deps;
  const gets: string[] = [];
  const counted: HoldDeps = { ...real, get: (key) => { gets.push(key); return real.get(key); } };
  assert.deepEqual(await keysUnsettledWith(counted, [person(1), person(2), person(3)]), [true, false, false]);
  assert.equal(gets.filter((k) => k === holdIndexKey(o)).length, 1, 'the index once');
  assert.equal(gets.length, 4, 'and one get per person');
  await assert.rejects(keysUnsettled(o, [person(1), person(1)]), (e: unknown) => e instanceof HoldReaderError);
});
