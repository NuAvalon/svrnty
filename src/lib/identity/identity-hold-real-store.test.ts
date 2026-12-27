// src/lib/identity/identity-hold-real-store.test.ts
// The identity hold store over the app's own settings store: the ports client-store builds (createIdentityHoldPorts), the held set, and the index migration.
// Runs the real client-store against fake-indexeddb (a test double: the real browser is the e2e specs' job).
// Run: npx tsx --test src/lib/identity/identity-hold-real-store.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as store from '@/lib/identity/client-store';
import { holdView } from '@/lib/identity/identity-hold';
import {
  HOLD_ALL_MAX, HoldStoreError, fitHoldOverAll, holdIndexKey, holdRowPrefix, planHoldWrite, readHold, readHoldIndex, type HoldDeps, type HoldRecord,
} from '@/lib/identity/identity-hold-store';
import { C1, C2, H1, K1, change, fold, hashOf, kit, start } from './identity-hold-test-kit';

// Bytes are compared by length and digest: a failed deepEqual over raw copies prints every byte on its own line (see identity-hold-store.test.ts).
const small = (bs: readonly Uint8Array[]) => bs.map((b) => `bytes:${b.length}:${createHash('sha256').update(b).digest('hex').slice(0, 16)}`);

const PASS = 'identity-hold-real-store-passphrase';
const OTHER_PASS = 'another-passphrase-entirely';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const person = (i: number) => `did:svrnty:p${i}`;

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function settings(): Promise<{ key: string; value: unknown }[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function deleteRaw(key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction('settings', 'readwrite'); t.objectStore('settings').delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
const holdKeys = async (o: string) => (await settings()).map((r) => r.key).filter((k) => k.startsWith(holdRowPrefix(o)) || k === holdIndexKey(o)).sort();

const rec = (did: string, unchecked: Uint8Array[] = []): HoldRecord => ({ did, input: start({ unchecked }), owesAsk: false, leftOut: [], leftOutMore: false });
// Claims: real changes on state 1 by distinct new keys; the friend holds only the first state, so each stays unchecked.
const claims = (count: number) => Array.from({ length: count }, (_, i) => change({ number: 2, before: H1, beforeKit: K1, next: kit(300 + i) }));

async function write(o: string, ...records: HoldRecord[]): Promise<void> {
  const ports = store.createIdentityHoldPorts(o);
  const index = await readHoldIndex(ports.deps);
  const reads = [];
  for (const r of records) reads.push({ read: await readHold(ports.deps, r.did, index), record: r });
  assert.equal(await ports.commit(await planHoldWrite(ports.deps, index, reads)), true);
}
const recordOf = async (d: HoldDeps, did: string) => {
  const r = await readHold(d, did);
  assert.equal(r.state, 'read', did);
  return (r as { record: HoldRecord }).record;
};
const heldOverAll = async (d: HoldDeps) => {
  const idx = await readHoldIndex(d);
  assert.equal(idx.state, 'read');
  return Object.values((idx as { index: { rows: Record<string, { copies: number }> } }).index.rows).reduce((sum, r) => sum + r.copies, 0);
};

test('R1 a record written through the app\'s ports reads back in a new operation; the rows are sealed, their keys name nobody; a locked session decides nothing', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  const input = fold([C1, C2]).input;
  await write(o, { did: person(1), input, owesAsk: true, leftOut: [H1], leftOutMore: false });
  const back = await recordOf(store.createIdentityHoldPorts(o).deps, person(1));
  assert.deepEqual(holdView(back.input), holdView(input));
  assert.deepEqual([back.owesAsk, back.leftOut], [true, [H1]]);
  const keys = await holdKeys(o);
  assert.equal(keys.length, 2, 'one row and the index');
  for (const k of keys) assert.match(k, new RegExp(`^(identity_hold:${o}:[0-9a-f]{64}|identity_hold_index:${o})$`));
  for (const row of (await settings()).filter((r) => keys.includes(r.key))) assert.doesNotMatch(JSON.stringify(row.value), /did:svrnty/, 'nothing of the record is readable at rest');
  const ports = store.createIdentityHoldPorts(o);
  store.lockSession();
  await assert.rejects(readHold(ports.deps, person(1)), (e: unknown) => e instanceof HoldStoreError && e.why === 'storage');
});

test('T43 a device that holds ONLY an identity hold row is held: another passphrase does not open it, the one that wrote it does', { timeout: 120_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  await write(o, rec(person(1)));
  await deleteRaw(holdIndexKey(o)); // only the person's row is left: no key record, no contact, no listed settings record
  assert.deepEqual((await holdKeys(o)).length, 1);
  store.lockSession();
  assert.equal(await store.deviceHoldsOwner(o), true, 'the row counts by itself');
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(o, OTHER_PASS), false, 'a restore under another passphrase is refused');
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(o, PASS), true, 'control: its own passphrase opens it');
});

test('T44 two tabs, 63 held, a copy for two different people: the second commit loses its compare, decides again, and 64 are held at the end; the one left out keeps its hash', { timeout: 300_000 }, async () => {
  await store.initSessionKey(PASS);
  const o = owner();
  const cs = claims(17);
  await write(o, ...[0, 1, 2].map((i) => rec(person(i), cs.slice(0, 16))), ...Array.from({ length: 15 }, (_, i) => rec(person(10 + i), [cs[0]])));
  const tabA = store.createIdentityHoldPorts(o), tabB = store.createIdentityHoldPorts(o);
  assert.equal(await heldOverAll(tabA.deps), HOLD_ALL_MAX - 1);
  const plan = async (ports: typeof tabA, did: string) => {
    const index = await readHoldIndex(ports.deps);
    const read = await readHold(ports.deps, did, index);
    const fit = await fitHoldOverAll(ports.deps, index, read, read.state === 'read' ? read.record : rec(did), cs[16]);
    return planHoldWrite(ports.deps, index, fit.writes, fit.mended);
  };
  const planA = await plan(tabA, person(50)), planB = await plan(tabB, person(51)); // both read 63
  assert.equal(await tabA.commit(planA), true);
  assert.equal(await tabB.commit(planB), false, 'the index moved under the second tab: nothing is written');
  assert.equal((await readHold(store.createIdentityHoldPorts(o).deps, person(51))).state, 'absent', 'and the second person has no row yet');
  const again = store.createIdentityHoldPorts(o);
  assert.equal(await again.commit(await plan(again, person(51))), true, 'decided again against what is there now');
  const end = store.createIdentityHoldPorts(o).deps;
  assert.equal(await heldOverAll(end), HOLD_ALL_MAX, '64 at the end, not 65');
  assert.deepEqual(small((await recordOf(end, person(50))).input.unchecked), small([cs[16]]));
  assert.deepEqual(small((await recordOf(end, person(51))).input.unchecked), small([cs[16]]));
  const big = await Promise.all([0, 1, 2].map((i) => recordOf(end, person(i))));
  const gave = big.filter((r) => r.input.unchecked.length === 15);
  assert.equal(gave.length, 1, 'one of those who hold most gave a copy up');
  assert.deepEqual(gave[0].leftOut, [hashOf(cs[0])], 'and its hash still counts as a claim');
});

test('T62 the index migration leaves the identity hold rows alone: written before it, read after it under the same names', { timeout: 120_000 }, async () => {
  store.setIndexMigrationLocksForTests(null); // build OLD state: no lock manager, so no unlock moves anyone
  await store.initSessionKey(PASS);
  const o = owner();
  await write(o, rec(person(1), claims(1)), rec(person(2)));
  const before = await holdKeys(o);
  assert.equal((await store.indexKeyFor(o)).v2, false, 'control: the owner is on the shared index key');
  store.setIndexMigrationLocksForTests({ request: async (...args: unknown[]) => (args[2] as (lock: unknown) => unknown)({}) } as never);
  assert.equal((await store.migrateIndexKeysForOwner(o)).outcome, 'migrated');
  store.setIndexMigrationLocksForTests(null);
  assert.equal((await store.indexKeyFor(o)).v2, true, 'control: the migration committed');
  assert.deepEqual(await holdKeys(o), before, 'no hold row or index was renamed, added or removed');
  const d = store.createIdentityHoldPorts(o).deps;
  assert.equal((await recordOf(d, person(1))).input.unchecked.length, 1);
  assert.equal((await readHold(d, person(2))).state, 'read');
  assert.equal((await readHold(d, person(3))).state, 'absent');
});
