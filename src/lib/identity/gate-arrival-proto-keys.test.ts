// src/lib/identity/gate-arrival-proto-keys.test.ts
// The Gate arrival bag is keyed by a fingerprint and stored as one sealed per-owner record. A key that names something every object has ("__proto__", "constructor", ...) must be an ordinary, unknown fingerprint:
// not found by a read, not able to drop a real row, and a row that IS written under such a name must come back from the stored record as itself.
// Run: npx tsx --test src/lib/identity/gate-arrival-proto-keys.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { initSessionKey, lockSession, storeKey, enqueueGateArrival, getGateArrival, removeGateArrival, loadGateArrivals, type GateArrival } from './client-store';

const OWNER = 'ab'.repeat(32);
const REAL = 'cd'.repeat(32);
const KEYS = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'] as const;

const arrival = (fingerprint: string, over: Partial<GateArrival> = {}): GateArrival => ({
  fingerprint,
  displayName: 'Bob',
  publicKeyArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nAAA\n-----END PGP PUBLIC KEY BLOCK-----',
  epoch: 0,
  inviteNonce: 'abcde2',
  mintChannel: 'remote',
  arrivedAt: '2026-12-01T00:00:00.000Z',
  direction: 'inbound_joiner',
  ...over,
});

before(() => { /* nothing shared: every test builds its own world */ });

async function resetWorld(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass-gate-proto');
  await storeKey(OWNER, 'private-key-material', 'p');
}
const protoNames = () => Object.getOwnPropertyNames(Object.prototype).sort().join(',');

for (const key of KEYS) {
  test(`G1 "${key}" is an unknown fingerprint: a read finds nothing, a remove changes nothing, the real row stays, no prototype is touched`, async () => {
    await resetWorld();
    const protoBefore = protoNames();
    await enqueueGateArrival(OWNER, arrival(REAL));
    assert.equal(await getGateArrival(OWNER, key), null, `${key}: not found`);
    await removeGateArrival(OWNER, key);
    const rows = await loadGateArrivals(OWNER);
    assert.deepEqual(rows.map((r) => r.fingerprint), [REAL], `${key}: the real row is still the only row`);
    assert.deepEqual((await getGateArrival(OWNER, REAL))?.fingerprint, REAL);
    assert.equal(protoNames(), protoBefore, `${key}: Object.prototype has the same own names`);
    assert.equal(({} as Record<string, unknown>).fingerprint, undefined, 'no row leaked onto every object');
  });

  test(`G2 an arrival whose fingerprint is "${key}" is stored as its own row and comes back from the stored record as itself; it does not displace the real row; removing it removes only it`, async () => {
    await resetWorld();
    const protoBefore = protoNames();
    await enqueueGateArrival(OWNER, arrival(REAL));
    const odd = arrival(key, { displayName: 'Odd' });
    await enqueueGateArrival(OWNER, odd);
    assert.deepEqual(await getGateArrival(OWNER, key), odd, `${key}: read back as itself after the round trip through the stored JSON`);
    assert.deepEqual((await loadGateArrivals(OWNER)).map((r) => r.fingerprint).sort(), [REAL, key].sort(), `${key}: both rows listed`);
    await removeGateArrival(OWNER, key);
    assert.equal(await getGateArrival(OWNER, key), null, `${key}: removed`);
    assert.deepEqual((await loadGateArrivals(OWNER)).map((r) => r.fingerprint), [REAL], `${key}: only it was removed`);
    assert.equal(protoNames(), protoBefore, `${key}: Object.prototype untouched`);
  });
}

test('G3 an OWNER named "__proto__" (never a real identity, but the key is the same kind of text) does not read or write another owner\'s rows', async () => {
  await resetWorld();
  await enqueueGateArrival(OWNER, arrival(REAL));
  assert.equal(await getGateArrival('__proto__', REAL), null);
  assert.deepEqual(await loadGateArrivals('__proto__'), []);
  await removeGateArrival('__proto__', REAL);
  assert.deepEqual((await loadGateArrivals(OWNER)).map((r) => r.fingerprint), [REAL]);
});

for (const key of KEYS) {
  test(`G4 the FIRST arrival an owner ever has is named "${key}" (the owner's bag is created for it): it is stored, comes back as itself from the stored JSON, and a real arrival added after it does not displace it`, async () => {
    await resetWorld();
    const odd = arrival(key, { displayName: 'Odd' });
    await enqueueGateArrival(OWNER, odd);
    assert.deepEqual(await getGateArrival(OWNER, key), odd, `${key}: read back as itself`);
    await enqueueGateArrival(OWNER, arrival(REAL));
    assert.deepEqual((await loadGateArrivals(OWNER)).map((r) => r.fingerprint).sort(), [REAL, key].sort(), `${key}: both rows`);
  });
}
