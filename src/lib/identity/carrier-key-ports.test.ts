// src/lib/identity/carrier-key-ports.test.ts — the carrier's key provider over the app's real store (createCarrierKeyPorts):
// it reads K, the pass book and the second sets as they are written, and a locked session or an unreadable book throws (never "no key").
// Runs the real client-store against fake-indexeddb (a test double: the real browser is the e2e specs' job).
// Run: npx tsx --test src/lib/identity/carrier-key-ports.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import * as store from '@/lib/identity/client-store';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { CARRIER_SETS_PER_STATE } from '@/lib/carrier/update-carrier';

const PASS = 'carrier-key-ports-passphrase';
const OWNER = 'a1'.repeat(32);
const K = '11'.repeat(32);
const K2 = '22'.repeat(32);

test('KP1 a pair with K and one pass: the provider returns that K under that pass id', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const peer = 'c1'.repeat(32);
  const { passId } = await store.issueGatePass(OWNER, peer);
  assert.equal(await store.setPairKey(OWNER, peer, K), 'stored');
  const ks = await createCarrierKeys(store.createCarrierKeyPorts(OWNER))(peer);
  assert.deepEqual([bytesToHex(ks!.current!.key), ks!.current!.passId, ks!.others], [K, passId, []]);
});

test('KP2 a leaving set beside the current one, as the store holds them: each keeps its own pass id', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const peer = 'c2'.repeat(32);
  const old = await store.issueGatePass(OWNER, peer);
  const cur = await store.issueGatePass(OWNER, peer);
  await store.setPairKey(OWNER, peer, K);
  await store._writeSecondSetsForTests(OWNER, [{ peer, passId: old.passId, key: K2, state: 'leaving' }]);
  const ks = await createCarrierKeys(store.createCarrierKeyPorts(OWNER))(peer);
  assert.deepEqual([ks!.current!.passId, bytesToHex(ks!.current!.key)], [cur.passId, K]);
  assert.deepEqual(ks!.others.map((o) => [o.passId, bytesToHex(o.key), o.state]), [[old.passId, K2, 'leaving']]);
});

test('KP3 LOCKED: every reader throws, so the provider throws (never "no key")', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const ports = store.createCarrierKeyPorts(OWNER);
  store.lockSession();
  const peer = 'c1'.repeat(32);
  await assert.rejects(ports.pairKey(peer));
  await assert.rejects(ports.second(peer));
  await assert.rejects(ports.issuedPassIds(peer));
  await assert.rejects(createCarrierKeys(ports)(peer));
});

test('KP4 an UNREADABLE pass book (sealed under another passphrase) throws, never reads as empty', { timeout: 60_000 }, async () => {
  store.lockSession();
  await store.initSessionKey(`${PASS}-other`);
  await assert.rejects(store.createCarrierKeyPorts(OWNER).issuedPassIds('c1'.repeat(32)), /pass book is unreadable/);
  store.lockSession();
  await store.initSessionKey(PASS);
  assert.ok((await store.createCarrierKeyPorts(OWNER).issuedPassIds('c1'.repeat(32))).length === 1, 'under the first passphrase it reads again');
});

test('KP-BOUND the carrier takes exactly as many sets of one state as the store keeps: one raised alone would silence the contact', () => {
  assert.equal(CARRIER_SETS_PER_STATE, store.SETS_PER_STATE);
});
