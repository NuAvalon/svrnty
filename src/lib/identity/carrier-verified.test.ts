// src/lib/identity/carrier-verified.test.ts — the carrier's start rule (#1340 A3) over the app's real store: isOwnerVerifiedBySession is
// true only while THIS session's unlock opened one of the owner's sealed records; a lock or a wrong passphrase makes it false, and an owner
// with nothing the check could try is never verified. The runtime, given that reader, asks for no lock after a wrong passphrase.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/carrier-verified.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '@/lib/identity/client-store';
import { createCarrierRuntime, type CarrierLocks } from '@/lib/carrier/carrier-runtime';

const PASS_A = 'carrier-verified-pass-A';
const PASS_WRONG = 'carrier-verified-not-anyones-pass';
let n = 0;
const fp = (): string => `${(++n % 256).toString(16).padStart(2, '0')}e7`.repeat(16);

async function unlock(pass: string): Promise<void> {
  store.lockSession();
  await store.initSessionKey(pass);
}
/** An owner whose private key is sealed under PASS_A: the record the unlock check opens. */
async function sealedOwner(): Promise<string> {
  const f = fp();
  await unlock(PASS_A);
  await store.storeIdentity(f, { name: 'keeper' });
  await store.storeKey(f, 'private-key-material', 'p');
  return f;
}

test('CV1 verified only by an unlock that opens the owner: right passphrase yes; locked no; wrong passphrase no', { timeout: 60_000 }, async () => {
  const f = await sealedOwner();
  await unlock(PASS_A);
  assert.equal(store.isOwnerVerifiedBySession(f), true, 'the right passphrase verifies the owner');
  store.lockSession();
  assert.equal(store.isOwnerVerifiedBySession(f), false, 'a locked session verifies nobody');
  await unlock(PASS_WRONG);
  assert.equal(store.isOwnerVerifiedBySession(f), false, 'a wrong passphrase verifies nobody');
  await unlock(PASS_A);
  assert.equal(store.isOwnerVerifiedBySession(f), true, 'and the right one again does');
});

test('CV2 an owner with NOTHING sealed the check could try is never verified, whatever passphrase is open', { timeout: 60_000 }, async () => {
  const f = fp();
  await unlock(PASS_A);
  await store.storeIdentity(f, { name: 'keeper' });
  await unlock(PASS_A);
  assert.equal(store.isOwnerVerifiedBySession(f), false);
});

test('CV3 the runtime over the real reader: a wrong passphrase asks for no lock; the right one asks for "svrnty-carrier:<owner>"', { timeout: 60_000 }, async () => {
  const f = await sealedOwner();
  const requested: string[] = [];
  const locks: CarrierLocks = { request: async (name) => { requested.push(name); } };
  const rt = createCarrierRuntime({
    verified: store.isOwnerVerifiedBySession,
    build: () => ({ tick: async () => {}, repair: async () => 'none' as const }),
    knownPeers: async () => [],
    locks,
    now: () => 0,
    schedule: () => () => {},
  });
  await unlock(PASS_WRONG);
  rt.onUnlock(f);
  assert.deepEqual(requested, [], 'wrong passphrase: no lock asked for');
  await unlock(PASS_A);
  rt.onUnlock(f);
  assert.deepEqual(requested, [`svrnty-carrier:${f}`]);
  rt.onLock();
});
