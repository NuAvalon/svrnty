// an owner's own key rows (keys, pq_keys) are used, sealed or healed only when they bind to the store key they sit under.
// K1-K7 of the key-binding plan, plus the seed-restore shape (a keys row and no pq row: the identity row completes the id), the pre-canonical bound,
// and the session cache (a row changed after a bind is checked again). Real client-store against fake-indexeddb.
// Run: npx tsx --test src/lib/identity/key-bind-store.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '@/lib/identity/client-store';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
import { classifyUnlockFailure, unlockFailureLineFor } from './unlock-failure';
import { UNLOCK_FAULT_COPY } from './key-epoch-copy';

const PASS = 'key-bind-store-passphrase';
const ns = store as unknown as Record<string, unknown>;

function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function rawGet(s: string, k: string): Promise<Record<string, unknown> | undefined> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(s, 'readonly').objectStore(s).get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function rawPut(s: string, v: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).put(v); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function rawDelete(s: string, k: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).delete(k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}

/** Genesis's writes, sealed under PASS. */
async function genesis(o: FixtureOwner): Promise<void> {
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(o.fingerprint, o.identity);
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  await store.storePQKeys(o.fingerprint, o.pq);
}
async function unlock(): Promise<void> {
  store.lockSession();
  await store.initSessionKey(PASS);
}
/** The refusal, by its code: the class must exist first, or "it threw something" would pass on code with no binding at all. */
async function refused(p: Promise<unknown>, storeName: 'keys' | 'pq_keys', reason: string): Promise<void> {
  assert.equal(typeof ns.KeyRecordDoesNotBind, 'function', 'KeyRecordDoesNotBind exists');
  await assert.rejects(p, (e: { code?: unknown; store?: unknown; reason?: unknown }) => {
    assert.equal(e.code, 'key-record-does-not-bind');
    assert.equal(e.store, storeName);
    assert.equal(e.reason, reason);
    return true;
  });
}
async function flagOf(fp: string): Promise<unknown> {
  assert.equal(typeof ns.readKeyIntegrityFlag, 'function', 'readKeyIntegrityFlag exists');
  return (ns.readKeyIntegrityFlag as (f: string) => Promise<unknown>)(fp);
}

test('control: a genuine owner loads both rows', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await unlock();
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
  assert.deepEqual(await store.loadPQKeys(a.fingerprint), a.pq);
  assert.equal(await flagOf(a.fingerprint), null);
});

test('K1 planted plaintext key (the writer\'s own real key) under a verified owner: the unlock heal never seals it, loadKey refuses, flagged, row kept', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  const planted = { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase };
  await rawPut('keys', planted);
  await unlock(); // the pq row opens, so the owner is verified and the eager heal runs over the keys row
  assert.deepEqual(await rawGet('keys', a.fingerprint), planted, 'still the planted plaintext row: never sealed, never deleted');
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
  assert.deepEqual(await flagOf(a.fingerprint), { store: 'keys', reason: 'other-identity' });
  assert.deepEqual(await store.loadPQKeys(a.fingerprint), a.pq, 'the genuine pq row still loads (the identity row completes its id)');
});

test('K2 the same plant through the mixed-device route with the RIGHT passphrase: openMixedDevice does not seal it, loadKey refuses', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  const planted = { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase };
  await rawPut('keys', planted);
  await store.initSessionKey(PASS);
  assert.equal(await store.deviceKeyState(a.fingerprint), 'mixed');
  const r = await store.openMixedDevice(a.fingerprint);
  assert.equal(r.finished, false, 'the key step did not finish');
  assert.deepEqual(await rawGet('keys', a.fingerprint), planted);
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
});

test('K3 a SEALED key row moved from owner B to owner A (same passphrase): refused', async () => {
  const a = await mintFixtureOwner('a'), b = await mintFixtureOwner('b');
  await genesis(a);
  await genesis(b);
  const bRow = await rawGet('keys', b.fingerprint);
  await rawPut('keys', { ...bRow, fingerprint: a.fingerprint });
  await unlock();
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
});

test('K4 planted plaintext pq bundle (the writer\'s own): never sealed, loadPQKeys refuses', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  const planted = { fingerprint: a.fingerprint, bundle: w.pq };
  await rawPut('pq_keys', planted);
  await unlock();
  assert.deepEqual(await rawGet('pq_keys', a.fingerprint), planted);
  await refused(store.loadPQKeys(a.fingerprint), 'pq_keys', 'other-identity');
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey, 'the genuine keys row still loads (the identity row completes its id)');
});

test('K5 the owner\'s PQ publics + the writer\'s PQ secrets: public leg binds, the heal never seals it, the first USE refuses (secret leg)', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  const planted = { fingerprint: a.fingerprint, bundle: { signing: { ...a.pq.signing, secretKey: w.pq.signing.secretKey }, kem: a.pq.kem } };
  await rawPut('pq_keys', planted);
  await unlock();
  assert.deepEqual(await rawGet('pq_keys', a.fingerprint), planted, 'not sealed: sealing a plaintext row runs the secret leg first');
  await refused(store.loadPQKeys(a.fingerprint), 'pq_keys', 'secret-mismatch');
});

test('K5b a SEALED keys row whose stored passphrase does not open its key: the unlock proof passes (public leg), the first use refuses', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await store.storeKey(a.fingerprint, a.classical.privateKey, 'not-the-key-passphrase');
  await unlock();
  assert.equal(await store.proveUnlockFor(a.fingerprint), 'opened');
  assert.equal(store.isSessionUnlocked(), true);
  await refused(store.loadKey(a.fingerprint), 'keys', 'secret-mismatch');
});

test('K6 genuine legacy-only device (real keys, all plaintext): the set step seals and the key loads', async () => {
  const a = await mintFixtureOwner('a');
  store.lockSession();
  await store.storeIdentity(a.fingerprint, a.identity);
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: a.classical.passphrase });
  await rawPut('pq_keys', { fingerprint: a.fingerprint, bundle: a.pq });
  assert.equal(await store.deviceKeyState(a.fingerprint), 'legacy-only');
  const r = await store.sealLegacyDevice(a.fingerprint, PASS);
  assert.equal(r.open, true);
  assert.equal(r.finished, true);
  assert.ok((await rawGet('keys', a.fingerprint))?.enc_version, 'keys sealed');
  assert.ok((await rawGet('pq_keys', a.fingerprint))?.enc_version, 'pq sealed');
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
});

test('K7 genuine mixed device (plaintext key, sealed pq): openMixedDevice seals the key and it loads', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: a.classical.passphrase });
  await store.initSessionKey(PASS);
  const r = await store.openMixedDevice(a.fingerprint);
  assert.equal(r.finished, true);
  assert.ok((await rawGet('keys', a.fingerprint))?.enc_version, 'keys sealed');
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
});

test('SEED-RESTORE SHAPE: a keys row with NO pq row binds through the identity row (seedVaultRestore stores no pq row)', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await rawDelete('pq_keys', a.fingerprint);
  await unlock();
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
  assert.equal(await store.loadPQKeys(a.fingerprint), null);
});

test('a keys row with neither a pq row nor an identity row cannot be checked: refused as unreadable', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await rawDelete('pq_keys', a.fingerprint);
  await rawDelete('identities', a.fingerprint);
  await unlock();
  await refused(store.loadKey(a.fingerprint), 'keys', 'unreadable');
});

test('a writer-controlled identity row cannot make a foreign key bind (it would need publics that hash to the owner\'s id)', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  await rawDelete('pq_keys', a.fingerprint);
  await store.storeIdentity(a.fingerprint, { ...w.identity, identity: { ...w.identity.identity, fingerprint: a.fingerprint } }); // the writer's publics in the owner's identity row
  await unlock();
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
});

test('a row swapped AFTER it bound in this session is checked again (the cache is keyed on the row\'s exact bytes)', async () => {
  const a = await mintFixtureOwner('a'), b = await mintFixtureOwner('b');
  await genesis(a);
  await genesis(b);
  await unlock();
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
  const bRow = await rawGet('keys', b.fingerprint);
  await rawPut('keys', { ...bRow, fingerprint: a.fingerprint });
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
});

test('BOUND: a pre-canonical (40-hex) owner is read as before, with no binding (nothing to bind against)', async () => {
  const fp40 = 'c3'.repeat(20);
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeKey(fp40, 'REAL-private-key', 'p');
  assert.equal((await store.loadKey(fp40))?.privateKey, 'REAL-private-key');
});

test('K5c a PLAINTEXT keys row with the owner\'s publics but a stored passphrase that does not open it: the unlock heal does not seal it (secret leg before any seal)', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  store.lockSession();
  const planted = { fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: 'not-the-key-passphrase' };
  await rawPut('keys', planted);
  await unlock();
  assert.deepEqual(await rawGet('keys', a.fingerprint), planted, 'still plaintext: never sealed');
  await refused(store.loadKey(a.fingerprint), 'keys', 'secret-mismatch');
});

test('a planted plaintext row is refused even when NOTHING would heal it (session locked: the read itself binds)', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  await rawPut('pq_keys', { fingerprint: a.fingerprint, bundle: w.pq });
  await notYet(store.loadPQKeys(a.fingerprint), 'pq_keys'); // the keys row is still sealed: refused, but nothing is proven yet
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity'); // both halves readable: proven, though locked
  await refused(store.loadPQKeys(a.fingerprint), 'pq_keys', 'other-identity');
});

test('NEG: a genuine keys row, NO pq row, and an identity row whose post_quantum publics were planted -> refused (a denial, never a bind of anything foreign)', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  await rawDelete('pq_keys', a.fingerprint);
  await store.storeIdentity(a.fingerprint, { ...a.identity, post_quantum: w.identity.post_quantum });
  await unlock();
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
});

// ── "can't be checked while locked" is not "doesn't belong" ──
async function notYet(p: Promise<unknown>, storeName: 'keys' | 'pq_keys'): Promise<void> {
  await assert.rejects(p, (e: { code?: unknown; store?: unknown }) => {
    assert.equal(e.code, 'key-record-not-yet-checkable');
    assert.equal(e.store, storeName);
    return true;
  });
}

test('genuine plaintext keys row, SEALED pq row, identity row without post_quantum, session LOCKED: refused as not yet checkable, NO flag; after the unlock it loads', async () => {
  const { isKeyRecordDoesNotBind } = await import('./key-epoch-copy');
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await store.storeIdentity(a.fingerprint, { identity: a.identity.identity });
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: a.classical.passphrase });
  await notYet(store.loadKey(a.fingerprint), 'keys');
  const err = await store.loadKey(a.fingerprint).catch((e) => e);
  assert.equal(isKeyRecordDoesNotBind(err), false, 'never row 381 (a)');
  assert.equal(await flagOf(a.fingerprint), null, 'nothing was proven, so nothing is flagged');
  await unlock();
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
  assert.equal(await flagOf(a.fingerprint), null);
});

test('the other side: a plaintext pq row whose SEALED keys row can\'t be read while locked, identity row without its public key: not yet checkable, no flag', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await store.storeIdentity(a.fingerprint, { identity: { name: 'a', fingerprint: a.fingerprint }, post_quantum: a.identity.post_quantum } as never);
  store.lockSession();
  await rawPut('pq_keys', { fingerprint: a.fingerprint, bundle: a.pq });
  await notYet(store.loadPQKeys(a.fingerprint), 'pq_keys');
  assert.equal(await flagOf(a.fingerprint), null);
});

test('a PLANTED plaintext key on the same locked device is refused too (never returned), and PROVEN + flagged once unlocked', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  await notYet(store.loadKey(a.fingerprint), 'keys');
  await unlock();
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
  assert.deepEqual(await flagOf(a.fingerprint), { store: 'keys', reason: 'other-identity' });
});

test('a PROVEN refusal\'s flag STAYS when a genuine row binds later', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  const genuine = await rawGet('keys', a.fingerprint);
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
  await rawPut('keys', genuine);
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
  assert.deepEqual(await flagOf(a.fingerprint), { store: 'keys', reason: 'other-identity' });
});

// ── The flag is EVIDENCE: it is written only for a refusal that proves something (other-identity, secret-mismatch), never for a row that just couldn't be checked ──

/** Every `get` on these stores throws while `run` runs (a busy or failing IndexedDB read), and how many did: a test that injects nothing must not pass. */
async function withReadFault<T>(stores: string[], run: () => Promise<T>): Promise<{ result: T; faults: number }> {
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { get: (k: unknown) => unknown } } }).IDBObjectStore.prototype;
  const real = proto.get;
  let faults = 0;
  proto.get = function (this: { name: string }, k: unknown) {
    if (stores.includes(this.name)) { faults++; throw new Error('injected read fault'); }
    return real.call(this, k);
  };
  try { return { result: await run(), faults }; } finally { proto.get = real; }
}

/** Refused as a plain read fault: the injected error itself, with no refusal code, so each screen answers as it does when the key's own row can't be read. */
async function faultThrown(p: Promise<unknown>): Promise<void> {
  await assert.rejects(p, (e: { message?: unknown; code?: unknown }) => {
    assert.equal(e.message, 'injected read fault');
    assert.equal(e.code, undefined, 'never a key refusal');
    return true;
  });
}

/** Both key rows sealed again after the unlock: new bytes, so the next read is a real check and not the session's cached one. */
async function resealBoth(o: FixtureOwner): Promise<void> {
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  await store.storePQKeys(o.fingerprint, o.pq);
}

test('FLAG SPLIT: the other half can\'t be READ (injected error) -> refused with the read\'s own error, NO flag, and the next read binds', async () => {
  for (const which of ['keys', 'pq_keys'] as const) {
    const a = await mintFixtureOwner('a');
    await genesis(a);
    await unlock();
    await resealBoth(a);
    const load = () => (which === 'keys' ? store.loadKey(a.fingerprint) : store.loadPQKeys(a.fingerprint));
    const { faults } = await withReadFault([which === 'keys' ? 'pq_keys' : 'keys', 'identities'], () => faultThrown(load() as Promise<unknown>));
    assert.ok(faults >= 2, 'both sources of the other half were really refused a read');
    assert.equal(await flagOf(a.fingerprint), null, 'nothing was proven, so nothing is flagged');
    assert.ok(await load(), 'the same row binds once the read works');
    assert.equal(await flagOf(a.fingerprint), null);
  }
});

test('FLAG SPLIT: one source can\'t be read and the other is planted -> the read\'s own error, never "another identity", no flag; readable again, the genuine row binds', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  await store.storeIdentity(a.fingerprint, { ...a.identity, post_quantum: w.identity.post_quantum });
  await unlock();
  await resealBoth(a);
  const { faults } = await withReadFault(['pq_keys'], () => faultThrown(store.loadKey(a.fingerprint)));
  assert.ok(faults >= 1);
  assert.equal(await flagOf(a.fingerprint), null);
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey, 'the pq row completes the id');
  assert.equal(await flagOf(a.fingerprint), null);
});

test('FLAG SPLIT: the same for a pq row: its keys row can\'t be read and the identity row\'s public key is planted -> the read\'s own error, no flag', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  await store.storeIdentity(a.fingerprint, { ...a.identity, identity: { ...a.identity.identity, public_key: w.identity.identity.public_key } });
  await unlock();
  await resealBoth(a);
  const { faults } = await withReadFault(['keys'], () => faultThrown(store.loadPQKeys(a.fingerprint)));
  assert.ok(faults >= 1);
  assert.equal(await flagOf(a.fingerprint), null);
  assert.deepEqual(await store.loadPQKeys(a.fingerprint), a.pq);
});

test('FLAG SPLIT: a PLANTED key while a source can\'t be read is still refused, and is proven and flagged on the next read', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  await unlock();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  await withReadFault(['identities'], () => faultThrown(store.loadKey(a.fingerprint)));
  assert.equal(await flagOf(a.fingerprint), null);
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
  assert.deepEqual(await flagOf(a.fingerprint), { store: 'keys', reason: 'other-identity' });
});

test('FLAG SPLIT: a refusal that proves nothing never overwrites the flag a proven one wrote', async () => {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  await genesis(a);
  await unlock();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  await refused(store.loadKey(a.fingerprint), 'keys', 'other-identity');
  await rawDelete('pq_keys', a.fingerprint);
  await rawDelete('identities', a.fingerprint);
  await refused(store.loadKey(a.fingerprint), 'keys', 'unreadable');
  assert.deepEqual(await flagOf(a.fingerprint), { store: 'keys', reason: 'other-identity' });
});

test('FLAG SPLIT: a read error on ONE source never refuses a genuine row that another source already proves (both rows, no flag)', async () => {
  for (const which of ['keys', 'pq_keys'] as const) {
    const a = await mintFixtureOwner('a');
    await genesis(a);
    await unlock();
    await resealBoth(a);
    const { result, faults } = await withReadFault(['identities'], async () => (which === 'keys' ? (await store.loadKey(a.fingerprint))?.privateKey : await store.loadPQKeys(a.fingerprint)));
    assert.ok(faults >= 1, 'the identity row was really refused a read');
    assert.deepEqual(result, which === 'keys' ? a.classical.privateKey : a.pq);
    assert.equal(await flagOf(a.fingerprint), null);
  }
});

test('ONE failed read gives the same unlock answer whichever row it hits: a fault to retry, never "restore a backup"; the retry loads', async () => {
  for (const hit of ['keys', 'identities'] as const) {
    const a = await mintFixtureOwner('a');
    await genesis(a);
    await unlock();
    await rawDelete('pq_keys', a.fingerprint); // the seed-restore shape: the identity row is the only other source
    await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
    let thrown: unknown;
    const { faults } = await withReadFault([hit], () => store.loadKey(a.fingerprint).catch((e) => { thrown = e; }));
    assert.ok(faults >= 1 && thrown, `the read of ${hit} failed and the load refused`);
    const cls = await classifyUnlockFailure(thrown, () => store.readKeyRecordForm(a.fingerprint));
    assert.equal(cls, 'fault');
    assert.equal(unlockFailureLineFor(cls, 'the wrong-passphrase line'), UNLOCK_FAULT_COPY);
    assert.equal(await flagOf(a.fingerprint), null);
    assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey, 'the retry loads');
  }
});

test('T1: one source sealed under a LOCKED session and the other unreadable -> "not yet checkable" (unlock first), not a fault; nothing flagged', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: a.classical.passphrase });
  let code: unknown;
  const { faults } = await withReadFault(['identities'], () => store.loadKey(a.fingerprint).catch((e) => { code = e.code; }));
  assert.ok(faults >= 1);
  assert.equal(code, 'key-record-not-yet-checkable');
  assert.equal(await flagOf(a.fingerprint), null);
});
