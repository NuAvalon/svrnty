// The unlock line and the export line: a key row that does not belong to the identity is its OWN unlock class, never "wrong passphrase".
// Run: npx tsx --test src/lib/identity/unlock-does-not-bind.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as store from './client-store';
import * as uf from './unlock-failure';
import * as copy from './key-epoch-copy';
import { verifyUnlockPassphrase, exportUnlockErrorLine } from '@/components/export/verifyUnlock';
import { mintFixtureOwner } from './owner-keys-test-fixture';

const PASS = 'unlock-does-not-bind-passphrase';
const pin = (s: string) => [Buffer.byteLength(s), createHash('sha256').update(s).digest('hex').slice(0, 12)];

function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function rawPut(s: string, v: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).put(v); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
/** An owner sealed under PASS whose keys row was then replaced, at rest, by another real identity's (the writer's) plaintext key. */
async function plantedDevice() {
  const a = await mintFixtureOwner('a'), w = await mintFixtureOwner('w');
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(a.fingerprint, a.identity);
  await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
  await store.storePQKeys(a.fingerprint, a.pq);
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: w.classical.privateKey, passphrase: w.classical.passphrase });
  return a;
}

test('the two lines are row 381\'s frozen bytes', () => {
  assert.deepEqual(pin(copy.UNLOCK_KEY_DOES_NOT_BIND_COPY), [206, '75e7813ed2a4']);
  assert.deepEqual(pin(copy.EXPORT_KEY_DOES_NOT_BIND_COPY), [148, '7a4be9c34e90']);
});

test('the classifier: a PROVEN refusal is "does-not-bind", read by code + reason, BEFORE any form read', async () => {
  let reads = 0;
  const cls = await uf.classifyUnlockFailure({ code: 'key-record-does-not-bind', reason: 'other-identity' }, async () => { reads++; return 'encrypted'; });
  assert.equal(cls, 'does-not-bind');
  assert.equal(reads, 0);
  assert.equal(uf.unlockFailureLineFor(cls, copy.INCORRECT_PASSPHRASE_COPY), copy.UNLOCK_KEY_DOES_NOT_BIND_COPY);
});

test('REAL STORE, the main unlock\'s road: the RIGHT passphrase on a device holding a planted key -> the unlock refuses, line (a), never "Incorrect passphrase", session locked', async () => {
  const a = await plantedDevice();
  await store.initSessionKey(PASS);
  let line = '';
  try {
    await store.proveUnlockFor(a.fingerprint);
    await store.loadKey(a.fingerprint);
    assert.fail('the unlock must not succeed');
  } catch (e) {
    store.lockSession();
    line = uf.unlockFailureLineFor(await uf.classifyUnlockFailure(e, () => store.readKeyRecordForm(a.fingerprint)), copy.INCORRECT_PASSPHRASE_COPY);
  }
  assert.equal(line, copy.UNLOCK_KEY_DOES_NOT_BIND_COPY);
  assert.equal(store.isSessionUnlocked(), false);
});

test('REAL STORE, the export confirmation: the right passphrase on a planted device -> "does-not-bind" and the export line, never "wrong"', async () => {
  const a = await plantedDevice();
  await store.initSessionKey(PASS); // the export is asked on an open app
  const r = await verifyUnlockPassphrase(a.fingerprint, PASS);
  assert.equal(r, 'does-not-bind');
  assert.equal(exportUnlockErrorLine(r as never), copy.EXPORT_KEY_DOES_NOT_BIND_COPY);
  assert.equal(store.isSessionUnlocked(), false);
});

test('CONTROL: a WRONG passphrase on a genuine sealed device is still the wrong-passphrase class', async () => {
  const a = await mintFixtureOwner('c');
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(a.fingerprint, a.identity);
  await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
  assert.equal(await verifyUnlockPassphrase(a.fingerprint, 'not-the-passphrase'), 'wrong');
  assert.equal(store.isSessionUnlocked(), false);
});

// ── row 386: the line follows the REASON. 'unreadable' proves nothing, so it never says "doesn't belong to it" ──
async function rawDelete(s: string, k: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).delete(k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
const A_U = [202, 'ceaf5e8bba3b'];

test('row 386 at the unlock, REAL STORE: corrupt, shifted-boundary plant, other half missing -> exactly a_u each time, and the export confirmation says export_u', async () => {
  const { base64ToUint8, uint8ToBase64 } = await import('../crypto/pq');
  const worlds: Record<string, (a: Awaited<ReturnType<typeof mintFixtureOwner>>) => Promise<void>> = {
    corrupt: async (a) => rawPut('keys', { fingerprint: a.fingerprint, privateKey: 'not an armored key', passphrase: 'x' }),
    'shifted boundary': async (a) => {
      const kem = base64ToUint8(a.pq.kem.publicKey), sig = base64ToUint8(a.pq.signing.publicKey);
      const sig2 = new Uint8Array(sig.length + 1); sig2.set(kem.slice(-1), 0); sig2.set(sig, 1);
      const pq = { kem: { ...a.pq.kem, publicKey: uint8ToBase64(kem.slice(0, -1)) }, signing: { ...a.pq.signing, publicKey: uint8ToBase64(sig2) } };
      await store.initSessionKey(PASS);
      await store.storePQKeys(a.fingerprint, pq as never);
      await store.storeIdentity(a.fingerprint, { identity: a.identity.identity });
      store.lockSession();
    },
    'other half missing': async (a) => {
      await rawDelete('pq_keys', a.fingerprint);
      await store.storeIdentity(a.fingerprint, { identity: a.identity.identity });
    },
  };
  for (const [name, plant] of Object.entries(worlds)) {
    const a = await mintFixtureOwner();
    store.lockSession();
    await store.initSessionKey(PASS);
    await store.storeIdentity(a.fingerprint, a.identity);
    await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
    await store.storePQKeys(a.fingerprint, a.pq);
    store.lockSession();
    await plant(a);
    await store.initSessionKey(PASS);
    let line = '';
    try { await store.proveUnlockFor(a.fingerprint); await store.loadKey(a.fingerprint); assert.fail(`${name}: the unlock must not succeed`); } catch (e) {
      store.lockSession();
      line = uf.unlockFailureLineFor(await uf.classifyUnlockFailure(e, () => store.readKeyRecordForm(a.fingerprint)), copy.INCORRECT_PASSPHRASE_COPY);
    }
    assert.deepEqual(pin(line), A_U, `${name}: ${line}`);
    await store.initSessionKey(PASS);
    const r = await verifyUnlockPassphrase(a.fingerprint, PASS);
    assert.equal(r, 'key-not-checkable', name);
    assert.deepEqual(pin(exportUnlockErrorLine(r as never)), [144, '608bbb14618e'], name);
  }
});
