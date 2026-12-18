// The key file's restore (svrnty-keys): every check runs BEFORE initSessionKey or any write, so a refusal leaves EVERY store byte-identical, settings
// (the key_encryption_salt) included. A file that binds saves its post-quantum keys too, unless the device already holds a pq row for the identity, which
// is never overwritten. Real client-store against fake-indexeddb; the restore steps are the screen's own order (SoverentityFrontend.tsx, the svrnty-keys branch).
// COPY-BEARING (ledger row 393): the screen's two refusal lines say "nothing was saved". That sentence is true ONLY while every refusal here
// leaves every store byte-identical, settings included. A change that adds a write before checkKeyFileRestore makes the copy false: never delete these
// tests as "just tests", and change the copy with them.
// Run: npx tsx --test src/lib/identity/key-file-restore.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '@/lib/identity/client-store';
import { classifyRestoreFailure, RESTORE_MESSAGES } from './restore-errors';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS = 'key-file-restore-passphrase';

function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
/** Every store, every key and value, as one string: the device as a restore leaves it. */
async function snapshot(): Promise<string> {
  const d = await db();
  try {
    const out: Record<string, unknown> = {};
    for (const name of Array.from(d.objectStoreNames).sort()) {
      out[name] = await new Promise((res, rej) => {
        const s = d.transaction(name, 'readonly').objectStore(name);
        const k = s.getAllKeys(), v = s.getAll();
        v.onsuccess = () => res({ keys: k.result, values: v.result });
        v.onerror = () => rej(v.error);
      });
    }
    return JSON.stringify(out);
  } finally { d.close(); }
}
/** A fresh device: every store emptied (no salt, no rows), the session locked. */
async function freshDevice(): Promise<void> {
  store.lockSession();
  await store.initSessionKey(PASS); // makes sure the database and its stores exist
  store.lockSession();
  const d = await db();
  for (const name of Array.from(d.objectStoreNames)) {
    await new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); t.objectStore(name).clear(); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  }
  d.close();
  assert.ok(!(await snapshot()).includes('key_encryption_salt'), 'fresh device holds no salt');
}
/** A key file's decrypted payload, as PrivateKeyExportDialog writes it (pq_keys left out when the device had none). */
function fileOf(o: FixtureOwner, over: Record<string, unknown> = {}): Record<string, unknown> {
  return { fingerprint: o.fingerprint, privateKey: o.classical.privateKey, passphrase: o.classical.passphrase, pq_keys: o.pq, exported_at: '2026-12-18T00:00:00Z', ...over };
}
/** The screen's steps, in its order. */
async function restoreKeyFile(fp: string, keyData: Record<string, unknown>, pass = PASS): Promise<store.KeyFileRestorePlan> {
  await store.assertRestoreKeepsOwnerDomain(fp, pass, 'keeps-open-session');
  const plan = await store.checkKeyFileRestore(fp, keyData, pass);
  if (!store.isSessionUnlocked()) await store.initSessionKey(pass);
  await store.storeKey(fp, keyData.privateKey as string, typeof keyData.passphrase === 'string' ? keyData.passphrase : '');
  if (plan.storePQ) await store.storePQKeys(fp, keyData.pq_keys);
  return plan;
}
/** A refusal by its code, with every store byte-identical afterwards (settings included: no exception). */
async function refusedNothingWritten(run: () => Promise<unknown>, code: string): Promise<void> {
  const before = await snapshot();
  await assert.rejects(run(), (e: { code?: unknown }) => { assert.equal(e.code, code); return true; });
  assert.equal(await snapshot(), before, 'every store byte-identical, settings included');
}

test('T0 the regression: a key file with pq_keys on a fresh device saves BOTH rows, and the key then loads', async () => {
  const a = await mintFixtureOwner('t0');
  await freshDevice();
  const plan = await restoreKeyFile(a.fingerprint, fileOf(a));
  assert.deepEqual(plan, { storePQ: true });
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
  assert.deepEqual(await store.loadPQKeys(a.fingerprint), a.pq);
});

test('L1 the file\'s post-quantum half is another identity\'s: refused before any write, no salt made on a fresh device', async () => {
  const a = await mintFixtureOwner('l1a'), b = await mintFixtureOwner('l1b');
  await freshDevice();
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a, { pq_keys: b.pq })), 'key-file-does-not-match');
  assert.equal(store.isSessionUnlocked(), false, 'no session was opened');
});

test('L1 the file names an identity its keys don\'t make (both halves another\'s): refused, nothing written', async () => {
  const a = await mintFixtureOwner('l1c'), b = await mintFixtureOwner('l1d');
  await freshDevice();
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(b, { fingerprint: a.fingerprint })), 'key-file-does-not-match');
});

test('L1 secret halves: a classical key whose passphrase is wrong, and pq secrets that are not the publics\' own, are each refused', async () => {
  const a = await mintFixtureOwner('l1e'), b = await mintFixtureOwner('l1f');
  await freshDevice();
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a, { passphrase: 'not-the-key-passphrase' })), 'key-file-does-not-match');
  const mixed = JSON.parse(JSON.stringify(a.pq));
  const other = JSON.parse(JSON.stringify(b.pq));
  for (const half of Object.keys(mixed)) if (mixed[half] && typeof mixed[half] === 'object' && 'secretKey' in mixed[half]) mixed[half].secretKey = other[half].secretKey;
  assert.notDeepEqual(mixed, a.pq, 'the planted secrets really differ');
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a, { pq_keys: mixed })), 'key-file-does-not-match');
});

test('L2 the file binds, but a pq row this device already holds for the identity does not: refused, nothing written, the row kept', async () => {
  const a = await mintFixtureOwner('l2a'), b = await mintFixtureOwner('l2b');
  await freshDevice();
  await store.initSessionKey(PASS);
  await store.storeIdentity(a.fingerprint, a.identity);
  await store.storePQKeys(a.fingerprint, b.pq); // a foreign pq row under a's fingerprint, sealed under PASS
  store.lockSession();
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a)), 'key-file-device-row-does-not-match');
});

test('point 4: a pq row already on the device that binds is kept byte-identical (never overwritten); the key is saved', async () => {
  const a = await mintFixtureOwner('p4');
  await freshDevice();
  await store.initSessionKey(PASS);
  await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
  await store.storePQKeys(a.fingerprint, a.pq);
  store.lockSession();
  const pqBefore = JSON.stringify((JSON.parse(await snapshot()) as Record<string, unknown>).pq_keys);
  const plan = await restoreKeyFile(a.fingerprint, fileOf(a));
  assert.deepEqual(plan, { storePQ: false });
  assert.equal(JSON.stringify((JSON.parse(await snapshot()) as Record<string, unknown>).pq_keys), pqBefore);
});

test('between-case: a file WITHOUT pq_keys, the device holds this identity\'s profile: a foreign key is refused before any write', async () => {
  const a = await mintFixtureOwner('bca'), b = await mintFixtureOwner('bcb');
  await freshDevice();
  await store.initSessionKey(PASS);
  await store.storeIdentity(a.fingerprint, a.identity);
  store.lockSession();
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(b, { fingerprint: a.fingerprint, pq_keys: undefined })), 'key-file-does-not-match');
});

test('between-case control: the genuine key without pq_keys binds to the profile on the device, is saved, and loads', async () => {
  const a = await mintFixtureOwner('bcc');
  await freshDevice();
  await store.initSessionKey(PASS);
  await store.storeIdentity(a.fingerprint, a.identity);
  store.lockSession();
  const plan = await restoreKeyFile(a.fingerprint, fileOf(a, { pq_keys: undefined }));
  assert.deepEqual(plan, { storePQ: false });
  assert.equal((await store.loadKey(a.fingerprint))?.privateKey, a.classical.privateKey);
});

test('point 3: a pre-March file (no pq_keys) on a device with no other half is saved, and no pq row is made', async () => {
  const a = await mintFixtureOwner('p3');
  await freshDevice();
  const plan = await restoreKeyFile(a.fingerprint, fileOf(a, { pq_keys: undefined }));
  assert.deepEqual(plan, { storePQ: false });
  const s = JSON.parse(await snapshot()) as Record<string, { keys: unknown[] }>;
  assert.equal(s.keys.keys.length, 1, 'the key row is saved');
  assert.equal(s.pq_keys.keys.length, 0, 'no pq row');
});

test('a payload with no private key (our export never writes one) or a pq_keys that is not an object: not a backup this app recognises, nothing written', async () => {
  const a = await mintFixtureOwner('nk');
  await freshDevice();
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a, { privateKey: undefined })), 'restore-format-unrecognized');
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a, { privateKey: '' })), 'restore-format-unrecognized');
  await refusedNothingWritten(() => restoreKeyFile(a.fingerprint, fileOf(a, { pq_keys: 'x' })), 'restore-format-unrecognized');
});

test('the screen shows each refusal\'s own line (copy ledger row 393), never the error\'s text', () => {
  assert.equal(classifyRestoreFailure({ code: 'key-file-does-not-match' }).message, RESTORE_MESSAGES.keyFileDoesNotMatch);
  assert.equal(classifyRestoreFailure({ code: 'key-file-device-row-does-not-match' }).message, RESTORE_MESSAGES.keyFileDeviceRowDoesNotMatch);
  assert.match(RESTORE_MESSAGES.keyFileDoesNotMatch, /nothing was saved/);
  assert.match(RESTORE_MESSAGES.keyFileDeviceRowDoesNotMatch, /nothing was saved/);
});

test('the screen runs the check after the domain gate and BEFORE the session key or any write, and saves the pq row only by the plan', async () => {
  const { readFileSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  const src = readFileSync(fileURLToPath(new URL('../../components/SoverentityFrontend.tsx', import.meta.url)), 'utf8');
  const i = src.indexOf("data.type === 'svrnty-keys'");
  assert.ok(i >= 0);
  const s = src.slice(i, src.indexOf('Raw identity object', i));
  const at = (x: string) => { const k = s.indexOf(x); assert.ok(k >= 0, `${x} is in the branch`); return k; };
  assert.ok(at("assertRestoreKeepsOwnerDomain(fp, vaultPassphrase") < at('checkKeyFileRestore(fp, keyData, vaultPassphrase)'));
  assert.ok(at('checkKeyFileRestore(fp, keyData, vaultPassphrase)') < at('initSessionKey(vaultPassphrase)'));
  assert.ok(at('initSessionKey(vaultPassphrase)') < at('storeKey(fp'));
  assert.ok(s.includes("storeKey(fp, keyData.privateKey, typeof keyData.passphrase === 'string' ? keyData.passphrase : '')"), 'stores the passphrase exactly as the check read it');
  assert.ok(at('storeKey(fp') < at('if (plan.storePQ) await storePQKeys(fp, keyData.pq_keys)'));
  assert.equal(s.split('storePQKeys(').length - 1, 1, 'the pq row is written in one place, behind the plan');
});
