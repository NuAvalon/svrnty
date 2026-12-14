// src/lib/identity/key-record-wrong-passphrase.test.ts: the ONE place that knows a passphrase failed (the AES-GCM check on the key record) says so with a typed error,
// and the key-record reader tells which form the stored row is in without ever returning the row. Runs the real client-store against fake-indexeddb (a test double).
// Run: npx tsx --test src/lib/identity/key-record-wrong-passphrase.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import * as uf from './unlock-failure';
import * as copy from './key-epoch-copy';

const PASS = 'key-record-wrong-passphrase-test';
const KEY_TEXT = 'private-key-material';
const MESSAGE = 'Decryption failed — wrong passphrase';
const ns = store as unknown as Record<string, unknown>;

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function putRaw(storeName: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function deleteRaw(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}

/** A device whose identity key is stored encrypted under PASS, then locked, with the epoch row absent. */
async function deviceWithEncryptedKey(): Promise<string> {
  store.lockSession();
  await store.initSessionKey(PASS);
  store.lockSession();
  await deleteRaw('settings', 'key_epoch');
  await store.initSessionKey(PASS);
  const fp = 'cd'.repeat(32);
  await store.storeKey(fp, KEY_TEXT, 'p');
  store.lockSession();
  return fp;
}
/** Runs `run` with one method of crypto.subtle replaced, and always puts the real one back. */
async function patched<T>(method: 'decrypt' | 'importKey', fake: (...a: unknown[]) => Promise<unknown>, run: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const real = subtle[method];
  subtle[method] = fake;
  try { return await run(); } finally { subtle[method] = real; }
}
async function caught(p: Promise<unknown>): Promise<{ code?: unknown; message?: string } & Error> {
  try { await p; } catch (e) { return e as never; }
  throw new Error('expected a rejection');
}

test('B1 a REAL wrong passphrase against a sealed key row throws the typed error: code, the same message as today, still an Error', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  await store.initSessionKey('not-the-passphrase');
  const e = await caught(store.loadKey(fp));
  assert.equal(e.code, 'key-record-wrong-passphrase');
  assert.equal(e.message, MESSAGE, 'the message text is unchanged, so no catcher can behave differently');
  assert.ok(e instanceof Error);
  assert.ok(e instanceof (ns.KeyRecordWrongPassphrase as new (...a: never[]) => Error), 'the class is exported beside decryptKeyData');
  assert.equal(copy.isKeyRecordWrongPassphrase(e), true);
  store.lockSession();
});

test('B2 CONTROL: the right passphrase loads the key as before', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  await store.initSessionKey(PASS);
  const k = await store.loadKey(fp);
  assert.equal(k?.privateKey, KEY_TEXT);
  store.lockSession();
});

test('B3 a right passphrase whose payload decrypts but will NOT parse is a plain error: the typed class is thrown ONLY when decrypt REJECTS', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  await store.initSessionKey(PASS);
  let calls = 0;
  const e = await patched('decrypt', async () => { calls++; return new TextEncoder().encode('this is not json {').buffer; }, () => caught(store.loadKey(fp)));
  assert.equal(calls, 1, 'the double replaced exactly the one decrypt of the key record');
  assert.equal(e.message, MESSAGE, 'the message is the same as today');
  assert.equal(e.code, undefined, 'but it is NOT the typed error');
  assert.ok(!(e instanceof (ns.KeyRecordWrongPassphrase as new (...a: never[]) => Error)));
  assert.equal(copy.isKeyRecordWrongPassphrase(e), false);
  store.lockSession();
});

test('B4 a locked session is a plain error, not a wrong passphrase', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  store.lockSession();
  const e = await caught(store.loadKey(fp));
  assert.equal(e.code, undefined);
  assert.notEqual(e.message, MESSAGE);
});

test('B5 a WebCrypto fault inside the unlock is untyped, and the classifier (with the real reader) calls it a fault on a sealed device', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  const e = await patched('importKey', async () => { throw new Error('injected WebCrypto fault'); }, () => caught(store.initSessionKey(PASS)));
  assert.equal(e.code, undefined);
  assert.equal(await uf.classifyUnlockFailure(e, () => store.readKeyRecordForm(fp) as Promise<uf.KeyRecordFormLabel>), 'fault');
  store.lockSession();
});

test('B6 a real wrong passphrase classifies as wrong-passphrase through the real reader', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  await store.initSessionKey('not-the-passphrase');
  const e = await caught(store.loadKey(fp));
  assert.equal(await uf.classifyUnlockFailure(e, () => store.readKeyRecordForm(fp) as Promise<uf.KeyRecordFormLabel>), 'wrong-passphrase');
  store.lockSession();
});

test('B7 readKeyRecordForm returns ONLY a label: encrypted | legacy | malformed | missing, never the row or a field of it', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  const read = ns.readKeyRecordForm as ((f: string) => Promise<unknown>) | undefined;
  assert.equal(typeof read, 'function', 'exported beside verifyPassphrase');
  const legacy = 'ee'.repeat(32), noSalt = 'ef'.repeat(32), oldVersion = 'f0'.repeat(32), absent = 'f1'.repeat(32);
  await putRaw('keys', { fingerprint: legacy, privateKey: 'plain-private-key', passphrase: 'plain-pass' });
  await putRaw('keys', { fingerprint: noSalt, enc_version: 1 });
  await putRaw('keys', { fingerprint: oldVersion, enc_version: 99, iv: 'a', ciphertext: 'b', salt: 'c' });
  const labels = { encrypted: await read!(fp), legacy: await read!(legacy), malformed: await read!(noSalt), malformed2: await read!(oldVersion), missing: await read!(absent) };
  assert.equal(labels.encrypted, 'encrypted');
  assert.equal(labels.legacy, 'legacy');
  assert.equal(labels.malformed, 'malformed');
  assert.equal(labels.malformed2, 'malformed');
  assert.equal(labels.missing, 'missing');
  for (const v of Object.values(labels)) {
    assert.equal(typeof v, 'string');
    assert.ok(['encrypted', 'legacy', 'malformed', 'missing'].includes(v as string), 'the return set is exactly these four labels');
  }
  const flat = JSON.stringify(labels);
  assert.ok(!flat.includes('plain-private-key') && !flat.includes('plain-pass') && !flat.includes(KEY_TEXT), 'no field of any row is in what comes back');
  await deleteRaw('keys', legacy); await deleteRaw('keys', noSalt); await deleteRaw('keys', oldVersion);
});

test('B8 the module surface: the exports of client-store that name a key record are EXACTLY these seven (the five that were already there plus the typed class and the label reader), and the private form function is NOT exported', () => {
  const names = Object.keys(store).filter((k) => /KeyRecord/.test(k)).sort();
  assert.deepEqual(names, [
    'KeyRecordWrongPassphrase', // new: the typed refusal of the key record's integrity check
    'ensureBeaconKeyRecord',
    'getBeaconKeyRecord',
    'importBeaconKeyRecord',
    'passphraseOpensEveryHeldKeyRecord',
    'readBeaconKeyRecord',
    'readKeyRecordForm', // new: the label-only reader
  ]);
  assert.ok(!('keyRecordForm' in ns), 'the private classifier of a row stays private');
});

test('B9 CONTROL: initSessionKey still does not validate the passphrase (a wrong one only fails when the key record is opened)', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  await assert.doesNotReject(store.initSessionKey('not-the-passphrase'));
  assert.ok(fp.length > 0);
  store.lockSession();
});
