import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, readFile, stat, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { BrowserIdentity } from './browser-identity';
import { SoverentityIdentity } from './core';
import { decryptContactRecord, encryptContactRecord } from './contact-crypto';
import { readFirst, readFirstKeys } from './identity-chain';
import * as store from './client-store';

const password = 'example device passphrase';
const user = { name: 'test', email: '' };
const key = (owner: string) => 'own_document:' + owner;
const browser = new BrowserIdentity();
const signup = () => browser.generateIdentity(user, { unlockPassphrase: password });
async function reset() {
  store.lockSession();
  await store.clearAll('I understand this deletes all keys');
}
function done<T>(r: IDBRequest<T>) {
  return new Promise<T>((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function raw(owner: string, value?: string) {
  const db = await done(indexedDB.open('svrnty'));
  try {
    const settings = db.transaction('settings', value === undefined ? 'readonly' : 'readwrite').objectStore('settings');
    if (value !== undefined) await done(settings.put({ key: key(owner), value }));
    else return (await done(settings.get(key(owner))))?.value as string;
  } finally { db.close(); }
}

test('a stop at activation leaves a verified document that survives lock and reload', async t => {
  await reset();
  const pending = await browser.prepareIdentity(user);
  const owner = pending.fingerprint;
  const put = IDBObjectStore.prototype.put;
  const stop = t.mock.method(IDBObjectStore.prototype, 'put', function(this: IDBObjectStore, row: {key?: string}, k?: IDBValidKey) {
    if (row.key === 'active_fingerprint') throw new Error('activation stop');
    return put.call(this, row, k);
  });
  await assert.rejects(browser.commitIdentity(pending, pending.positions.map(index =>
    ({ index, word: pending.seedPhrase.split(' ')[index] })), password), /activation stop/);
  stop.mock.restore();
  assert.ok(await raw(owner), 'document missing before activation');
  await store.setActiveFingerprint(owner);
  store.lockSession();
  assert.equal(await store.ownDocument(owner), 'locked');
  await store.initSessionKey(password);
  const doc = await store.ownDocument(owner);
  assert.ok(typeof doc === 'object');
  assert.notEqual(doc.did, owner);
  const parsed = readFirst(doc.first);
  assert.ok(parsed.ok && readFirstKeys(doc.firstKeys, parsed.value).ok);
  assert.equal(Buffer.from(parsed.value.fingerprint).toString('hex'), owner);
});

test('owner and complete row key are authenticated and switching or clearing hides the previous document', async () => {
  await reset();
  const a = (await signup()).fingerprint;
  const one = await store.ownDocument(a);
  assert.ok(typeof one === 'object');
  const data = (await raw(a))!;
  const payload = JSON.parse(data);
  await store.commitExtra(async snap => {
    const body = await decryptContactRecord(snap.key, key(a), a, payload).catch(() => null);
    assert.ok(body, 'wrong owner or key in authenticated data');
    assert.deepEqual(Object.keys(body as object).sort(), ['first', 'firstKeys', 'v']);
    await assert.rejects(decryptContactRecord(snap.key, key(a), 'other', payload));
    await assert.rejects(decryptContactRecord(snap.key, 'other', a, payload));
    return { expects: [], ops: [] };
  });
  const b = (await signup()).fingerprint;
  const two = await store.ownDocument(b);
  assert.ok(typeof two === 'object' && two.did !== one.did);
  assert.equal(await store.ownDocument(a), 'unreadable');
  await raw(b, data);
  assert.equal(await store.ownDocument(b), 'unreadable');
  // A valid seal cannot make another owner's everyday keys match.
  await store.commitExtra(async snap => {
    const first = Buffer.from(one.first).toString('base64');
    const firstKeys = Buffer.from(one.firstKeys).toString('base64');
    const sealed = await encryptContactRecord(snap.key, key(b), b, { v: 1, first, firstKeys });
    return { expects: [], ops: [{ store: 'settings', value: { key: key(b), value: JSON.stringify(sealed) } }] };
  });
  assert.equal(await store.ownDocument(b), 'unreadable');
  await store.setActiveFingerprint(a);
  assert.deepEqual(await store.ownDocument(a), one);
  await reset();
  assert.equal(await store.ownDocument(a), 'none');
  assert.equal(await store.ownDocument(b), 'none');
});

test('the filesystem keeps a separate private document', async t => {
  const storageDir = await mkdtemp(join(tmpdir(), 'own-document-'));
  t.after(() => rm(storageDir, { recursive: true, force: true }));
  const { fingerprint } = await new SoverentityIdentity({ storageDir }).generateIdentity(user);
  const path = join(storageDir, fingerprint + '.document');
  assert.equal((await stat(path)).mode & 0o077, 0);
  const value = JSON.parse(await readFile(path, 'utf8'));
  const doc = readFirst(Buffer.from(value.first, 'base64'));
  assert.ok(doc.ok && readFirstKeys(Buffer.from(value.firstKeys, 'base64'), doc.value).ok);
  assert.equal(Buffer.from(doc.value.fingerprint).toString('hex'), fingerprint);
  assert.ok(!(await readFile(join(storageDir, fingerprint + '.json'), 'utf8')).includes(value.first));
});

test('a document alone proves no ownership and follows a legacy key into the new session', async () => {
  await reset();
  const { fingerprint: owner } = await signup();
  const doc = await store.ownDocument(owner);
  assert.ok(typeof doc === 'object');
  const plain = await store.loadKey(owner);
  const db = await done(indexedDB.open('svrnty'));
  const prior = async (k: string) => done(db.transaction('settings').objectStore('settings').get(k));
  const salt = await prior('key_encryption_salt');
  const row = await prior(key(owner));
  db.close();
  await reset();
  const local = await done(indexedDB.open('svrnty'));
  const put = (name: string, data: unknown) => done(local.transaction(name, 'readwrite').objectStore(name).put(data));
  await put('settings', salt);
  await put('settings', row);
  assert.equal(await store.deviceKeyState(owner), 'none');
  assert.equal(await store.deviceHoldsOwner(owner), false);
  assert.equal(await store.checkPassphraseFor(owner, password), 'skipped-plaintext');
  assert.equal(await store.verifyPassphrase(owner, password), false);
  await store.initSessionKey(password);
  await store.setActiveFingerprint(owner);
  await put('keys', { fingerprint: owner, ...plain });
  local.close();
  const next = 'another synthetic passphrase';
  store.lockSession();
  await assert.rejects(store.sealLegacyDevice(owner, next), store.LegacyDeviceRefused);
  assert.equal(await raw(owner), row.value);
  assert.equal(await store.deviceKeyState(owner), 'legacy-only');
  await store.initSessionKey(password);
  await store.sealLegacyDevice(owner, next);
  store.lockSession();
  await store.initSessionKey(next);
  assert.ok(await store.verifyPassphrase(owner, next));
  assert.deepEqual(await store.ownDocument(owner), doc);
});
