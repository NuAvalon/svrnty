// src/lib/identity/device-salt.test.ts: two tabs can open a brand-new device at the same moment. They must end up with ONE device salt, the stored one.
// Real store, two module instances (= two tabs) on one shared database.
// Run: npx tsx --test src/lib/identity/device-salt.test.ts
import 'fake-indexeddb/auto';
import { IDBFactory } from 'fake-indexeddb';
import { test } from 'node:test';
import assert from 'node:assert/strict';

type Store = typeof import('./client-store');
// eslint-disable-next-line @typescript-eslint/no-require-imports -- only the module cache gives a second instance, with a session of its own
const tab = (): Store => { const p = require.resolve('./client-store'); delete require.cache[p]; return require('./client-store') as Store; };
const A = tab(), B = tab();
const ownerA = 'a'.repeat(40), ownerB = 'b'.repeat(40); // ids of the older 40-digit form: nothing to bind a made-up key record against
const ROUNDS = 4;

async function newDevice(open: () => Promise<unknown>, passA: string, passB: string): Promise<string[]> {
  const closed: string[] = [];
  for (let i = 0; i < ROUNDS; i++) {
    (globalThis as { indexedDB: unknown }).indexedDB = new IDBFactory();
    A.lockSession(); B.lockSession();
    await open();
    for (const [t, owner] of [[A, ownerA], [B, ownerB]] as const) { await t.storeKey(owner, `key of ${owner}`, 'x'); await t.storeVault(owner, { of: owner }); }
    for (const [pass, owner] of [[passA, ownerA], [passB, ownerB]] as const) {
      A.lockSession(); B.lockSession();
      await A.initSessionKey(pass);
      const key = await A.loadKey(owner).catch(() => null), vault = await A.loadVault(owner).catch(() => null);
      if (key?.privateKey !== `key of ${owner}`) closed.push(`round ${i}: key ${owner[0]}`);
      if (vault?.of !== owner) closed.push(`round ${i}: recovery data ${owner[0]}`);
    }
  }
  return closed;
}

test('two module instances are two sessions, and one after the other everything opens again', async () => {
  assert.notEqual(A.initSessionKey, B.initSessionKey);
  assert.deepEqual(await newDevice(async () => { await A.initSessionKey('pass a'); await B.initSessionKey('pass b'); }, 'pass a', 'pass b'), []);
});
test('two tabs open a new device at the same moment, each with its own passphrase: keys and recovery data of both open after the next unlock', async () => {
  assert.deepEqual(await newDevice(() => Promise.all([A.initSessionKey('pass a'), B.initSessionKey('pass b')]), 'pass a', 'pass b'), []);
});
test('the same with one passphrase in both tabs', async () => {
  assert.deepEqual(await newDevice(() => Promise.all([A.initSessionKey('pass'), B.initSessionKey('pass')]), 'pass', 'pass'), []);
});
test('a device whose key-epoch row cannot be used refuses the unlock, and no salt is made', async () => {
  (globalThis as { indexedDB: unknown }).indexedDB = new IDBFactory();
  A.lockSession();
  await A.getActiveFingerprint(); // creates the database
  const settings = async (put?: unknown): Promise<string[]> => {
    const name = (await indexedDB.databases())[0].name!;
    return new Promise((resolve, reject) => {
      const open = indexedDB.open(name);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction('settings', 'readwrite');
        if (put) tx.objectStore('settings').put(put);
        const keys = tx.objectStore('settings').getAllKeys();
        tx.oncomplete = () => { open.result.close(); resolve(keys.result as string[]); };
      };
    });
  };
  await settings({ key: 'key_epoch', value: 'broken' });
  await assert.rejects(A.initSessionKey('pass a'), (e: Error) => e.name === 'KeyEpochUnreadable' || /epoch/i.test(String(e.message)));
  assert.ok(!(await settings()).includes('key_encryption_salt'));
  await assert.rejects(A.storeKey(ownerA, 'k', 'x'), /locked/i, 'the context stays locked');
});
test('a salt row without a value: the unlock is refused, the session before it is closed, and nothing is written', async () => {
  (globalThis as { indexedDB: unknown }).indexedDB = new IDBFactory();
  A.lockSession();
  await A.initSessionKey('pass a');
  const name = (await indexedDB.databases())[0].name!;
  const rows = (damage: boolean): Promise<string> => new Promise((resolve, reject) => {
    const open = indexedDB.open(name);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('settings', 'readwrite');
      if (damage) tx.objectStore('settings').put({ key: 'key_encryption_salt' });
      const all = tx.objectStore('settings').getAll();
      tx.oncomplete = () => { open.result.close(); resolve(JSON.stringify(all.result)); };
    };
  });
  const before = await rows(true);
  await assert.rejects(A.initSessionKey('pass a'), /salt could not be read back/);
  await assert.rejects(A.storeKey(ownerA, 'k', 'x'), /locked/i, 'the earlier session is closed too');
  assert.equal(await rows(false), before);
});
