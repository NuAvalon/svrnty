// src/lib/identity/keys-unchanged.test.ts: assertKeysUnchanged asks a sealed commit's epoch question on its own, for a road that sends before (or without) a sealed write.
// The joiner's untouched tap writes no visibility answer, and that save's commit was the only thing on the road that compared the device key epoch: without this check, a tap
// made after another tab re-keyed would sign and send an answer under keys the book no longer holds. The check reads, never writes; the joiner asks it in the step that saves nothing.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/keys-unchanged.test.ts
import 'fake-indexeddb/auto';
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';

const PASS = 'keys-unchanged-passphrase';
const ROOT = join(__dirname, '..', '..', '..');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => readFileSync(join(ROOT, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function settings(): Promise<unknown[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function putRaw(value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction('settings', 'readwrite'); t.objectStore('settings').put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}

beforeEach(async () => {
  store.lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await store.initSessionKey(PASS);
});

test('K1 CONTROL: the keys this session unlocked under are still the ones on disk: it passes, and writes nothing', async () => {
  const before = await settings();
  await store.assertKeysUnchanged();
  assert.deepEqual(await settings(), before);
});

test('K2 another tab re-keyed (the epoch row moved after this unlock): refused as key-epoch-moved, and nothing is written', async () => {
  await putRaw({ key: 'key_epoch', value: 2 });
  const before = await settings();
  await assert.rejects(store.assertKeysUnchanged(), (e: { code?: string }) => e.code === 'key-epoch-moved');
  assert.deepEqual(await settings(), before);
});

test('K3 locked: refused, and not as key-epoch-moved (a lock does not move the epoch)', async () => {
  store.lockSession();
  await assert.rejects(store.assertKeysUnchanged(), (e: { code?: string; message?: string }) => e.code !== 'key-epoch-moved' && /locked/i.test(e.message ?? ''));
});

test('K4 (source) both joiner writers ask it before their first write or send, and a moved epoch (from the question or from the commit) starts the tab again', () => {
  const src = code('src/components/JoinerCeremony.tsx');
  for (const [from, to, stale] of [['const acceptPick', 'const finishBlocked', 'if (isStaleTab(err)) return startAgain();'], ['const finishBlocked', 'const notNow', 'if (isStaleTab(err)) { lockSession(); onStartOver(); return; }']]) {
    const start = src.indexOf(from);
    const end = src.indexOf(to);
    assert.ok(start > 0 && end > start, `PRECONDITION: ${from} found`);
    const body = src.slice(start, end);
    const ask = body.indexOf('await assertKeysUnchanged();');
    assert.ok(ask > 0, `${from} asks assertKeysUnchanged`);
    assert.ok(body.includes(stale), `${from}: a moved epoch starts the tab again`);
    for (const first of ['getGateArrival(', 'knownChecks(', 'acceptSheet(', 'depositJoinerResponse(', 'updateContact(', 'runKnownGiverTail(']) {
      const i = body.indexOf(first);
      assert.ok(i < 0 || i > ask, `${from}: ${first} comes after the question`);
    }
  }
  assert.ok(src.includes('if (isStaleTab(end.error)) return startAgain();'), 'a moved epoch the commit itself found starts the tab again too');
});
