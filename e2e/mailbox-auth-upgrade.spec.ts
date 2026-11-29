import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * the follow-up 2A-2a: the identity database goes from version 4 to 5 by adding ONE store, mailbox_auth, and touching nothing else.
 *   (a) a v4 database with rows in every store opens as v5 with every existing store byte-identical and the new store present and EMPTY;
 *   (b) a downgrade attempt (opening at version 4 afterwards) is REFUSED by the browser (VersionError) and the data is still there, so a downgrade cannot silently drop it.
 * client-store has no fake-indexeddb harness here, so (like e2e/tx-add-atomic.spec.ts) this takes the REAL upgrade handler text out of client-store.ts and runs it in a real
 * browser against a SCRATCH database (not the app's). The v4 database is made by running the same real handler against a database whose createObjectStore refuses
 * 'mailbox_auth', which is exactly what the version-4 code did.
 */
const SRC = readFileSync(join(process.cwd(), 'src/lib/identity/client-store.ts'), 'utf8');
const a = SRC.indexOf('request.onupgradeneeded = (event) => {');
const b = SRC.indexOf('request.onsuccess', a);
const HANDLER = SRC.slice(a + 'request.onupgradeneeded = '.length, SRC.lastIndexOf('};', b) + 1).replace(' as IDBOpenDBRequest', '');

test('a v4 database with data opens as v5: every existing store byte-identical, mailbox_auth present and empty; a downgrade is refused and drops nothing', async ({ page }) => {
  expect(a).toBeGreaterThan(0);
  expect(HANDLER.length).toBeGreaterThan(500);
  await page.goto('/');
  const r = await page.evaluate(async (handlerText) => {
    const NAME = 'scratch-mailbox-auth-' + Math.random().toString(36).slice(2);
    // eslint-disable-next-line no-new-func
    const handler = new Function('return ' + handlerText)() as (e: { target: { result: IDBDatabase } }) => void;
    const open = (version: number, upgrade?: (db: IDBDatabase) => void) => new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(NAME, version);
      req.onupgradeneeded = (ev) => { if (upgrade) upgrade(req.result); void ev; };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    // 1. a version-4 database: the REAL handler, with mailbox_auth refused
    const v4 = (real: IDBDatabase): IDBDatabase => new Proxy(real, {
      get(t, k) {
        if (k === 'createObjectStore') return (n: string, o?: IDBObjectStoreParameters) => (n === 'mailbox_auth' ? undefined : t.createObjectStore(n, o));
        const v = (t as any)[k];
        return typeof v === 'function' ? v.bind(t) : v;
      },
    });
    const db4 = await open(4, (db) => handler({ target: { result: v4(db) } }));
    const stores4 = Array.from(db4.objectStoreNames).sort();
    const rows: Record<string, any> = {
      identities: { fingerprint: 'fp1', name: 'a', bytes: new Uint8Array([1, 2, 3, 250]) },
      keys: { fingerprint: 'fp1', enc: 'k', nested: { x: [1, 2, { y: 'z' }] } },
      pq_keys: { fingerprint: 'fp1', enc: 'pq' },
      vaults: { fingerprint: 'fp1', enc: 'v' },
      contacts: { id: 'c1', fingerprint: 'cf1', owner_fingerprint: 'fp1', name: 'c' },
      settings: { key: 's1', value: { a: 1 } },
      shards: { fingerprint: 'fp1', enc: 's' },
      held_shards: { id: 'h1', holder_fingerprint: 'hf1', enc: 'h' },
      device_mailbox: { fingerprint: 'fp1', enc: 'dm', bytes: new Uint8Array([9, 8, 7]) },
    };
    await new Promise<void>((resolve, reject) => {
      const tx = db4.transaction(Object.keys(rows), 'readwrite');
      for (const [s, row] of Object.entries(rows)) tx.objectStore(s).put(row);
      tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error);
    });
    const dump = async (db: IDBDatabase, names: string[]) => {
      const out: Record<string, string> = {};
      for (const n of names) {
        out[n] = await new Promise<string>((resolve, reject) => {
          const q = db.transaction(n, 'readonly').objectStore(n).getAll();
          q.onsuccess = () => resolve(JSON.stringify(q.result, (_k, v) => (v instanceof Uint8Array ? { u8: Array.from(v) } : v)));
          q.onerror = () => reject(q.error);
        });
      }
      return out;
    };
    const before = await dump(db4, stores4);
    db4.close();
    // 2. the REAL handler at version 5
    const db5 = await open(5, (db) => handler({ target: { result: db } }));
    const stores5 = Array.from(db5.objectStoreNames).sort();
    const after = await dump(db5, stores4);
    const newStoreRows = stores5.includes('mailbox_auth') ? (await dump(db5, ['mailbox_auth'])).mailbox_auth : 'ABSENT';
    const keyPath = stores5.includes('mailbox_auth') ? String(db5.transaction('mailbox_auth', 'readonly').objectStore('mailbox_auth').keyPath) : 'ABSENT';
    db5.close();
    // 3. a downgrade attempt
    let downgrade = 'opened';
    try { (await open(4)).close(); } catch (e: any) { downgrade = e?.name ?? String(e); }
    const db5b = await open(5);
    const afterDowngrade = await dump(db5b, stores4);
    db5b.close();
    indexedDB.deleteDatabase(NAME);
    return { stores4, stores5, before, after, newStoreRows, keyPath, downgrade, afterDowngrade };
  }, HANDLER);
  expect(r.stores4).toEqual(['contacts', 'device_mailbox', 'held_shards', 'identities', 'keys', 'pq_keys', 'settings', 'shards', 'vaults']);
  expect(r.stores5).toEqual([...r.stores4, 'mailbox_auth'].sort());
  expect(r.after).toEqual(r.before);                 // every existing store byte-identical
  expect(r.newStoreRows).toBe('[]');                  // the new store is present and empty
  expect(r.keyPath).toBe('fingerprint');
  expect(r.downgrade).toBe('VersionError');           // the browser refuses a downgrade
  expect(r.afterDowngrade).toEqual(r.before);         // and nothing was dropped
});
