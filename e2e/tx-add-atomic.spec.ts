import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';

/**
 * #588 D1: ensureBeaconKeyRecord / importBeaconKeyRecord rely on txAdd being an ATOMIC create-if-absent (two tabs racing to create the same record must end
 * with ONE record, and a restore must never overwrite a held one). client-store has no fake-indexeddb harness, so this takes the REAL txAdd source text out of
 * client-store.ts and runs it in a real browser against a scratch IndexedDB database (not the app's), with openDB stubbed to open that scratch database.
 * txAdd is a guarded write now, so the real text of what it calls (the guard, the transaction helper, the revocation and the epoch-moved refusal) is taken the same way and the TypeScript is stripped
 * by the compiler, then the race is run through BOTH paths: the plain one, and the sealed one that the app uses (a live snapshot, so the write sits behind the epoch read).
 */
const SRC = readFileSync(join(process.cwd(), 'src/lib/identity/client-store.ts'), 'utf8');
const CAS = readFileSync(join(process.cwd(), 'src/lib/identity/contact-cas.ts'), 'utf8');
/** The text from `from` up to `to` (both found in `src`), `to` included. */
const slice = (src: string, from: string, to: string): string => {
  const a = src.indexOf(from);
  expect(a, `found: ${from}`).toBeGreaterThan(-1);
  const b = src.indexOf(to, a + from.length);
  expect(b, `ends: ${to}`).toBeGreaterThan(a);
  return src.slice(a, b + to.length);
};
const FUNCTIONS = [
  slice(SRC, 'export class KeyEpochMoved', '\n}\n'),
  slice(SRC, 'function assertLive(', '\n}\n'),
  slice(CAS, 'export function sameStoredRow', '\n}\n'),
  slice(SRC, 'function rwTx(', '\n}\n'),
  slice(SRC, 'const storesOf', '\n'),
  slice(SRC, 'function guarded(', '\n}\n'),
  slice(SRC, 'async function txAdd<T>', '\n}\n'),
].map((t) => t.replace(/^export /, '')).join('\n');
const source = ts.transpileModule(`const KEY_EPOCH_KEY = 'key_epoch';\n${FUNCTIONS}`, { compilerOptions: { target: ts.ScriptTarget.ES2020 } }).outputText;
const start = SRC.indexOf('async function txAdd<T>');

test('txAdd is create-if-absent: exists on a second add, never overwrites, and exactly ONE of 20 concurrent adds wins (plain path)', async ({ page }) => {
  expect(start).toBeGreaterThan(0);
  await page.goto('/');
  const result = await page.evaluate(async (fnSource) => {
    const DB = 'scratch-txadd-' + Math.random().toString(36).slice(2);
    const openDB = () => new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => { r.result.createObjectStore('settings', { keyPath: 'key' }); };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    // eslint-disable-next-line no-new-func
    const { txAdd } = new Function('openDB', fnSource + '\nreturn { txAdd };')(openDB) as { txAdd: (s: string, v: unknown, o: unknown) => Promise<'added' | 'exists'> };
    const opts = { plain: true };
    const read = async (key: string) => new Promise<any>(async (resolve) => {
      const db = await openDB(); const q = db.transaction('settings', 'readonly').objectStore('settings').get(key); q.onsuccess = () => { resolve(q.result); db.close(); };
    });
    const first = await txAdd('settings', { key: 'k1', value: 'first' }, opts);
    const second = await txAdd('settings', { key: 'k1', value: 'second' }, opts);
    const afterTwo = (await read('k1')).value;
    const other = await txAdd('settings', { key: 'k2', value: 'other' }, opts);
    const racers = await Promise.all(Array.from({ length: 20 }, (_, i) => txAdd('settings', { key: 'race', value: 'racer-' + i }, opts)));
    const winner = (await read('race')).value;
    return { first, second, afterTwo, other, wins: racers.filter((r) => r === 'added').length, exists: racers.filter((r) => r === 'exists').length, winner };
  }, source);
  expect(result.first).toBe('added');
  expect(result.second).toBe('exists');
  expect(result.afterTwo).toBe('first');          // the held value was NOT overwritten
  expect(result.other).toBe('added');             // a different key is unaffected
  expect(result.wins).toBe(1);                    // exactly one racer created it
  expect(result.exists).toBe(19);
  expect(String(result.winner)).toMatch(/^racer-\d+$/);
});

test('the same race through the SEALED path (a live snapshot, the write sits behind the epoch read): exactly ONE of 20 wins; a revoked snapshot and a moved epoch are refused and write nothing', async ({ page }) => {
  await page.goto('/');
  const result = await page.evaluate(async (fnSource) => {
    const DB = 'scratch-txadd-sealed-' + Math.random().toString(36).slice(2);
    const openDB = () => new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => { r.result.createObjectStore('settings', { keyPath: 'key' }); };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    // eslint-disable-next-line no-new-func
    const { txAdd } = new Function('openDB', fnSource + '\nreturn { txAdd };')(openDB) as { txAdd: (s: string, v: unknown, o: unknown) => Promise<'added' | 'exists'> };
    const live = () => ({ snap: { key: {}, salt: new Uint8Array(32), epochRow: null, revoked: false as false | 'lock' | 'rekey' } });
    const read = async (key: string) => new Promise<any>(async (resolve) => {
      const db = await openDB(); const q = db.transaction('settings', 'readonly').objectStore('settings').get(key); q.onsuccess = () => { resolve(q.result); db.close(); };
    });
    const put = async (v: unknown) => { const db = await openDB(); await new Promise<void>((res) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put(v); t.oncomplete = () => { db.close(); res(); }; }); };
    const first = await txAdd('settings', { key: 'k1', value: 'first' }, live());
    const second = await txAdd('settings', { key: 'k1', value: 'second' }, live());
    const afterTwo = (await read('k1')).value;
    const racers = await Promise.all(Array.from({ length: 20 }, (_, i) => txAdd('settings', { key: 'race', value: 'racer-' + i }, live())));
    const winner = (await read('race')).value;
    const revoked = live(); revoked.snap.revoked = 'lock';
    const revokedMsg = await txAdd('settings', { key: 'k9', value: 'x' }, revoked).then(() => 'wrote', (e: Error) => e.message);
    const rekeyed = live(); rekeyed.snap.revoked = 'rekey';
    const rekeyName = await txAdd('settings', { key: 'k8', value: 'x' }, rekeyed).then(() => 'wrote', (e: Error) => e.name);
    await put({ key: 'key_epoch', value: 2 });
    const movedName = await txAdd('settings', { key: 'k10', value: 'x' }, live()).then(() => 'wrote', (e: Error) => e.name);
    return { first, second, afterTwo, wins: racers.filter((r) => r === 'added').length, exists: racers.filter((r) => r === 'exists').length, winner,
      revokedMsg, rekeyName, movedName, k9: await read('k9'), k8: await read('k8'), k10: await read('k10') };
  }, source);
  expect(result.first).toBe('added');
  expect(result.second).toBe('exists');
  expect(result.afterTwo).toBe('first');
  expect(result.wins).toBe(1);
  expect(result.exists).toBe(19);
  expect(String(result.winner)).toMatch(/^racer-\d+$/);
  expect(result.revokedMsg).toMatch(/Session locked/);   // a revoked snapshot is refused as locked
  expect(result.rekeyName).toBe('KeyEpochMoved');        // a re-key revocation is the epoch having moved
  expect(result.movedName).toBe('KeyEpochMoved');        // a moved epoch row is refused
  expect([result.k9, result.k8, result.k10]).toEqual([undefined, undefined, undefined]); // and none of them wrote
});

test('CONTROL: the same race with a blind put (what ensure would be if it used txPut) ends with 20 "writes", so the test can tell the difference', async ({ page }) => {
  await page.goto('/');
  const wins = await page.evaluate(async () => {
    const DB = 'scratch-txput-' + Math.random().toString(36).slice(2);
    const openDB = () => new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => { r.result.createObjectStore('settings', { keyPath: 'key' }); };
      r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error);
    });
    const put = async (v: unknown) => { const db = await openDB(); return new Promise<'added'>((res, rej) => { const tx = db.transaction('settings', 'readwrite'); tx.objectStore('settings').put(v); tx.oncomplete = () => { db.close(); res('added'); }; tx.onerror = () => rej(tx.error); }); };
    const rs = await Promise.all(Array.from({ length: 20 }, (_, i) => put({ key: 'race', value: 'racer-' + i })));
    return rs.filter((r) => r === 'added').length;
  });
  expect(wins).toBe(20);
});
