// src/components/export/export-gate-fault.test.ts: the export gate re-checks the unlock passphrase. A real wrong passphrase keeps its sentence; a FAULT (a throw that is neither
// the typed wrong passphrase nor the key_epoch refusal) gets its own result and its own line; every result maps to its own line with no fall-through to "wrong".
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/components/export/export-gate-fault.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';
import * as verify from './verifyUnlock';
import { mintFixtureOwner, type FixtureOwner } from '@/lib/identity/owner-keys-test-fixture';
// a stored key row must bind to its owner's canonical id, so the device holds a REAL owner (minted as genesis mints), not a placeholder string.
let FIXTURE: FixtureOwner | undefined;
const fixtureOwner = async (): Promise<FixtureOwner> => (FIXTURE ??= await mintFixtureOwner('unlock'));

const PASS = 'export-gate-fault-test';
const UNLOCK_LINE = "svrnty can't unlock on this device because some of its stored data isn't in a form it can use. This isn't about your passphrase, and nothing was changed.";
const EXPORT_WRONG_LINE = 'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.';
const EXPORT_NO_KEYS_LINE = 'Could not decrypt keys with that passphrase.';
/** 374d, byte for byte (ASCII apostrophes): the gate's fault line. */
const EXPORT_FAULT_LINE = "svrnty couldn't check your passphrase. That doesn't mean it's wrong. Your session was locked, so unlock again to continue.";
const EXPORT_SESSION_ENDED_LINE = 'svrnty locked before anything was exported. Unlock again to continue.';
const ROOT = join(__dirname, '..', '..', '..');
const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => src(rel).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const line = verify.exportUnlockErrorLine as unknown as (r: string) => string;

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function deleteRaw(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function deviceWithEncryptedKey(): Promise<string> {
  store.lockSession();
  await store.initSessionKey(PASS);
  store.lockSession();
  await deleteRaw('settings', 'key_epoch');
  await store.initSessionKey(PASS);
  const o = await fixtureOwner();
  const fp = o.fingerprint;
  await store.storeIdentity(fp, o.identity);
  await store.storeKey(fp, o.classical.privateKey, o.classical.passphrase);
  store.lockSession();
  return fp;
}
/** The same device with its session open under PASS: the export confirmation is asked on an app that is already unlocked. */
async function openDevice(): Promise<string> {
  const fp = await deviceWithEncryptedKey();
  await store.initSessionKey(PASS);
  return fp;
}
async function withImportKeyFault<T>(run: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const real = subtle.importKey;
  subtle.importKey = async () => { throw new Error('injected WebCrypto fault'); };
  try { return await run(); } finally { subtle.importKey = real; }
}

test('C1 a FAULT while re-checking (a WebCrypto failure inside the unlock) is the result "fault", not "wrong", and the session is locked', { timeout: 120_000 }, async () => {
  const fp = await openDevice();
  const result = await withImportKeyFault(() => verify.verifyUnlockPassphrase(fp, PASS));
  assert.equal(result as string, 'fault');
  assert.equal(store.isSessionUnlocked(), false, 'the session is locked after a fault, which is what the line says');
});

test('C2 the pair: a real wrong passphrase is "wrong" (not "fault") and a fault is "fault" (not "wrong"); both leave the session locked', { timeout: 120_000 }, async () => {
  const fp = await openDevice();
  const wrong = await verify.verifyUnlockPassphrase(fp, 'not-the-passphrase');
  assert.equal(wrong as string, 'wrong');
  assert.equal(store.isSessionUnlocked(), false);
  await store.initSessionKey(PASS);
  const fault = await withImportKeyFault(() => verify.verifyUnlockPassphrase(fp, PASS));
  assert.equal(fault as string, 'fault');
  assert.equal(store.isSessionUnlocked(), false);
  assert.notEqual(wrong, fault);
});

test('C3 CONTROL: the right passphrase still says "ok"', { timeout: 120_000 }, async () => {
  const fp = await openDevice();
  assert.equal(await verify.verifyUnlockPassphrase(fp, PASS), 'ok');
  store.lockSession();
});

test('C4 every result maps to its OWN line (no fall-through to the wrong-passphrase default): fault -> 374d, wrong / unreadable / no-keys unchanged', () => {
  assert.equal(typeof line, 'function');
  assert.equal(line('fault'), EXPORT_FAULT_LINE);
  assert.equal(line('wrong'), EXPORT_WRONG_LINE);
  assert.equal(line('unreadable'), UNLOCK_LINE);
  assert.equal(line('no-keys'), EXPORT_NO_KEYS_LINE);
  assert.equal(line('session-ended'), EXPORT_SESSION_ENDED_LINE);
  const all = ['fault', 'wrong', 'unreadable', 'no-keys', 'session-ended'].map(line);
  assert.equal(new Set(all).size, all.length, 'five results, five different lines');
  assert.ok(!line('session-ended').includes('Incorrect'), 'a session that ended never reads as an incorrect passphrase');
  assert.ok(!line('fault').includes('Incorrect'), 'a fault never reads as an incorrect passphrase');
});

test('C5 pin: the result type has "fault", and verifyUnlock locks the session BEFORE it classifies a key it could not read; "wrong" comes only from the check itself', () => {
  const v = code('src/components/export/verifyUnlock.ts');
  assert.match(v, /export type UnlockVerifyResult = [^;]*'fault'/);
  const a = v.indexOf('} catch (e) {');
  assert.ok(a >= 0, 'the check has one catch');
  const body = v.slice(a, v.indexOf('\n}', a));
  assert.ok(body.indexOf('lockSession()') >= 0 && body.indexOf('lockSession()') < body.indexOf('classifyUnlockFailure('), 'locked first, then classified');
  assert.match(body, /classifyUnlockFailure\(e, \(\) => readKeyRecordForm\(fingerprint\)\)/);
  assert.match(body, /'epoch-unreadable'[\s\S]*'unreadable'/);
  assert.match(body, /'no-sealed-record'\) return 'fault'/);
  assert.doesNotMatch(body, /return 'wrong'/, 'the passphrase passed before the key was read');
});

test('C6 pin (scope add): ExportAuthGate\'s OUTER catch locks the session BEFORE it reports it locked, so "your session was locked" is true by code and not because every parent happens to reload', () => {
  const g = code('src/components/export/ExportAuthGate.tsx');
  assert.match(g, /import \{[^}]*\blockSession\b[^}]*\} from '@\/lib\/identity\/client-store'/, 'the gate imports lockSession');
  const start = g.lastIndexOf('} catch {', g.indexOf('Could not verify unlock passphrase.'));
  assert.ok(start >= 0, 'the outer catch is found');
  const body = g.slice(start, g.indexOf('} finally', start));
  assert.ok(body.includes('lockSession();'), 'the outer catch calls lockSession()');
  assert.ok(body.indexOf('lockSession();') < body.indexOf('onSessionLocked'), 'before it says the session is locked');
  assert.match(g, /exportUnlockErrorLine\(result\)/, 'the gate still shows the mapped line and keeps no sentence of its own');
});
