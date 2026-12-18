// src/components/export/verify-unlock.test.ts: the two screens that ask for the unlock passphrase again must not tell a person their passphrase is wrong when the device's
// stored data cannot be used. verifyUnlockPassphrase gets a distinct 'unreadable' result for that one typed refusal; a wrong passphrase keeps its sentence, word for word.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/components/export/verify-unlock.test.ts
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

const PASS = 'verify-unlock-passphrase';
/** The neutral lock-screen line, byte for byte (it names no identity and does not read as a wrong passphrase). */
const UNLOCK_LINE = "svrnty can't unlock on this device because some of its stored data isn't in a form it can use. This isn't about your passphrase, and nothing was changed.";
const EXPORT_WRONG_LINE = 'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.';
const EXPORT_NO_KEYS_LINE = 'Could not decrypt keys with that passphrase.';
const JOINER_WRONG_LINE = 'That passphrase didn’t unlock your identity. Please try again.';
const ROOT = join(__dirname, '..', '..', '..');
const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => src(rel).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function all<T>(storeName: string): Promise<T[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(storeName, 'readonly').objectStore(storeName).getAll(); q.onsuccess = () => res(q.result as T[]); q.onerror = () => rej(q.error); }); } finally { d.close(); }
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
const rowsSnapshot = async (): Promise<string> => JSON.stringify({ s: (await all<{ key: string }>('settings')).sort((a, b) => a.key.localeCompare(b.key)), k: await all('keys') });

/** A device whose identity key is stored encrypted under PASS (so the verification is not skipped as "plaintext"), then locked, with the epoch row absent. */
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
const ns = verify as unknown as Record<string, unknown>;

test('X1 an unusable key_epoch row makes the export re-verification say "unreadable" (not "wrong"), leave the session locked, and change nothing', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  await putRaw('settings', { key: 'key_epoch', value: '1' });
  try {
    const before = await rowsSnapshot();
    const result = await verify.verifyUnlockPassphrase(fp, PASS);
    assert.equal(result as string, 'unreadable', 'the typed refusal gets its own result');
    assert.equal(store.isSessionUnlocked(), false, 'the session stays locked');
    assert.equal(await rowsSnapshot(), before, 'nothing was written or changed');
  } finally { await deleteRaw('settings', 'key_epoch'); }
});

test('X2 NEG: a WRONG passphrase still says "wrong" and locks the session (the neutral line never reaches a wrong passphrase)', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  const result = await verify.verifyUnlockPassphrase(fp, 'not-the-passphrase');
  assert.equal(result as string, 'wrong');
  assert.equal(store.isSessionUnlocked(), false, 'the session is locked after a wrong passphrase');
});

test('X3 CONTROL: the right passphrase says "ok"', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  assert.equal(await verify.verifyUnlockPassphrase(fp, PASS), 'ok');
  store.lockSession();
});

test('X4 shown text: the export gate shows the neutral line for "unreadable", and the two existing sentences, word for word, for "wrong" and "no-keys"', () => {
  const line = ns.exportUnlockErrorLine as ((r: string) => string) | undefined;
  assert.equal(typeof line, 'function', 'verifyUnlock exports the one function that maps a result to the line the gate shows');
  assert.equal(line!('unreadable'), UNLOCK_LINE);
  assert.equal(line!('wrong'), EXPORT_WRONG_LINE);
  assert.equal(line!('no-keys'), EXPORT_NO_KEYS_LINE);
  assert.ok(!line!('wrong').includes("isn't about your passphrase"), 'a wrong passphrase never reads as "not about your passphrase"');
});

test('X5 pin: the gate shows exportUnlockErrorLine(result) and keeps no sentence of its own; verifyUnlock maps ONLY the typed refusal to "unreadable" (and the unreadable-record and nothing-to-check refusals each to its own result, never "wrong")', () => {
  const gate = code('src/components/export/ExportAuthGate.tsx');
  assert.match(gate, /exportUnlockErrorLine\(result\)/, 'the gate shows the mapped line');
  assert.ok(!/Incorrect unlock passphrase/.test(gate) && !/Could not decrypt keys with that passphrase/.test(gate), 'no literal of its own left in the gate');
  assert.match(gate, /onSessionLocked\?\.\(\);/, 'the session is still reported locked after any refusal');
  const v = code('src/components/export/verifyUnlock.ts');
  assert.match(v, /catch \(e\) \{\s*lockSession\(\);\s*const cls = await classifyUnlockFailure\(e, \(\) => readKeyRecordForm\(fingerprint\)\);\s*if \(cls === 'epoch-unreadable'\) return 'unreadable';\s*if \(cls === 'does-not-bind' \|\| cls === 'key-not-checkable'\) return cls;\s*if \(cls === 'unreadable-record'\) return 'unreadable-record';\s*if \(cls === 'nothing-to-check'\) return 'nothing-to-check';\s*if \(cls === 'fault'\) return 'fault';\s*return 'wrong';\s*\}/, 'only the typed epoch refusal is "unreadable", the two key refusals keep their own classes, a fault is "fault", and every other class is "wrong" as before');
});

test('J1 pin: the joiner screen\'s unlock catch classifies the thrown error and keeps its existing sentence for a real wrong passphrase', () => {
  const j = code('src/components/JoinerCeremony.tsx');
  const a = j.indexOf('const submitUnlock');
  assert.ok(a >= 0, 'the unlock handler exists');
  const body = j.slice(a, j.indexOf('[ownerFp, unlockPass, unlockBusy, addToGate]', a));
  assert.ok(body.includes('} catch (e) {'), 'the catch takes the error');
  assert.ok(body.includes(`setUnlockError(unlockFailureLineFor(await classifyUnlockFailure(e, () => readKeyRecordForm(ownerFp)), '${JOINER_WRONG_LINE}'));`), 'the neutral line for the typed refusal, the fault line for a fault, the existing sentence for a real wrong passphrase');
  assert.ok(/lockSession\(\);/.test(body), 'a failed unlock still locks the session');
});
