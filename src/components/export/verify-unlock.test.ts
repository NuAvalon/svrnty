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
/** The same device with its session open under PASS: the export confirmation is asked on an app that is already unlocked. */
async function openDevice(): Promise<string> {
  const fp = await deviceWithEncryptedKey();
  await store.initSessionKey(PASS);
  return fp;
}
const ns = verify as unknown as Record<string, unknown>;

test('X1 an unusable key_epoch row makes the export re-verification say "unreadable" (not "wrong"), leave the session locked, and change nothing', { timeout: 120_000 }, async () => {
  const fp = await openDevice();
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
  const fp = await openDevice();
  const result = await verify.verifyUnlockPassphrase(fp, 'not-the-passphrase');
  assert.equal(result as string, 'wrong');
  assert.equal(store.isSessionUnlocked(), false, 'the session is locked after a wrong passphrase');
});

test('X3 CONTROL: the right passphrase says "ok" and leaves the session open', { timeout: 120_000 }, async () => {
  const fp = await openDevice();
  assert.equal(await verify.verifyUnlockPassphrase(fp, PASS), 'ok');
  assert.equal(store.isSessionUnlocked(), true);
  store.lockSession();
});

test('X3b a LOCKED app: the check never unlocks it, whatever is typed, says the session ended (never "wrong"), and writes nothing', { timeout: 120_000 }, async () => {
  const fp = await deviceWithEncryptedKey();
  const before = await rowsSnapshot();
  for (const typed of [PASS, 'not-the-passphrase']) {
    const result = await verify.verifyUnlockPassphrase(fp, typed);
    assert.equal(result, 'session-ended', typed);
    assert.ok(!verify.exportUnlockErrorLine(result as never).includes('Incorrect'));
    assert.equal(store.isSessionUnlocked(), false, typed);
  }
  assert.equal(await rowsSnapshot(), before);
});

test('X4 shown text: the export gate shows the neutral line for "unreadable", and the two existing sentences, word for word, for "wrong" and "no-keys"', () => {
  const line = ns.exportUnlockErrorLine as ((r: string) => string) | undefined;
  assert.equal(typeof line, 'function', 'verifyUnlock exports the one function that maps a result to the line the gate shows');
  assert.equal(line!('unreadable'), UNLOCK_LINE);
  assert.equal(line!('wrong'), EXPORT_WRONG_LINE);
  assert.equal(line!('no-keys'), EXPORT_NO_KEYS_LINE);
  assert.ok(!line!('wrong').includes("isn't about your passphrase"), 'a wrong passphrase never reads as "not about your passphrase"');
});

test('X5 pin: the gate shows exportUnlockErrorLine(result) and keeps no sentence of its own; verifyUnlock locks and returns the check\'s own answer, reads the key only after a pass, and gives each refusal of that read its own result, never "wrong"', () => {
  const gate = code('src/components/export/ExportAuthGate.tsx');
  assert.match(gate, /exportUnlockErrorLine\(result\)/, 'the gate shows the mapped line');
  assert.ok(!/Incorrect unlock passphrase/.test(gate) && !/Could not decrypt keys with that passphrase/.test(gate), 'no literal of its own left in the gate');
  assert.match(gate, /onSessionLocked\?\.\(\);/, 'the session is still reported locked after any refusal');
  const v = code('src/components/export/verifyUnlock.ts');
  assert.doesNotMatch(v, /initSessionKey|proveUnlockFor/, 'what is typed here never becomes the live key');
  assert.match(v, /const found = await checkPassphraseFor\(fingerprint, passphrase\);\s*if \(replaced\(\)\) return 'session-ended';\s*if \(found !== 'ok'\) \{\s*lockSession\(\);\s*return found === 'skipped-plaintext' \? 'fault' : found;\s*\}/, 'anything but a pass locks, and is returned as the store said it; a key row that went away meanwhile is no pass');
  assert.match(v, /const opens = \(await deviceKeyState\(fingerprint\)\) === 'sealed' \|\| \(await sessionOpensOwner\(fingerprint\)\);\s*const key = opens \? await loadKey\(fingerprint\) : null;/, 'the key is read only under a session that is this owner\'s');
  assert.equal((v.match(/\bloadKey\(/g) ?? []).length, 1, 'and it is read in that one place, after the check');
  assert.match(v, /catch \(e\) \{\s*if \(replaced\(\)\) return 'session-ended';\s*lockSession\(\);\s*const cls = await classifyUnlockFailure\(e, \(\) => readKeyRecordForm\(fingerprint\)\);\s*if \(cls === 'epoch-unreadable'\) return 'unreadable';\s*if \(cls === 'wrong-passphrase'\) return 'session-ended';\s*if \(cls === 'no-sealed-record'\) return 'fault';\s*return cls;\s*\}/, 'the typed passphrase passed before this read, so no failure of it is ever "wrong"');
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
