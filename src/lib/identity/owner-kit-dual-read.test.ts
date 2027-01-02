// src/lib/identity/owner-kit-dual-read.test.ts
// READ the owner-bound form of a recovery kit (vault + own shards), never write it. An owner-bound row names its store and its owner in the AAD, so it can't be moved to another
// identity on the same device. This release only learns to read it, so a device that rolls back from the release that writes it still finds its kit and still restores.
// The rows here are built by hand: nothing in the app makes one yet (the last test pins that).
// Run: npx tsx --test src/lib/identity/owner-kit-dual-read.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';
import { buildOwnerKitAAD, OWNER_KIT_ENC_VERSION } from './contact-crypto';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS = 'owner-kit-passphrase', WRONG = 'not-the-passphrase';
type Kit = 'vaults' | 'shards';
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');
function db(): Promise<IDBDatabase> { return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
async function raw<T>(s: string, mode: IDBTransactionMode, f: (o: IDBObjectStore) => IDBRequest): Promise<T> {
  const d = await db();
  try { return await new Promise((res, rej) => { const t = d.transaction(s, mode); const q = f(t.objectStore(s)); t.oncomplete = () => res(q.result as T); t.onerror = () => rej(t.error); }); } finally { d.close(); }
}
const VAULT = { identity_fingerprint: 'x', vault: 'kit-vault' } as never;
const SHARDS = { identity_fingerprint: 'x', threshold: 2, total: 3, shards: [{ index: 1, value: 'kit-shard' }] } as never;

async function genesis(o: FixtureOwner): Promise<void> {
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(o.fingerprint, o.identity);
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  await store.storePQKeys(o.fingerprint, o.pq);
}
/** The key a row is sealed under: PBKDF2 of the passphrase and the salt the device holds (the same derivation as the store's, checked by opening a row the store wrote). */
async function deviceKey(salt: string, passphrase = PASS): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(Buffer.from(salt, 'base64')), iterations: 600_000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
/** A hand-built owner-bound row, sealed for `aadOwner` in `aadStore`, stored under `owner` in `s`. */
async function putOwnerBound(s: Kit, owner: string, value: unknown, aadOwner = owner, aadStore: Kit = s, over: Record<string, unknown> = {}, text = JSON.stringify({ privateKey: JSON.stringify(value), passphrase: '' })): Promise<void> {
  const salt = (await raw<{ value: string }>('settings', 'readonly', (o) => o.get('key_encryption_salt'))).value;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = new TextEncoder().encode(text);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: buildOwnerKitAAD(aadStore, aadOwner) }, await deviceKey(salt), body));
  await raw(s, 'readwrite', (o) => o.put({ fingerprint: owner, enc_version: OWNER_KIT_ENC_VERSION, salt, iv: b64(iv), ciphertext: b64(ct), ...over }));
}
const load = (s: Kit, fp: string) => (s === 'vaults' ? store.loadVault(fp) : store.loadShards(fp)) as Promise<unknown>;
const unlock = async (p = PASS) => { store.lockSession(); await store.initSessionKey(p); };

test('an owner-bound vault and shards row reads back, after an unlock too, and the read leaves the row as it was', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  for (const [s, v] of [['vaults', VAULT], ['shards', SHARDS]] as const) {
    await putOwnerBound(s, a.fingerprint, v);
    const before = await raw(s, 'readonly', (o) => o.get(a.fingerprint));
    assert.deepEqual(await load(s, a.fingerprint), v);
    await unlock();
    assert.deepEqual(await load(s, a.fingerprint), v);
    assert.deepEqual(await raw(s, 'readonly', (o) => o.get(a.fingerprint)), before);
  }
});

test('control: the form written today still reads, and is still the form written', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await store.storeVault(a.fingerprint, VAULT);
  await store.storeShards(a.fingerprint, SHARDS);
  assert.deepEqual(await store.loadVault(a.fingerprint), VAULT);
  assert.deepEqual(await store.loadShards(a.fingerprint), SHARDS);
  for (const s of ['vaults', 'shards']) assert.equal((await raw<{ enc_version: number }>(s, 'readonly', (o) => o.get(a.fingerprint))).enc_version, 1);
});

test('a row moved from another owner, or from the other store, never opens and is never read as "no kit"', async () => {
  const a = await mintFixtureOwner('a'), b = await mintFixtureOwner('b');
  await genesis(b);
  await genesis(a);
  await unlock();
  for (const s of ['vaults', 'shards'] as const) {
    const refused = (e: { code?: unknown }) => e.code === 'owner-kit-does-not-open';
    await putOwnerBound(s, a.fingerprint, VAULT, b.fingerprint);
    await assert.rejects(load(s, a.fingerprint), refused);
    await putOwnerBound(s, a.fingerprint, VAULT, a.fingerprint, s === 'vaults' ? 'shards' : 'vaults');
    await assert.rejects(load(s, a.fingerprint), refused);
  }
});

test('an owner-bound label on a row sealed WITHOUT the owner is refused: the reader never falls back to the old form', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await store.storeVault(a.fingerprint, VAULT);
  const row = await raw<Record<string, unknown>>('vaults', 'readonly', (o) => o.get(a.fingerprint));
  await raw('vaults', 'readwrite', (o) => o.put({ ...row, enc_version: OWNER_KIT_ENC_VERSION }));
  await unlock();
  await assert.rejects(store.loadVault(a.fingerprint), (e: { code?: unknown }) => e.code === 'owner-kit-does-not-open');
});

test('under another passphrase it is the same typed refusal, which names no cause; a locked session still refuses', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await putOwnerBound('vaults', a.fingerprint, VAULT);
  await unlock(WRONG);
  await assert.rejects(store.loadVault(a.fingerprint), (e: { code?: unknown }) => e.code === 'owner-kit-does-not-open');
  store.lockSession();
  await assert.rejects(store.loadVault(a.fingerprint), /Session locked/);
});

test('a row that opens but is damaged inside: a typed refusal that quotes nothing of the contents', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await unlock();
  for (const text of ['SECRETMARK not json', JSON.stringify({ privateKey: 'SECRETMARK not json', passphrase: '' })]) {
    await putOwnerBound('vaults', a.fingerprint, null, a.fingerprint, 'vaults', {}, text);
    await assert.rejects(store.loadVault(a.fingerprint), (e: { code?: unknown; message?: string; stack?: string; cause?: unknown }) => {
      assert.equal(e.code, 'owner-kit-does-not-open');
      assert.doesNotMatch(`${e.message} ${e.stack} ${String(e.cause)}`, /SECRET/);
      return true;
    });
  }
});

test('R1-a: the held set counts it: the right passphrase opens everything, a wrong one does not, the open session is the owner\'s', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await putOwnerBound('vaults', a.fingerprint, VAULT);
  await putOwnerBound('shards', a.fingerprint, SHARDS);
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(a.fingerprint, PASS), true);
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(a.fingerprint, WRONG), false);
  assert.equal(await store.sessionOpensOwner(a.fingerprint), true);
  await store.assertRestoreKeepsOwnerDomain(a.fingerprint, PASS, 'keeps-open-session'); // the restore guard lets the owner through
});

test('R1-a: a moved row in the held set is refused under every passphrase, and one with a field missing is malformed', async () => {
  const a = await mintFixtureOwner('a'), b = await mintFixtureOwner('b');
  await genesis(a);
  await putOwnerBound('vaults', a.fingerprint, VAULT, b.fingerprint);
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(a.fingerprint, PASS), false);
  assert.equal(await store.sessionOpensOwner(a.fingerprint), false);
  await putOwnerBound('vaults', a.fingerprint, VAULT, a.fingerprint, 'vaults', { salt: undefined });
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(a.fingerprint, PASS), false);
});

test('an owner whose only sealed record is an owner-bound kit is verified at unlock (the kit opened, so the passphrase is theirs)', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await store.storeIdentity(a.fingerprint, a.identity);
  await putOwnerBound('vaults', a.fingerprint, VAULT);
  for (const s of ['keys', 'pq_keys', 'shards', 'device_mailbox']) await raw(s, 'readwrite', (o) => o.delete(a.fingerprint));
  await raw('keys', 'readwrite', (o) => o.put({ fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: a.classical.passphrase }));
  await unlock();
  assert.equal((await raw<{ enc_version?: number }>('keys', 'readonly', (o) => o.get(a.fingerprint))).enc_version, 1, 'the unlock heal ran for this owner');
});

test('why a held piece was refused: an owner whose ONLY sealed record is an owner-bound kit has something to check, never "nothing-to-check"', async () => {
  for (const s of ['vaults', 'shards'] as const) {
    const a = await mintFixtureOwner('a'), b = await mintFixtureOwner('b');
    await genesis(a);
    for (const k of ['keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox']) await raw(k, 'readwrite', (o) => o.delete(a.fingerprint));
    await unlock();
    assert.equal(await store.pieceRefusalCause(a.fingerprint), 'nothing-to-check', 'control: without the kit this owner has nothing to check');
    await putOwnerBound(s, a.fingerprint, s === 'vaults' ? VAULT : SHARDS);
    assert.equal(await store.pieceRefusalCause(a.fingerprint), 'a-record-opens', `${s}: the right passphrase`);
    await unlock(WRONG);
    assert.equal(await store.pieceRefusalCause(a.fingerprint), 'none-opens', `${s}: a wrong passphrase`);
    await unlock(); // the kit verifies the owner, so this unlock also makes their mailbox row: take it away, or it is the row that opens below
    await raw('device_mailbox', 'readwrite', (o) => o.delete(a.fingerprint));
    await putOwnerBound(s, a.fingerprint, VAULT, b.fingerprint);
    assert.equal(await store.pieceRefusalCause(a.fingerprint), 'none-opens', `${s}: a row moved from another owner is there, and does not open`);
    await putOwnerBound(s, a.fingerprint, VAULT, a.fingerprint, s, { iv: undefined });
    assert.equal(await store.pieceRefusalCause(a.fingerprint), 'nothing-to-check', `${s}: a row without its iv can't be tried`);
    await putOwnerBound(s, a.fingerprint, VAULT, a.fingerprint, s, { enc_version: 3 });
    assert.equal(await store.pieceRefusalCause(a.fingerprint), 'nothing-to-check', `${s}: a form a later version writes can't be tried by this one`);
  }
});

test('only vaults and shards have this form: a pq_keys row sealed the same way, for its own store and owner, is still malformed', async () => {
  const a = await mintFixtureOwner('a');
  await genesis(a);
  await putOwnerBound('pq_keys' as Kit, a.fingerprint, a.pq); // it would open under the right passphrase: only the list of stores refuses it
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(a.fingerprint, PASS), false);
});

test('R1-b PIN: nothing in the app WRITES the owner-bound form in this release', () => {
  const files: string[] = [];
  const walk = (d: string) => { for (const f of readdirSync(d)) { const p = join(d, f); if (statSync(p).isDirectory()) walk(p); else if (/\.(ts|tsx)$/.test(f) && !/\.test\./.test(f)) files.push(p); } };
  walk('src'); walk('app');
  assert.ok(files.length > 300);
  const uses = files.flatMap((p) => readFileSync(p, 'utf8').split('\n').filter((l) => /OWNER_KIT_ENC_VERSION|buildOwnerKitAAD/.test(l)).map((l) => `${p.split('/').pop()}: ${l.trim()}`));
  assert.ok(uses.length >= 4, 'the pin sees the readers');
  for (const u of uses) assert.doesNotMatch(u, /enc_version:\s*OWNER_KIT_ENC_VERSION|subtle\.encrypt/, u);
  // CALLS are counted, not files: a writer beside the opener, in the same file and with the version in a constant of its own, is one more call.
  const all = files.map((p) => readFileSync(p, 'utf8')).join('\n');
  const calls = Object.fromEntries(files.map((p) => [p.split('/').pop(), readFileSync(p, 'utf8').split('buildOwnerKitAAD(').length - 1]).filter(([, n]) => n));
  assert.deepEqual(calls, { 'contact-crypto.ts': 2, 'reseal-plan.ts': 1 }, 'the AAD builder: its declaration and ONE call, the opener; and the plan of a new password');
  // The plan of a new password seals a row again in the form the row HAS. It never raises one: both of its calls hand in the row's own version, and nothing in it writes a version
  // (reseal-plan.test.ts P1: a row of each form comes out in its own). A row in this form is only there when a later release wrote it.
  const plan = readFileSync(files.find((p) => p.endsWith('/reseal-plan.ts'))!, 'utf8');
  assert.match(plan, /const aadOfKeyRow = \(store: string, owner: string, version: unknown\) => \(version === OWNER_KIT_ENC_VERSION \? \{ additionalData: buildOwnerKitAAD\(/);
  assert.deepEqual([...plan.matchAll(/aadOfKeyRow\(([^()]*)\)/g)].map((m) => m[1]), ['store, owner, v', 'r.store, owner, r.row.enc_version']);
  assert.match(plan, /const v = r\.enc_version;/);
  assert.doesNotMatch(plan, /enc_version:\s*(?:[0-9]|[A-Z])/, 'it writes no version of its own');
  assert.equal(all.split('OWNER_KIT_AAD_DOMAIN').length - 1, 2, 'its domain: the declaration and the builder, so no second builder');
});
