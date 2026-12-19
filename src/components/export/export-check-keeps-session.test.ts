// src/components/export/export-check-keeps-session.test.ts: the export confirmation asks for the passphrase again on an app that is already unlocked. What is typed there must never
// become the live key: a save in that moment would be sealed under it, and a mistyped passphrase would lock the person out of what they saved.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/components/export/export-check-keeps-session.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';
import { exportUnlockErrorLine, verifyUnlockPassphrase } from './verifyUnlock';
import { mintFixtureOwner, type FixtureOwner } from '@/lib/identity/owner-keys-test-fixture';

const RIGHT = 'export-check-right', WRONG = 'export-check-mistyped', OTHER = 'export-check-another';
const ENDED = 'svrnty locked before anything was exported. Unlock again to continue.';
type Row = Record<string, unknown>;
type Fn = (...a: unknown[]) => Promise<unknown>;
const subtle = crypto.subtle as unknown as Record<string, Fn>;

async function withDb<T>(run: (d: IDBDatabase) => Promise<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await run(d); } finally { d.close(); }
}
const all = (name: string) => withDb((d) => new Promise<Row[]>((res, rej) => { const q = d.transaction(name, 'readonly').objectStore(name).getAll(); q.onsuccess = () => res(q.result as Row[]); q.onerror = () => rej(q.error); }));
const put = (name: string, row: Row) => withDb((d) => new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); t.objectStore(name).put(row); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }));
const cardOf = (p: FixtureOwner) => ({ name: p.identity.identity.name, email: '', fingerprint: p.fingerprint, public_key: p.publicKey,
  pq_kem_public_key: p.identity.post_quantum.kem_public_key, pq_sig_public_key: p.identity.post_quantum.sig_public_key, trust_level: 'known', metadata: {} }) as never;

/** A new owner sealed under RIGHT, with the app open as after a normal unlock. */
async function openApp(): Promise<FixtureOwner> {
  const me = await mintFixtureOwner('me');
  store.lockSession();
  await store.initSessionKey(RIGHT);
  await store.storeIdentity(me.fingerprint, me.identity);
  await store.storeKey(me.fingerprint, me.classical.privateKey, me.classical.passphrase);
  await store.storePQKeys(me.fingerprint, me.pq);
  await store.setActiveFingerprint(me.fingerprint);
  await unlock(RIGHT);
  return me;
}
async function unlock(passphrase: string): Promise<void> { store.lockSession(); await store.initSessionKey(passphrase); }
const readableContacts = (me: FixtureOwner) => store.getAllContacts(me.fingerprint).then((c) => c.map((x) => x.id), () => [] as string[]);

/** Type `typed` into the confirmation, and run `meanwhile` at the first record that is opened once the typed passphrase has been derived (or at the `nth`: the 2nd is the key itself,
 *  read under the open session after the check passed). */
async function confirmWhile(me: FixtureOwner, typed: string, meanwhile: () => Promise<unknown>, nth = 1): Promise<{ result: string; ran: 'yes' | 'refused' | 'never' }> {
  let derived = false, armed = true, opened = 0, ran: 'yes' | 'refused' | 'never' = 'never';
  const { deriveKey, decrypt } = subtle;
  subtle.deriveKey = async (...a) => { const key = await Reflect.apply(deriveKey, crypto.subtle, a); derived = true; return key; };
  subtle.decrypt = async (...a) => {
    if (armed && derived && ++opened === nth) { armed = false; try { await meanwhile(); ran = 'yes'; } catch (e) { ran = 'refused'; if (nth > 1) throw e; } }
    return Reflect.apply(decrypt, crypto.subtle, a);
  };
  try { return { result: await verifyUnlockPassphrase(me.fingerprint, typed), ran }; } finally { subtle.deriveKey = deriveKey; subtle.decrypt = decrypt; }
}

// ── a save while the passphrase is being checked ─────────────────────────────────────────────────────────────

for (const typed of [WRONG, RIGHT]) test(`a contact saved in an EMPTY book while ${typed === WRONG ? 'a mistyped' : 'the right'} passphrase is checked still opens for its owner`, { timeout: 120_000 }, async () => {
  const me = await openApp();
  const card = cardOf(await mintFixtureOwner('saved')); let id = '';
  const r = await confirmWhile(me, typed, async () => { id = (await store.addContact(me.fingerprint, card)).id; });
  assert.deepEqual(r, { result: typed === WRONG ? 'wrong' : 'ok', ran: 'yes' });
  await unlock(RIGHT);
  assert.deepEqual(await readableContacts(me), [id]);
});
for (const typed of [WRONG, RIGHT]) test(`a setting saved while ${typed === WRONG ? 'a mistyped' : 'the right'} passphrase is checked still reads for its owner`, { timeout: 120_000 }, async () => {
  const me = await openApp();
  const r = await confirmWhile(me, typed, () => store.writeDeliveryDefault(me.fingerprint, { v: 1, value: 'on' } as never));
  assert.equal(r.ran, 'yes');
  await unlock(RIGHT);
  assert.match(JSON.stringify(await store.readDeliveryDefault(me.fingerprint)), /"on"/);
});
test('a contact saved in a book that has contacts, while a mistyped passphrase is checked, is there afterwards beside the others', { timeout: 120_000 }, async () => {
  const me = await openApp();
  const first = (await store.addContact(me.fingerprint, cardOf(await mintFixtureOwner('first')))).id;
  const card = cardOf(await mintFixtureOwner('second')); let second = '';
  const r = await confirmWhile(me, WRONG, async () => { second = (await store.addContact(me.fingerprint, card)).id; });
  assert.deepEqual(r, { result: 'wrong', ran: 'yes' });
  await unlock(RIGHT);
  assert.deepEqual((await readableContacts(me)).sort(), [first, second].sort());
});
test('a save that started before a wrong check and would finish after the lock is refused: nothing lands under another key', { timeout: 120_000 }, async () => {
  const me = await openApp();
  const { encrypt } = subtle; let reached: () => void = () => {}, go: () => void = () => {};
  const atSeal = new Promise<void>((r) => { reached = r; }), released = new Promise<void>((r) => { go = r; });
  subtle.encrypt = async (...a) => { const sealed = await Reflect.apply(encrypt, crypto.subtle, a); reached(); await released; return sealed; };
  const save = store.addContact(me.fingerprint, cardOf(await mintFixtureOwner('late'))).then(() => 'saved', () => 'refused');
  await atSeal;
  subtle.encrypt = encrypt;
  const rows = (await all('contacts')).length;
  assert.equal(await verifyUnlockPassphrase(me.fingerprint, WRONG), 'wrong');
  assert.equal(store.isSessionUnlocked(), false, 'a wrong passphrase still locks the app');
  go();
  assert.equal(await save, 'refused');
  assert.equal((await all('contacts')).length, rows);
});

// ── whose session it is ──────────────────────────────────────────────────────────────────────────────────────

const endedNotWrong = (result: string) => {
  assert.equal(result, 'session-ended');
  assert.equal(exportUnlockErrorLine(result as never), ENDED);
};
test('the right passphrase on a session that is under ANOTHER one: the session ended, never "incorrect", and the app is locked', { timeout: 120_000 }, async () => {
  const me = await openApp();
  await unlock(OTHER);
  endedNotWrong(await verifyUnlockPassphrase(me.fingerprint, RIGHT));
  assert.equal(store.isSessionUnlocked(), false);
});
test('the same beside an old plaintext key, which opens under any session: the session ended, and the key record is as it was', { timeout: 120_000 }, async () => {
  const me = await openApp();
  const plain = { fingerprint: me.fingerprint, privateKey: me.classical.privateKey, passphrase: me.classical.passphrase };
  await unlock(OTHER);
  await put('keys', plain);
  endedNotWrong(await verifyUnlockPassphrase(me.fingerprint, RIGHT));
  assert.deepEqual((await all('keys')).find((r) => r.fingerprint === me.fingerprint), plain, 'the key record is as it was');
  assert.equal(store.isSessionUnlocked(), false);
});
for (const typed of [RIGHT, WRONG]) {
  test(`another unlock during the check (${typed === RIGHT ? 'right' : 'mistyped'} passphrase): the session ended, and the NEW session is left alone`, { timeout: 120_000 }, async () => {
    const me = await openApp();
    let stamp: object | null = null;
    const r = await confirmWhile(me, typed, async () => { await unlock(RIGHT); stamp = store.openSessionStamp(); });
    assert.equal(r.ran, 'yes');
    endedNotWrong(r.result);
    assert.ok(stamp && store.openSessionStamp() === stamp, 'the new session is still open');
  });
  test(`the app locks itself during the check (${typed === RIGHT ? 'right' : 'mistyped'} passphrase): the session ended, and it stays locked`, { timeout: 120_000 }, async () => {
    const me = await openApp();
    const r = await confirmWhile(me, typed, async () => { store.lockSession(); });
    endedNotWrong(r.result);
    assert.equal(store.isSessionUnlocked(), false);
  });
}

test('the app locks itself while the key is read, after the check passed: the session ended, never a pass on a locked app', { timeout: 120_000 }, async () => {
  const me = await openApp();
  const r = await confirmWhile(me, RIGHT, async () => { store.lockSession(); }, 2);
  assert.equal(r.ran, 'yes');
  endedNotWrong(r.result);
  assert.equal(store.isSessionUnlocked(), false);
});
test('another unlock while the key is read, and that read fails: the session ended, and the NEW session is left alone', { timeout: 120_000 }, async () => {
  const me = await openApp();
  let stamp: object | null = null;
  const r = await confirmWhile(me, RIGHT, async () => { await unlock(RIGHT); stamp = store.openSessionStamp(); throw new Error('this record does not open'); }, 2);
  assert.equal(r.ran, 'refused');
  endedNotWrong(r.result);
  assert.ok(stamp && store.openSessionStamp() === stamp, 'the new session is still open');
});

// ── the key record changes while the passphrase is checked (another tab) ─────────────────────────────────────

test('the key record goes away while a mistyped passphrase is checked: never the pass that "no key here" is, and the app is locked', { timeout: 120_000 }, async () => {
  const me = await openApp();
  const proto = IDBObjectStore.prototype as unknown as { get: (k: unknown) => unknown }; const { get } = proto; let reads = 0;
  proto.get = function (this: IDBObjectStore, k: unknown) { return Reflect.apply(get, this, [this.name === 'keys' && ++reads >= 2 ? 'gone' : k]); };
  let result = '';
  try { result = await verifyUnlockPassphrase(me.fingerprint, WRONG); } finally { proto.get = get; }
  assert.ok(reads >= 2, 'the record was there at the first read and gone at the second');
  assert.equal(result, 'fault');
  assert.equal(store.isSessionUnlocked(), false);
});
test('a sealed key record turns plaintext during the check, and the open session is ANOTHER one: the session ended, never a pass', { timeout: 120_000 }, async () => {
  const me = await openApp();
  await unlock(OTHER);
  const r = await confirmWhile(me, RIGHT, () => put('keys', { fingerprint: me.fingerprint, privateKey: me.classical.privateKey, passphrase: me.classical.passphrase }));
  assert.equal(r.ran, 'yes');
  endedNotWrong(r.result);
  assert.equal(store.isSessionUnlocked(), false);
});

// ── what stays as it was ─────────────────────────────────────────────────────────────────────────────────────

test('one contact that doesn\'t open never stops the export: the sealed key record decides alone', { timeout: 120_000 }, async () => {
  const me = await openApp();
  const { id } = await store.addContact(me.fingerprint, cardOf(await mintFixtureOwner('damaged')));
  const row = (await all('contacts')).find((r) => r.id === id);
  assert.ok(row && typeof row.ciphertext === 'string', 'the contact row is sealed');
  const bytes = Buffer.from(row.ciphertext, 'base64'); bytes[0] ^= 1;
  await put('contacts', { ...row, ciphertext: bytes.toString('base64') });
  assert.equal(await store.sessionOpensOwner(me.fingerprint), false, 'the damage is real');
  assert.equal(await verifyUnlockPassphrase(me.fingerprint, RIGHT), 'ok');
  assert.equal(store.isSessionUnlocked(), true);
});
test('a key record that belongs to somebody else is still refused as that, and the refusal still leaves its mark', { timeout: 120_000 }, async () => {
  const me = await openApp(), writer = await mintFixtureOwner('writer');
  await put('keys', { fingerprint: me.fingerprint, privateKey: writer.classical.privateKey, passphrase: writer.classical.passphrase });
  assert.equal(await store.readKeyIntegrityFlag(me.fingerprint), null);
  assert.equal(await verifyUnlockPassphrase(me.fingerprint, RIGHT), 'does-not-bind');
  assert.equal((await store.readKeyIntegrityFlag(me.fingerprint))?.store, 'keys');
  assert.equal(store.isSessionUnlocked(), false);
});

test('by source: "Delete local copy" deletes only after the check passed, and makes nothing typed the live key', () => {
  const m = readFileSync(join(__dirname, '..', 'SessionAccountMenu.tsx'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
  assert.doesNotMatch(m, /initSessionKey/);
  assert.equal((m.match(/\bclearAll\(/g) ?? []).length, 1, 'one wipe');
  assert.match(m, /if \(\(await checkPassphraseFor\(activeFingerprint, passphrase\)\) !== 'ok'\) \{\s*setError\([^)]*\);\s*return;\s*\}\s*await clearAll\(/, 'anything but a pass returns before the wipe');
});
