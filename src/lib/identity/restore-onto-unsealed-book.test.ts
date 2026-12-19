// A restore onto a device that still holds this owner's old, never sealed contacts and no key row for them. What the person is told must be true, and what it tells them to do must work.
// Real owner keys, the real restore; the database is fake-indexeddb (a test double).
// Run: npx tsx --test src/lib/identity/restore-onto-unsealed-book.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as store from './client-store';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
import { classifyRestoreFailure, RestoreStoppedPartway, RESTORE_MESSAGES } from './restore-errors';
import { restoreWritesOf } from './restore-writes';

const DEVICE = 'unsealed-book-device-passphrase';
let owner: FixtureOwner, alice: FixtureOwner, bob: FixtureOwner, mia: FixtureOwner; let backup: never;
const person = (k: FixtureOwner) => ({ email: '', fingerprint: k.fingerprint, public_key: k.publicKey, pq_kem_public_key: k.identity.post_quantum.kem_public_key, pq_sig_public_key: k.identity.post_quantum.sig_public_key, trust_level: 'known', metadata: {} });
const names = async () => (await store.getAllContacts(owner.fingerprint)).map((c) => c.name).sort();
async function plant(id: string, name: string, k: FixtureOwner, email = '') {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = d.transaction('contacts', 'readwrite'); t.objectStore('contacts').put({ id, owner_fingerprint: owner.fingerprint, name, ...person(k), email, added_at: '2026-01-01T00:00:00Z' }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); d.close();
}
before(async () => {
  [owner, alice, bob, mia] = await Promise.all(['owner', 'alice', 'bob', 'mia'].map((n) => mintFixtureOwner(n)));
  await store.initSessionKey(DEVICE); await store.storeIdentity(owner.fingerprint, owner.identity as never); await store.storeKey(owner.fingerprint, owner.classical.privateKey, owner.classical.passphrase); await store.storePQKeys(owner.fingerprint, owner.pq);
  for (const [n, k] of [['Alice', alice], ['Mia', mia]] as const) await store.addContact(owner.fingerprint, { name: n, ...person(k) } as never);
  backup = await store.exportAll(owner.fingerprint, true) as never;
});
const oldBook = async () => { store.lockSession(); await store.clearAll('I understand this deletes all keys'); await store.initSessionKey(DEVICE); await store.storeIdentity(owner.fingerprint, owner.identity as never); await plant('a1', 'Alice', alice); await plant('b1', 'Bob', bob); };
const run = () => store.importAllWithPassword(backup, { filePassword: DEVICE }).then(() => null, (e: unknown) => e);
const settled = async () => { assert.deepEqual(await names(), ['Alice', 'Bob', 'Mia']); store.lockSession(); await store.initSessionKey(DEVICE); assert.deepEqual(await names(), ['Alice', 'Bob', 'Mia']); assert.equal(await store.hasUnprotectedContactRows(owner.fingerprint), false); assert.equal(await store.getContactBookIntegrity(owner.fingerprint), 'ok'); };
test('the restore brings the key row back, so the old book is sealed with everybody in it and the restore finishes at once', { timeout: 120_000 }, async () => {
  await oldBook(); assert.equal(await run(), null); await settled();
});
test('without any key row nothing of an old book is sealed, whatever passphrase is open', { timeout: 120_000 }, async () => {
  await oldBook(); await assert.rejects(async () => { await store.addContact(owner.fingerprint, { name: 'Mia', ...person(mia) } as never); }, /could not be sealed just now/); assert.deepEqual(await names(), ['Alice', 'Bob']);
});
test('a key row that this session does not open is no proof: nothing of the old book is sealed under the open passphrase', { timeout: 120_000 }, async () => {
  await oldBook(); await store.storeKey(owner.fingerprint, owner.classical.privateKey, owner.classical.passphrase); store.lockSession(); await store.initSessionKey(DEVICE + ' with a typing mistake');
  await assert.rejects(async () => { await store.addContact(owner.fingerprint, { name: 'Mia', ...person(mia) } as never); }, /could not be sealed just now/); store.lockSession(); await store.initSessionKey(DEVICE); assert.deepEqual(await names(), ['Alice', 'Bob']);
});
const sealedRows = async () => { const d = await new Promise<IDBDatabase>((res) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); }); try { return await new Promise<string[]>((res) => { const q = d.transaction('contacts').objectStore('contacts').getAll(); q.onsuccess = () => res((q.result as Array<{ id: string; ciphertext?: string }>).filter((r) => r.ciphertext).map((r) => r.id).sort()); }); } finally { d.close(); } };
const keyRowBack = () => store.storeKey(owner.fingerprint, owner.classical.privateKey, owner.classical.passphrase); // after the unlock, as a restore does: the unlock has not seen it
for (const [write, act, left] of [['an add', () => store.addContact(owner.fingerprint, { name: 'Mia', ...person(mia) } as never), ['Alice', 'Bob', 'Mia']], ['a change', () => store.updateContact('a1', { blocked: true } as never), ['Alice', 'Bob']], ['a Remove', () => store.removeContact('a1'), ['Bob']]] as const) test(`any first write once the key row is back seals the whole old book: ${write}`, { timeout: 120_000 }, async () => {
  await oldBook(); assert.deepEqual(await sealedRows(), [], 'CONTROL: nothing is sealed yet'); await keyRowBack(); await act(); assert.deepEqual(await names(), left); assert.equal((await sealedRows()).length, left.length, 'somebody stayed unsealed'); assert.equal(await store.hasUnprotectedContactRows(owner.fingerprint), false);
});
// Alice is sealed first: opened during her, the other passphrase would seal Bob, and the commit itself only knows the session of the last row. Opened during Bob, the commit sees it.
for (const during of ['Alice', 'Bob']) test(`the session that gave the proof must still be open at the commit: another passphrase opened while ${during} is sealed seals nobody`, { timeout: 120_000 }, async () => {
  await oldBook(); await keyRowBack(); const subtle = globalThis.crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<ArrayBuffer> }; const enc = subtle.encrypt; let n = 0;
  subtle.encrypt = async (...a: unknown[]) => { if (n === 0 && new TextDecoder().decode(a[2] as Uint8Array).includes(`"${during}"`)) { n++; store.lockSession(); await store.initSessionKey(DEVICE + ' with a typing mistake'); } return enc.apply(globalThis.crypto.subtle, a); };
  try { await assert.rejects(async () => { await store.addContact(owner.fingerprint, { name: 'Mia', ...person(mia) } as never); }); } finally { subtle.encrypt = enc; }
  assert.equal(n, 1, 'CONTROL: the other passphrase was opened halfway'); assert.deepEqual(await sealedRows(), [], 'a row was sealed'); store.lockSession(); await store.initSessionKey(DEVICE); assert.deepEqual(await names(), ['Alice', 'Bob']);
});
test('a restore that does stop at the contacts: what the person is told is true, never "nothing was changed", and the same file finishes it', { timeout: 120_000 }, async () => {
  await oldBook(); const subtle = globalThis.crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<ArrayBuffer> }; const enc = subtle.encrypt; let n = 0;
  subtle.encrypt = async (...a: unknown[]) => { if (new TextDecoder().decode(a[2] as Uint8Array).includes('"Bob"')) await plant('b1', 'Bob', bob, `another-tab-${++n}@x.test`); return enc.apply(globalThis.crypto.subtle, a); };
  let stopped: unknown; try { stopped = await run(); } finally { subtle.encrypt = enc; }
  assert.equal(n, 2, 'the other tab changed the book under both attempts'); assert.match(String((stopped as Error)?.message), /nothing was changed/, "CONTROL: the store's own error carries the untrue words");
  // the steps of the restore screen (importBackupAndFinish): the verdict by comparison, then the classifier
  assert.equal(restoreWritesOf(stopped), 'some'); assert.equal(classifyRestoreFailure(new RestoreStoppedPartway()).message, RESTORE_MESSAGES.stoppedPartway);
  for (const shown of [RESTORE_MESSAGES.stoppedPartway, classifyRestoreFailure(stopped).message]) assert.doesNotMatch(shown, /nothing was changed/);
  assert.doesNotMatch(readFileSync('src/components/SoverentityFrontend.tsx', 'utf8'), /setRestoreError\([^)]*\b(?:err|e|error)\b\.message/, "the restore screen shows an error's own text");
  assert.deepEqual(await names(), ['Alice', 'Bob'], 'somebody was lost'); assert.equal(await run(), null, '"Run the restore again with the same file to finish it" must be true'); await settled();
});
