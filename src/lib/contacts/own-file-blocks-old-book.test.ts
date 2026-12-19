// src/lib/contacts/own-file-blocks-old-book.test.ts
// A password-protected file meets a book that an older build left behind: rows whose keys can't be read any more, rows filed under the start of an id, one person in two rows. Real store
// (fake-indexeddb, a test double), real import, real gate. Two promises: a file never shuts out a friend who is here, and a Block in a file is never lost.
// Run: NODE_PATH=<a node_modules that has fake-indexeddb> npx tsx --test src/lib/contacts/own-file-blocks-old-book.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { admitPerson } from '@/lib/trust/admit-person';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { contactBookFile, importContactBook } from './book-import';
import { splitUnbindable } from './sealed-book-import';
import { countBlocked, importBlocked, splitBlocked } from './own-file-blocks';
import { blockedPortsFor, importBlockedInto } from './own-file-blocks-wiring';
import { ownFileBook } from './own-file-export';

const PASS = 'old-book-passphrase', O = 'ee'.repeat(32), NEW = 'dd'.repeat(32), T = { timeout: 120_000 };
type Keys = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
async function keyset(name: string): Promise<Keys> {
  const passphrase = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: `${name}@t.test` }], passphrase, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const unlocked = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
const people = Promise.all(['ann', 'bob'].map(keyset));

const db = () => new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
async function write(name: string, f: (o: IDBObjectStore) => void): Promise<void> {
  const d = await db();
  try { if (d.objectStoreNames.contains(name)) await new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); f(t.objectStore(name)); t.oncomplete = () => res(); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
async function relock(): Promise<void> { store.lockSession(); await store.initSessionKey(PASS); await new Promise((r) => setTimeout(r, 200)); }
/** An owner whose book holds these rows as an older build stored them; the unlock seals them like any old book. */
async function oldBook(...rows: object[]): Promise<void> {
  store.lockSession();
  for (const s of ['contacts', 'settings', 'keys', 'identities']) await write(s, (o) => { o.clear(); });
  await store.initSessionKey(PASS);
  await store.storeIdentity(O, { name: 'owner' }); await store.storeKey(O, 'private-key-material', 'p');
  store.lockSession();
  for (const r of rows) await write('contacts', (o) => { o.put(r); });
  await relock();
  assert.equal((await store.getAllContacts(O)).length, rows.length, 'CONTROL: the old rows are in the book');
}
const row = (id: string, k: object) => ({ id, owner_fingerprint: O, name: id, email: '', trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z', ...k });
/** Keys that give no id any more: one of the post-quantum halves is gone. */
const unreadable = (k: Keys, fingerprint = k.fingerprint) => ({ ...k, fingerprint, pq_kem_public_key: 'AAAA' });
const entry = (k: object, over: object = {}) => ({ name: 'Ann', email: '', ...k, ...over });
const getsThrough = async (owner: string, k: Keys) => admitPerson(await store.getAllContacts(owner), k.fingerprint);
const importOpen = (owner: string, entries: unknown[]) => importContactBook(entries, async (c) => { await store.addContact(owner, c as never); return 'added'; });

for (const [name, held] of [
  ['keys that can be read (control)', (k: Keys) => k],
  ['keys that can\'t be read', (k: Keys) => unreadable(k)],
  ['keys that can\'t be read, filed under the first 20 characters of her id', (k: Keys) => unreadable(k, k.fingerprint.slice(0, 20))],
] as const) test(`G1 a friend stays a friend when a file marks her as blocked; her saved row has ${name}`, T, async () => {
  const [ann, bob] = await people;
  await oldBook(row('0-ann', held(ann)), row('1-bob', bob));
  assert.equal(await getsThrough(O, ann), true, 'CONTROL: she gets through before');
  const before = JSON.stringify(await store.getAllContacts(O));
  const r = await importBlockedInto(O, [entry(ann, { blocked: true })], 1);
  assert.equal(await getsThrough(O, ann), true);
  assert.equal(JSON.stringify(await store.getAllContacts(O)), before, 'no second row, and not one byte changed');
  assert.deepEqual([r.cameIn, r.leftOpen, r.notBrought], [0, 1, 0], 'and the owner is told that she stays as she is');
});

test('G2 a Block is not lost: the person stands twice in the file, and the store fails on every blocked add, or only on the first', T, async () => {
  const [ann, bob] = await people;
  for (const failures of [Infinity, 1]) {
    await oldBook(row('1-bob', bob));
    const file = [entry(ann, { blocked: true }), entry(ann)];
    const { blocked, open } = splitBlocked(file), ports = blockedPortsFor(O);
    let n = 0;
    const r = await importBlocked(blocked, countBlocked(file), { ...ports, addBlocked: async (c) => { n += 1; if (n <= failures) throw new Error('storage'); return ports.addBlocked(c); } });
    await importOpen(O, open);
    assert.equal(await getsThrough(O, ann), false, `failures ${failures}`);
    assert.deepEqual([r.cameIn, r.notBrought], failures === 1 ? [1, 0] : [0, 1]);
  }
});

test('G3 the marked entry has no post-quantum keys, so it is never tried, and the same person stands there again without a mark: she comes in blocked', T, async () => {
  const [ann, bob] = await people;
  await oldBook(row('1-bob', bob));
  const file = [{ name: 'Ann', email: '', fingerprint: ann.fingerprint, public_key: ann.public_key, blocked: true }, entry(ann)];
  const tried = splitUnbindable(file);
  assert.deepEqual([tried.attempt.length, tried.unbindable], [1, 1], 'CONTROL: only the unmarked entry is tried');
  const { blocked, open } = splitBlocked(tried.attempt, file);
  const r = await importBlockedInto(O, blocked, countBlocked(file));
  await importOpen(O, open);
  assert.deepEqual([r.cameIn, r.notBrought, await getsThrough(O, ann)], [1, 0, false]);
});

test('G4 the whole way: one person in two saved rows, the Block only on the old one. The gate refuses her before the export and after the import on an empty book', T, async () => {
  const [ann, bob] = await people;
  await oldBook(row('0-old', { ...unreadable(ann, ann.fingerprint.slice(0, 20)), blocked: true }), row('1-ann', ann), row('2-bob', bob));
  assert.deepEqual([await getsThrough(O, ann), await getsThrough(O, bob)], [false, true], 'CONTROL: before');
  const { json } = ownFileBook(await store.getAllContacts(O), { owner: O, exportedAt: '2026-01-02T03:04:05.000Z', includePublicKeys: true });
  const file = contactBookFile(json).entries, { blocked, open } = splitBlocked(splitUnbindable(file).attempt, file);
  await importBlockedInto(NEW, blocked, countBlocked(file));
  await importOpen(NEW, open);
  const rows = await store.getAllContacts(NEW);
  assert.deepEqual([rows.filter((c) => c.fingerprint === ann.fingerprint).length, await getsThrough(NEW, ann), await getsThrough(NEW, bob)], [1, false, true]);
});

test('G5 a file cannot block the owner of the book', T, async () => {
  const [ann, bob] = await people;
  await oldBook(row('1-bob', bob));
  const r = await importBlockedInto(ann.fingerprint, [entry(ann, { blocked: true })], 1);
  assert.deepEqual([r.cameIn, r.notBrought, (await store.getAllContacts(ann.fingerprint)).length], [0, 1, 0]);
});
