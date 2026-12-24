// One contact row that doesn't open must not take the whole book with it on the two book screens. listReadableContacts returns every row that opens and
// HOW MANY did not; it never repairs, rewrites or deletes a row. getAllContacts keeps failing closed for every other reader (export, sync, admission...).
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '@/lib/identity/client-store';
import { mintFixtureOwner, type FixtureOwner } from '@/lib/identity/owner-keys-test-fixture';

const PASS = 'readable-contacts-pass';
type Row = Record<string, unknown> & { id: string };
async function withDb<T>(run: (d: IDBDatabase) => Promise<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await run(d); } finally { d.close(); }
}
const all = (name: string) => withDb((d) => new Promise<Row[]>((res, rej) => { const q = d.transaction(name, 'readonly').objectStore(name).getAll(); q.onsuccess = () => res(q.result as Row[]); q.onerror = () => rej(q.error); }));
const put = (name: string, row: Row) => withDb((d) => new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); t.objectStore(name).put(row); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }));
const cardOf = (p: FixtureOwner) => ({ name: p.identity.identity.name, email: '', fingerprint: p.fingerprint, public_key: p.publicKey,
  pq_kem_public_key: p.identity.post_quantum.kem_public_key, pq_sig_public_key: p.identity.post_quantum.sig_public_key, trust_level: 'known', metadata: {} }) as never;

let n = 0;
async function openApp(): Promise<FixtureOwner> {
  const me = await mintFixtureOwner('me' + (n += 1));
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(me.fingerprint, me.identity);
  await store.storeKey(me.fingerprint, me.classical.privateKey, me.classical.passphrase);
  await store.storePQKeys(me.fingerprint, me.pq);
  await store.setActiveFingerprint(me.fingerprint);
  store.lockSession(); await store.initSessionKey(PASS);
  return me;
}
async function addThree(me: FixtureOwner): Promise<string[]> {
  const ids: string[] = [];
  for (const who of ['ann', 'ben', 'cat']) ids.push((await store.addContact(me.fingerprint, cardOf(await mintFixtureOwner(who + n)))).id);
  return ids;
}
async function damage(id: string): Promise<Row> {
  const row = (await all('contacts')).find((r) => r.id === id);
  assert.ok(row && typeof row.ciphertext === 'string', 'control: the contact row is sealed');
  const bytes = Buffer.from(row.ciphertext as string, 'base64'); bytes[0] ^= 1;
  const broken = { ...row, ciphertext: bytes.toString('base64') };
  await put('contacts', broken);
  return broken;
}

test('one row of three does not open: the two that open are returned, and one is counted as unreadable', async () => {
  const me = await openApp();
  const [a, b, c] = await addThree(me);
  await damage(b);
  const r = await store.listReadableContacts(me.fingerprint);
  assert.deepEqual(r.contacts.map((x) => x.id).sort(), [a, c].sort());
  assert.equal(r.unreadable, 1);
});

test('no row opens: nothing returned, all counted', async () => {
  const me = await openApp();
  const ids = await addThree(me);
  for (const id of ids) await damage(id);
  const r = await store.listReadableContacts(me.fingerprint);
  assert.deepEqual(r.contacts, []);
  assert.equal(r.unreadable, 3);
});

test('every row opens: unreadable is 0, the same contacts as getAllContacts', async () => {
  const me = await openApp();
  await addThree(me);
  const r = await store.listReadableContacts(me.fingerprint);
  assert.equal(r.unreadable, 0);
  assert.deepEqual(r.contacts.map((x) => x.id).sort(), (await store.getAllContacts(me.fingerprint)).map((x) => x.id).sort());
});

test('the skip writes nothing: the damaged row stays byte for byte as it was (never repaired, never deleted)', async () => {
  const me = await openApp();
  const [, b] = await addThree(me);
  const broken = await damage(b);
  const before = JSON.stringify(await all('contacts'));
  await store.listReadableContacts(me.fingerprint);
  assert.equal(JSON.stringify(await all('contacts')), before);
  assert.deepEqual((await all('contacts')).find((r) => r.id === b), broken);
});

test('every other reader still fails closed: getAllContacts throws on the same book', async () => {
  const me = await openApp();
  const [, b] = await addThree(me);
  await damage(b);
  await assert.rejects(store.getAllContacts(me.fingerprint));
});

test('a locked session is not an unreadable row: the list read throws, it does not report everything as unreadable', async () => {
  const me = await openApp();
  await addThree(me);
  store.lockSession();
  await assert.rejects(store.listReadableContacts(me.fingerprint), /locked/i);
});

test('assertBookOpens: a book with a row that does not open refuses with UnreadableContactRows; a book that opens passes; a locked session throws its own error', async () => {
  const me = await openApp();
  const [, b] = await addThree(me);
  await store.assertBookOpens(me.fingerprint);
  await damage(b);
  await assert.rejects(store.assertBookOpens(me.fingerprint), store.UnreadableContactRows);
  store.lockSession();
  await assert.rejects(store.assertBookOpens(me.fingerprint), (e: unknown) => !(e instanceof store.UnreadableContactRows) && /locked/i.test(String((e as Error).message)));
});

test('the blocked twin cannot be made through addContact: a second add of the same person returns the SAME row, so its block cannot hide behind a readable twin', async () => {
  const me = await openApp();
  const bob = await mintFixtureOwner('bob' + n);
  const first = await store.addContact(me.fingerprint, cardOf(bob));
  await store.updateContact(first.id, { blocked: true } as never);
  const again = await store.addContact(me.fingerprint, { ...(cardOf(bob) as object), fingerprint: bob.fingerprint.toUpperCase() } as never);
  assert.equal(again.id, first.id, 'one person, one row');
  await damage(first.id);
  const r = await store.listReadableContacts(me.fingerprint);
  assert.equal(r.unreadable, 1);
  assert.deepEqual(r.contacts, [], 'no readable row of Bob is drawn');
  await assert.rejects(store.assertBookOpens(me.fingerprint), store.UnreadableContactRows);
});

test("the refusal's own message is the owner's approved line, word for word (a site that shows err.message shows it)", async () => {
  const { UNREADABLE_REFUSAL_LINE, contactFailureMessage } = await import('@/components/contact-management-copy');
  assert.equal(new store.UnreadableContactRows().message, UNREADABLE_REFUSAL_LINE);
  assert.equal(contactFailureMessage(new store.UnreadableContactRows(), 'edit'), UNREADABLE_REFUSAL_LINE);
});

test('a row out of use (a plaintext row planted in a sealed book) is neither shown nor counted as unreadable', async () => {
  const me = await openApp();
  const ids = await addThree(me);
  const planted = { id: 'planted-1', owner_fingerprint: me.fingerprint, name: 'Planted', email: '', trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' };
  await put('contacts', planted);
  assert.ok((await all('contacts')).some((r) => r.id === 'planted-1' && !('ciphertext' in r)), 'control: the planted row is at rest, unsealed');
  const { contacts, unreadable } = await store.listReadableContacts(me.fingerprint);
  assert.deepEqual(contacts.map((c) => c.id).sort(), [...ids].sort(), 'only the three rows in use are shown');
  assert.equal(unreadable, 0, 'a row out of use is not an unreadable row');
  await damage(ids[0]);
  const after = await store.listReadableContacts(me.fingerprint);
  assert.equal(after.unreadable, 1, 'one damaged row in use counts; the planted row still does not');
  assert.ok(!after.contacts.some((c) => c.id === 'planted-1'), 'the planted row is still not shown');
});
