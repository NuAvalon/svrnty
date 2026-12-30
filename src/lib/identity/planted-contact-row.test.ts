// A contact row that nobody sealed is used only in a book that was never sealed.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { applyVisibility, readKnowChoice, readVisibility, withKnowOrigin } from '@/lib/contacts/contact-visibility';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';

const PASS = 'planted-row-passphrase';
async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'swap@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function rawPut(s: string, v: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).put(v); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}


const O = 'ee'.repeat(32);
const raw = async () => { const d = await db(); try { return await new Promise<Record<string, unknown>[]>((res, rej) => { const q = d.transaction('contacts', 'readonly').objectStore('contacts').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); } };
const rawDelete = async (s: string, k: string) => { const d = await db(); await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).delete(k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); d.close(); };
const relock = async () => { store.lockSession(); await store.initSessionKey(PASS); await new Promise((r) => setTimeout(r, 300)); };
const card = (name: string, k: object) => ({ name, email: '', ...k, trust_level: 'known', metadata: {} }) as never;
const planted = (id: string, name: string, k: object) => ({ id, owner_fingerprint: O, name, email: '', ...k, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' });
async function fresh() { store.lockSession(); for (const s of ['contacts', 'settings', 'keys', 'identities']) { const d = await db().catch(() => null); if (d?.objectStoreNames.contains(s)) await new Promise<void>((res) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).clear(); t.oncomplete = () => res(); }); d?.close(); }
  await store.initSessionKey(PASS); await store.storeIdentity(O, { name: 'owner' }); await store.storeKey(O, 'private-key-material', 'p'); await relock(); }
const keys = Promise.all(['alice', 'mallory', 'bob'].map(keyset));
for (const when of ['while locked', 'while unlocked']) test(`a row swapped ${when} is never used and never sealed`, { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  if (when === 'while locked') store.lockSession(); const row = planted(a.id, 'Alice', mallory); await rawPut('contacts', row); if (when === 'while locked') await relock();
  const check = async () => { assert.equal(await store.getContact(a.id, O), null); assert.equal(await store.getContactByFingerprint(O, mallory.fingerprint), null); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Bob']); assert.deepEqual((await raw()).find((r) => r.id === a.id), row, 'the planted row was changed or sealed'); };
  await check(); await assert.rejects(async () => { await store.updateContact(a.id, { name: 'renamed' } as never); }); await store.updateContact(b.id, { name: 'Bob' } as never); await relock(); await check();
  assert.equal(await store.hasUnprotectedContactRows(O), true); const again = await store.addContact(O, card('Alice', alice)) as { id: string }; assert.equal((await store.getContact(again.id, O))?.fingerprint, alice.fingerprint);
});
/** Plaintext rows that call themselves sealed: the mark is there, but nothing that the key would open. */
const MARKS: Array<[string, object]> = [['a mark and no ciphertext', { enc_version: 1 }], ['a mark and an empty ciphertext', { enc_version: 1, iv: 'AAAA', ciphertext: '' }], ['a mark that is a word', { enc_version: 'x' }]];
for (const [label, mark] of MARKS) for (const when of ['while locked', 'while unlocked']) test(`a row swapped ${when} with ${label} is never used and never sealed`, { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  const { version } = await store.getContact(a.id, O) as unknown as { version?: number }; if (when === 'while locked') store.lockSession(); const row = { ...planted(a.id, 'Alice', mallory), version: version ?? 0, ...mark }; await rawPut('contacts', row); if (when === 'while locked') await relock();
  const check = async () => { assert.equal(await store.getContact(a.id, O), null); assert.equal(await store.getContactByFingerprint(O, mallory.fingerprint), null); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Bob']); assert.equal(await store.hasUnprotectedContactRows(O), true, 'the line does not show'); assert.deepEqual((await raw()).find((r) => r.id === a.id), row, 'the planted row was changed or sealed'); };
  await check(); await assert.rejects(async () => { await store.updateContact(a.id, { name: 'renamed' } as never); }); await store.updateContact(b.id, { name: 'Bob' } as never); await relock(); await check();
  const again = await store.addContact(O, card('Alice', alice)) as { id: string }; assert.equal((await store.getContact(again.id, O))?.public_key, alice.public_key);
});
test('a planted row does not make a wrong passphrase look right: nothing of an old book is sealed under it', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys;
  for (const [label, mark] of MARKS) {
    await fresh(); store.lockSession(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); await rawPut('contacts', { ...planted('m1', 'M', mallory), ...mark }); const before = await raw();
    await store.initSessionKey(PASS + ' with a typing mistake'); await new Promise((r) => setTimeout(r, 300)); assert.deepEqual(await raw(), before, `${label}: something was written under the wrong passphrase`); store.lockSession();
  }
});
for (const [label, mark] of MARKS) test(`an old book with one row that has ${label}: nobody is left out, and that row can be removed even when nothing can be sealed`, { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; const old = async () => { await fresh(); store.lockSession(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); await rawPut('contacts', { ...planted('m1', 'M', mallory), ...mark }); };
  await old(); await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob', 'M']); assert.ok((await raw()).every((r) => typeof r.ciphertext === 'string' && r.ciphertext.length > 20), 'one row stayed unsealed'); assert.equal(await store.hasUnprotectedContactRows(O), false); assert.equal(await store.getContactBookIntegrity(O), 'ok');
  await old(); await withSealingBroken(async () => { await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob', 'M'], 'an old book must stay readable while nothing can be sealed'); await store.removeContact('m1'); }); assert.deepEqual((await raw()).map((r) => r.id).sort(), ['a1', 'b1']);
});
for (const [label, mark] of MARKS) test(`a planted row with ${label} on somebody's place does not stop them from being added again, and its block is kept`, { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; await store.addContact(O, card('Bob', bob)); store.lockSession(); await rawPut('contacts', { ...planted(a.id, 'A', alice), blocked: true, ...mark }); await relock();
  const again = await store.addContact(O, card('Alice', alice)) as { id: string }; const now = await store.getContact(again.id, O); assert.equal(now?.public_key, alice.public_key); assert.equal(now?.blocked, true, 'the block was lost'); assert.equal(await store.hasUnprotectedContactRows(O), false, 'the planted row is still there');
});
test('a sealed row that will not open is an error, not an unused row: no line, and the list says so', { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); await store.addContact(O, card('Bob', bob)); await rawPut('contacts', { ...planted('v9', 'Alice', alice), enc_version: 99, iv: 'aXY=', ciphertext: 'Y3Q=' });
  assert.equal(await store.hasUnprotectedContactRows(O), false); await assert.rejects(async () => { await store.getAllContacts(O); }); await assert.rejects(async () => { await store.getContact('v9', O); });
});
test('the only contact swapped: the manifest alone says that the book was sealed before', { timeout: 120_000 }, async () => {
  const [alice, mallory] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; store.lockSession(); await rawPut('contacts', planted(a.id, 'Alice', mallory)); await relock();
  assert.deepEqual(await store.getAllContacts(O), []); assert.equal(await store.getContactBookIntegrity(O), 'corrupt'); assert.equal(await store.hasUnprotectedContactRows(O), true);
});
test('a row planted beside the others, and the manifest deleted: still not used', { timeout: 120_000 }, async () => {
  const [alice, mallory] = await keys; await fresh(); await store.addContact(O, card('Alice', alice)); store.lockSession(); await rawPut('contacts', planted('11111111-1111-4111-8111-111111111111', 'Alice (work)', mallory)); await rawDelete('settings', `contact_manifest:${O}`); await relock();
  assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Alice']);
});
test('an old book with nothing sealed: everybody stays, sealed in one go, no warning', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); store.lockSession(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); await rawPut('contacts', { ...planted('m1', 'Mia', mallory), blocked: true });
  await rawPut('contacts', { id: 'n1', owner_fingerprint: O, name: 'No key', trust_level: 'known', metadata: {} }); await rawPut('contacts', { id: 'n2', owner_fingerprint: O, name: 'No key either', email: 'n@x.test', metadata: {} }); await relock();
  assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob', 'Mia', 'No key', 'No key either']); assert.ok((await raw()).every((r) => r.enc_version)); assert.equal((await store.getAllContacts(O)).find((c) => c.name === 'Mia')?.blocked, true); assert.equal(await store.getContactBookIntegrity(O), 'ok'); assert.equal(await store.hasUnprotectedContactRows(O), false);
});
test('an old book written while unlocked: the first other write keeps everybody', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); await store.addContact(O, card('Mia', mallory));
  assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob', 'Mia']); assert.ok((await raw()).every((r) => r.enc_version));
});
const slotOf = async (id: string) => String((await raw()).find((r) => r.id === id)?.fingerprint);
test('a person added over a planted block row starts BLOCKED and is still saved with a know_choice (nothing chosen yet = pending), never without one', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; await store.addContact(O, card('Bob', bob)); const slot = await slotOf(a.id); store.lockSession();
  await rawPut('contacts', { ...planted(a.id, 'Alice', mallory), fingerprint: slot }); await rawPut('contacts', { ...planted('22222222-2222-4222-8222-222222222222', 'A', alice), blocked: true }); await relock();
  const again = await store.addContact(O, card('Alice', alice)) as { id: string; blocked?: boolean; metadata?: unknown };
  const now = await store.getContact(again.id, O); assert.equal(now?.blocked === true, true, 'the planted block was kept');
  assert.equal(readKnowChoice(now?.metadata), 'pending', 'the stored row has a know_choice'); assert.equal(readKnowChoice(again.metadata), 'pending', 'the returned record is the stored one');
  { const all = await store.getAllContacts(O); const rows = all.filter((c) => c.fingerprint === alice.fingerprint); assert.equal(rows.length, 1); assert.equal((rows[0].metadata as { share_settings?: { know_origin?: string } }).share_settings?.know_origin, 'owner', 'the road was lost on the second seal'); }
});
for (const blocked of [false, true]) test(`a planted row on somebody's place does not stop them from being added again${blocked ? ', and its block under their name is kept' : ''}`, { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; await store.addContact(O, card('Bob', bob)); const slot = await slotOf(a.id); store.lockSession();
  await rawPut('contacts', { ...planted(a.id, 'Alice', mallory), fingerprint: slot }); if (blocked) await rawPut('contacts', { ...planted('22222222-2222-4222-8222-222222222222', 'A', alice), blocked: true }); await relock();
  assert.equal(await store.getContactByFingerprint(O, alice.fingerprint), null); const again = await store.addContact(O, card('Alice', alice)) as { id: string; blocked?: boolean };
  const now = await store.getContact(again.id, O); assert.equal(now?.public_key, alice.public_key); assert.equal(now?.blocked === true, blocked); assert.equal(again.blocked === true, blocked);
  assert.equal(await store.hasUnprotectedContactRows(O), false, 'the planted rows are gone with the add'); await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob']); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
test('blocking one person in an old book: the block lands and everybody stays', { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); await store.updateContact('a1', { blocked: true } as never);
  const check = async () => { const all = await store.getAllContacts(O); assert.deepEqual(all.map((c) => `${c.name} ${c.blocked === true}`).sort(), ['Alice true', 'Bob false']); assert.ok((await raw()).every((r) => r.enc_version)); assert.equal(await store.hasUnprotectedContactRows(O), false); };
  await check(); await relock(); await check(); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
test('removing one person from an old book keeps the others', { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); await store.removeContact('a1');
  assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Bob']); await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Bob']); assert.equal(await store.hasUnprotectedContactRows(O), false);
});
test('an unused row is in no backup', { timeout: 120_000 }, async () => {
  const [alice, mallory] = await keys; await fresh(); await store.storeIdentity(O, { identity: { fingerprint: O, name: 'owner' } }); await store.addContact(O, card('Alice', alice)); await rawPut('contacts', planted('33333333-3333-4333-8333-333333333333', 'Planted', mallory));
  const all = JSON.stringify(await store.exportAll(O)); assert.ok(all.includes(alice.fingerprint)); assert.ok(!all.includes(mallory.fingerprint) && !all.includes('Planted'));
});
test('the sentence is the frozen one', async () => {
  const { UNPROTECTED_CONTACT_ROWS_LINE: line } = await import('@/lib/contacts/unprotected-rows-copy'); const { createHash } = await import('node:crypto'); const b = Buffer.from(line);
  assert.equal(b.length, 109); assert.equal(createHash('sha256').update(b).digest('hex').slice(0, 12), '61f3a6c204a3');
});
/** Run with every HMAC failing: a book cannot be sealed while that lasts. */
async function withSealingBroken(run: () => Promise<void>) { const subtle = globalThis.crypto.subtle as unknown as { sign: unknown }; const sign = subtle.sign; subtle.sign = async () => { throw new Error('a passing fault'); }; try { await run(); } finally { subtle.sign = sign; } }
test('an old book that cannot be sealed just now: an add changes nothing, a Remove still happens, and nobody is lost', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); for (const [id, n, k] of [['a1', 'Alice', alice], ['b1', 'Bob', bob]] as const) await rawPut('contacts', planted(id, n, k)); const before = await raw();
  await withSealingBroken(async () => { await assert.rejects(async () => { await store.addContact(O, card('Mia', mallory)); }); }); assert.deepEqual(await raw(), before, 'a refused add wrote something');
  await withSealingBroken(async () => { await store.removeContact('a1'); }); assert.deepEqual(await raw(), before.filter((r) => r.id !== 'a1')); assert.equal(await store.hasUnprotectedContactRows(O), false, 'Bob is an old contact, not an unused record');
  await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Bob']); assert.ok((await raw()).every((r) => r.enc_version)); await store.addContact(O, card('Mia', mallory)); assert.equal((await store.getAllContacts(O)).length, 2);
});
test('one row of an old book fails to be sealed: the whole book waits, nobody is left out', { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); store.lockSession();
  const subtle = globalThis.crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<ArrayBuffer> }; const enc = subtle.encrypt; subtle.encrypt = async (...a: unknown[]) => { if (new TextDecoder().decode(a[2] as Uint8Array).includes('"Bob"')) throw new Error('a passing fault'); return enc.apply(globalThis.crypto.subtle, a); };
  try { await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob']); assert.ok((await raw()).every((r) => !r.enc_version), 'one row was sealed without the others'); } finally { subtle.encrypt = enc; }
  await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob']); assert.ok((await raw()).every((r) => r.enc_version)); assert.equal(await store.hasUnprotectedContactRows(O), false);
});
test('an old book and its first check value are sealed in one and the same write', { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); store.lockSession();
  const proto = IDBObjectStore.prototype; const put = proto.put; const writes = new Map<IDBTransaction, string[]>();
  proto.put = function (this: IDBObjectStore, v: { id?: string; key?: string }, ...k: []) { writes.set(this.transaction, [...(writes.get(this.transaction) ?? []), `${this.name}/${v?.id ?? v?.key}`]); return put.call(this, v, ...k); } as typeof put;
  try { await relock(); } finally { proto.put = put; }
  const heal = [...writes.values()].filter((w) => w.some((x) => x.startsWith('contacts/')));
  assert.equal(heal.length, 1, 'the book was sealed in more than one write'); assert.deepEqual([...heal[0]].sort(), ['contacts/a1', 'contacts/b1', `settings/contact_manifest:${O}`]);
});
test('another writer steps in while an old book is sealed: the add is refused, nothing is written, nobody is lost', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); await rawPut('contacts', planted('a1', 'Alice', alice)); await rawPut('contacts', planted('b1', 'Bob', bob)); const before = await raw(); const other = `contact_manifest:${O}`;
  const subtle = globalThis.crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<ArrayBuffer> }; const enc = subtle.encrypt; let stepped = 0;
  subtle.encrypt = async (...a: unknown[]) => { if (!stepped && new TextDecoder().decode(a[2] as Uint8Array).includes('"Bob"')) { stepped++; await rawPut('settings', { key: other, value: 'written by another tab' }); } return enc.apply(globalThis.crypto.subtle, a); };
  try { await assert.rejects(async () => { await store.addContact(O, card('Mia', mallory)); }, /could not be sealed just now/); } finally { subtle.encrypt = enc; }
  assert.equal(stepped, 1, 'the other writer never stepped in'); assert.deepEqual(await raw(), before, 'a refused add wrote something');
  await rawDelete('settings', other); await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name).sort(), ['Alice', 'Bob']); assert.ok((await raw()).every((r) => r.enc_version));
});
test('a row that carries another owner is nobody in this book, also when asked for by its id', { timeout: 120_000 }, async () => {
  const [alice, mallory, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Alice', alice)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string }; const D = 'dd'.repeat(32);
  const row = { ...planted(a.id, 'Alice', mallory), owner_fingerprint: D }; await rawPut('contacts', row);
  const check = async () => {
    assert.deepEqual((await store.getAllContacts(O)).map((c) => c.name), ['Bob']); assert.equal((await store.getContact(b.id, O))?.name, 'Bob'); assert.equal(await store.getContact(a.id, O), null, 'the look-up by id must agree with the list');
    await assert.rejects(async () => { await store.updateContact(a.id, { name: 'renamed' } as never); }); assert.deepEqual((await raw()).find((r) => r.id === a.id), row, 'the planted row was written or sealed');
  };
  await check(); await relock(); await check(); assert.equal(await store.getContact(b.id, D), null, 'a sealed row is not handed to another owner either');
  const again = await store.addContact(O, card('Alice', alice)) as { id: string }; assert.equal((await store.getContact(again.id, O))?.public_key, alice.public_key);
});
test('who reads contact rows directly is a closed list: a new reader must ask which rows are in use', async () => {
  const { readFileSync, readdirSync } = await import('node:fs'); const s = readFileSync('src/lib/identity/client-store.ts', 'utf8'); const heads = [...s.matchAll(/^(?:export )?(?:async )?(?:function|const) (\w+)/gm)]; const found = new Set<string>();
  for (const m of s.matchAll(/\b(?:txGetAll|txGetByIndex|txGet)(?:<[^\n]*?>)?\('contacts'/g)) found.add(heads.filter((h) => h.index! < m.index!).at(-1)![1]);
  assert.deepEqual([...found].sort(), [
    'addPlainFromProvenRestore', // the group add of the restore: one unsealed row in the book and it takes nobody
    'addContactChecked', 'contactCasIO', 'removeContact', 'healOwnerBook', // the writes: an unused row is never sealed and never written back
    'getContact', 'getContactByFingerprint', 'getAllContacts', 'hasUnprotectedContactRows', // the readers: they ask bookWasEverSealed
    'unblockPerson', 'updateContactsWithin', // both ask rowsInUse first: an unused row is neither counted nor written
    'blockStanding', // the question "is this person blocked": asks rowsInUse like getAllContacts; a row that doesn't open is a doubt, nothing is written
    'storedEntries', // the manifest's read: asks rowsInUse like getAllContacts; a row that doesn't open is an error; only ids and versions leave it
    'listReadableContacts', // the book screens' read: asks rowsInUse like getAllContacts; skips a row that doesn't open, never writes it
    'freeIndexFor', // asks who holds an index value; of this owner's rows it changes only those in use, and only their index
    'migrateAndVerifyContactsOnUnlock', 'migratePerContactPrivacyOnUnlock', 'purgeAffirmWireMutualTaintOnUnlock', 'planIndexMigration', // sealed rows only
    'ownersVerifiedBySession', 'pieceRefusalCause', 'finishAfterSeal', 'readHeldSet', 'snapshotOwnerRows', // ask what the device holds and whose it is; no contact leaves them
  ].sort());
  // Nobody opens the store past those helpers, in any file. The one that does writes what planIndexMigration planned: sealed rows only.
  const raw: string[] = []; let files = 0;
  for (const f of ['src', 'app'].flatMap((top) => (readdirSync(top, { recursive: true }) as string[]).map((n) => `${top}/${n}`))) {
    if (!/\.tsx?$/.test(f) || /\.test\.tsx?$/.test(f)) continue; files++;
    const t = readFileSync(f, 'utf8'); const fns = [...t.matchAll(/^(?:export )?(?:async )?(?:function|const) (\w+)/gm)];
    for (const m of t.matchAll(/\bobjectStore\(\s*['"`]contacts['"`]/g)) raw.push(`${f}:${fns.filter((h) => h.index! < m.index!).at(-1)?.[1] ?? '?'}`);
  }
  assert.ok(files > 200, `only ${files} source files were looked at`); assert.deepEqual(raw, ['src/lib/identity/client-store.ts:commitIndexMigration']);
});
test('every look-up by id says whose book it means, and never takes the owner from the row it asks for', async () => {
  const { readFileSync, readdirSync } = await import('node:fs'); const calls: string[] = [];
  for (const f of ['src', 'app'].flatMap((top) => (readdirSync(top, { recursive: true }) as string[]).map((n) => `${top}/${n}`))) {
    if (!/\.tsx?$/.test(f) || /\.test\.tsx?$/.test(f)) continue;
    for (const m of readFileSync(f, 'utf8').matchAll(/(?<!function )\bgetContact\(([^()]*)\)/g)) calls.push(`${f}: ${m[1]}`);
  }
  assert.deepEqual(calls.sort(), [
    'app/page.tsx: edge.id, identity.identity.fingerprint', 'app/page.tsx: edge.id, identity.identity.fingerprint', // the open identity (the map's Block: the clicked row, then the consent read back)
    'src/components/ContactManagement.tsx: contact.id, fingerprint', 'src/components/ContactManagement.tsx: contact.id, fingerprint', // the screen's own identity
    'src/components/ContactManagement.tsx: selectedContact.id, fingerprint', 'src/components/ContactManagement.tsx: selectedContact.id, fingerprint',
    'src/lib/identity/client-store.ts: here.id, ownerFingerprint', 'src/lib/identity/client-store.ts: here.id, ownerFingerprint', // withBlockOfBackup: the owner whose backup is being restored
    'src/lib/identity/client-store.ts: id, ownerFingerprint', // the plaintext import's Block (M4): the owner whose backup is imported
    'src/lib/trust/block-latch-wiring.ts: contactId, ownerFingerprint', 'src/lib/trust/block-latch-wiring.ts: contactId, ownerFingerprint', // Remove finds the person by the row's keys (M4): the owner who taps Remove
    'src/lib/sync/receipt-allowed.ts: ownerFingerprint, senderFingerprint', // its own port of this name: a look-up by fingerprint, the owner comes first
    'src/lib/trust/apply-trust-transition.ts: peer.contactId, owner.fingerprint', 'src/lib/trust/apply-trust-transition.ts: peer.contactId, owner.fingerprint', // the owner who taps Trust
  ].sort());
});

test("an old book's hand-added contact that was shown is sealed private until the phones are linked; another road's stays shown", { timeout: 120_000 }, async () => {
  const [alice, , bob] = await keys; await fresh(); store.lockSession();
  await rawPut('contacts', { ...planted('h1', 'Hand', alice), metadata: applyVisibility(withKnowOrigin({}, 'hand'), true) });
  await rawPut('contacts', { ...planted('o1', 'Owner', bob), metadata: applyVisibility(withKnowOrigin({}, 'owner'), true) });
  await relock();
  const all = await store.getAllContacts(O);
  assert.equal(readVisibility(all.find((c) => c.name === 'Hand')!.metadata), 'hidden');
  assert.equal(readVisibility(all.find((c) => c.name === 'Owner')!.metadata), 'visible', 'control: not hand-added, unchanged');
  assert.ok((await raw()).every((r) => r.enc_version), 'both sealed');
});
