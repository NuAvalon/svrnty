// The keys of a contact row never become somebody else's, and a new row is filed under the id its keys give, never under the spelling it came with.
// KG1 asks the rule itself: two real key sets that fit one 16-character spelling cost about 2^64 hashes to find, so there `idOf` is a stand-in. The rest runs the real store on real keys.
//
// Run: npx tsx --test src/lib/identity/key-guard.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { config, generateKey, readKey, readPrivateKey } from 'openpgp';
import * as store from './client-store';
import { mintCanonicalFingerprint } from './fingerprint';
import { ContactUpdateRefused, keepSamePerson } from './contact-identity';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { ownerHasVerified } from '../trust/trust-recipe';
import { readVisibility } from '../contacts/contact-visibility';
import { cardOffersVisibilitySwitch } from '../contacts/is-svrn-contact';
import { setContactVisibility } from '../contacts/set-contact-visibility';

const O = 'ee'.repeat(32);
const PASS = 'key-guard-passphrase';
async function keyset(name: string) {
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error OpenPGP accepts this curve at runtime
    curve: 'ed25519', userIDs: [{ name }], format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: await readPrivateKey({ armoredKey: privateKey }), kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
const keys = Promise.all(['ann', 'bob'].map(keyset));

const open = () => new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
async function withStore(name: string, f: (s: IDBObjectStore) => void): Promise<void> {
  const d = await open();
  try { await new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); f(t.objectStore(name)); t.oncomplete = () => res(); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
/** Only once the store made its database: opening it first would leave one without tables. */
let made = false;
async function clearAll() { if (made) for (const s of ['contacts', 'settings', 'keys', 'identities']) await withStore(s, (o) => { o.clear(); }); made = true; }
async function relock() { store.lockSession(); await store.initSessionKey(PASS); await new Promise((r) => setTimeout(r, 200)); }
/** An empty book, or one as an older build left it: the rows are put in as they lie and sealed by the unlock. */
async function book(...rows: object[]) {
  store.lockSession();
  await clearAll();
  await store.initSessionKey(PASS);
  await store.storeIdentity(O, { name: 'owner' });
  await store.storeKey(O, 'private-key-material', 'p');
  await relock(); // the owner is there at this unlock, as on a phone
  store.lockSession();
  for (const r of rows) await withStore('contacts', (o) => { o.put(r); });
  await relock();
}
const oldRow = (k: object, over: object = {}) => ({ id: 'row', owner_fingerprint: O, name: 'Ann', email: '', trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z', ...k, ...over });
const row = async (id = 'row') => { const r = await store.getContact(id, O); assert.ok(r, 'the row is there'); return r; };
const keysOf = (r: object) => { const { fingerprint, public_key, pq_kem_public_key, pq_sig_public_key } = r as Awaited<ReturnType<typeof keyset>>; return { fingerprint, public_key, pq_kem_public_key, pq_sig_public_key }; };
const immutable = (e: unknown) => e instanceof ContactUpdateRefused && e.reason === 'identity-immutable';

test('KG1 other keys that fit the same short spelling are refused, whichever key field carries them', async () => {
  const short = 'ab'.repeat(8);
  const held = { fingerprint: short, public_key: 'A', pq_kem_public_key: 'K', pq_sig_public_key: 'S' };
  const idOf = async (r: object) => (JSON.stringify(keysOf(r)) === JSON.stringify(held) ? short + '0'.repeat(48) : short + '1'.repeat(48));
  for (const other of [{ public_key: 'B' }, { pq_kem_public_key: 'L' }, { pq_sig_public_key: 'T' }]) await assert.rejects(keepSamePerson(held, { ...held, ...other }, idOf), immutable);
  assert.equal((await keepSamePerson(held, { ...held, name: 'x' } as typeof held, idOf)).fingerprint, short, 'CONTROL: the same keys pass');
});

test('KG1b a fault while reading the old keys reaches the caller: it is never taken for "these keys give no id"', async () => {
  const full = 'cd'.repeat(32);
  const held = { fingerprint: full, public_key: 'A', pq_kem_public_key: 'K', pq_sig_public_key: 'S' };
  const idOf = async (r: object) => { if ((r as typeof held).pq_kem_public_key === 'K') throw new Error('storage fault'); return full; };
  await assert.rejects(keepSamePerson(held, { ...held, pq_kem_public_key: 'L' }, idOf), /storage fault/);
});

test('KG2 a row stored under a short spelling stays editable: its spelling, trust and keys are left alone', async () => {
  const [ann] = await keys;
  await book(oldRow(ann, { fingerprint: ann.fingerprint.slice(0, 16) }));
  const before = await row();
  await store.updateContact('row', { name: 'Ann B' });
  const after = await row();
  assert.equal(after.name, 'Ann B');
  assert.deepEqual(keysOf(after), keysOf(before));
  assert.deepEqual(after.metadata, before.metadata, 'and what they may see');
  assert.equal(after.fingerprint, ann.fingerprint.slice(0, 16));
  assert.equal(after.trust_level, 'known');
});

test('KG3 the same key in another armoring is the same person', async () => {
  const [ann] = await keys;
  const armored = (await readKey({ armoredKey: ann.public_key })).armor({ ...config, showComment: true, commentString: 'again' });
  assert.notEqual(armored, ann.public_key, 'CONTROL: another text');
  for (const fingerprint of [ann.fingerprint, ann.fingerprint.slice(0, 16)]) {
    await book(oldRow(ann, { fingerprint }));
    await store.updateContact('row', { public_key: armored });
    assert.equal((await row()).public_key, armored);
  }
});

test('KG4 missing post-quantum keys are filled on a row with the full id, and refused on one with a short spelling', async () => {
  const [ann] = await keys;
  const { pq_kem_public_key, pq_sig_public_key, ...classical } = ann;
  await book(oldRow(classical));
  await store.updateContact('row', { pq_kem_public_key, pq_sig_public_key });
  assert.deepEqual(keysOf(await row()), ann);
  await book(oldRow(classical, { fingerprint: ann.fingerprint.slice(0, 16) }));
  await assert.rejects(store.updateContact('row', { pq_kem_public_key, pq_sig_public_key }), immutable);
  assert.equal((await row()).pq_kem_public_key, undefined);
});

test('KG5 an add files the row under the id its keys give, whatever spelling came with it, and finds the person again', async () => {
  const [ann, bob] = await keys;
  const colons = (fp: string) => fp.toUpperCase().match(/.{2}/g)!.join(':');
  for (const typed of [ann.fingerprint.slice(0, 16), ann.fingerprint.toUpperCase(), colons(ann.fingerprint), colons(ann.fingerprint.slice(0, 20))]) {
    await book();
    const added = await store.addContactByHand(O, { ...ann, fingerprint: typed, name: 'Ann', email: '', trust_level: 'unverified' });
    assert.equal(added.fingerprint, ann.fingerprint);
    assert.equal((await row(added.id)).fingerprint, ann.fingerprint);
    assert.notEqual(readVisibility((await row(added.id)).metadata), 'visible', 'added by hand: not shown until the phones are linked');
    await assert.rejects(store.addContactByHand(O, { ...ann, fingerprint: typed, name: 'Ann', email: '', trust_level: 'unverified' }), store.ContactAlreadyHere);
    assert.equal((await store.getAllContacts(O)).length, 1);
  }
  await assert.rejects(store.addContactByHand(O, { ...ann, fingerprint: bob.fingerprint.slice(0, 16), name: 'Ann', email: '', trust_level: 'unverified' }), /binding failed/, 'CONTROL: a spelling the keys do not fit');
});

test('KG12 a person added by hand by a short fingerprint starts private, can be linked, and can then be shown and hidden', async () => {
  const [ann] = await keys;
  await book();
  const added = await store.addContactByHand(O, { ...ann, fingerprint: ann.fingerprint.slice(0, 16), name: 'Ann', email: '', trust_level: 'unverified' });
  const { fingerprint } = await row(added.id);
  const shown = async () => readVisibility((await row(added.id)).metadata);
  assert.equal(cardOffersVisibilitySwitch(await row(added.id)), true, 'the card has the switch');
  await assert.rejects(setContactVisibility(O, fingerprint, true), 'CONTROL: not before the phones are linked');
  assert.notEqual(await shown(), 'visible');
  await store.issueGatePass(O, ann.fingerprint);
  await store.setOutboundGatePass(O, { peer: ann.fingerprint, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, async () => false);
  assert.equal(await store.isLinked(O, fingerprint), true, 'linked by the fingerprint the row is filed under');
  assert.equal(await setContactVisibility(O, fingerprint, true), 'visible');
  assert.equal(await shown(), 'visible');
  assert.equal(await setContactVisibility(O, fingerprint, false), 'hidden');
  assert.equal(await shown(), 'hidden');
});

const roads = { 'an add': store.addContact, 'the owner\'s restore': store.addContactFromProvenRestore };
for (const [road, add] of Object.entries(roads)) test(`KG6 a blocked row filed under the typed spelling still makes the new row start blocked: ${road}`, async () => {
  const [ann] = await keys;
  const typed = ann.fingerprint.slice(0, 20);
  await book(oldRow({ ...ann, pq_kem_public_key: 'AAAA' }, { fingerprint: typed, blocked: true }));
  const added = await add(O, { ...ann, fingerprint: typed, name: 'Ann', email: '', trust_level: 'unverified' });
  assert.equal((await row(added.id) as { blocked?: boolean }).blocked, true);
});

test('KG10 an unsealed row that is not used, filed under the typed spelling, still blocks the new row and goes with the add', async () => {
  const [ann, bob] = await keys;
  const typed = ann.fingerprint.slice(0, 20);
  await book(oldRow(bob, { id: 'bob', name: 'Bob' }));
  await withStore('contacts', (o) => { o.put(oldRow({ ...ann, pq_kem_public_key: 'AAAA' }, { id: 'left', fingerprint: typed, blocked: true })); });
  assert.deepEqual((await store.getAllContacts(O)).map((c) => c.id), ['bob'], 'CONTROL: the row is not used');
  const added = await store.addContact(O, { ...ann, fingerprint: typed, name: 'Ann', email: '', trust_level: 'unverified' });
  assert.equal((await row(added.id) as { blocked?: boolean }).blocked, true);
  const d = await open();
  const ids = await new Promise<IDBValidKey[]>((res, rej) => { const q = d.transaction('contacts').objectStore('contacts').getAllKeys(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  d.close();
  assert.deepEqual([...ids].sort(), ['bob', added.id].sort());
});

test('KG7 the first keys on a row without any are filed under the id they give', async () => {
  const [ann] = await keys;
  await book();
  const { id } = await store.addContact(O, { name: 'Ann', email: '', fingerprint: '', public_key: '', trust_level: 'unverified' });
  await store.updateContact(id, { ...ann, fingerprint: ann.fingerprint.slice(0, 16) });
  assert.deepEqual(keysOf(await row(id)), ann);
});

test('KG11 a row that has a key but no fingerprint takes no other keys, whichever key field it holds', async () => {
  const next = { fingerprint: 'cd'.repeat(32), public_key: 'B', pq_kem_public_key: 'L', pq_sig_public_key: 'T' };
  const idOf = async () => next.fingerprint;
  for (const held of [{ public_key: 'A' }, { pq_kem_public_key: 'K' }, { pq_sig_public_key: 'S' }]) await assert.rejects(keepSamePerson(held, next, idOf), immutable, Object.keys(held)[0]);
  assert.equal((await keepSamePerson({ fingerprint: '', public_key: '' }, next, idOf)).fingerprint, next.fingerprint, 'CONTROL: a row without any key takes them');
});

test('KG11b the same through the store: a row an older build left with a key and no fingerprint keeps its own', async () => {
  const [ann, bob] = await keys;
  await book(oldRow({ public_key: ann.public_key, pq_kem_public_key: ann.pq_kem_public_key, pq_sig_public_key: ann.pq_sig_public_key }));
  const before = await row();
  assert.ok(before.public_key && !before.fingerprint, 'CONTROL: a key and no fingerprint');
  await assert.rejects(store.updateContact('row', bob), immutable);
  const after = await row();
  assert.equal(after.public_key, before.public_key);
  assert.equal(after.fingerprint, before.fingerprint);
  assert.equal(after.name, 'Ann');
});

test('KG11c such a row can be repaired with its own keys: it is filed under the full id they give, name and trust kept', async () => {
  const [ann] = await keys;
  await book(oldRow({ public_key: ann.public_key, pq_kem_public_key: ann.pq_kem_public_key, pq_sig_public_key: ann.pq_sig_public_key }));
  const before = await row();
  assert.ok(before.public_key && !before.fingerprint, 'CONTROL: a key and no fingerprint');
  await store.updateContact('row', { ...ann, fingerprint: ann.fingerprint.slice(0, 16) });
  const after = await row();
  assert.deepEqual(keysOf(after), ann);
  assert.equal(after.name, 'Ann');
  assert.equal(after.trust_level, before.trust_level);
  await assert.rejects(keepSamePerson({ public_key: 'A' }, { fingerprint: 'cd'.repeat(8), public_key: 'A' }, async () => null), immutable, 'the same key, but it gives no id: still nobody');
});

test('KG8 a verified, trusted contact in the owner\'s backup under a short spelling comes back verified and trusted', async () => {
  const [ann] = await keys;
  const short = ann.fingerprint.slice(0, 16);
  await book(oldRow(ann, { fingerprint: short }));
  await store.ownerVerifyContact('row', 'in_person', short);
  await store.updateContact('row', { trust_level: 'trusted' });
  const held = await row();
  assert.equal(ownerHasVerified(held), true, 'CONTROL: verified before');
  await book();
  let weakened = false;
  const back = await row((await store.addContactFromProvenRestore(O, held, () => { weakened = true; })).id);
  assert.equal(back.trust_level, 'trusted');
  assert.equal(ownerHasVerified(back), true);
  assert.equal(weakened, false);
  await store.updateContact(back.id, { name: 'Ann B' });
  assert.equal(ownerHasVerified(await row(back.id)), true, 'and stays so after an edit');
});

test('KG9 a blocked contact in the owner\'s backup under a short spelling comes back blocked', async () => {
  const [ann] = await keys;
  await book();
  const back = await store.addContactFromProvenRestore(O, { ...ann, fingerprint: ann.fingerprint.slice(0, 16), name: 'Ann', email: '', trust_level: 'unverified', blocked: true } as never);
  assert.equal((await row(back.id) as { blocked?: boolean }).blocked, true);
});
