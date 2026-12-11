// One person, one stored id. A contact's fingerprint used to be stored exactly as it was typed or imported (capitals, colons, spaced groups), and the at-rest index is an HMAC of that raw
// string, so one person in two forms had two index values: the UNIQUE index never fired and a lookup by the canonical id missed the row. Now the add stores the canonical id (person-id.ts), a lookup
// cleans what it is asked for, the same person added in another form returns the row already there, and a one-time sweep at unlock moves existing rows to the canonical form without ever
// touching a row it cannot read, a row whose index disagrees with its body, or a person held in more than one row.
// Runs the real client-store against fake-indexeddb (a test double; real-browser behaviour is the e2e specs' job). Every test starts from an empty database.
//   NODE_PATH=<a fake-indexeddb 6.2.5 copy> npx tsx --test src/lib/identity/contact-canonical-form.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { emptySuppression, isPartySuppressed, suppressPerson, unsuppressPerson } from '@/lib/trust/suppression';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { signIdentityCard, classifyImportedCard } from '@/lib/identity/identity-card-sign';
import { knownBeaconOf } from '@/lib/trust/beacon-contact-key';
import { beaconPublicKey } from '@/lib/crypto/beacon-key';
import { GENERATION_FLOOR } from '@/lib/crypto/beacon-generation';

// New names are read off the namespace so a missing one fails ITS test, not the whole file.
const S = store as unknown as Record<string, (...a: unknown[]) => unknown>;
type Report = { migrated: number; already: number; notPersonId: number; unreadable: number; collision: number; indexMismatch: number };
const report = (): Report => (S.getCanonicalFormReport?.() ?? { migrated: -1, already: -1, notPersonId: -1, unreadable: -1, collision: -1, indexMismatch: -1 }) as Report;

const PASS = 'contact-canonical-form-passphrase';
const OWNER = 'cc'.repeat(32);
const X = 'a1'.repeat(32); // synthetic person ids for rows planted raw (no binding is checked on a plaintext row)
const Y = 'b2'.repeat(32);
const colon = (fp: string): string => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);
const caps = (fp: string): string => fp.toUpperCase();
const groups = (fp: string): string => fp.replace(/(.{4})/g, '$1 ').trim();

async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'cf@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), privateKey, passphrase: pass };
}
let A: Awaited<ReturnType<typeof keyset>>;
let B: Awaited<ReturnType<typeof keyset>>;
before(async () => { A = await keyset('Canon A'); B = await keyset('Canon B'); });

// ---- raw store access (what is really at rest) ----
const rawDb = (): Promise<IDBDatabase> => new Promise((res, rej) => { const o = indexedDB.open('svrnty', 5); o.onsuccess = () => res(o.result); o.onerror = () => rej(o.error); });
async function rawAll(): Promise<Array<Record<string, unknown>>> {
  const db = await rawDb();
  return new Promise((res, rej) => { const g = db.transaction('contacts').objectStore('contacts').getAll(); g.onsuccess = () => { db.close(); res(g.result as Array<Record<string, unknown>>); }; g.onerror = () => rej(g.error); });
}
async function rawPut(...rows: Array<Record<string, unknown>>): Promise<void> {
  const db = await rawDb();
  await new Promise<void>((res, rej) => { const tx = db.transaction('contacts', 'readwrite'); for (const r of rows) tx.objectStore('contacts').put(r); tx.oncomplete = () => { db.close(); res(); }; tx.onerror = () => { db.close(); rej(tx.error); }; });
}
async function rawDelete(id: string): Promise<void> {
  const db = await rawDb();
  await new Promise<void>((res, rej) => { const tx = db.transaction('contacts', 'readwrite'); tx.objectStore('contacts').delete(id); tx.oncomplete = () => { db.close(); res(); }; tx.onerror = () => { db.close(); rej(tx.error); }; });
}
async function rawSettingExists(key: string): Promise<boolean> {
  const db = await rawDb();
  return new Promise((res, rej) => { const g = db.transaction('settings').objectStore('settings').get(key); g.onsuccess = () => { db.close(); res(g.result !== undefined); }; g.onerror = () => rej(g.error); });
}
const snapshot = async (): Promise<string> => JSON.stringify((await rawAll()).sort((p, q) => String(p.id).localeCompare(String(q.id))));

async function fresh(): Promise<void> {
  store.lockSession();
  await new Promise<void>((res, rej) => { const r = indexedDB.deleteDatabase('svrnty'); r.onsuccess = () => res(); r.onerror = () => rej(r.error); r.onblocked = () => res(); });
  await store.initSessionKey(PASS);
  await store.storeKey(OWNER, 'armored-private-key-placeholder', PASS); // makes this owner verifiable at the next unlock
}
async function relock(): Promise<void> { store.lockSession(); await store.initSessionKey(PASS); }
/** A plaintext-shape row, as an older build or an import left it: the fingerprint is whatever string it was given. */
const plain = (id: string, fingerprint: string, extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  id, owner_fingerprint: OWNER, added_at: '2026-08-01T00:00:00.000Z', version: 0, name: `Row ${id}`, email: '', fingerprint, trust_level: 'known',
  tags: ['keep-me'], metadata: { connection_method: 'manual', notes: 'keep-notes' }, ...extra,
});
const fpOf = async (id: string): Promise<string | undefined> => (await store.getContact(id))?.fingerprint;
const addKeyed = (k: Awaited<ReturnType<typeof keyset>>, fingerprint: string, extra: Record<string, unknown> = {}) => {
  const { privateKey: _privateKey, passphrase: _passphrase, ...pub } = k; // the secret half never goes into a contact row
  void _privateKey; void _passphrase;
  return store.addContact(OWNER, { name: 'Added', email: '', ...pub, fingerprint, trust_level: 'known', metadata: { connection_method: 'manual' }, ...extra } as never);
};

// ================= the add stores the canonical id =================
test('CF1 a keyed contact added in capitals, colons or spaced groups passes the binding check and is stored as the CANONICAL id, and is found by it', async () => {
  for (const make of [colon, caps, groups]) {
    await fresh();
    const row = await addKeyed(A, make(A.fingerprint));
    assert.equal(await fpOf(row.id), A.fingerprint, `${make.name}: stored canonical`);
    assert.equal((await store.getContactByFingerprint(OWNER, A.fingerprint))?.id, row.id, `${make.name}: found by the canonical id`);
  }
});

test('CF2 a fingerprint that is not a person id by the one rule (a valid one with stray letters, which the binding check still lets through) is stored AS GIVEN: nothing is guessed', async () => {
  await fresh();
  const junk = `${A.fingerprint}zz`;
  const row = await addKeyed(A, junk);
  assert.equal(await fpOf(row.id), junk);
});

test('CF3 the SAME person added in another form returns the row already there, UNCHANGED: no second row, and nothing of the new input (name, trust, metadata) is merged in', async () => {
  await fresh();
  const first = await addKeyed(A, A.fingerprint, { name: 'First', metadata: { connection_method: 'manual', notes: 'first-notes' } });
  const before = await snapshot();
  const second = await addKeyed(A, colon(A.fingerprint), { name: 'Second', trust_level: 'known', metadata: { connection_method: 'qr', notes: 'second-notes' } });
  assert.equal(second.id, first.id, 'the row already there');
  assert.equal(second.name, 'First');
  assert.equal((second.metadata as { notes?: string }).notes, 'first-notes');
  assert.equal((await store.getAllContacts(OWNER)).length, 1, 'one row');
  assert.equal(await snapshot(), before, 'nothing was written');
});

test('CF3b a row of that person already sits in an OLD form (not yet swept): adding the person returns it, and no second row appears', async () => {
  await fresh();
  await rawPut(plain('old-form-A', colon(A.fingerprint), { public_key: A.public_key, pq_kem_public_key: A.pq_kem_public_key, pq_sig_public_key: A.pq_sig_public_key }));
  const added = await addKeyed(A, A.fingerprint, { name: 'New' });
  assert.equal(added.id, 'old-form-A');
  assert.equal((await store.getAllContacts(OWNER)).length, 1);
});

// ================= a lookup cleans what it is asked for, and a wrong row is a MISS =================
test('CF4 a lookup by any form of the id finds the canonical row', async () => {
  await fresh();
  const row = await addKeyed(A, A.fingerprint);
  for (const make of [colon, caps, groups]) assert.equal((await store.getContactByFingerprint(OWNER, make(A.fingerprint)))?.id, row.id, make.name);
  assert.equal(await store.getContactByFingerprint(OWNER, B.fingerprint), null, 'another person: a miss');
});

test('CF5 an index swapped at rest (outside the encryption binding) is a MISS, never the other person\'s row', async () => {
  await fresh();
  const a = await addKeyed(A, A.fingerprint);
  const b = await addKeyed(B, B.fingerprint);
  assert.equal((await store.getContactByFingerprint(OWNER, A.fingerprint))?.id, a.id, 'control: A is found before the swap');
  const rows = await rawAll();
  const ra = rows.find((r) => r.id === a.id)!;
  const rb = rows.find((r) => r.id === b.id)!;
  const db = await rawDb(); // one transaction: delete both, put each back holding the OTHER's index value (the UNIQUE index forbids doing it in two steps)
  await new Promise<void>((res, rej) => { const tx = db.transaction('contacts', 'readwrite'); const os = tx.objectStore('contacts'); os.delete(a.id); os.delete(b.id); os.put({ ...ra, fingerprint: rb.fingerprint }); os.put({ ...rb, fingerprint: ra.fingerprint }); tx.oncomplete = () => { db.close(); res(); }; tx.onerror = () => rej(tx.error); });
  assert.equal(await store.getContactByFingerprint(OWNER, A.fingerprint), null, 'asking for A does not return B');
  assert.equal(await store.getContactByFingerprint(OWNER, B.fingerprint), null, 'asking for B does not return A');
});

test('CF5b a lookup for a value that is NOT a person id (a legacy 40-hex) compares the stored fingerprint EXACTLY: with two such rows and their indexes swapped at rest, each lookup is a MISS, and nothing matches because both are "not a person"', async () => {
  await fresh();
  const L1 = 'ab'.repeat(20);
  const L2 = 'cd'.repeat(20);
  await rawPut(plain('legacy-1', L1), plain('legacy-2', L2));
  await relock(); // sealed, left as they are (not person ids)
  assert.equal((await store.getContactByFingerprint(OWNER, L1))?.id, 'legacy-1', 'control: found by its exact string');
  assert.equal((await store.getContactByFingerprint(OWNER, L2))?.id, 'legacy-2', 'control');
  const rows = await rawAll();
  const r1 = rows.find((r) => r.id === 'legacy-1')!;
  const r2 = rows.find((r) => r.id === 'legacy-2')!;
  const db = await rawDb();
  await new Promise<void>((res, rej) => { const tx = db.transaction('contacts', 'readwrite'); const os = tx.objectStore('contacts'); os.delete('legacy-1'); os.delete('legacy-2'); os.put({ ...r1, fingerprint: r2.fingerprint }); os.put({ ...r2, fingerprint: r1.fingerprint }); tx.oncomplete = () => { db.close(); res(); }; tx.onerror = () => rej(tx.error); });
  assert.equal(await store.getContactByFingerprint(OWNER, L1), null, 'asking for the first does not return the second');
  assert.equal(await store.getContactByFingerprint(OWNER, L2), null);
});

test('CF19 a row whose index was swapped at rest still PINS its beacon key for the book import: found by the person (its own body), the card with another key for the same generation is a CONFLICT; a lookup by the index alone would miss and read as "no key held"', async () => {
  await fresh();
  const KEY_A = await beaconPublicKey(BigInt('111111'));
  const KEY_B = await beaconPublicKey(BigInt('222222'));
  const gen = GENERATION_FLOOR + 3;
  const a = await addKeyed(A, A.fingerprint, { beacon_public_key: KEY_A, beacon_key_generation: gen });
  const b = await addKeyed(B, B.fingerprint);
  const rows = await rawAll();
  const ra = rows.find((r) => r.id === a.id)!;
  const rb = rows.find((r) => r.id === b.id)!;
  const db = await rawDb();
  await new Promise<void>((res, rej) => { const tx = db.transaction('contacts', 'readwrite'); const os = tx.objectStore('contacts'); os.delete(a.id); os.delete(b.id); os.put({ ...ra, fingerprint: rb.fingerprint }); os.put({ ...rb, fingerprint: ra.fingerprint }); tx.oncomplete = () => { db.close(); res(); }; tx.onerror = () => { db.close(); rej(tx.error); }; });
  const card = await signIdentityCard({
    version: '1.1', type: 'identity-exchange', created_at: '2026-12-11T00:00:00.000Z',
    identity: { fingerprint: A.fingerprint, display_name: 'A', public_key: A.public_key, email: 'a@x.test', pq_sig_public_key: A.pq_sig_public_key, pq_kem_public_key: A.pq_kem_public_key, next_authority_commitment: '', beacon_public_key: KEY_B, beacon_key_generation: gen },
  } as never, A.privateKey, A.passphrase);
  assert.equal(await store.getContactByFingerprint(OWNER, A.fingerprint), null, 'the index alone misses (S-5)');
  const held = (await store.getContactOfPerson(OWNER, A.fingerprint)) ?? (await store.getContactByFingerprint(OWNER, A.fingerprint));
  assert.equal(held?.id, a.id, 'found by the person');
  const guarded = await classifyImportedCard(card, { ownBeaconPublicKey: undefined, knownBeacon: knownBeaconOf((held ?? undefined) as never) });
  assert.equal(guarded.beaconKeyDropped, 'conflict', 'the key-change check still runs: the same generation with another key is a conflict');
  const quiet = await classifyImportedCard(card, { ownBeaconPublicKey: undefined, knownBeacon: undefined });
  assert.ok(quiet.beaconKey, 'what a miss would have meant: the card key taken as a new one, quietly');
});

test('CF20 CROSS-IDENTITY: owner A holds a person; owner B adds that person in EVERY form: B never gets A\'s row (nor a write into A\'s book), the add FAILS with the store\'s own unique-index error, B\'s book stays empty, and A\'s row is byte-identical (the same-passphrase, one-install case: the index is device-wide)', async () => {
  await fresh();
  const OWNER2 = 'ee'.repeat(32);
  await store.storeKey(OWNER2, 'armored-private-key-placeholder', PASS);
  const mine = await addKeyed(A, A.fingerprint);
  const before = await snapshot();
  for (const make of [(f: string) => f, colon, caps, groups]) {
    let out: unknown = 'resolved';
    try { out = await store.addContact(OWNER2, { name: 'B adds', email: '', public_key: A.public_key, pq_kem_public_key: A.pq_kem_public_key, pq_sig_public_key: A.pq_sig_public_key, fingerprint: make(A.fingerprint), trust_level: 'known', metadata: { connection_method: 'manual' } } as never); } catch (e) { out = e; }
    assert.notEqual(out, 'resolved', 'the add did not succeed');
    assert.equal((out as { id?: string } | undefined)?.id, undefined, 'and returned no row at all');
    assert.equal((out as { name?: string }).name, 'ConstraintError', 'it is the store\'s own unique-index refusal, not a read');
  }
  assert.equal((await store.getAllContacts(OWNER2)).length, 0, 'B\'s book is empty');
  assert.equal(await snapshot(), before, 'A\'s row (and every other byte at rest) is untouched');
  assert.equal((await store.getContactByFingerprint(OWNER, A.fingerprint))?.id, mine.id);
  assert.equal(await store.getContactByFingerprint(OWNER2, A.fingerprint), null, 'a lookup in B\'s book never answers with A\'s row');
  assert.equal(await store.getContactOfPerson(OWNER2, A.fingerprint), null, 'nor does the by-person lookup');
});

test('CF21 ONE row that will not open does not break the person lookup the imports use: the healthy held contact is still found (and still pins its beacon key), and when the PERSON\'s own row is the one that will not open the exact-index fallback still fails LOUDLY', async () => {
  await fresh();
  const KEY_A = await beaconPublicKey(BigInt('111111'));
  const KEY_B = await beaconPublicKey(BigInt('222222'));
  const gen = GENERATION_FLOOR + 3;
  const a = await addKeyed(A, A.fingerprint, { beacon_public_key: KEY_A, beacon_key_generation: gen });
  const b = await addKeyed(B, B.fingerprint);
  const corrupt = async (id: string): Promise<void> => { const row = (await rawAll()).find((r) => r.id === id)!; const ct = String(row.ciphertext); await rawPut({ ...row, ciphertext: ct.slice(0, -4) + (ct.slice(-4) === 'AAAA' ? 'BBBB' : 'AAAA') }); };
  await corrupt(b.id); // a NEIGHBOUR's row will not open: the whole-book read rejects
  await assert.rejects(() => store.getAllContacts(OWNER), 'control: reading the whole book fails');
  const card = await signIdentityCard({
    version: '1.1', type: 'identity-exchange', created_at: '2026-12-11T00:00:00.000Z',
    identity: { fingerprint: A.fingerprint, display_name: 'A', public_key: A.public_key, email: 'a@x.test', pq_sig_public_key: A.pq_sig_public_key, pq_kem_public_key: A.pq_kem_public_key, next_authority_commitment: '', beacon_public_key: KEY_B, beacon_key_generation: gen },
  } as never, A.privateKey, A.passphrase);
  const held = (await store.getContactOfPerson(OWNER, A.fingerprint)) ?? (await store.getContactByFingerprint(OWNER, A.fingerprint));
  assert.equal(held?.id, a.id, 'the healthy contact is still found');
  const d = await classifyImportedCard(card, { ownBeaconPublicKey: undefined, knownBeacon: knownBeaconOf((held ?? undefined) as never) });
  assert.equal(d.beaconKeyDropped, 'conflict', 'and the key-change check still runs');
  await corrupt(a.id); // now the PERSON's own row will not open
  assert.equal(await store.getContactOfPerson(OWNER, A.fingerprint), null, 'the by-person lookup skips it');
  await assert.rejects(() => store.getContactByFingerprint(OWNER, A.fingerprint), 'and the exact-index fallback still fails loudly, as before');
});

// ================= the one-time sweep at unlock =================
test('CF6 the sweep moves an old-form row to the canonical id (found by it, the rest of the row intact, version unchanged), counts what it did, and the book still verifies', async () => {
  await fresh();
  await rawPut(plain('r-x', colon(X)), plain('r-y', Y), plain('r-z', 'cd'.repeat(20)));
  await relock();
  assert.equal(await fpOf('r-x'), X, 'moved to the canonical id');
  assert.equal((await store.getContactByFingerprint(OWNER, X))?.id, 'r-x', 'and found by it');
  const r = (await store.getContact('r-x'))!;
  assert.equal(r.name, 'Row r-x');
  assert.deepEqual(r.tags, ['keep-me']);
  assert.equal((r.metadata as { notes?: string }).notes, 'keep-notes');
  assert.equal((r as { version?: number }).version, 0, 'version unchanged, so the book manifest stays valid');
  assert.equal(await fpOf('r-z'), 'cd'.repeat(20), 'a 40-hex legacy value is not a person id: left as it was');
  assert.deepEqual(report(), { migrated: 1, already: 1, notPersonId: 1, unreadable: 0, collision: 0, indexMismatch: 0 });
  assert.equal(await rawSettingExists(`contact_integrity:${OWNER}`), false, 'no integrity alarm');
  await relock();
  assert.equal(await rawSettingExists(`contact_integrity:${OWNER}`), false, 'and none after the next unlock either');
});

test('CF7 the sweep is IDEMPOTENT: a second unlock changes no byte at rest and migrates nothing', async () => {
  await fresh();
  await rawPut(plain('r-x', colon(X)), plain('r-y', Y));
  await relock();
  const after1 = await snapshot();
  await relock();
  assert.equal(await snapshot(), after1, 'byte-identical');
  assert.deepEqual(report(), { migrated: 0, already: 2, notPersonId: 0, unreadable: 0, collision: 0, indexMismatch: 0 });
});

test('CF8 TWO old forms of one person and no canonical row: BOTH are left untouched and counted (the pre-scan groups every row first), and each is still found by its own stored string', async () => {
  await fresh();
  await rawPut(plain('r-1', colon(X)), plain('r-2', caps(X)), plain('r-y', colon(Y)));
  await relock();
  assert.equal(await fpOf('r-1'), colon(X), 'untouched');
  assert.equal(await fpOf('r-2'), caps(X), 'untouched');
  assert.equal(await fpOf('r-y'), Y, 'the unrelated person still moves');
  assert.equal((await store.getAllContacts(OWNER)).length, 3, 'nobody merged, nobody deleted');
  assert.deepEqual(report(), { migrated: 1, already: 0, notPersonId: 0, unreadable: 0, collision: 2, indexMismatch: 0 });
  assert.equal((await store.getContactByFingerprint(OWNER, colon(X)))?.id, 'r-1', 'found by its own stored string');
  assert.equal((await store.getContactByFingerprint(OWNER, caps(X)))?.id, 'r-2', 'found by its own stored string');
});

test('CF9 an old-form row of a person who ALSO has a canonical row is left untouched (a collision), and the canonical row is not disturbed', async () => {
  await fresh();
  await rawPut(plain('r-canon', X), plain('r-old', colon(X)));
  await relock();
  assert.equal(await fpOf('r-canon'), X);
  assert.equal(await fpOf('r-old'), colon(X));
  assert.deepEqual(report(), { migrated: 0, already: 1, notPersonId: 0, unreadable: 0, collision: 1, indexMismatch: 0 });
});

test('CF10 an UNREADABLE row is never touched, and its index counts as taken: a person who would collide with it is left alone, the unlock completes, and later rows are still processed', async () => {
  await fresh();
  const a = await addKeyed(A, A.fingerprint); // a sealed row; its index is blind(A)
  const bad = (await rawAll()).find((r) => r.id === a.id)!;
  const ct = String(bad.ciphertext);
  await rawPut({ ...bad, ciphertext: ct.slice(0, -4) + (ct.slice(-4) === 'AAAA' ? 'BBBB' : 'AAAA') }); // the tag no longer verifies
  const badBytes = JSON.stringify((await rawAll()).find((r) => r.id === a.id));
  await rawPut(plain('old-a', colon(A.fingerprint)), plain('r-y', colon(Y)));
  // Watch every put during the unlock: the "index already taken" check must stop the sweep from ATTEMPTING the rewrite (the UNIQUE index would also refuse it, a second guard, tested on its own by the mutant that disables the check).
  const proto = IDBObjectStore.prototype as unknown as { put: (...a: unknown[]) => unknown };
  const realPut = proto.put;
  const puts: Array<{ id: unknown; fingerprint: unknown }> = [];
  proto.put = function (this: unknown, ...args: unknown[]) { const v = args[0] as Record<string, unknown> | undefined; if (v && typeof v === 'object') puts.push({ id: v.id, fingerprint: v.fingerprint }); return realPut.apply(this, args); };
  try { await relock(); } finally { proto.put = realPut; } // must not throw
  assert.equal(puts.some((p) => p.id === 'old-a' && p.fingerprint === bad.fingerprint), false, 'no rewrite of the colliding row was even attempted');
  assert.equal(JSON.stringify((await rawAll()).find((r) => r.id === a.id)), badBytes, 'the unreadable row is byte-identical');
  assert.equal((await rawAll()).find((r) => r.id === 'old-a') !== undefined, true, 'the row that would collide is still there');
  assert.equal(await fpOf('old-a'), colon(A.fingerprint), 'and untouched');
  assert.equal(await fpOf('r-y'), Y, 'a later row is still processed');
  const rep = report();
  assert.equal(rep.unreadable, 1);
  assert.equal(rep.collision, 1);
  assert.equal(rep.migrated, 1);
});

test('CF11 a row whose INDEX disagrees with its own body (an index swapped at rest) is left untouched and counted: the sweep never makes a swapped index look consistent', async () => {
  await fresh();
  const a = await addKeyed(A, A.fingerprint);
  const b = await addKeyed(B, B.fingerprint);
  const rows = await rawAll();
  const ra = rows.find((r) => r.id === a.id)!;
  const rb = rows.find((r) => r.id === b.id)!;
  const db = await rawDb();
  await new Promise<void>((res, rej) => { const tx = db.transaction('contacts', 'readwrite'); const os = tx.objectStore('contacts'); os.delete(a.id); os.delete(b.id); os.put({ ...ra, fingerprint: rb.fingerprint }); os.put({ ...rb, fingerprint: ra.fingerprint }); tx.oncomplete = () => { db.close(); res(); }; tx.onerror = () => rej(tx.error); });
  const before = await snapshot();
  await relock();
  assert.equal(await snapshot(), before, 'byte-identical');
  assert.deepEqual(report(), { migrated: 0, already: 0, notPersonId: 0, unreadable: 0, collision: 0, indexMismatch: 2 });
});

test('CF11b a row that STAYS in an old form, with no neighbour left to collide with and a bad index, is not rewritten: the sweep never makes an index look right by re-deriving it', async () => {
  await fresh();
  await rawPut(plain('r-1', colon(X)), plain('r-2', caps(X))); // two old forms of one person: the first unlock leaves both as they are
  await relock();
  assert.equal(await fpOf('r-1'), colon(X));
  await rawDelete('r-2'); // the neighbour is gone: r-1 would now be free to move
  const r1 = (await rawAll()).find((r) => r.id === 'r-1')!;
  await rawPut({ ...r1, fingerprint: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' }); // but its stored index does not belong to its body
  const before = await snapshot();
  await relock();
  assert.equal(await snapshot(), before, 'byte-identical: not rewritten');
  assert.deepEqual(report(), { migrated: 0, already: 0, notPersonId: 0, unreadable: 0, collision: 0, indexMismatch: 1 });
});

test('CF12 the rows of an owner this unlock could NOT verify are not even opened: byte-identical, and not counted as unreadable', async () => {
  await fresh();
  const a = await addKeyed(A, A.fingerprint);
  const sealed = (await rawAll()).find((r) => r.id === a.id)!;
  // another owner's row, sealed under a binding that does not open here (its owner is not this book's), and no key record for that owner: nothing verifies it
  await rawPut({ ...sealed, id: 'foreign-1', owner_fingerprint: 'dd'.repeat(32), fingerprint: 'ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ=' });
  const before = JSON.stringify((await rawAll()).find((r) => r.id === 'foreign-1'));
  await relock();
  assert.equal(JSON.stringify((await rawAll()).find((r) => r.id === 'foreign-1')), before, 'byte-identical');
  assert.deepEqual(report(), { migrated: 0, already: 1, notPersonId: 0, unreadable: 0, collision: 0, indexMismatch: 0 }, 'only this owner\'s own row was looked at');
});

test('CF17 TWO owners, the SAME person in each book in different forms: the grouping is per BOOK (neither row is a "held twice" duplicate), the UNIQUE index is one across both books so only one can take the canonical index, and the other row is left in its own old form WITHOUT a write being attempted', async () => {
  await fresh();
  const OWNER2 = 'ee'.repeat(32);
  await store.storeKey(OWNER2, 'armored-private-key-placeholder', PASS);
  await rawPut(plain('r-a', colon(X)), plain('r-b', caps(X), { owner_fingerprint: OWNER2 }));
  const proto = IDBObjectStore.prototype as unknown as { put: (...a: unknown[]) => unknown };
  const realPut = proto.put;
  const puts: Array<{ id: unknown; fingerprint: unknown }> = [];
  proto.put = function (this: unknown, ...args: unknown[]) { const v = args[0] as Record<string, unknown> | undefined; if (v && typeof v === 'object') puts.push({ id: v.id, fingerprint: v.fingerprint }); return realPut.apply(this, args); };
  try { await relock(); } finally { proto.put = realPut; }
  assert.deepEqual(report(), { migrated: 1, already: 0, notPersonId: 0, unreadable: 0, collision: 1, indexMismatch: 0 });
  assert.equal(await fpOf('r-a'), X, 'the first book moves');
  assert.equal(await fpOf('r-b'), caps(X), 'the second book keeps its own old form');
  const movedIndex = (await rawAll()).find((r) => r.id === 'r-a')!.fingerprint;
  assert.equal(puts.some((p) => p.id === 'r-b' && p.fingerprint === movedIndex), false, 'no write was attempted for a row whose canonical index another row already holds');
  assert.equal((await store.getContactByFingerprint(OWNER, X))?.id, 'r-a');
  assert.equal((await store.getContactByFingerprint(OWNER2, caps(X)))?.id, 'r-b', 'found in its own book by its own stored string');
});

test('CF18 a writer that changes a row AFTER the sweep read it WINS: the sweep writes nothing for that row (no lock is held; the compare-and-commit sees a different row), and the next unlock moves it', async () => {
  await fresh();
  const keyed = { public_key: A.public_key, pq_kem_public_key: A.pq_kem_public_key, pq_sig_public_key: A.pq_sig_public_key }; // a keyed row whose id does not bind to its key: a Block is still allowed on it, and keeps its id
  await rawPut(plain('r-1', colon(X), keyed), plain('r-2', caps(X), keyed));
  await relock(); // two old forms of one person: both stay as they are
  await rawDelete('r-2'); // r-1 is now free to move
  const subtle = crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<unknown> };
  const realEncrypt = subtle.encrypt;
  let fired = false;
  subtle.encrypt = async function (this: unknown, ...args: unknown[]) {
    const aad = (args[0] as { additionalData?: Uint8Array } | undefined)?.additionalData;
    if (!fired && aad && Buffer.from(aad).includes(Buffer.from('r-1'))) { // the sweep is sealing r-1's rewrite: a concurrent writer re-seals the stored row now (a Block, through the store's own update)
      fired = true;
      await store.updateContact('r-1', (existing) => blockPatch(existing as never, true) as never);
    }
    return realEncrypt.apply(this, args);
  };
  try { await relock(); } finally { subtle.encrypt = realEncrypt; }
  assert.equal(fired, true, 'the concurrent write happened between the read and the commit');
  assert.equal(((await store.getContact('r-1')) as { blocked?: boolean }).blocked, true, 'the other writer\'s change survived');
  assert.equal(await fpOf('r-1'), colon(X), 'and the sweep wrote nothing over it');
  assert.equal(report().migrated, 0);
  await relock();
  assert.equal(await fpOf('r-1'), X, 'the next unlock moves it');
  assert.equal(((await store.getContact('r-1')) as { blocked?: boolean }).blocked, true, 'and keeps the other writer\'s change');
});

// ================= suppression names a person by the same rule =================
test('CF13 a person in the suppression record is matched in ANY form, an unblock removes EVERY form of that person, and a group id is still matched exactly as before', () => {
  const canon = X;
  const rec = { ...emptySuppression(), persons: [canon] };
  assert.equal(isPartySuppressed(rec, { durableId: colon(X) }), true, 'a separator-form party matches the canonical entry');
  assert.equal(isPartySuppressed(rec, { durableId: caps(X) }), true);
  assert.equal(isPartySuppressed(rec, { durableId: Y }), false, 'another person is not matched');
  const legacy = { ...emptySuppression(), persons: [colon(X).toLowerCase()] }; // an entry written by an older build, never canonical
  assert.equal(isPartySuppressed(legacy, { durableId: colon(X) }), true, 'a legacy entry still matches the same person');
  assert.deepEqual(unsuppressPerson({ ...emptySuppression(), persons: [colon(X).toLowerCase(), canon, Y] }, caps(X)).persons, [Y], 'the lift removes every form of that person and nobody else');
  assert.deepEqual(suppressPerson(emptySuppression(), colon(X)).persons, [canon], 'a write stores the canonical id');
  const g = { ...emptySuppression(), groups: ['team:a'] };
  assert.equal(isPartySuppressed(g, { durableId: '', groupIds: ['TEAM:A'] }), true, 'groups: trim + lower-case, as before');
  assert.equal(isPartySuppressed(g, { durableId: '', groupIds: ['teama'] }), false, 'groups: separators are NOT stripped');
  const shaped = { ...emptySuppression(), groups: [colon(X).toLowerCase()] }; // a group id that merely LOOKS like a person id is not a person
  assert.equal(isPartySuppressed(shaped, { durableId: '', groupIds: [X] }), false, 'a group id is never read as a person id');
  assert.equal(isPartySuppressed(shaped, { durableId: '', groupIds: [colon(X).toUpperCase()] }), true, 'and still matches itself, case aside');
});

test('CF14b the fold: ONE entry for the person, every other entry byte-equal and in place, a non-person-id legacy entry NEVER folded or dropped, and the person is suppressed in every form before AND after', () => {
  const LEG = 'AB:CD';
  const FORTY = 'ab'.repeat(20);
  const rec = { ...emptySuppression(), persons: [colon(X).toLowerCase(), LEG, FORTY, Y, caps(X)] };
  const after = suppressPerson(rec, X);
  assert.deepEqual(after.persons, [X, LEG, FORTY, Y], 'one entry for X, the rest byte-equal, in order');
  for (const form of [X, colon(X), caps(X), groups(X)]) {
    assert.equal(isPartySuppressed(rec, { durableId: form }), true, `before: ${form.slice(0, 5)}`);
    assert.equal(isPartySuppressed(after, { durableId: form }), true, `after: ${form.slice(0, 5)}`);
  }
  assert.equal(suppressPerson(rec, LEG), rec, 'asking for a value that is not a person id returns the record untouched (it is already there)');
  assert.deepEqual(suppressPerson(rec, 'ef:01').persons, [...rec.persons, 'ef:01'], 'a new non-person value is appended as before');
});

test('CF14 suppressPerson keeps ONE entry per person: every older form is replaced by the canonical id in the first one\'s place, and a record that already holds exactly that entry comes back as the SAME object', () => {
  const rec = { ...emptySuppression(), persons: [colon(X).toLowerCase(), Y, caps(X)] };
  assert.deepEqual(suppressPerson(rec, X).persons, [X, Y], 'both old forms of X become one canonical entry, Y is untouched');
  const one = { ...emptySuppression(), persons: [X, Y] };
  assert.equal(suppressPerson(one, colon(X)), one, 'already exactly there: the same reference');
  assert.deepEqual(suppressPerson({ ...emptySuppression(), persons: [Y] }, X).persons, [Y, X], 'a new person is appended');
  const old = { ...emptySuppression(), persons: ['ab'.repeat(20)] }; // a value that is not a person id keeps the plain form
  assert.deepEqual(suppressPerson(old, 'AB'.repeat(20)).persons, ['ab'.repeat(20)]);
});

test('CF15 getContactOfPerson finds a person by ANY form, in a row stored in ANY form (old or canonical), and a person who is not in the book is null', async () => {
  await fresh();
  await rawPut(plain('old-x', colon(X)));
  const a = await addKeyed(A, A.fingerprint);
  assert.equal((await store.getContactOfPerson(OWNER, caps(X)))?.id, 'old-x', 'an old-form row, asked in another form');
  assert.equal((await store.getContactOfPerson(OWNER, colon(A.fingerprint)))?.id, a.id);
  assert.equal(await store.getContactOfPerson(OWNER, Y), null);
  assert.equal(await store.getContactOfPerson(OWNER, 'ab'.repeat(20)), null, 'not a person id: null');
});

test('CF16 source pin: the book import decides "existing" from the PERSON (any stored form) the way the add does, not from an exact-string lookup alone', () => {
  const src = readFileSync(join(__dirname, '..', '..', 'components', 'ContactManagement.tsx'), 'utf8');
  const i = src.indexOf('importContactBook(entries, async (contact) => {');
  assert.ok(i > 0, 'the import callback is there');
  const body = src.slice(i, i + 700);
  assert.match(body, /const before = \(await getContactOfPerson\(fingerprint, contact\.fingerprint\)\)/);
  assert.match(src, /getContact, getContactByFingerprint, getContactOfPerson,/);
  assert.match(src, /const heldContact = \(await getContactOfPerson\(fingerprint, contactIdentity\.fingerprint\)\) \?\? \(await getContactByFingerprint\(fingerprint, contactIdentity\.fingerprint\)\);/, 'the card import pins the beacon of the PERSON, not of an index hit');
});
