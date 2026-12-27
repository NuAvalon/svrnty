// Many people without keys in one go (addKeylessContactsFromFile), on the real store with real sealing (fake-indexeddb): the same record as the single add, every gate of the single add,
// a group whole or not at all, and a book whose integrity check stays right whatever is written beside it. Also the remembered manifest entries every write uses (storedEntries).
//
// Run: npx tsx --test src/lib/identity/keyless-group-add.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, addContactFromFile, addKeylessContactsFromFile, KEYLESS_GROUP, updateContact, removeContact,
  getAllContacts, getContactBookIntegrity, writeVisibilityDefault,
} from '@/lib/identity/client-store';

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const PASS = 'session-pass';
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const A = () => alice.fingerprint;
const person = (i: number, more: object = {}) => ({
  name: `Person ${i}`, email: `p${i}@x.test`, fingerprint: '', public_key: '', trust_level: 'unverified', phone: `+1555${i}`, phones: [`+1555${i}`], emails: [`p${i}@x.test`],
  notes: `note ${i}`, contact_info: { phones: [`+1555${i}`], emails: [`p${i}@x.test`] }, ...more,
}) as never;
const many = (n: number, from = 0) => Array.from({ length: n }, (_, i) => person(from + i));
const names = async () => (await getAllContacts(A())).map((c) => c.name).sort();
const relock = async () => { lockSession(); await initSessionKey(PASS); };
/** The check the unlock makes, asked of a fresh unlock: nothing remembered can help it. */
const intact = async () => { await relock(); return getContactBookIntegrity(A()); };
async function rows(): Promise<Record<string, unknown>[]> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  try { return await new Promise((ok, no) => { const q = db.transaction('contacts').objectStore('contacts').getAll(); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); }); } finally { db.close(); }
}
async function putRow(row: object): Promise<void> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  try { await new Promise<void>((ok, no) => { const t = db.transaction('contacts', 'readwrite'); t.objectStore('contacts').put(row); t.oncomplete = () => ok(); t.onerror = () => no(t.error); }); } finally { db.close(); }
}

test('K1 one of the group is stored exactly like the single add stores them, also with the default on and a file that claims an answer', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  const claims = person(1, { metadata: { share_settings: { know_choice: 'shown', know_origin: 'hand' }, kept: 'yes' }, did: 'did:svrnty:someone', peer_fingerprint: 'ab'.repeat(32) });
  await addContactFromFile(A(), claims);
  assert.equal(await addKeylessContactsFromFile(A(), [claims]), 1);
  const [one, two] = (await getAllContacts(A())).map(({ id, added_at, ...rest }) => { assert.ok(id && added_at); return rest; });
  assert.deepEqual(two, one);
  assert.equal((one.metadata as { share_settings: { know_choice: string } }).share_settings.know_choice, 'pending');
  const stored = await rows();
  assert.deepEqual(stored.map((r) => Object.keys(r).sort()), [0, 1].map(() => ['ciphertext', 'enc_version', 'id', 'iv', 'owner_fingerprint']), 'sealed, and no index field for somebody without a key');
  assert.equal(await intact(), 'ok');
});

test('K2 more than one group: everybody is there once, `done` tells how many so far, and the book checks out after a new unlock', async () => {
  const n = KEYLESS_GROUP + 10;
  await addContact(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known' } as never);
  const told: number[] = [];
  assert.equal(await addKeylessContactsFromFile(A(), many(n), (w) => told.push(w)), n);
  assert.deepEqual(told, [KEYLESS_GROUP, n]);
  assert.deepEqual(await names(), ['Bob', ...Array.from({ length: n }, (_, i) => `Person ${i}`)].sort());
  assert.equal(new Set((await rows()).map((r) => r.id)).size, n + 1);
  assert.equal(await intact(), 'ok');
});

test('K3 one refused person stops the whole call before anything is written: a key, a fingerprint, a verification, trust in any spelling', async () => {
  const bad: Array<[string, object, RegExp]> = [
    ['a key', { public_key: bob.publicKeyArmored }, /goes through addContactFromFile/],
    ['a fingerprint', { fingerprint: bob.fingerprint }, /goes through addContactFromFile/],
    ['the owner\'s verification', { owner_verify: { owner_verified_at: '2026-01-01T00:00:00Z', method: 'in_person', fingerprint: bob.fingerprint } }, /owner-stamp/],
    ['the owner\'s verification among the extras', { metadata: { owner_verify: { owner_verified_at: '2026-01-01T00:00:00Z', method: 'in_person', fingerprint: bob.fingerprint } } }, /owner-stamp/],
    ['trusted', { trust_level: 'trusted' }, /verify-before-trust/],
    ['verified', { trust_level: 'verified' }, /verify-before-trust/],
    ['the old trusted flag', { trusted: true }, /verify-before-trust/],
  ];
  for (const [label, more, why] of bad) {
    await assert.rejects(() => addKeylessContactsFromFile(A(), [...many(3), person(9, more)]), why, label);
    if (!label.startsWith('a ')) await assert.rejects(() => addContactFromFile(A(), person(9, more)), why, `${label}: the single add refuses the same`);
    assert.equal((await rows()).length, 0, `${label}: nothing was written`);
  }
});

test('K4 a group is written whole or not at all, and the groups before it stay', async () => {
  const list = many(KEYLESS_GROUP + 5);
  list[KEYLESS_GROUP + 3] = person(1, { metadata: { kept: BigInt(1) } }); // can't be sealed, and no text rule puts it right
  await assert.rejects(() => addKeylessContactsFromFile(A(), list), /BigInt/);
  assert.equal((await rows()).length, KEYLESS_GROUP);
  assert.equal(await intact(), 'ok');
});

test('K5 other writes at the same moment: nobody is lost and the book checks out', async () => {
  const [first] = [await addContactFromFile(A(), person(1000))];
  await Promise.all([
    addKeylessContactsFromFile(A(), many(40)),
    addContactFromFile(A(), person(1001)),
    updateContact(first.id, { notes: 'changed', version: 3 } as never),
    addKeylessContactsFromFile(A(), many(40, 100)),
  ]);
  const all = await getAllContacts(A());
  assert.equal(all.length, 82);
  assert.equal(all.find((c) => c.id === first.id)?.notes, 'changed');
  assert.equal(await intact(), 'ok');
});

test('K5b another tab adds somebody exactly between the group\'s read of the book and its commit: the group is decided again, and the signed list names both', async () => {
  await addContactFromFile(A(), person(1000));
  const subtle = globalThis.crypto.subtle;
  const real = subtle.encrypt;
  let between = 0;
  subtle.encrypt = async function (this: SubtleCrypto, ...args: Parameters<SubtleCrypto['encrypt']>) {
    if (between++ === 0) await addContactFromFile(A(), person(1001)); // the group has read the book and signed its list; it is sealing its first row now
    return real.apply(subtle, args);
  } as SubtleCrypto['encrypt'];
  try { assert.equal(await addKeylessContactsFromFile(A(), many(4)), 4); } finally { subtle.encrypt = real; }
  assert.deepEqual(await names(), ['Person 0', 'Person 1', 'Person 1000', 'Person 1001', 'Person 2', 'Person 3']);
  assert.equal(between, 1 + 4 + 4, 'one for the other tab, four for the attempt that lost, four for the one that went through');
  assert.equal(await intact(), 'ok');
});

test('K6 what is remembered follows the rows: a new version, a removal and a lock in between, and every later write still makes a right manifest', async () => {
  await addKeylessContactsFromFile(A(), many(6));
  const [a, b] = await getAllContacts(A());
  await updateContact(a.id, { version: 7 } as never);
  await addContactFromFile(A(), person(50));
  assert.equal(await intact(), 'ok', 'after a new version');
  await addContactFromFile(A(), person(51));
  await removeContact(b.id);
  await addKeylessContactsFromFile(A(), many(2, 60));
  assert.equal(await intact(), 'ok', 'after a removal');
  await updateContact(a.id, { version: 8 } as never);
  assert.equal(await intact(), 'ok', 'an update as the last write');
  assert.equal((await getAllContacts(A())).length, 9);
});

test('K7 a sealed row that will not open is an error for every write, and nothing is written; locked, nothing is written either', async () => {
  await addKeylessContactsFromFile(A(), many(2));
  await putRow({ id: 'zz', owner_fingerprint: A(), enc_version: 1, iv: 'aXZpdml2aXZpdml2', ciphertext: 'Y2lwaGVydGV4dA==' });
  await assert.rejects(() => addKeylessContactsFromFile(A(), many(2, 10)));
  await assert.rejects(() => addContactFromFile(A(), person(20)));
  assert.equal((await rows()).length, 3);
  lockSession();
  await assert.rejects(() => addKeylessContactsFromFile(A(), many(2, 10)), /locked/i);
  assert.equal((await rows()).length, 3);
});

test('K8 the book is not opened again for every write: one more person costs a handful of openings, not one for everybody', async () => {
  await addKeylessContactsFromFile(A(), many(120));
  await addContactFromFile(A(), person(500)); // the rows are remembered from here on
  const subtle = globalThis.crypto.subtle;
  const real = subtle.decrypt;
  let opened = 0;
  subtle.decrypt = function (this: SubtleCrypto, ...args: Parameters<SubtleCrypto['decrypt']>) { opened++; return real.apply(subtle, args); } as SubtleCrypto['decrypt'];
  try { await addContactFromFile(A(), person(501)); } finally { subtle.decrypt = real; }
  assert.ok(opened < 20, `${opened} openings for one more person in a book of 121`);
});

test('K10 what is remembered about the book leaves the memory at every lock, with the other two memories (by the source: from outside it can\'t be seen)', () => {
  const src = readFileSync('src/lib/identity/client-store.ts', 'utf8');
  assert.match(src, /onSessionLock\(\(\) => \{ _people = new Map\(\); _idsOfRows = new Map\(\); _entries = new Map\(\); \}\);/);
});

test('K9 an empty list writes nothing', async () => {
  assert.equal(await addKeylessContactsFromFile(A(), []), 0);
  assert.equal((await rows()).length, 0);
});
