// updateContactsWithin: ONE commit for many rows of the owner's book, or none. Real stores (fake-indexeddb, real sealing).
//   U1  every patched row lands in one commit; rows nobody patched are byte for byte as they were
//   U2  a write that fails on the Kth row writes NOTHING (the transaction rolls back)
//   U3  a row changed by another tab after the read: the attempt is lost and decided again on the fresh rows
//   U4  five lost attempts in a row: ContactConflictError and nothing written
//   U5  the other tab blocks somebody after the read: the next attempt reads them blocked
//   U6  another identity opened meanwhile: nothing written
//   U7  a locked session: refused
//   U8  the saved choices are read in every attempt and pinned: a No saved after the read loses the attempt; an unreadable record is said so, never "no No"
//   U9  every row goes through finalizeContactUpdate: a patch that would add a verification stamp is refused, and no row is written
// Run: npx tsx --test src/lib/identity/update-contacts-within.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, enqueueGateArrival, getContactByFingerprint, getAllContacts, updateContact, updateContactsWithin, pendingVisibilitySettingKey, pendingVisibilityPutOp,
  type ContactRecord,
} from '@/lib/identity/client-store';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { ContactConflictError } from '@/lib/identity/contact-cas';
import { ContactUpdateRefused } from '@/lib/identity/contact-identity';
import { recordPendingVisibility } from '@/lib/contacts/pending-visibility';
import { applyVisibility, readKnowChoice } from '@/lib/contacts/contact-visibility';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient; let dave: HybridRecipient; let erin: HybridRecipient; let frank: HybridRecipient;
before(async () => { [alice, bob, carol, dave, erin, frank] = await Promise.all([1, 2, 3, 4, 5, 6].map(() => mintHybridRecipient())); });
const A = () => alice.fingerprint;
const everyone = () => [bob, carol, dave, erin];
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
  for (const p of everyone()) await byHand(p);
});
const byHand = (p: HybridRecipient) => addContact(A(), { name: 'P', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified', metadata: { connection_method: 'manual' } } as never);
const arrivalOf = (p: HybridRecipient) => ({ fingerprint: p.fingerprint, displayName: 'x', publicKeyArmored: p.publicKeyArmored, pqKemPublicKey: p.pqKemPublicKey, pqSigPublicKey: p.pqSigPublicKey, epoch: 0, inviteNonce: 'n', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
// A No can only be saved for somebody who is NOT a contact yet (for a contact it goes onto the contact), so the person with a No is frank, saved first and added after.
const saveNoForFrank = async () => { await enqueueGateArrival(A(), arrivalOf(frank) as never); await recordPendingVisibility(arrivalOf(frank), false, 'none'); };
const idOf = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))!.id;
const rowOf = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))!;
const choiceOf = async (p: HybridRecipient) => readKnowChoice((await rowOf(p)).metadata);
const shownPatch = (rows: ContactRecord[], ids: string[]) => new Map(rows.filter((r) => ids.includes(r.id)).map((r) => [r.id, applyVisibility(r.metadata, true)] as const));

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawAll(store: string): Promise<string> {
  const db = await rawDb();
  try { return await new Promise((ok, no) => { const q = db.transaction(store, 'readonly').objectStore(store).getAll(); q.onsuccess = () => ok(JSON.stringify(q.result)); q.onerror = () => no(q.error); }); } finally { db.close(); }
}
async function rawOne(store: string, key: string): Promise<string> {
  const db = await rawDb();
  try { return await new Promise((ok, no) => { const q = db.transaction(store, 'readonly').objectStore(store).get(key); q.onsuccess = () => ok(JSON.stringify(q.result)); q.onerror = () => no(q.error); }); } finally { db.close(); }
}
async function rawDelete(store: string, key: string): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).delete(key); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}
async function rawPut(store: string, row: unknown): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}

test('U1 three of four rows are patched in one commit; the fourth is byte for byte as it was', async () => {
  const [b, c, d, e] = await Promise.all(everyone().map(idOf));
  const eRaw = JSON.parse(await rawAll('contacts')).find((r: { id: string }) => r.id === e);
  const out = await updateContactsWithin(A(), (read) => shownPatch(read.rows, [b, c, d]));
  assert.deepEqual([...out.written].sort(), [b, c, d].sort());
  for (const p of [bob, carol, dave]) assert.equal(await choiceOf(p), 'shown');
  assert.equal(await choiceOf(erin), 'pending');
  assert.deepEqual(JSON.parse(await rawAll('contacts')).find((r: { id: string }) => r.id === e), eRaw, 'the row nobody patched was not rewritten');
  assert.equal((await getAllContacts(A())).length, 4);
  await updateContact(b, { name: 'Bob' } as never); // the manifest the commit wrote is the one the next write compares against
});

test('U2 a write that fails on the 3rd row of the commit writes NOTHING', async () => {
  const ids = await Promise.all(everyone().map(idOf));
  const stored = JSON.parse(await rawAll('contacts')) as Array<{ id: string; fingerprint?: string }>;
  const clash = stored.find((r) => r.id === ids[3])!.fingerprint; // the index value of a row that is NOT patched
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (v: unknown, k?: unknown) => IDBRequest } } }).IDBObjectStore.prototype;
  const real = proto.put; let n = 0;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: unknown) {
    if (this.name === 'contacts' && ++n === 3) return real.call(this, { ...(v as object), id: 'planted-clash', fingerprint: clash }, k); // a second row on the same index value: the store refuses it
    return real.call(this, v, k);
  };
  const before = await rawAll('contacts');
  try { await assert.rejects(() => updateContactsWithin(A(), (read) => shownPatch(read.rows, ids.slice(0, 3)))); } finally { proto.put = real; }
  assert.ok(n >= 3, 'the planted failure was reached');
  assert.equal(await rawAll('contacts'), before, 'not one row changed');
  for (const p of everyone()) assert.equal(await choiceOf(p), 'pending');
});

test('U3 another tab changes a row after the read: the attempt is lost and decided again on the fresh row', async () => {
  const ids = await Promise.all(everyone().map(idOf)); let calls = 0; const names: string[] = [];
  const out = await updateContactsWithin(A(), async (read) => {
    calls++; names.push(read.rows.find((r) => r.id === ids[0])!.name);
    if (calls === 1) await updateContact(ids[0], { name: 'Bob (renamed)' } as never); // the other tab, after our read
    return shownPatch(read.rows, ids.slice(0, 2));
  });
  assert.equal(calls, 2); assert.deepEqual(names, ['P', 'Bob (renamed)'], 'the second attempt read the other tab\'s write');
  assert.equal(out.attempts, 2);
  assert.equal((await rowOf(bob)).name, 'Bob (renamed)', 'the other tab\'s change is kept');
  assert.equal(await choiceOf(bob), 'shown');
});

test('U4 five lost attempts in a row: ContactConflictError and nothing of ours is written', async () => {
  const ids = await Promise.all(everyone().map(idOf)); let calls = 0;
  await assert.rejects(() => updateContactsWithin(A(), async (read) => { calls++; await updateContact(ids[0], { name: `rename ${calls}` } as never); return shownPatch(read.rows, ids); }), ContactConflictError);
  assert.equal(calls, 5);
  for (const p of everyone()) assert.equal(await choiceOf(p), 'pending');
});

test('U5 the other tab blocks somebody after the read: the next attempt reads them blocked', async () => {
  const ids = await Promise.all(everyone().map(idOf)); const seen: unknown[] = [];
  await updateContactsWithin(A(), async (read) => {
    seen.push(read.rows.find((r) => r.id === ids[1])!.blocked);
    if (seen.length === 1) await updateContact(ids[1], { blocked: true } as never);
    return shownPatch(read.rows.filter((r) => !r.blocked), ids);
  });
  assert.notEqual(seen[0], true, 'not blocked at the first read');
  assert.equal(seen[1], true, 'blocked at the second read');
  assert.equal(await choiceOf(carol), 'pending', 'the blocked person was not written');
  assert.equal(await choiceOf(bob), 'shown');
});

test('U6 another identity is opened after the read: nothing is written', async () => {
  const ids = await Promise.all(everyone().map(idOf)); const before = await rawAll('contacts');
  await assert.rejects(() => updateContactsWithin(A(), async (read) => { await setActiveFingerprint(bob.fingerprint); return shownPatch(read.rows, ids); }), /identity/i);
  await setActiveFingerprint(alice.fingerprint);
  assert.equal(await rawAll('contacts'), before);
});

test('U7 a locked session is refused', async () => {
  lockSession();
  await assert.rejects(() => updateContactsWithin(A(), () => new Map()), /locked/i);
});

test('U8a a No saved for somebody is reported for THAT person only (the entry is written after the add: an add forgets the person\'s entry, so this is the state a device holds from before)', async () => {
  await byHand(frank); await putSavedChoices({ [frank.fingerprint]: { v: 'off', at: Date.now() } }, null);
  let flags: Array<[string, boolean]> = []; let unreadable: boolean | undefined;
  await updateContactsWithin(A(), (read) => { flags = read.rows.map((r) => [r.fingerprint, read.savedNo(r)]); unreadable = read.savedUnreadable; return new Map(); });
  assert.equal(flags.length, 5);
  assert.deepEqual(flags.filter(([, no]) => no).map(([fp]) => fp), [frank.fingerprint], 'only frank has a saved No');
  assert.equal(unreadable, false);
});

test('U8b a No saved by another tab after the read loses the attempt; the next one sees it', async () => {
  await saveNoForFrank();
  const key = pendingVisibilitySettingKey(A());
  const noRow = JSON.parse(await rawOne('settings', key)); await rawDelete('settings', key); // the No is not there when frank is added and when the first attempt reads
  await byHand(frank);
  const ids = await Promise.all(everyone().map(idOf)); const frankId = (await rowOf(frank)).id; let calls = 0; const sawNo: boolean[] = [];
  await updateContactsWithin(A(), async (read) => {
    calls++; sawNo.push(read.savedNo(read.rows.find((r) => r.id === frankId)!));
    if (calls === 1) await rawPut('settings', noRow); // the other tab's save lands after our read
    return shownPatch(read.rows.filter((r) => !read.savedNo(r)), [...ids, frankId]);
  });
  assert.deepEqual(sawNo, [false, true]);
  assert.equal(await choiceOf(frank), 'pending', 'never shown beside the saved No');
  assert.equal(await choiceOf(carol), 'shown');
});

test('U8c a saved-choices record that will not open is reported as unreadable, and no person has a "No"', async () => {
  const key = pendingVisibilitySettingKey(A());
  await rawPut('settings', { key, value: { iv: 'x', ciphertext: 'y' } });
  let seen: { unreadable: boolean; nos: number } | null = null;
  await updateContactsWithin(A(), (read) => { seen = { unreadable: read.savedUnreadable, nos: read.rows.filter((r) => read.savedNo(r)).length }; return new Map(); });
  assert.deepEqual(seen, { unreadable: true, nos: 0 });
});

const DAY = 24 * 3600 * 1000;
const putSavedChoices = async (map: Record<string, { v: 'on' | 'off'; at: number }>, lostAt: number | null) =>
  rawPut('settings', ((await pendingVisibilityPutOp(A(), map, lostAt)) as { value: unknown }).value);

test('U8d a saved No never runs out here: one of 31 days and one of 400 days are still reported, for those people only', async () => {
  await byHand(frank); // an add forgets that person's entry, so the entries are written after it (the state a device holds from before)
  await putSavedChoices({ [frank.fingerprint]: { v: 'off', at: Date.now() - 31 * DAY }, [erin.fingerprint]: { v: 'off', at: Date.now() - 400 * DAY } }, null);
  let flagged: string[] = [];
  await updateContactsWithin(A(), (read) => { flagged = read.rows.filter((r) => read.savedNo(r)).map((r) => r.fingerprint); return new Map(); });
  assert.deepEqual([...flagged].sort(), [erin.fingerprint, frank.fingerprint].sort());
});

test('U8e a record of saved choices that lost entries reads as unreadable (no person has a "No", nothing may show); a loss older than the window does not', async () => {
  await putSavedChoices({}, Date.now() - 1000);
  let seen: { unreadable: boolean; nos: number } | null = null;
  const look = (read: { savedUnreadable: boolean; rows: ContactRecord[]; savedNo(r: { id: string }): boolean }) => { seen = { unreadable: read.savedUnreadable, nos: read.rows.filter((r) => read.savedNo(r)).length }; return new Map(); };
  await updateContactsWithin(A(), look);
  assert.deepEqual(seen, { unreadable: true, nos: 0 });
  await putSavedChoices({}, Date.now() - 31 * DAY);
  await updateContactsWithin(A(), look);
  assert.deepEqual(seen, { unreadable: false, nos: 0 }, 'control: a loss older than the 30 day window no longer counts');
});

test('U9 every row goes through finalizeContactUpdate: a patch that adds a verification stamp is refused and NO row is written', async () => {
  const ids = await Promise.all(everyone().map(idOf)); const before = await rawAll('contacts');
  await assert.rejects(() => updateContactsWithin(A(), (read) => new Map([
    [ids[0], applyVisibility(read.rows[0].metadata, true)],
    [ids[1], { ...(applyVisibility(read.rows[1].metadata, true) as object), owner_verify: { owner_verified_at: '2026-01-01T00:00:00.000Z', method: 'in_person', fingerprint: carol.fingerprint } }],
  ])), ContactUpdateRefused);
  assert.equal(await rawAll('contacts'), before);
});

test('U5b a row the decision READ but did not patch is compared too: the other tab blocks carol, so bob (decided on carol) is decided again', async () => {
  const [b, c] = await Promise.all([bob, carol].map(idOf)); const decided: boolean[] = [];
  await updateContactsWithin(A(), async (read) => {
    const carolBlocked = read.rows.find((r) => r.id === c)!.blocked === true; decided.push(carolBlocked);
    if (decided.length === 1) await updateContact(c, { blocked: true } as never); // carol is only READ here, never patched
    return carolBlocked ? new Map() : shownPatch(read.rows, [b]); // bob is written only while carol is not blocked
  });
  assert.deepEqual(decided, [false, true], 'the first attempt was lost because the row it only read changed');
  assert.equal(await choiceOf(bob), 'pending', 'bob was NOT written on the strength of a read that is no longer true');
});

test('U10 (source) the function takes the book lock once, runs every row through finalize, compares the epoch, the saved choices and the owner; and has ONE caller', () => {
  const root = join(new URL('../../..', import.meta.url).pathname, 'src');
  const src = readFileSync(join(root, 'lib/identity/client-store.ts'), 'utf8');
  const body = src.slice(src.indexOf('export async function updateContactsWithin'), src.indexOf('type RemoveContactOpts'));
  for (const must of ["withSafetyWrite('ask-once'", 'finalizeContactUpdate(', 'epochExpectOf(snap)', 'pendingVisibilitySettingKey(ownerFingerprint)', 'getActiveFingerprint()', 'casRetry(']) assert.ok(body.includes(must), `missing in updateContactsWithin: ${must}`);
  assert.equal(body.split("withSafetyWrite('ask-once'").length - 1, 1, 'the book lock is taken once, never nested');
  const callers: string[] = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      if (n === 'node_modules') continue;
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n) && /updateContactsWithin/.test(readFileSync(p, 'utf8'))) callers.push(relative(root, p));
    }
  };
  walk(root);
  assert.deepEqual(callers.sort(), ['lib/contacts/ask-once-store.ts', 'lib/identity/client-store.ts'], 'the ask-once store is the one caller outside client-store');
});

test('U11 a patch for a row that is not in the book is refused and nothing is written', async () => {
  const ids = await Promise.all(everyone().map(idOf)); const before = await rawAll('contacts');
  await assert.rejects(() => updateContactsWithin(A(), (read) => new Map([...shownPatch(read.rows, [ids[0]]), ['no-such-row', {}]])), /not in the book/);
  assert.equal(await rawAll('contacts'), before);
});
