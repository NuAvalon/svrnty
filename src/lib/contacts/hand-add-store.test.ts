// The hand-add dialog's commit (addContactByHand). A person added by hand starts PRIVATE and unanswered ('pending'), whatever the owner's default says, the way a file's
// contacts do; the dialog shows no switch and hands nothing. Only the owner's own later answer about this person can change it.
//   HA1  every default (not set, off, on, 'unknown', a record that won't open): added 'pending', hidden, road 'hand'
//   HA2  a caller that carries 'shown' and road 'owner' in the record still gets 'pending' and 'hand': the hand road writes both
//   HA3  the add removes the person's saved Gate switch in the same commit, and a saved Yes there does not make them shown
//   HA4  the person is already a contact (shown): refused as already-here; the row is untouched, byte for byte
//   HA5  already a contact at private, default on: refused as already-here; still private
//   HA6  two hand-adds of the same person at once (another tab): exactly one adds, at 'pending'; the other is refused as already-here
//   HA7  added meanwhile by another road (a file): the hand-add is refused as already-here and changes nothing
//   HA8  already blocked: refused as BLOCKED (never the plain already-here), the row still blocked, nothing re-stamped
//   HA9  the hand road never reads the default: addContactByHand passes no default to the start rule (source pin)
// Run: node --import tsx --test src/lib/contacts/hand-add-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, getContactByFingerprint, writeVisibilityDefault, addContactByHand, updateContact, type GateArrival,
} from '@/lib/identity/client-store';
import { recordPendingVisibility, pendingVisibilityFor } from './pending-visibility';
import { readKnowChoice, readKnowOrigin, readVisibility, withKnowOrigin, withStartChoice } from './contact-visibility';
import { blockPatch } from './metadata-patches';
import { AddBlockedError, ContactAlreadyHere, addContactFromFile } from '@/lib/identity/client-store';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const arrivalOf = (who: HybridRecipient): GateArrival => ({ fingerprint: who.fingerprint, displayName: 'Arrival', publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: who.pqKemPublicKey, pqSigPublicKey: who.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
  await enqueueGateArrival(A(), arrivalOf(bob));
});
const body = (p: HybridRecipient) => ({ name: 'Bob', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' as const });
const rowOf = (p: HybridRecipient) => getContactByFingerprint(A(), p.fingerprint);
const choiceOf = async (p: HybridRecipient) => readKnowChoice((await rowOf(p))!.metadata);
const seenOf = async (p: HybridRecipient) => readVisibility((await rowOf(p))!.metadata);
const originOf = async (p: HybridRecipient) => readKnowOrigin((await rowOf(p))!.metadata);

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawPut(store: string, row: unknown): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}
type Def = 'unset' | 'off' | 'on' | 'unknown' | 'unreadable';
async function setDefault(def: Def): Promise<void> {
  if (def === 'unset') return;
  if (def === 'unreadable') { await rawPut('settings', { key: `visibility_default:${A()}`, value: { iv: 'AAAA', ciphertext: 'AAAA' } }); return; }
  await writeVisibilityDefault(A(), { v: 1, value: def });
}
const alreadyHere = (e: unknown) => e instanceof ContactAlreadyHere && e.code === 'already-here' && e.existing.fingerprint === bob.fingerprint;

for (const def of ['unset', 'off', 'on', 'unknown', 'unreadable'] as const) {
  test(`HA1 default "${def}": added pending, hidden from everyone, road 'hand'`, async () => {
    await setDefault(def);
    await addContactByHand(A(), body(bob));
    assert.equal(await choiceOf(bob), 'pending', 'private and unanswered, never the default');
    assert.equal(await seenOf(bob), 'hidden');
    assert.equal(await originOf(bob), 'hand');
  });
}

test('HA2 a record that carries "shown" and road "owner" still lands pending, road hand', async () => {
  await setDefault('on');
  const carried = { ...body(bob), metadata: withKnowOrigin(withStartChoice({}, 'shown'), 'owner') };
  await addContactByHand(A(), carried as Parameters<typeof addContactByHand>[1]);
  assert.equal(await choiceOf(bob), 'pending');
  assert.equal(await seenOf(bob), 'hidden');
  assert.equal(await originOf(bob), 'hand');
});

test('HA3 the add removes the saved Gate switch in the same commit, and a saved Yes there does not show them', async () => {
  await setDefault('on');
  await recordPendingVisibility(arrivalOf(bob), true, 'none');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'on', 'PRECONDITION: a saved Yes at the Gate');
  await addContactByHand(A(), body(bob));
  assert.equal(await choiceOf(bob), 'pending', 'only the Gate\'s own Admit reads the saved switch');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'none', 'the entry left with the add');
});

test('HA4 already a contact (shown): refused as already-here, the row byte for byte what it was', async () => {
  await setDefault('on');
  await addContactFromFile(A(), body(bob));
  const row = (await rowOf(bob))!;
  await updateContact(row.id, (fresh) => ({ metadata: withStartChoice(fresh.metadata, 'shown') }));
  assert.equal(await choiceOf(bob), 'shown', 'PRECONDITION: shown');
  const before = JSON.stringify(await rowOf(bob));
  await assert.rejects(addContactByHand(A(), body(bob)), alreadyHere);
  assert.equal(JSON.stringify(await rowOf(bob)), before, 'the hand road never re-stamps an existing person');
});

test('HA5 already a contact at private, default on: refused as already-here, still private', async () => {
  await setDefault('on');
  await addContactFromFile(A(), body(bob));
  const row = (await rowOf(bob))!;
  await updateContact(row.id, (fresh) => ({ metadata: withStartChoice(fresh.metadata, 'private') }));
  await assert.rejects(addContactByHand(A(), body(bob)), alreadyHere);
  assert.equal(await choiceOf(bob), 'private');
  assert.equal(await seenOf(bob), 'hidden');
});

test('HA6 two hand-adds of the same person at once: exactly one adds, at pending; the other is refused as already-here', async () => {
  await setDefault('on');
  const results = await Promise.allSettled([addContactByHand(A(), body(bob)), addContactByHand(A(), body(bob))]);
  const refused = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1, JSON.stringify(results.map((r) => r.status)));
  assert.equal(refused.length, 1);
  assert.ok(alreadyHere(refused[0].reason), String(refused[0].reason));
  assert.equal(await choiceOf(bob), 'pending');
});

test('HA7 added meanwhile by another road (a file): the hand-add is refused as already-here and changes nothing', async () => {
  await setDefault('on');
  await addContactFromFile(A(), body(bob));
  assert.equal(await originOf(bob), 'file', 'PRECONDITION: the file road');
  await assert.rejects(addContactByHand(A(), body(bob)), alreadyHere);
  assert.equal(await choiceOf(bob), 'pending');
  assert.equal(await originOf(bob), 'file', 'the road it came by is not rewritten');
});

test('HA8 already blocked: refused as blocked, still blocked, nothing re-stamped', async () => {
  await setDefault('on');
  await addContactFromFile(A(), body(bob));
  const row = (await rowOf(bob))!;
  await updateContact(row.id, (fresh) => blockPatch(fresh, true));
  const before = JSON.stringify(await rowOf(bob));
  await assert.rejects(addContactByHand(A(), body(bob)), (e: unknown) => e instanceof AddBlockedError && e.standing === 'on-list' && e.person === bob.fingerprint);
  assert.equal(JSON.stringify(await rowOf(bob)), before, 'the blocked row is byte for byte what it was');
});

test('HA9 the hand road never reads the default: no default is passed to the start rule, and the record is stamped pending before it', () => {
  const src = readFileSync(new URL('../identity/client-store.ts', import.meta.url), 'utf8');
  const start = src.indexOf('export async function addContactByHand(');
  assert.ok(start > 0, 'addContactByHand exists');
  const fn = src.slice(start, src.indexOf('\n}\n', start));
  assert.doesNotMatch(fn, /readVisibilityDefault|describeVisibilityDefault|carried|shownDefault/, 'nothing about the default on the hand road');
  assert.match(fn, /withStartChoice\([^)]*'pending'\)/, 'stamped pending in the record, so the start rule never runs for it');
  assert.match(fn, /'hand'/, 'the road is written');
});
