// The hand-add dialog's commit (addContactByHand). The dialog reads the owner's default once when it opens and shows the switch at it; what the owner sees is what is saved.
//   HA1  untouched, and the default in the commit is the one the dialog carried: added, at that default (on shown, off private, not set pending)
//   HA2  untouched, and the default changed after the dialog opened: refused as default-changed, naming the new state; nothing is written (no contact, the saved Gate switch stays)
//   HA3  touched: the owner's own choice is saved, even when the default changed meanwhile (an explicit choice beats the default, so it is never compared)
//   HA4  untouched, and the default in the commit can't be read: refused as default-changed ('unreadable'); nothing is written, and nobody is shown
//   HA5  a dialog that carried an unreadable default still adds (its switch shows the pending start): the commit reads the same, and the person starts pending (private everywhere, not an answer)
//   HA5b a dialog that carried an unreadable default, and the default reads by the commit: refused as default-changed, naming the state it now reads; nothing is written
//   HA6  the add removes the person's saved Gate switch in the same commit, as every road but the Gate's Admit does
//   HA7  touched, with no default at all: still the owner's choice
//   HA8  the person is already a contact (shown), and the dialog's switch is tapped to private: refused as already-here; the row is untouched (still shown)
//   HA9  already a contact at private, untouched dialog at default on: refused as already-here; still private
//   HA10 two hand-adds of the same person at once (another tab): exactly one adds; the other is refused as already-here, never told it added
//   HA11 added meanwhile by another road (a file): the hand-add is refused as already-here and changes nothing
// Run: node --import tsx --test src/lib/contacts/hand-add-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, getContactByFingerprint, writeVisibilityDefault, addContactByHand, type GateArrival,
} from '@/lib/identity/client-store';
import { recordPendingVisibility, pendingVisibilityFor } from './pending-visibility';
import { readKnowChoice, readVisibility } from './contact-visibility';
import { VisibilityDefaultChanged, type VisibilityDefaultLabel } from './visibility-default';
import { ContactAlreadyHere, addContactFromFile } from '@/lib/identity/client-store';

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
type Def = 'unset' | 'off' | 'on' | 'unknown';
const setDefault = async (def: Def) => { if (def !== 'unset') await writeVisibilityDefault(A(), { v: 1, value: def }); };
const LABEL: Record<Def, VisibilityDefaultLabel> = { unset: 'not-set', off: 'off', on: 'on', unknown: 'not-set' };
const START: Record<'on' | 'off' | 'not-set', { choice: string; seen: string }> = { on: { choice: 'shown', seen: 'visible' }, off: { choice: 'private', seen: 'hidden' }, 'not-set': { choice: 'pending', seen: 'hidden' } };

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawPut(store: string, row: unknown): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}
const refusedAs = (now: VisibilityDefaultLabel) => (e: unknown) => e instanceof VisibilityDefaultChanged && e.code === 'default-changed' && e.now === now;

for (const carried of ['on', 'off', 'not-set'] as const) {
  test(`HA1 untouched, the dialog carried "${carried}" and the commit reads the same: added at that default (${START[carried].choice})`, async () => {
    await setDefault(carried === 'not-set' ? 'unset' : carried);
    await addContactByHand(A(), body(bob), { touched: false, carried });
    assert.equal(await choiceOf(bob), START[carried].choice);
    assert.equal(await seenOf(bob), START[carried].seen);
  });
}

const CHANGES: Array<[carried: 'on' | 'off' | 'not-set', before: Def, after: Def]> = [['on', 'on', 'off'], ['off', 'off', 'on'], ['not-set', 'unset', 'on'], ['on', 'on', 'unknown']];
for (const [carried, beforeDef, afterDef] of CHANGES) {
  test(`HA2 untouched, carried "${carried}", the default became "${LABEL[afterDef]}" after the dialog opened: refused as default-changed, nothing written`, async () => {
    await setDefault(beforeDef);
    await recordPendingVisibility(arrivalOf(bob), false, 'none');
    await setDefault(afterDef);
    await assert.rejects(addContactByHand(A(), body(bob), { touched: false, carried }), refusedAs(LABEL[afterDef]));
    assert.equal(await rowOf(bob), null, 'no contact');
    assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off', 'the saved Gate switch stays: nothing of the add was written');
  });
}

for (const [def, on] of [['off', true], ['on', false], ['unset', true]] as const) {
  test(`HA3 touched to ${on ? 'shown' : 'private'} while the default is "${LABEL[def]}": the owner's choice is saved, never compared with the default`, async () => {
    await setDefault(def);
    await addContactByHand(A(), body(bob), { touched: true, on });
    assert.equal(await choiceOf(bob), on ? 'shown' : 'private');
    assert.equal(await seenOf(bob), on ? 'visible' : 'hidden');
  });
}

test('HA4 untouched, carried "on", and the default row will not open at the commit: refused as default-changed (unreadable), nothing written, nobody shown', async () => {
  await setDefault('on');
  await rawPut('settings', { key: `visibility_default:${A()}`, value: { iv: 'AAAA', ciphertext: 'AAAA' } });
  await assert.rejects(addContactByHand(A(), body(bob), { touched: false, carried: 'on' }), refusedAs('unreadable'));
  assert.equal(await rowOf(bob), null);
});

test('HA5 a dialog that carried "unreadable", and the row still will not open at the commit: added, and the person starts pending, never shown', async () => {
  await setDefault('on');
  await rawPut('settings', { key: `visibility_default:${A()}`, value: { iv: 'AAAA', ciphertext: 'AAAA' } });
  await addContactByHand(A(), body(bob), { touched: false, carried: 'unreadable' });
  assert.equal(await choiceOf(bob), 'pending');
  assert.equal(await seenOf(bob), 'hidden');
});

for (const def of ['on', 'off', 'unset'] as const) {
  test(`HA5b a dialog that carried "unreadable", and the default reads "${LABEL[def]}" by the commit: refused as default-changed, nothing written`, async () => {
    await setDefault(def);
    await recordPendingVisibility(arrivalOf(bob), false, 'none');
    await assert.rejects(addContactByHand(A(), body(bob), { touched: false, carried: 'unreadable' }), refusedAs(LABEL[def]));
    assert.equal(await rowOf(bob), null, 'no contact');
    assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off', 'the saved Gate switch stays: nothing of the add was written');
  });
}

test('HA6 the add removes the saved Gate switch for that person in the same commit (untouched and touched)', async () => {
  await setDefault('on');
  await recordPendingVisibility(arrivalOf(bob), false, 'none');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off', 'PRECONDITION: a saved switch');
  await addContactByHand(A(), body(bob), { touched: false, carried: 'on' });
  assert.equal(await choiceOf(bob), 'shown', 'the default decides, not the saved Gate switch');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'none', 'the entry left with the add');
});

test('HA7 touched with no default ever written: the owner\'s choice, either way', async () => {
  await addContactByHand(A(), body(bob), { touched: true, on: true });
  assert.equal(await choiceOf(bob), 'shown');
});

const alreadyHere = (e: unknown) => e instanceof ContactAlreadyHere && e.code === 'already-here' && e.existing.fingerprint === bob.fingerprint;

test('HA8 already a contact (shown), the switch tapped to private: refused as already-here, nothing changed', async () => {
  await setDefault('on');
  await addContactByHand(A(), body(bob), { touched: false, carried: 'on' });
  assert.equal(await choiceOf(bob), 'shown', 'PRECONDITION: shown');
  const before = JSON.stringify(await rowOf(bob));
  await assert.rejects(addContactByHand(A(), body(bob), { touched: true, on: false }), alreadyHere);
  assert.equal(await choiceOf(bob), 'shown', 'the switch never reaches the existing row');
  assert.equal(await seenOf(bob), 'visible');
  assert.equal(JSON.stringify(await rowOf(bob)), before, 'the row is byte-for-byte what it was');
});

test('HA9 already a contact at private, an untouched dialog at default on: refused as already-here, still private', async () => {
  await setDefault('on');
  await addContactByHand(A(), body(bob), { touched: true, on: false });
  assert.equal(await choiceOf(bob), 'private', 'PRECONDITION: private');
  await assert.rejects(addContactByHand(A(), body(bob), { touched: false, carried: 'on' }), alreadyHere);
  assert.equal(await choiceOf(bob), 'private');
  assert.equal(await seenOf(bob), 'hidden');
});

test('HA10 two hand-adds of the same person at once: exactly one adds, the other is refused as already-here', async () => {
  await setDefault('on');
  const results = await Promise.allSettled([
    addContactByHand(A(), body(bob), { touched: true, on: true }),
    addContactByHand(A(), body(bob), { touched: true, on: false }),
  ]);
  const ok = results.filter((r) => r.status === 'fulfilled');
  const refused = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
  assert.equal(ok.length, 1, JSON.stringify(results.map((r) => r.status)));
  assert.equal(refused.length, 1);
  assert.ok(alreadyHere(refused[0].reason), String(refused[0].reason));
  const winner = results[0].status === 'fulfilled' ? 'shown' : 'private';
  assert.equal(await choiceOf(bob), winner, 'the row is the one add that won, exactly as that dialog showed');
});

test('HA11 added meanwhile by another road (a file): the hand-add is refused as already-here and changes nothing', async () => {
  await setDefault('on');
  await addContactFromFile(A(), body(bob));
  assert.equal(await choiceOf(bob), 'pending', 'PRECONDITION: the file road starts pending');
  await assert.rejects(addContactByHand(A(), body(bob), { touched: true, on: true }), alreadyHere);
  assert.equal(await choiceOf(bob), 'pending');
});
