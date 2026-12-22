// A "private" saved for somebody who waits at the Gate is the owner's answer. If the same person is also added from a file (a contact nobody answered for) and the owner then admits
// them without touching the switch, the same commit removes the saved choice: it must land on the contact first. Real stores, the real admit path.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, addContact, addContactFromFile, type GateArrival } from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility, pendingVisibilityFor, VisibilityChoiceChanged } from './pending-visibility';
import { readKnowChoice } from './contact-visibility';
import { visibilityStart, settleVisibility, shownFrom, standingLine, type ShownVisibility } from './visibility-start';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const arrival = (): GateArrival => ({ fingerprint: bob.fingerprint, displayName: 'Arrival', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
});
const file = () => addContactFromFile(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
const byHand = () => addContact(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'unverified', metadata: { connection_method: 'manual' } } as never);
const choice = async () => readKnowChoice((await getContactByFingerprint(A(), bob.fingerprint))?.metadata);
const admit = (vis: ShownVisibility) => settleVisibility(vis, { visibleAtOnce: true, read: () => visibilityStart(A(), arrival()), still: async () => true,
  write: ({ on, expected, answered, defaultState, kind, savedNo }) => admitWithVisibility(arrival(), on, { name: 'Arrival', tags: [], notes: '' }, expected, { answered, defaultState, kind, savedNo }) });
const untouched = async () => admit(shownFrom(await visibilityStart(A(), arrival())));

test('N0 control, no file: a saved No and an untouched Admit write private', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  assert.equal((await untouched()).step, 'done');
  assert.equal(await choice(), 'private');
  assert.equal(await pendingVisibilityFor(arrival()), 'none');
});

test('N1 the sheet was open on the saved No, then the file adds them (pending): the untouched Admit writes private and removes the saved choice', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  const vis = shownFrom(await visibilityStart(A(), arrival()));
  await file();
  assert.equal(await choice(), 'pending');
  assert.equal((await admit(vis)).step, 'done');
  assert.equal(await choice(), 'private', 'the owner\'s No is on the contact');
  assert.equal(await pendingVisibilityFor(arrival()), 'none', 'the saved choice is gone');
  assert.equal((await loadGateArrivals(A())).length, 0);
});

test('N2 the file adds them first, then the sheet opens: the same', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  await file();
  assert.equal(standingLine(shownFrom(await visibilityStart(A(), arrival()))), 'PRIVATE_CONTACT', 'the sheet says what the owner chose, not "you haven\'t chosen yet"');
  assert.equal((await untouched()).step, 'done');
  assert.equal(await choice(), 'private');
  assert.equal(await pendingVisibilityFor(arrival()), 'none');
});

test('N3 a saved "on" over a contact nobody answered for: they stay pending, nobody is shown without a tap, the saved choice still goes', async () => {
  await recordPendingVisibility(arrival(), true, 'none');
  await file();
  assert.equal(standingLine(shownFrom(await visibilityStart(A(), arrival()))), 'NO_CHOICE_CONTACT', 'a saved On is no choice on the contact');
  assert.equal((await untouched()).step, 'done');
  assert.equal(await choice(), 'pending');
  assert.equal(await pendingVisibilityFor(arrival()), 'none');
});

test('N4 no file, nothing saved: the default is taken as before (no saved choice is invented)', async () => {
  await file();
  assert.equal((await untouched()).step, 'done');
  assert.equal(await choice(), 'pending');
});

// The commit reads the saved choice again and compares it with what the screen carried. Planted with the real calls: a No saved BEFORE the file adds the person is still a row afterwards.
const untouchedWrite = (savedNo: boolean) => admitWithVisibility(arrival(), false, { name: 'Arrival', tags: [], notes: '' }, 'off', { answered: false, kind: 'no-choice', ...(savedNo ? { savedNo: true as const } : {}) });
const nothingLost = async (saved: 'off' | 'none') => {
  assert.equal(await choice(), 'pending', 'the contact is as it was');
  assert.equal(await pendingVisibilityFor(arrival()), saved, 'the saved row is as it was');
  assert.equal((await loadGateArrivals(A())).length, 1, 'the arrival is still waiting');
};

test('N5 the screen said "you haven\'t chosen yet" but a No is saved by the commit: refused, nothing deleted', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  await file();
  await assert.rejects(untouchedWrite(false), VisibilityChoiceChanged);
  await nothingLost('off');
});

test('N6 the screen said "kept private" but the saved No is gone by the commit: refused, nothing written', async () => {
  await file();
  await assert.rejects(untouchedWrite(true), VisibilityChoiceChanged);
  await nothingLost('none');
});

// A contact who HAS a private answer and an old saved "off" row beside it (what adding by hand after a saved No leaves). The untouched Admit must go through: the row is not compared, so it cannot
// refuse the Admit, and the same commit removes it.
test('N7 (screen layer) a private contact with a leftover saved No: the untouched Admit is done, they stay private, the saved row and the arrival are gone', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  await byHand();
  assert.equal(await choice(), 'private', 'PRECONDITION: the saved No was kept as a chosen private');
  assert.equal(await pendingVisibilityFor(arrival()), 'off', 'PRECONDITION: the saved row is still there');
  assert.equal((await untouched()).step, 'done');
  assert.equal(await choice(), 'private');
  assert.equal(await pendingVisibilityFor(arrival()), 'none', 'the leftover row went with the Admit');
  assert.equal((await loadGateArrivals(A())).length, 0);
});

// The same state at the layer BELOW the screen: admitWithVisibility called with "nobody tapped" for a contact whose held kind is private. The real screen reaches this state as an answered
// admit (N7), so the line that skips the compare for a private contact is only reached by this call. A leftover saved No beside a private contact must not make it choice-changed.
test('N8 (admit layer) answered:false, kind private, a leftover saved No: done, private, the saved row and the arrival gone', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  await byHand();
  assert.equal(await choice(), 'private', 'PRECONDITION');
  assert.equal(await pendingVisibilityFor(arrival()), 'off', 'PRECONDITION');
  await admitWithVisibility(arrival(), false, { name: 'Arrival', tags: [], notes: '' }, 'off', { answered: false, kind: 'private' });
  assert.equal(await choice(), 'private');
  assert.equal(await pendingVisibilityFor(arrival()), 'none');
  assert.equal((await loadGateArrivals(A())).length, 0);
});
