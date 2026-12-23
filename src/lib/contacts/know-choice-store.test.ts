// know_choice on the real store: fake-indexeddb, real sealing.
//   G1  a saved "private" for a person, then the same person ADDED BY HAND with no setting (default not set): hidden as PENDING (the default decides), and the saved entry is gone
//   A1  a file import that meets a person already HERE keeps the held answer, 'shown' and 'private'
// Run: npx tsx --test src/lib/contacts/know-choice-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, addContactFromFile, writeVisibilityDefault, getContactByFingerprint, getAllContacts, enqueueGateArrival, contactFromPlaintextBackup,
  type ContactRecord, type GateArrival,
} from '@/lib/identity/client-store';
import { recordPendingVisibility, pendingVisibilityFor } from './pending-visibility';
import { applyVisibility, readKnowChoice, readVisibility } from './contact-visibility';

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });

beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const A = () => alice.fingerprint;
const arrivalOf = (p: HybridRecipient): GateArrival => ({
  fingerprint: p.fingerprint, displayName: 'Arrival', publicKeyArmored: p.publicKeyArmored, pqKemPublicKey: p.pqKemPublicKey, pqSigPublicKey: p.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner',
});
const cardOf = (p: HybridRecipient) => ({ fingerprint: p.fingerprint, publicKey: p.publicKeyArmored, pq: { pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey } });
const person = (p: HybridRecipient, metadata?: unknown) => ({
  name: 'Bob', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey,
  trust_level: 'known', epoch: 0, version: 0, ...(metadata === undefined ? {} : { metadata }),
}) as never;
const stored = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))?.metadata;

test('G1 "private" saved at the Gate, then the same person added by hand with no setting and no default: HIDDEN as pending (the default decides, the Gate switch is not read), and the saved entry is gone', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob));
  await recordPendingVisibility(cardOf(bob), false, 'none');
  await addContact(A(), person(bob));
  assert.equal(readVisibility(await stored(bob)), 'hidden');
  assert.equal(readKnowChoice(await stored(bob)), 'pending', "nobody chose for the contact: pending, from the default; know-choice-saved-no-start-store.test.ts has every default");
  assert.equal(await pendingVisibilityFor(cardOf(bob)), 'none', 'the entry left in the same commit');
});

test('G2 control: the same hand-add with NO saved choice at all is hidden too (no setting never means shown)', async () => {
  await addContact(A(), person(bob));
  assert.equal(readVisibility(await stored(bob)), 'hidden');
  assert.equal(await (await getAllContacts(A())).length, 1);
});

test('A1 a file import that meets a person already HERE keeps the held answer: shown stays shown, private stays private', async () => {
  for (const held of ['shown', 'private'] as const) {
    // a fresh device each round
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    lockSession();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    await addContact(A(), person(bob, applyVisibility({ notes: 'mine' }, held === 'shown')));
    assert.equal(readKnowChoice(await stored(bob)), held, 'control: the owner answer is held');
    // the file says the opposite, and says it loudly: the answer, the flag, and the open setting
    for (const fileSays of ['shown', 'private', 'junk', undefined]) {
      const raw = { id: 'f', fingerprint: bob.fingerprint, name: 'Bob (file)', email: '', public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'trusted', added_at: 't',
        metadata: { notes: 'from the file', share_settings: { open_visibility: true, per_contact_private: held === 'shown', ...(fileSays === undefined ? {} : { know_choice: fileSays }) } } } as unknown as ContactRecord;
      await addContact(A(), contactFromPlaintextBackup(raw));
      assert.equal(readKnowChoice(await stored(bob)), held, `file says ${String(fileSays)}`);
      assert.equal(readVisibility(await stored(bob)), held === 'shown' ? 'visible' : 'hidden', `file says ${String(fileSays)}`);
      assert.equal((await stored(bob) as { notes?: string }).notes, 'mine', 'the held record is not overwritten');
    }
    assert.equal((await getAllContacts(A())).length, 1, 'still one person');
  }
});

test('G3 a NEW person who arrives by file with a planted "shown" is HIDDEN and never shown, even with the default ON: nothing in a file sets the answer', async () => {
  for (const planted of ['shown', 'private']) {
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    lockSession();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    await writeVisibilityDefault(A(), { v: 1, value: 'on' });
    const raw = { id: 'f', fingerprint: bob.fingerprint, name: 'Bob', email: '', public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'trusted', added_at: 't',
      metadata: { share_settings: { know_choice: planted, per_contact_private: false } } } as unknown as ContactRecord;
    await addContactFromFile(A(), contactFromPlaintextBackup(raw));
    assert.ok(['pending', 'private'].includes(readKnowChoice(await stored(bob))), `${planted}: ${readKnowChoice(await stored(bob))}`);
    assert.equal(readVisibility(await stored(bob)), 'hidden', planted);
  }
});

test('G4 added by hand WITH metadata but no answer (notes only, an empty settings object, a stored false): hidden and PENDING, whatever else the row holds', async () => {
  for (const md of [{ notes: 'x' }, { share_settings: {} }, { share_settings: { per_contact_private: false } }, { share_settings: { open_visibility: true } }]) {
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    lockSession();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    await addContact(A(), person(bob, md));
    assert.equal(readVisibility(await stored(bob)), 'hidden', JSON.stringify(md));
    assert.equal(readKnowChoice(await stored(bob)), 'pending', JSON.stringify(md));
  }
});
