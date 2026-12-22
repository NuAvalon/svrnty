// "Private" over somebody the owner never answered must write the owner's No, and "show" over somebody already shown must write nothing. The one test of
// "nothing to write" (holdsAnswer) has TWO halves: the stored answer and the old per-contact flag. Every state below pins one half each, on both roads that set
// the switch for somebody who is already a contact (the joiner screen and the admit sheet).
//
// Run: npx tsx --test src/lib/contacts/answer-halves.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { enqueueGateArrival, initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, getContactByFingerprint } from '@/lib/identity/client-store';
import { recordPendingVisibility, admitWithVisibility } from './pending-visibility';
import { readKnowChoice } from './contact-visibility';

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

const rec = (metadata: unknown) => ({
  name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey,
  pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0, metadata,
}) as never;
const card = () => ({ fingerprint: bob.fingerprint, publicKey: bob.publicKeyArmored, pq: { pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey } });
const arrival = () => ({
  fingerprint: bob.fingerprint, displayName: 'Arrival', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner',
}) as never;
const held = async () => getContactByFingerprint(alice.fingerprint, bob.fingerprint);
const share = async () => ((await held())?.metadata as { share_settings?: { per_contact_private?: unknown } } | undefined)?.share_settings;
const roads = {
  'joiner screen': (v: boolean) => recordPendingVisibility(card(), v, 'none'),
  'admit sheet': async (v: boolean) => { await enqueueGateArrival(alice.fingerprint, arrival()); await admitWithVisibility(arrival(), v, { name: 'Arrival', tags: [], notes: '' }, 'none', { answered: true }); },
};

// [state, what is stored, the tap (true = show), the answer after, the flag after]
const cases: [string, Record<string, unknown>, boolean, string, unknown][] = [
  ['H1 old private flag, never answered, then private', { per_contact_private: true }, false, 'private', true],
  ['H2 pending with the flag true, then private', { know_choice: 'pending', per_contact_private: true }, false, 'private', true],
  ['H3 private answer with the flag false, then private', { know_choice: 'private', per_contact_private: false }, false, 'private', true],
  ['H4 private answer without the flag, then private', { know_choice: 'private' }, false, 'private', true],
  ['H5 shown without the flag, then show', { know_choice: 'shown' }, true, 'shown', undefined],
];
for (const [name, share_settings, show, answer, flag] of cases) {
  for (const [road, tap] of Object.entries(roads)) {
    test(`${name} | ${road}`, async () => {
      await addContact(alice.fingerprint, rec({ share_settings }));
      await tap(show); // a throw fails the test
      assert.equal(readKnowChoice((await held())?.metadata), answer);
      if (!show) assert.equal((await share())?.per_contact_private, flag, 'the flag follows the answer');
    });
  }
}

for (const [road, tap] of Object.entries(roads)) {
  test(`H6 shown with the flag false, then show: nothing is written | ${road}`, async () => {
    await addContact(alice.fingerprint, rec({ share_settings: { know_choice: 'shown', per_contact_private: false } }));
    const before = await held();
    await tap(true);
    assert.equal((await held())?.version, before?.version, 'no second write');
  });
}
