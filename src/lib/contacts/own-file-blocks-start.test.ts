// src/lib/contacts/own-file-blocks-start.test.ts
// A person who comes in through an own file as BLOCKED starts like every other file-borne person: pending, hidden, never shown.
// The file never gives the owner's answer, under any default, and Unblock does not surface them as shown.
// Real store (fake-indexeddb), real writer. Run: node --import tsx --test src/lib/contacts/own-file-blocks-start.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, writeVisibilityDefault, updateContact } from '@/lib/identity/client-store';
import { blockedPortsFor } from './own-file-blocks-wiring';
import { readKnowChoice, readVisibility } from './contact-visibility';
import { blockPatch } from './metadata-patches';
import { isContactBlocked } from '@/components/trust-actions/trust-actions';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});

const entry = (md: unknown) => ({ name: 'P', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'unverified', metadata: md });
const FILES: Array<[string, unknown]> = [
  ['the file carries no answer', { connection_method: 'manual' }],
  ['the file carries know_choice shown', { share_settings: { know_choice: 'shown', per_contact_private: false } }],
  ['the file carries a private mark', { share_settings: { know_choice: 'shown', per_contact_private: true } }],
];

for (const dflt of ['on', 'off', 'unset'] as const) {
  for (const [label, md] of FILES) {
    test(`B ${label}, default ${dflt}: blocked and hidden, never shown; the same after Unblock`, async () => {
      if (dflt !== 'unset') await writeVisibilityDefault(alice.fingerprint, { v: 1, value: dflt });
      await blockedPortsFor(alice.fingerprint).addBlocked(entry(md) as never);
      let row = (await getContactByFingerprint(alice.fingerprint, bob.fingerprint))!;
      assert.equal(isContactBlocked(row), true, 'blocked');
      assert.equal(readVisibility(row.metadata), 'hidden', 'hidden while blocked');
      assert.notEqual(readKnowChoice(row.metadata), 'shown', 'the file did not give the answer');
      await updateContact(row.id, (held) => blockPatch(held, false) as never);
      row = (await getContactByFingerprint(alice.fingerprint, bob.fingerprint))!;
      assert.equal(isContactBlocked(row), false, 'unblocked');
      assert.equal(readVisibility(row.metadata), 'hidden', 'still hidden after Unblock: the owner has not answered');
      assert.notEqual(readKnowChoice(row.metadata), 'shown');
    });
  }
}
