// An unanswered admit decided on a contact nobody answered for (expected 'off'), the contact deleted and a "private" saved for the same person before the write: it must refuse (choice-changed),
// add nobody, and keep the owner's saved "private".
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, type GateArrival } from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility } from './pending-visibility';
import { visibilityStart } from './visibility-start';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const arrival = (): GateArrival => ({ fingerprint: bob.fingerprint, displayName: 'Arrival', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
  await enqueueGateArrival(A(), arrival());
});
const fields = { name: 'Arrival', tags: [] as string[], notes: '' };

test('A1 deleted no-choice contact + a "private" saved for them since + default not set: refuse, add nobody, keep the saved private', async () => {
  await recordPendingVisibility(arrival(), false, 'none');
  const start = await visibilityStart(A(), arrival());
  assert.equal(start.expected, 'off', 'PRECONDITION a saved private for a non-contact');
  let err: unknown = null;
  try { await admitWithVisibility(arrival(), false, fields, 'off', { answered: false }); } catch (e) { err = e; }
  const added = await getContactByFingerprint(A(), bob.fingerprint);
  const after = await visibilityStart(A(), arrival()).catch((e) => ({ expected: `read failed: ${String(e)}` }));
  assert.equal((after as { expected: unknown }).expected, 'off', 'RESULT the saved private is still there');
  assert.equal((await loadGateArrivals(A())).length, 1, 'RESULT the arrival stays');
  assert.equal((err as { code?: unknown } | null)?.code, 'choice-changed', 'RESULT refused');
  assert.equal(added, null, 'RESULT nobody added');
});
