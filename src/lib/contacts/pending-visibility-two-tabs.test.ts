// Two tabs choose for the same person at the same time. Both run the real calls on one real store (fake-indexeddb, real sealing). The other tab does all of its
// work right after one chosen read of the saved choices, so each test names the moment it stands for.
//
// What must hold: once a tap on "private" has returned, that person is never a visible contact.
//
// Run: npx tsx --test src/lib/contacts/pending-visibility-two-tabs.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  enqueueGateArrival, getContactByFingerprint, initSessionKey, lockSession, pendingVisibilitySettingKey, setActiveFingerprint, storeKey, type GateArrival,
} from '@/lib/identity/client-store';
import { readVisibility } from './contact-visibility';
import { admitWithVisibility, recordPendingVisibility } from './pending-visibility';

let owner: HybridRecipient;
let person: HybridRecipient;
before(async () => {
  [owner, person] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
});

beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(owner.fingerprint, owner.privateKeyArmored, owner.passphrase);
  await setActiveFingerprint(owner.fingerprint);
  await enqueueGateArrival(owner.fingerprint, arrival());
});

const arrival = (): GateArrival => ({
  fingerprint: person.fingerprint, displayName: 'Arrival', publicKeyArmored: person.publicKeyArmored, pqKemPublicKey: person.pqKemPublicKey,
  pqSigPublicKey: person.pqSigPublicKey, epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner',
});
const card = () => ({
  fingerprint: person.fingerprint, publicKey: person.publicKeyArmored, pq: { pq_kem_public_key: person.pqKemPublicKey, pq_sig_public_key: person.pqSigPublicKey },
});
const admitAsShown = () => admitWithVisibility(arrival(), true, { name: 'Arrival', tags: [], notes: '' }, 'none', { answered: true });
const savePrivate = () => recordPendingVisibility(card(), false, 'none');

const outcome = (p: Promise<unknown>): Promise<string> => p.then(() => 'returned', (e: unknown) => String((e as { code?: string }).code ?? e));

/**
 * Runs `here`. Read number `nth` of the saved choices gets its answer only after the other tab has finished `there`: this tab goes on with what it read before, as a slow
 * tab does.
 */
async function twoTabs(nth: number, here: () => Promise<unknown>, there: () => Promise<unknown>): Promise<{ here: string; there: string }> {
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: Record<'get', unknown> } }).IDBObjectStore.prototype;
  const realGet = proto.get as (this: unknown, key: unknown) => IDBRequest;
  const row = pendingVisibilitySettingKey(owner.fingerprint);
  let reads = 0;
  let other = 'never started';
  proto.get = function (this: { name: string; transaction: IDBTransaction }, key: unknown) {
    const request = realGet.call(this, key);
    // Only a read on its own can be held. Inside a write the browser itself keeps the other tab out.
    if (this.name !== 'settings' || key !== row || this.transaction.mode !== 'readonly' || ++reads !== nth) return request;
    Object.defineProperty(request, 'onsuccess', {
      get: () => null,
      set: (go: (event: Event) => void) => request.addEventListener('success', (event) => {
        void outcome(there()).then((end) => { other = end; go.call(request, event); });
      }),
    });
    return request;
  };
  try {
    const end = await outcome(here());
    return { here: end, there: other };
  } finally {
    proto.get = realGet;
  }
}

const shownAs = async () => {
  const contact = await getContactByFingerprint(owner.fingerprint, person.fingerprint);
  return contact ? readVisibility(contact.metadata) : 'not a contact';
};

for (const nth of [1, 2, 3]) {
  test(`"private" is tapped here, and after read ${nth} another tab admits the person as shown`, async () => {
    const end = await twoTabs(nth, savePrivate, admitAsShown);
    assert.notEqual(end.there, 'never started', 'this moment does not exist any more: choose the reads again');
    assert.equal(end.here, 'returned');
    assert.notEqual(await shownAs(), 'visible', 'the owner was told "private" is saved, and the person is shown');
  });
}

for (const nth of [1, 2]) {
  test(`the person is admitted as shown here, and after read ${nth} another tab saves "private"`, async () => {
    const end = await twoTabs(nth, admitAsShown, savePrivate);
    assert.equal(end.there, 'returned', 'the other tab must have saved "private", or this test says nothing');
    assert.notEqual(await shownAs(), 'visible', 'the other tab was told "private" is saved, and the person is shown');
  });
}

test('control: with no other tab, the person admitted as shown is shown', async () => {
  await admitAsShown();
  assert.equal(await shownAs(), 'visible');
});
