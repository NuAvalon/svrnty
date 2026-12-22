// The joiner step: the owner taps OFF, another tab adds the person (pending) before the confirm: the No is still kept. Wired as the joiner wires it.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, getContactByFingerprint, writeVisibilityDefault,
  addContact, type GateArrival,
} from '@/lib/identity/client-store';
import { recordPendingVisibility } from './pending-visibility';
import { readKnowChoice } from './contact-visibility';
import { visibilityStart, settleVisibility, shownFrom, type ShownVisibility } from './visibility-start';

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
const rec = (metadata?: object) => ({ name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey,
  trust_level: 'known', epoch: 0, version: 0, ...(metadata ? { metadata } : {}) }) as never;
const stored = async () => (await getContactByFingerprint(A(), bob.fingerprint))?.metadata;
const choice = async () => readKnowChoice(await stored());
const open = async () => shownFrom(await visibilityStart(A(), arrival()));
const card = () => ({ fingerprint: bob.fingerprint, publicKey: bob.publicKeyArmored, pq: { pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey } });
const join = (vis: ShownVisibility) => settleVisibility(vis, { read: () => visibilityStart(A(), card()), still: async () => true, write: async ({ on, save, expected }) => { if (save) await recordPendingVisibility(card(), on, expected); } });
for (const other of [false, true]) test(`J1 default ON on the screen, the owner taps OFF${other ? ', another tab adds the person (pending) before the confirm' : ' (CONTROL, nobody else)'}: the No is kept`, async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  const vis = { ...(await open()), on: false, touched: true };
  if (other) { await writeVisibilityDefault(A(), { v: 1, value: 'unknown' }); await addContact(A(), rec()); assert.equal(await choice(), 'pending', 'PRECONDITION'); }
  assert.equal((await join(vis)).step, 'done', 'PRECONDITION done');
  const now = other ? await choice() : (await visibilityStart(A(), card())).expected;
  assert.equal(now, other ? 'private' : 'off', 'RESULT');
});
