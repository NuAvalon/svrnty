// A screen that held no answer (never filled, or filled for somebody new with nothing set) and was not tapped never writes the owner's No over what is stored by the tap, and a write that follows a contact
// who changes between the decision and the commit refuses. Wired as the Gate and the joiner wire it: settleVisibility -> admitWithVisibility / recordPendingVisibility.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint,
  addContact, removeContact, updateContact, writeVisibilityDefault, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility } from './pending-visibility';
import { readKnowChoice, applyVisibility } from './contact-visibility';
import { visibilityStart, settleVisibility, shownFrom, VISIBILITY_UNKNOWN, type ShownVisibility } from './visibility-start';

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
const admit = (vis: ShownVisibility) => settleVisibility(vis, { visibleAtOnce: true, read: () => visibilityStart(A(), arrival()), still: async () => true,
  write: ({ on, expected, answered, defaultState, kind }) => admitWithVisibility(arrival(), on, { name: 'Arrival', tags: [], notes: '' }, expected, { answered, defaultState, kind }) });


// `still` runs after each read and before the write: the change lands exactly between the decision and the commit, once.
const admitWith = (vis: ShownVisibility, between: () => Promise<unknown>) => { let done = false; return settleVisibility(vis, { visibleAtOnce: true, read: () => visibilityStart(A(), arrival()),
  still: async () => { if (!done) { done = true; await between(); } return true; },
  write: ({ on, expected, answered, defaultState, kind }) => admitWithVisibility(arrival(), on, { name: 'Arrival', tags: [], notes: '' }, expected, { answered, defaultState, kind }) }); };
const idOf = async () => (await getContactByFingerprint(A(), bob.fingerprint))!.id;
const nowShown = async () => { await updateContact(await idOf(), { metadata: applyVisibility(await stored(), true) } as never); assert.equal(await choice(), 'shown', 'PRECONDITION shown'); };
const gone = async () => { await removeContact(await idOf()); assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null, 'PRECONDITION gone'); };
const say = async (end: { step: string }) => `step=${end.step} choice=${(await getContactByFingerprint(A(), bob.fingerprint)) ? await choice() : 'NO CONTACT'} arrivals=${(await loadGateArrivals(A())).length}`;

test('Q1 switch never filled, a private contact becomes SHOWN between decision and commit: the explicit shown is not overwritten', async () => {
  await addContact(A(), rec(applyVisibility({}, false)));
  const end = await admitWith(VISIBILITY_UNKNOWN, nowShown);
  assert.equal(await choice(), 'shown', 'RESULT ' + await say(end));
});
test('Q2 sheet from somebody new (not set), another tab adds them private, then SHOWN between decision and commit: not overwritten', async () => {
  const vis = await open(); assert.equal(vis.from?.expected, 'none', 'PRECONDITION');
  await addContact(A(), rec(applyVisibility({}, false)));
  const end = await admitWith(vis, nowShown);
  assert.equal(await choice(), 'shown', 'RESULT ' + await say(end));
});
test('Q3 switch never filled, a private contact is DELETED between decision and commit: nobody is added with an answer nobody gave', async () => {
  await addContact(A(), rec(applyVisibility({}, false)));
  const end = await admitWith(VISIBILITY_UNKNOWN, gone);
  assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null, 'RESULT ' + await say(end));
});
test('Q4 sheet on a SHOWN contact, deleted before the tap, default UNKNOWN: the sheet is drawn again, nobody is added shown', async () => {
  await addContact(A(), rec(applyVisibility({}, true))); await writeVisibilityDefault(A(), { v: 1, value: 'unknown' });
  const vis = await open(); assert.equal(vis.on, true, 'PRECONDITION');
  await gone(); const end = await admitWith(vis, async () => {});
  assert.equal(end.step, 'show', 'RESULT ' + await say(end));
});
test('Q4b ACCEPTED: sheet on a SHOWN contact, deleted before the tap, default ON: the new person is added shown, which is what the screen showed', async () => {
  await addContact(A(), rec(applyVisibility({}, true))); await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  const vis = await open(); assert.equal(vis.on, true, 'PRECONDITION');
  await gone(); const end = await admitWith(vis, async () => {});
  assert.equal(end.step, 'done', 'RESULT ' + await say(end)); assert.equal(await choice(), 'shown');
});
test('Q5 sheet on a SHOWN contact, deleted between decision and commit: nobody is added shown', async () => {
  await addContact(A(), rec(applyVisibility({}, true))); const vis = await open();
  const end = await admitWith(vis, gone);
  assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null, 'RESULT ' + await say(end));
});
test('CONTROL the hook itself: same two sheets with no change in between end done, private stays private', async () => {
  await addContact(A(), rec(applyVisibility({}, false)));
  assert.equal((await admitWith(VISIBILITY_UNKNOWN, async () => {})).step, 'done'); assert.equal(await choice(), 'private');
});

const card = () => ({ fingerprint: bob.fingerprint, publicKey: bob.publicKeyArmored, pq: { pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey } });
const join = (vis: ShownVisibility) => settleVisibility(vis, { read: () => visibilityStart(A(), card()), still: async () => true, write: async ({ on, save, expected }) => { if (save) await recordPendingVisibility(card(), on, expected); } });
for (const [screen, tap] of [['Gate', admit], ['joiner', join]] as const) {
  test(`Q6 ${screen}: NO race. Sheet on somebody new (not set), untouched; another tab adds them SHOWN before the tap: the explicit shown is not overwritten`, async () => {
    const vis = await open(); assert.equal(vis.from?.expected, 'none', 'PRECONDITION'); assert.equal(vis.on, false, 'PRECONDITION off'); assert.equal(vis.touched, false, 'PRECONDITION untouched');
    await addContact(A(), rec(applyVisibility({}, true))); assert.equal(await choice(), 'shown', 'PRECONDITION shown');
    const end = await tap(vis); assert.equal(await choice(), 'shown', 'RESULT ' + await say(end)); assert.equal(end.step, 'show', 'RESULT redrawn');
  });
  test(`Q7 ${screen}: CONTROL the same, but the owner TAPPED to off: their No is written`, async () => {
    const vis = { ...(await open()), touched: true };
    await addContact(A(), rec(applyVisibility({}, true)));
    const end = await tap(vis); assert.equal(end.step, 'done'); assert.equal(await choice(), 'private', 'RESULT');
  });
}
