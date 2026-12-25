// The sheet was drawn for somebody NEW (no kind), the Admit untouched. Whatever lands between the tap's read and its write (a No saved, the same person added from a file), the owner's No is either still saved or on the contact.
// ONE exception, by rule (A2): a person added by any road but the Admit forgets their saved Gate switch in the same commit, so after a file adds them there is nothing saved and the Admit starts at the default (R1). A No that is
// still saved beside a contact (state from before A2, written raw here) is kept or applied as before (R3, R5).
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, addContactFromFile, pendingVisibilityPutOp, type GateArrival } from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility, pendingVisibilityFor } from './pending-visibility';
import { readKnowChoice } from './contact-visibility';
import { setContactVisibility } from './set-contact-visibility';
import { visibilityStart, settleVisibility, shownFrom, type ShownVisibility } from './visibility-start';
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
const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
// A saved No written straight into the record: the state a device holds from before the add road forgot entries.
const leftOverNo = async () => { const row = ((await pendingVisibilityPutOp(A(), { [bob.fingerprint]: { v: 'off', at: Date.now() } }, null)) as { value: unknown }).value; const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction('settings', 'readwrite'); tx.objectStore('settings').put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); } };
const choice = async () => readKnowChoice((await getContactByFingerprint(A(), bob.fingerprint))?.metadata);
const admit = (vis: ShownVisibility, between: () => Promise<void> = async () => {}) => { let once = false; return settleVisibility(vis, { visibleAtOnce: true, read: () => visibilityStart(A(), arrival()), still: async () => { if (!once) { once = true; await between(); } return true; },
  write: ({ on, expected, answered, defaultState, kind, savedNo }) => admitWithVisibility(arrival(), on, { name: 'Arrival', tags: [], notes: '' }, expected, { answered, defaultState, kind, savedNo }) }); };
const state = async (w: string) => `${w}: contact choice=${String(await choice())} saved=${await pendingVisibilityFor(arrival())} arrivals=${(await loadGateArrivals(A())).length}`;

// The sheet was drawn for somebody NEW (no kind). After the read of the tap and before its write, another tab saves a No and a file adds the same person.
const ok = async (w: string, step: string) => { assert.ok(await state(w + ' step=' + step)); const c = await choice(); const saved = await pendingVisibilityFor(arrival());
  assert.ok(c === 'private' || saved === 'off', `RESULT ${w}: the No is lost (contact=${String(c)} saved=${saved} step=${step})`); };
test('R0 CONTROL new person, nothing happens in between: pending, nothing saved', async () => {
  const vis = shownFrom(await visibilityStart(A(), arrival())); assert.equal(vis.from?.expected, 'none', 'PRECONDITION');
  assert.equal((await admit(vis)).step, 'done'); assert.equal(await choice(), 'pending');
});
test('R1 new person on the sheet; between read and write: No saved, then the file adds them => the file road forgot the No (by rule): the Admit ends, the contact stays pending, nothing is saved', async () => {
  const vis = shownFrom(await visibilityStart(A(), arrival())); let ran = false;
  const end = await admit(vis, async () => { await recordPendingVisibility(arrival(), false, 'none'); await file(); assert.equal(await choice(), 'pending', 'PRECONDITION'); assert.equal(await pendingVisibilityFor(arrival()), 'none', 'PRECONDITION: the file road forgot the entry'); ran = true; });
  assert.ok(ran, 'PRECONDITION'); assert.ok(await state('R1 step=' + end.step));
  assert.equal(end.step, 'done'); assert.equal(await choice(), 'pending', 'nobody tapped: the file\'s pending stands'); assert.equal(await pendingVisibilityFor(arrival()), 'none'); assert.equal((await loadGateArrivals(A())).length, 0);
});
test('R2 CONTROL the same, only the No is saved (no file)', async () => {
  const vis = shownFrom(await visibilityStart(A(), arrival()));
  const end = await admit(vis, async () => { await recordPendingVisibility(arrival(), false, 'none'); }); await ok('R2', end.step);
});
test('R3 a no-choice contact on the sheet; between read and write the No appears (raw order: No first, contact read before)', async () => {
  await file(); await leftOverNo(); const start = await visibilityStart(A(), arrival()); assert.equal(start.savedNo, true, 'PRECONDITION');
  const { savedNo: _drop, ...without } = start; void _drop; const end = await admit(shownFrom(without)); await ok('R3', end.step);
});
test('R5 the same, but the contact got its own private answer and an old No is left over: one tap still ends, and it stays private', async () => {
  const vis = shownFrom(await visibilityStart(A(), arrival()));
  const end = await admit(vis, async () => { await file(); await setContactVisibility(A(), bob.fingerprint, false); await leftOverNo(); assert.equal(await choice(), 'private', 'PRECONDITION'); assert.equal(await pendingVisibilityFor(arrival()), 'off', 'PRECONDITION'); });
  assert.ok(await state('R5 step=' + end.step)); assert.equal(end.step, 'done'); assert.equal(await choice(), 'private'); assert.equal((await loadGateArrivals(A())).length, 0);
});
