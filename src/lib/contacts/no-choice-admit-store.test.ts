// An Admit on somebody who already is a contact and was never answered for: only a tap on the screen is an answer. Wired as the Gate wires it: settleVisibility -> admitWithVisibility.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, commitExtra, pendingVisibilitySettingKey,
  addContact, addContactFromFile, addContactFromProvenRestore, removeContact, updateContact, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility } from './pending-visibility';
import { readKnowChoice, applyVisibility } from './contact-visibility';
import { visibilityStart, settleVisibility, shownFrom, standingLine, canMove, VISIBILITY_UNKNOWN, type ShownVisibility } from './visibility-start';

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

const WAYS: Array<[string, string, () => Promise<unknown>]> = [
  ['pending (added with no default)', 'pending', () => addContact(A(), rec())],
  ['pending (came in a file)', 'pending', () => addContactFromFile(A(), rec())],
  ['unasked (from before the setting)', 'unasked', () => addContactFromProvenRestore(A(), rec())],
];
for (const [label, was, put] of WAYS) {
  test(`P1 ${label}: the sheet says nobody chose, the switch cannot be moved, Admit must not answer for the owner`, async () => {
    await put(); assert.equal(await choice(), was, 'PRECONDITION');
    const vis = await open();
    assert.equal(standingLine(vis), 'NO_CHOICE_CONTACT', 'PRECONDITION the line'); assert.equal(canMove(vis), false, 'PRECONDITION cannot move');
    const end = await admit(vis); assert.equal(end.step, 'done', 'PRECONDITION done'); assert.equal((await loadGateArrivals(A())).length, 0, 'PRECONDITION the arrival left');
    assert.equal(await choice(), was, 'RESULT');
  });
  test(`P2 ${label}, added by another tab after the sheet was filled from "not set"`, async () => {
    const vis = await open(); assert.equal(vis.from?.expected, 'none', 'PRECONDITION');
    await put(); const end = await admit(vis); assert.equal(end.step, 'done', 'PRECONDITION done');
    assert.equal(await choice(), was, 'RESULT');
  });
  test(`P3 ${label}, the switch was never filled (the read had failed)`, async () => {
    await put(); const end = await admit(VISIBILITY_UNKNOWN); assert.equal(end.step, 'done', 'PRECONDITION done');
    assert.equal(await choice(), was, 'RESULT');
  });
}
test('P4 somebody new, "not set" on the sheet, the saved choices get damaged before the tap: not told, not tapped, must not become an answer', async () => {
  const vis = await open(); assert.equal(vis.from?.expected, 'none', 'PRECONDITION');
  await commitExtra((async () => ({ expects: [], ops: [{ store: 'settings', value: { key: pendingVisibilitySettingKey(A()), value: 'garbage' } }] })) as never);
  assert.equal((await visibilityStart(A(), arrival())).expected, 'damaged', 'PRECONDITION damaged');
  const end = await admit(vis); const after = await stored();
  assert.ok(end.step === 'show' || readKnowChoice(after) === 'pending', `RESULT step=${end.step} choice=${readKnowChoice(after)}`);
});
test('CONTROL an explicit private and an explicit shown contact are left exactly as they are', async () => {
  for (const v of [false, true]) {
    lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
    await addContact(A(), rec(applyVisibility({}, v))); const before = JSON.stringify(await stored());
    assert.equal((await admit(await open())).step, 'done'); assert.equal(JSON.stringify(await stored()), before);
  }
});
test('CONTROL somebody new, "not set", untouched: pending', async () => { assert.equal((await admit(await open())).step, 'done'); assert.equal(await choice(), 'pending'); });

// ---- the write itself, called directly (the decision above is not the whole path) ----
const fields = { name: 'Arrival', tags: [] as string[], notes: '' };
test('N1 an unanswered admit for somebody who was a contact, who is not here by now: nothing is added, choice-changed, the arrival stays', async () => {
  await assert.rejects(admitWithVisibility(arrival(), false, fields, 'off', { answered: false }), (e: unknown) => (e as { code?: unknown }).code === 'choice-changed');
  assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null, 'nobody was added');
  assert.equal((await loadGateArrivals(A())).length, 1, 'the arrival is still waiting');
});
test('N2 an unanswered admit for a contact who has become SHOWN since the screen: choice-changed, nothing written on them', async () => {
  await addContact(A(), rec(applyVisibility({}, true))); const before = JSON.stringify(await stored());
  await assert.rejects(admitWithVisibility(arrival(), false, fields, 'off', { answered: false }), (e: unknown) => (e as { code?: unknown }).code === 'choice-changed');
  assert.equal(JSON.stringify(await stored()), before);
});
test('N3 an unanswered admit for a contact nobody answered for leaves them byte for byte, and the arrival leaves', async () => {
  await addContact(A(), rec()); const before = JSON.stringify(await stored());
  await admitWithVisibility(arrival(), false, fields, 'off', { answered: false });
  assert.equal(JSON.stringify(await stored()), before); assert.equal((await loadGateArrivals(A())).length, 0);
});
test('N4 an unanswered admit for a new person that does not say which default the screen showed is a bug in the caller: it throws (not choice-changed) and writes nothing', async () => {
  await assert.rejects(admitWithVisibility(arrival(), false, fields, 'none', { answered: false }), (e: unknown) => (e as { code?: unknown }).code !== 'choice-changed' && /defaultState/.test(String((e as Error).message)));
  assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null); assert.equal((await loadGateArrivals(A())).length, 1);
});

// ---- the sheet was filled from somebody who is already a contact, and by the tap they are no longer the same kind: nothing is written, the arrival stays, the sheet is drawn again ----
const idNow = async () => String((await getContactByFingerprint(A(), bob.fingerprint))?.id);
const CHANGES: Array<[string, 'no-choice' | 'private', () => Promise<void>]> = [
  ['deleted', 'no-choice', async () => { await removeContact(await idNow()); }],
  ['deleted', 'private', async () => { await removeContact(await idNow()); }],
  ['now SHOWN (another tab)', 'no-choice', async () => { const c = await getContactByFingerprint(A(), bob.fingerprint); await updateContact(String(c?.id), { metadata: applyVisibility(c?.metadata, true) } as never); }],
  ['now SHOWN (another tab)', 'private', async () => { const c = await getContactByFingerprint(A(), bob.fingerprint); await updateContact(String(c?.id), { metadata: applyVisibility(c?.metadata, true) } as never); }],
  ['now PRIVATE by an answer (another tab)', 'no-choice', async () => { const c = await getContactByFingerprint(A(), bob.fingerprint); await updateContact(String(c?.id), { metadata: applyVisibility(c?.metadata, false) } as never); }],
];
const sheetPut = (kind: 'no-choice' | 'private') => addContact(A(), rec(kind === 'private' ? applyVisibility({}, false) : undefined));
const snapshot = async () => JSON.stringify(await stored() ?? null);
for (const [what, kind, change] of CHANGES) {
  test(`E1 sheet on a ${kind} contact, ${what} before the tap, untouched Admit: the sheet is drawn again, nothing is written, the arrival stays`, async () => {
    await sheetPut(kind); const vis = await open(); assert.equal(vis.from?.held, kind, 'PRECONDITION the sheet kind');
    await change(); const after = await snapshot();
    const end = await admit(vis);
    assert.equal(end.step, 'show', 'RESULT redrawn'); assert.equal(await snapshot(), after, 'nothing written'); assert.equal((await loadGateArrivals(A())).length, 1, 'the arrival stays');
    assert.equal((end as { line?: unknown }).line, what.startsWith('deleted') ? 'CONTACT_REMOVED' : what.startsWith('now SHOWN') ? 'CHOICE_CHANGED' : null, 'RESULT the sentence that is true: removed for gone, a different choice for shown, none under a standing line');
  });
  test(`E2 the same change (${what}, ${kind} sheet) lands between the decision and the commit: nothing is written, the arrival stays, the sheet is drawn again`, async () => {
    await sheetPut(kind); const vis = await open(); let done = false; let after = '';
    const end = await settleVisibility(vis, { visibleAtOnce: true, read: () => visibilityStart(A(), arrival()), still: async () => { if (!done) { done = true; await change(); after = await snapshot(); } return true; },
      write: ({ on, expected, answered, defaultState, kind: k }) => admitWithVisibility(arrival(), on, { name: 'Arrival', tags: [], notes: '' }, expected, { answered, defaultState, kind: k }) });
    assert.equal(done, true, 'PRECONDITION the change landed'); assert.equal(end.step, 'show', 'RESULT redrawn'); assert.equal(await snapshot(), after, 'nothing written'); assert.equal((await loadGateArrivals(A())).length, 1, 'the arrival stays');
  });
}
test('E3 CONTROL the same sheet, nothing changes: a no-choice contact is left byte for byte and the arrival leaves; an explicit private too', async () => {
  for (const kind of ['no-choice', 'private'] as const) {
    lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
    await sheetPut(kind); const before = await snapshot(); assert.equal((await admit(await open())).step, 'done'); assert.equal(await snapshot(), before); assert.equal((await loadGateArrivals(A())).length, 0);
  }
});
test('N5 the write alone: an ANSWERED admit that says the screen was about a no-choice contact, who is shown by now: choice-changed, nothing written (a shown contact reads "no choice" by kind, so "hidden" is checked too)', async () => {
  await addContact(A(), rec(applyVisibility({}, true))); const before = await snapshot();
  await assert.rejects(admitWithVisibility(arrival(), false, fields, 'off', { answered: true, kind: 'no-choice' }), (e: unknown) => (e as { code?: unknown }).code === 'choice-changed');
  assert.equal(await snapshot(), before); assert.equal((await loadGateArrivals(A())).length, 1);
});
