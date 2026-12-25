// src/lib/contacts/admit-with-set-store.test.ts: the joiner's set is committed THROUGH admitWithVisibility's one commit (its `more`), on the real store.
// Planted fault M1 (admitWithVisibility drops `more`) survived the M1j-a tests without this file: nothing committed a set through the admit itself.
// With `more` absent, the admit writes exactly the rows it wrote before M1j (no set row, no pass row).
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  enqueueGateArrival, initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, getContactByFingerprint,
  readSecondSets, readIssuedGatePasses, joinerSetRows, joinerSetIsStored, makeFreshJoinerSet, commitExtra, type JoinerSetDecision,
} from '@/lib/identity/client-store';
import { admitWithVisibility } from './pending-visibility';
import { visibilityStart } from './visibility-start';
import { applyVisibility } from './contact-visibility';
import { blockContactWithSets } from '@/lib/trust/block-latch-wiring';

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

const arrival = () => ({
  fingerprint: bob.fingerprint, displayName: 'Bob', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction: 'scanned_giver',
}) as never;
const recFields = () => ({
  name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey,
  pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0, metadata: {},
});
const rec = () => recFields() as never;
const fields = { name: 'Bob', tags: [], notes: '' };

async function settingsKeys(): Promise<string[]> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    const rows = await new Promise<Array<{ key: string }>>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    return rows.map((r) => r.key).sort();
  } finally { db.close(); }
}
/** The set rows for bob, as admitWithVisibility's `more`; `seen` gets the decision the commit made. */
const setFor = (seen: (d: JoinerSetDecision | 'leaving') => void, fresh = makeFreshJoinerSet()) => () => joinerSetRows(alice.fingerprint, bob.fingerprint, fresh, seen);

test('AS1 a NEW person: the contact AND the set land in the admit\'s one commit', async () => {
  let d: JoinerSetDecision | 'leaving' | null = null;
  await admitWithVisibility(arrival(), true, fields, 'none', { answered: true }, setFor((x) => { d = x; }));
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), 'the contact is there');
  assert.ok(d, 'the set rows were built inside the commit');
  const sets = await readSecondSets(alice.fingerprint);
  assert.equal(sets.state, 'ok');
  assert.deepEqual(sets.state === 'ok' ? sets.value.map((e) => [e.peer, e.state]) : null, [[bob.fingerprint, 'waiting']]);
  assert.equal(await joinerSetIsStored(alice.fingerprint, bob.fingerprint, d as unknown as JoinerSetDecision), true, 'the read-back finds exactly this set');
});

test('AS2 a set that cannot be built stops the WHOLE admit: no contact, no set (one commit, not two)', async () => {
  await enqueueGateArrival(alice.fingerprint, arrival());
  const boom = async () => { throw new Error('planted: the set rows fail'); };
  await assert.rejects(admitWithVisibility(arrival(), true, fields, 'none', { answered: true }, boom), /planted/);
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null, 'nobody was added');
  const sets = await readSecondSets(alice.fingerprint);
  assert.ok(sets.state !== 'ok' || sets.value.length === 0, 'no set row');
});

test('AS3 someone ALREADY in the book: the set lands with the answer\'s commit', async () => {
  await addContact(alice.fingerprint, rec());
  // What the screen would have shown for this contact (both screens fill the sheet from visibilityStart); the commit compares it.
  const start = await visibilityStart(alice.fingerprint, arrival());
  let d: JoinerSetDecision | 'leaving' | null = null;
  await admitWithVisibility(arrival(), start.visible, fields, start.expected, { answered: true, kind: start.held, savedNo: start.savedNo }, setFor((x) => { d = x; }));
  assert.ok(d, 'the set rows were built');
  assert.equal(await joinerSetIsStored(alice.fingerprint, bob.fingerprint, d as unknown as JoinerSetDecision), true);
});

test('AS4 with `more` absent the admit writes exactly its old rows; the set adds only its own', async () => {
  await admitWithVisibility(arrival(), true, fields, 'none', { answered: true });
  const without = await settingsKeys();
  const setsAfter = await readSecondSets(alice.fingerprint);
  assert.ok(setsAfter.state !== 'ok' || setsAfter.value.length === 0, 'no set row without `more`');
  const passes = await readIssuedGatePasses(alice.fingerprint);
  assert.ok(passes.state !== 'ok' || passes.value.length === 0, 'no pass row without `more`');

  // The same admit WITH the set, in a fresh store: the difference is the set's rows and nothing else.
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  lockSession();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
  await admitWithVisibility(arrival(), true, fields, 'none', { answered: true }, setFor(() => {}));
  const withSet = await settingsKeys();
  for (const k of without) assert.ok(withSet.includes(k), `the set removes no row of the admit (${k})`);
  const added = withSet.filter((k) => !without.includes(k));
  assert.ok(added.length > 0, 'the set adds rows');
  assert.ok(added.every((k) => /^(second_sets|gate_passes|gate_high_water|pair_keys?):/.test(k)), `only the set's own rows are added: ${added.join(', ')}`);
});
test('AS5 an already blocked person: the set builder refuses, and nothing is written', async () => {
  const contact = await addContact(alice.fingerprint, { ...recFields(), metadata: applyVisibility({}, false) } as never);
  await blockContactWithSets(alice.fingerprint, contact.id, bob.fingerprint);
  await assert.rejects(
    joinerSetRows(alice.fingerprint, bob.fingerprint, makeFreshJoinerSet(), () => {}),
    /joiner-set-blocked/,
  );
  const sets = await readSecondSets(alice.fingerprint);
  assert.ok(sets.state !== 'ok' || sets.value.length === 0, 'no set row');
  const passes = await readIssuedGatePasses(alice.fingerprint);
  assert.ok(passes.state !== 'ok' || passes.value.length === 0, 'no pass row');
});

test('AS6 the contact row is in the compare set: a Block after the read loses the commit', async () => {
  const contact = await addContact(alice.fingerprint, { ...recFields(), metadata: applyVisibility({}, false) } as never);
  const rows = await joinerSetRows(alice.fingerprint, bob.fingerprint, makeFreshJoinerSet(), () => {});
  assert.ok(rows.expects.some((e) => e.store === 'contacts' && e.key === contact.id), 'CONTROL: the contact row is pinned');
  await blockContactWithSets(alice.fingerprint, contact.id, bob.fingerprint);
  assert.equal(await commitExtra(async () => rows), false, 'the pre-block rows must not commit');
  const sets = await readSecondSets(alice.fingerprint);
  assert.ok(sets.state !== 'ok' || sets.value.length === 0, 'no set row');
  const passes = await readIssuedGatePasses(alice.fingerprint);
  assert.ok(passes.state !== 'ok' || passes.value.length === 0, 'no pass row');
});
