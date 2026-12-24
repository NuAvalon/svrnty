// A person added straight to the book (by hand or from a card) stays PRIVATE until the two phones are LINKED (isLinked: not latched, their outbound row held,
// a live pass issued to them). The guard sits in the store, so no road can show them early.
//   HP1  update to shown, not linked: refused ('hand-not-linked'), still private; linked: accepted
//   HP2  each fact missing alone keeps it refused: no issued pass; no outbound row; latched
//   HP3  same person: a pass + outbound row for someone else (same display name) does not unlock
//   HP4  linking flips nothing: once linked the contact is still private until the owner shows them
//   HP5  already shown stays shown when the link is lost (re-lock changes nothing); hiding is always allowed
//   HP6  sticky mark: an update that drops or changes the 'hand' origin keeps 'hand'
//   HP7  add: a new row carrying 'hand' + shown is refused; the owner's proven restore puts it back private instead
//   HP8  other roads are untouched: an 'owner'-origin contact is shown with no link
// Runs the real client-store against fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/contacts/hand-private-until-linked.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContactByHand, addContact, addContactFromProvenRestore, updateContact,
  issueGatePass, setOutboundGatePass, blockLatchPortsFor, ContactRefused,
} from '@/lib/identity/client-store';
import { ContactUpdateRefused } from '@/lib/identity/contact-identity';
import { applyVisibility, readKnowOrigin, readVisibility, withKnowOrigin } from './contact-visibility';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const NOT_LATCHED = async () => false;
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});
const body = (p: HybridRecipient, name = 'Bob') => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' as const });
const rowOf = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))!;
const seenOf = async (p: HybridRecipient) => readVisibility((await rowOf(p)).metadata);
const show = async (p: HybridRecipient, visible = true) => { const r = await rowOf(p); await updateContact(r.id, { metadata: applyVisibility(r.metadata, visible) } as never); };
const refusedHand = (e: unknown) => e instanceof ContactUpdateRefused && e.reason === 'hand-not-linked';
const outbound = (p: HybridRecipient) => setOutboundGatePass(A(), { peer: p.fingerprint, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
const link = async (p: HybridRecipient) => { await issueGatePass(A(), p.fingerprint); await outbound(p); };

test('HP1 a hand-added contact cannot be shown before the phones are linked; once linked, it can', async () => {
  await addContactByHand(A(), body(bob));
  await assert.rejects(show(bob), refusedHand);
  assert.equal(await seenOf(bob), 'hidden');
  await link(bob);
  await show(bob);
  assert.equal(await seenOf(bob), 'visible');
});

test('HP2 each linking fact missing alone keeps it refused', async () => {
  await addContactByHand(A(), body(bob));
  await issueGatePass(A(), bob.fingerprint);
  await assert.rejects(show(bob), refusedHand, 'issued pass alone');
  await addContactByHand(A(), body(carol, 'Carol'));
  await outbound(carol);
  await assert.rejects(show(carol), refusedHand, 'outbound row alone');
  await issueGatePass(A(), carol.fingerprint);
  const { pairIdFor, latch } = blockLatchPortsFor(A());
  await latch.setLatched(await pairIdFor(carol.fingerprint), 'local');
  await assert.rejects(show(carol), refusedHand, 'both lists, but latched');
});

test('HP3 a pass and outbound row for someone else with the same name does not unlock this contact', async () => {
  await addContactByHand(A(), body(bob, 'Sam'));
  await link(carol);
  await assert.rejects(show(bob), refusedHand);
});

test('HP4 linking flips nothing: the contact is still private until the owner shows them', async () => {
  await addContactByHand(A(), body(bob));
  await link(bob);
  assert.equal(await seenOf(bob), 'hidden');
});

test('HP5 a shown contact stays shown when the link is lost; hiding is always allowed', async () => {
  await addContactByHand(A(), body(bob));
  await link(bob);
  await show(bob);
  const { pairIdFor, latch } = blockLatchPortsFor(A());
  await latch.setLatched(await pairIdFor(bob.fingerprint), 'remote');
  const r = await rowOf(bob);
  await updateContact(r.id, { name: 'Bobby' } as never);
  assert.equal(await seenOf(bob), 'visible', 're-lock changes nothing');
  await show(bob, false);
  assert.equal(await seenOf(bob), 'hidden', 'hiding is never refused');
});

test("HP6 the 'hand' mark is sticky: an update that drops or changes it keeps 'hand' (and stays refused)", async () => {
  await addContactByHand(A(), body(bob));
  const r = await rowOf(bob);
  await updateContact(r.id, { metadata: withKnowOrigin(r.metadata, 'owner') } as never);
  assert.equal(readKnowOrigin((await rowOf(bob)).metadata), 'hand');
  const r2 = await rowOf(bob);
  await assert.rejects(updateContact(r2.id, { metadata: applyVisibility(withKnowOrigin(r2.metadata, 'owner'), true) } as never), refusedHand);
  assert.equal(await seenOf(bob), 'hidden');
});

test("HP7 add: a new row carrying 'hand' + shown is refused; the owner's proven restore puts it back private", async () => {
  const carried = { ...body(bob), metadata: applyVisibility(withKnowOrigin({}, 'hand'), true) };
  await assert.rejects(addContact(A(), carried as never), (e: unknown) => e instanceof ContactRefused && e.reason === 'hand-not-linked');
  assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null);
  await addContactFromProvenRestore(A(), carried as never);
  assert.equal(await seenOf(bob), 'hidden', 'restored, private');
  assert.equal(readKnowOrigin((await rowOf(bob)).metadata), 'hand');
});

test("HP8 other roads are untouched: an 'owner' contact is shown with no link", async () => {
  await addContact(A(), body(bob) as never);
  assert.equal(readKnowOrigin((await rowOf(bob)).metadata), 'owner');
  await show(bob);
  assert.equal(await seenOf(bob), 'visible');
});
