// src/lib/trust/know-fill.test.ts
// Gate for createKnowFill's readers over the real client-store against fake-indexeddb (a test double: real-browser behaviour is not
// covered here): what the book says about a linked, a hidden, a latched and a blocked contact, what "unsettled" answers for somebody
// with no identity on their row and for somebody who is not in the book, and that a locked session fails every read.
// NOT here: a letter sent or taken (the carrier below records its listeners and sends nothing), and a hold record that waits.
// Run: npx tsx --test src/lib/trust/know-fill.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact,
  issueGatePass, setOutboundGatePass, blockLatchPortsFor,
} from '@/lib/identity/client-store';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, type KnowFillCarrier } from './know-fill';
import { KNOW_FEATURE, KNOW_FULL_FEATURE, knowAdmitted, knowShown } from './know-wiring';
import { KnowFillerLockedError } from './know-filler';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient; let dave: HybridRecipient;
before(async () => { [alice, bob, carol, dave] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const NOT_LATCHED = async () => false;
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});
const body = (p: HybridRecipient, name: string) => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' as const });
const rowOf = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))!;
const show = async (p: HybridRecipient, visible = true) => { const r = await rowOf(p); await updateContact(r.id, { metadata: applyVisibility(r.metadata, visible) } as never); };
let passes = 0;
const link = async (p: HybridRecipient) => {
  await issueGatePass(A(), p.fingerprint);
  const n = (++passes).toString(16).padStart(2, '0');
  await setOutboundGatePass(A(), { peer: p.fingerprint, passId: n.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${n.repeat(32)}`, seq: 1 }, NOT_LATCHED);
};

/** A carrier that records what was registered and sends nothing. */
function quietCarrier() {
  const features: string[] = [];
  const sent: unknown[] = [];
  const carrier: KnowFillCarrier = {
    async send(out) { sent.push(out); return { seq: BigInt(sent.length) }; },
    onDeliver(feature) { features.push(feature); },
    onRowReset() {},
    onPhoneAcked() {},
  };
  return { carrier, features, sent };
}
const entryOf = async (fill: ReturnType<typeof createKnowFill>, p: HybridRecipient) => (await fill.book()).find((e) => e.peer === p.fingerprint);

test('KF1 the book: a linked and shown contact is shown, a linked and hidden one is admitted only, an unlinked one is neither', async () => {
  const { carrier, features } = quietCarrier();
  const fill = createKnowFill(A(), carrier);
  assert.deepEqual(features.sort(), [KNOW_FEATURE, KNOW_FULL_FEATURE].sort(), 'both handlers were registered through the fill');
  assert.match(bob.fingerprint, /^[0-9a-f]{64}$/, 'the fixture mints the person id the book keys by');
  await addContact(A(), body(bob, 'Bob') as never); await link(bob); await show(bob);
  await addContact(A(), body(carol, 'Carol') as never); await link(carol); await show(carol, false);
  await addContact(A(), body(dave, 'Dave') as never); await show(dave);
  const [b, c, d] = [await entryOf(fill, bob), await entryOf(fill, carol), await entryOf(fill, dave)];
  assert.deepEqual(b, { peer: bob.fingerprint, linked: true, blocked: false, latched: false, visibility: 'visible' });
  assert.equal(knowShown(b), true);
  assert.deepEqual(c, { peer: carol.fingerprint, linked: true, blocked: false, latched: false, visibility: 'hidden' });
  assert.equal(knowAdmitted(c), true); assert.equal(knowShown(c), false);
  assert.equal(d?.linked, false, 'shown by the owner, but no link: never in a table');
  assert.equal(knowAdmitted(d), false);
  assert.equal((await fill.book()).length, 3, 'one entry per contact, the owner is not in their own book');
});

test('KF2 the book: a latch on a linked contact reads latched and no longer linked', async () => {
  const fill = createKnowFill(A(), quietCarrier().carrier);
  await addContact(A(), body(bob, 'Bob') as never); await link(bob); await show(bob);
  const { pairIdFor, latch } = blockLatchPortsFor(A());
  await latch.setLatched(await pairIdFor(bob.fingerprint), 'local');
  const b = await entryOf(fill, bob);
  assert.equal(b?.latched, true);
  assert.equal(b?.linked, false);
  assert.equal(knowAdmitted(b), false);
});

test('KF3 unsettled: a contact with no identity on their row is settled; somebody who is not in the book is unsettled', async () => {
  const fill = createKnowFill(A(), quietCarrier().carrier);
  await addContact(A(), body(bob, 'Bob') as never); await link(bob);
  assert.equal((await rowOf(bob)).did, undefined, 'this row carries no identity, so no hold record can exist for it');
  assert.equal(await fill.unsettled(bob.fingerprint), false);
  assert.equal(await fill.unsettled(carol.fingerprint), true, 'not in the book: nothing is sent to them and nothing is taken from them');
  // For somebody unsettled the key list gives no key sets. This line does NOT show the hold is in front: carol has no keys at all, so the
  // bare key list answers the same. That needs a person WITH keys and a waiting hold record (not in this file yet).
  assert.equal(await fill.keySets(carol.fingerprint), null);
});

test('KF4 locked: the book, unsettled and a nudge all fail; none reads as an empty book', async () => {
  const fill = createKnowFill(A(), quietCarrier().carrier);
  await addContact(A(), body(bob, 'Bob') as never); await link(bob); await show(bob);
  lockSession();
  // The fill's own check comes first, before any contact is read (the store would refuse too, with its own words).
  await assert.rejects(fill.book(), /^Error: know fill: the session is locked$/);
  await assert.rejects(fill.unsettled(bob.fingerprint), /^Error: know fill: the session is locked$/);
  await assert.rejects(fill.filler.nudge({ kind: 'shown' }), KnowFillerLockedError);
});
