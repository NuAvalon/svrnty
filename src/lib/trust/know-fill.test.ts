// src/lib/trust/know-fill.test.ts
// Gate for createKnowFill's readers over the real client-store against fake-indexeddb (a test double: real-browser behaviour is not
// covered here): what the book says about a linked, a hidden, a latched and a blocked contact, what "unsettled" answers for somebody
// with no identity on their row and for somebody who is not in the book, and that a locked session fails every read.
// KF5: a contact WITH a pair key and an identity on their row, and a hold record that waits for that identity: the key list gives no
// key sets while it waits, and gives them again after the compare.
// NOT here: a letter sent or taken (the carrier below records its listeners and sends nothing).
// Run: npx tsx --test src/lib/trust/know-fill.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact,
  issueGatePass, setOutboundGatePass, blockLatchPortsFor,
} from '@/lib/identity/client-store';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, type KnowFillCarrier } from './know-fill';
import { KNOW_FEATURE, KNOW_FULL_FEATURE, knowAdmitted, knowShown } from './know-wiring';
import { KnowFillerLockedError } from './know-filler';
import { ContactUpdateRefused } from '@/lib/identity/contact-identity';
import { generateKey, readPrivateKey } from 'openpgp';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { extractRawSign } from '@/lib/identity/raw-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { encodeFirst, readFirst } from '@/lib/identity/identity-chain';
import { createIdentityHoldPorts, recordFirstIdentity, setPairKey } from '@/lib/identity/client-store';
import { planHoldWrite, readHold, readHoldIndex, type HoldRecord } from '@/lib/identity/identity-hold-store';
import { H2, start } from '@/lib/identity/identity-hold-test-kit';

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
  // bare key list answers the same. KF5 shows it, with a person who has keys.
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

/** One person's keys as the identity chain wants them, and the card a contact row is made from. */
async function chainKeys() {
  // @ts-expect-error OpenPGP accepts this curve at runtime
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored' });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint, signPub, encPub } = await mintCanonicalFingerprint({ decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey });
  return {
    bytes: Buffer.concat([signPub, encPub, kem.publicKey, signing.publicKey]),
    secret: { sign: extractRawSign(key).seed, sig: signing.secretKey },
    pubs: Buffer.concat([signPub, signing.publicKey]),
    card: { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey), pq_sig_public_key: uint8ToBase64(signing.publicKey), name: 'Erin', email: '', trust_level: 'unverified' as const },
  };
}
async function writeHold(...records: HoldRecord[]): Promise<void> {
  const ports = createIdentityHoldPorts(A());
  const index = await readHoldIndex(ports.deps);
  const reads = [];
  for (const r of records) reads.push({ read: await readHold(ports.deps, r.did, index), record: r });
  assert.equal(await ports.commit(await planHoldWrite(ports.deps, index, reads)), true);
}

test('KF5 the hold is in front of the key list: a contact with a pair key has key sets, none while their identity waits, and again after the compare', { timeout: 120_000 }, async () => {
  const [daily, root, authority] = await Promise.all([chainKeys(), chainKeys(), chainKeys()]);
  const made = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret, everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(made.ok);
  const parsed = readFirst(made.value.first);
  assert.ok(parsed.ok);
  const did = Buffer.from(parsed.value.did).toString('hex');
  const erin = daily.card.fingerprint;

  await addContact(A(), daily.card as never);
  assert.equal(await recordFirstIdentity(A(), made.value.first, made.value.firstKeys), 'recorded');
  assert.equal((await getContactByFingerprint(A(), erin))!.did, did, 'the row carries the identity');
  await issueGatePass(A(), erin);
  assert.equal(await setPairKey(A(), erin, '11'.repeat(32)), 'stored');

  const fill = createKnowFill(A(), quietCarrier().carrier);
  assert.equal(await fill.unsettled(erin), false, 'no hold record yet');
  const before = await fill.keySets(erin);
  assert.ok(before && before.current !== null, 'CONTROL: this person has key sets, so a null below is the hold and not a missing key');

  await writeHold({ did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false });
  assert.equal(await fill.unsettled(erin), true);
  assert.equal(await fill.keySets(erin), null, 'while the identity waits, no key set: nothing is sealed to them and nothing of theirs is opened');

  await writeHold({ did, input: start({ mark: true }), owesAsk: false, leftOut: [H2], leftOutMore: false });
  assert.equal(await fill.unsettled(erin), false);
  assert.deepEqual(await fill.keySets(erin), before, 'after the compare the same key sets are back');
});

test('KF6 cost: an event that runs every viewer reads the whole book once and asks about no single person in the rows', { timeout: 300_000 }, async (t) => {
  const N = 20;
  const people = await Promise.all(Array.from({ length: N }, () => mintHybridRecipient()));
  for (const [i, p] of people.entries()) { await addContact(A(), body(p, `P${i}`) as never); await link(p); await show(p); }
  const reads = { book: 0, rows: 0, own: 0, sets: 0 };
  const fill = createKnowFill(A(), quietCarrier().carrier, { onRead: (kind) => { reads[kind] += 1; }, pause: async () => {} });
  assert.equal((await fill.book()).filter(knowAdmitted).length, N, 'CONTROL: every one of them is a viewer');
  reads.book = 0;
  await fill.filler.nudge({ kind: 'shown' });
  t.diagnostic(`KF6 one event over ${N} viewers: ${reads.book} reads of the whole book, ${reads.own} plans, ${reads.rows} single-person reads`);
  // Each plan asks for the key sets of the viewer and of the other N-1 contacts. Answered per person from the rows, that would be N
  // reads of the rows per plan, N * N for the event. Answered from the plan's own book it is none. (These contacts have no pair key,
  // so a plan stops before the others' key sets; know-fill-event.test.ts counts an event where every viewer has one.)
  assert.equal(reads.rows, 0, 'no key read inside a plan looks a single person up');
  assert.ok(reads.own >= N, `CONTROL: every viewer was planned for (${reads.own} plans)`);
  assert.equal(reads.book, 1, 'the whole book is read once for the event, not once per plan');
});

test('KF8 the plan\'s key reader answers only inside a plan: no key sets before the first plan, after a book read that is not a plan\'s, and after a run has ended', { timeout: 120_000 }, async () => {
  const [bo, cy] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  for (const [i, p] of [bo, cy].entries()) { await addContact(A(), body(p, `Q${i}`) as never); await link(p); await show(p); assert.equal(await setPairKey(A(), p.fingerprint, `${i + 1}${i + 1}`.repeat(32)), 'stored'); }
  const reads = { book: 0, rows: 0, own: 0, sets: 0 };
  const inside: Array<Promise<unknown>> = [];
  const fill = createKnowFill(A(), quietCarrier().carrier, {
    pause: async () => {},
    onRead: (kind) => {
      reads[kind] += 1;
      // A contact's key sets are being read: one of the two plans is in progress. Ask through the plan's reader for both, ONCE
      // (the asking reads key sets itself, so asking at every such read would never end).
      if (kind === 'sets' && inside.length === 0) inside.push(fill.planKeySets(bo.fingerprint, cy.fingerprint), fill.planKeySets(cy.fingerprint, bo.fingerprint));
    },
  });
  const sets = await fill.keySets(bo.fingerprint);
  assert.ok(sets && sets.current !== null, 'CONTROL: this person has key sets and their key is settled, so a null below is the missing plan');
  // Outside a plan the reader of "unsettled" throws, and the hold guard reads a failed answer as unsettled: no key sets.
  assert.equal(await fill.planKeySets(bo.fingerprint, cy.fingerprint), null, 'before any plan');
  assert.equal(await fill.planKeySets(bo.fingerprint), null, 'asked for no plan at all');
  await fill.book();
  assert.equal(await fill.planKeySets(bo.fingerprint, cy.fingerprint), null, 'a book read that is not a plan\'s does not feed the plan\'s reader');
  reads.book = 0;
  await fill.filler.nudge({ kind: 'shown' });
  assert.ok(reads.own >= 2, `CONTROL: plans ran (${reads.own})`);
  assert.ok((await Promise.all(inside)).some((x) => x !== null), 'CONTROL: asked inside a plan, the plan\'s reader answers');
  assert.equal(await fill.planKeySets(bo.fingerprint, cy.fingerprint), null, 'after the run the plan\'s book is gone: no answer from it');
  assert.equal(await fill.planKeySets(cy.fingerprint, bo.fingerprint), null, 'for the other viewer too');
});

test('KF7 why no identity on the row reads settled: the store refuses another person\'s keys on such a contact, so the keys under that id can not change', async () => {
  // A contact in the book is filed under the full id its keys give. Without an identity there is no road for a key change: the store's
  // key guard (contact-identity.ts keepSamePerson, pinned by key-guard.test.ts) refuses other keys on the row, whichever field carries them.
  const fill = createKnowFill(A(), quietCarrier().carrier);
  await addContact(A(), body(bob, 'Bob') as never); await link(bob);
  const row = await rowOf(bob);
  assert.equal(row.did, undefined);
  assert.equal(await fill.unsettled(bob.fingerprint), false);
  for (const keys of [
    { public_key: carol.publicKeyArmored },
    { pq_kem_public_key: carol.pqKemPublicKey },
    { pq_sig_public_key: carol.pqSigPublicKey },
    { public_key: carol.publicKeyArmored, pq_kem_public_key: carol.pqKemPublicKey, pq_sig_public_key: carol.pqSigPublicKey },
  ]) await assert.rejects(updateContact(row.id, keys as never), ContactUpdateRefused);
  const after = await rowOf(bob);
  assert.deepEqual([after.public_key, after.pq_kem_public_key, after.pq_sig_public_key], [row.public_key, row.pq_kem_public_key, row.pq_sig_public_key], 'the keys are as they were');
});

test('KF9 static: the book is read with the strict view, so an identity list that cannot be read throws instead of reading as "nobody has a DID"', () => {
  const text = readFileSync('src/lib/trust/know-fill.ts', 'utf8');
  const reads = text.match(/getAllContacts\([^)]*\)/g) ?? [];
  assert.deepEqual(reads, ["getAllContacts(owner, undefined, 'joined-strict')"], 'every book read of the fill is the strict one');
});
