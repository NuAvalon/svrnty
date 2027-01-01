// src/lib/trust/know-fill-event.test.ts
// Gate for the SHARED READ of one event in createKnowFill, over the real client-store against fake-indexeddb (a test double: it says
// nothing about a browser's time). An event is one nudge of the filler and every viewer it runs.
//  - EV1: one event reads the whole book once and each contact's key sets once, and its store transactions grow in proportion to the
//    book, not to its square (counted by patching the database's transaction call; no time is asserted or quoted).
//  - EV2: a viewer latched after the event's book read gets no letter: their own link and latch are read at their own plan.
//  - EV3: a plan that starts later than the age limit after the shared read began reads again; at the limit it does not.
//  - EV4: a drop makes the next plan read again; a read that was under way when the drop came is not kept; two events never share.
//  - EV5: a write of one of the key rows in the middle of an event makes the next plan read again.
//  - EV6: a key-set read that fails is not kept: the next plan asks again.
//  - EV7: the viewer's own key sets are read at every one of their plans, never taken from the shared read.
//  - EV8: the hold's event: after a hold record for a contact, 'held' plans everybody again and sends that contact nothing.
//  - EV9: one viewer run alone reads the book at every plan; the unlock repair is ONE event: the viewer list, then one read its plans share.
//  - EV10: a lock and unlock in the middle of an event: the read made before the lock is not used after it.
//  - EV11: a key row written between the moment the compared forms are taken and the shared read: the next plan reads again.
//  - EV12: a hold record written in the middle of an event with no nudge (as another tab would): the next plan reads again.
//  - EV13: a key read that names a viewer with no plan in progress gets nothing, also while another viewer's plan is in progress.
//  - EV14: PIN. The settings rows that a key-set read, "linked" and the hold's reader read are the compared ones, or named here with
//    what covers them. A reader that starts to read another row fails this test.
//    It also fails when one of those readers reads any other store, or any index.
//  - EV15: a key row written BETWEEN two events: the second event reads again and the one whose pair key went gets no letter. (With
//    the drop at a nudge and the clearing at an event's end both planted out, the compare alone has to hold this.)
//  - EV16: each of the eight compared rows, written, changes the compared form; with no write between, two forms are equal.
//  - EV17: a clock set back in the middle of an event: the next plan reads again (a negative age counts as too old).
//  - EV18: the age counts from the END of the shared read: a read that took longer than the limit is still used by the next plan;
//    exactly the limit after its end it is used, one millisecond later the next plan reads again.
//  - EV19: a long read does not cover what happened during it: a key row written during it, and a drop during it, each make the
//    next plan read again.
//  - EV23: Know on, somebody hidden with no nudge (as another tab would) in the middle of a walk: the mark that act wrote makes the next
//    plan read again. The control: with Know off no mark is written, and the shared read stays.
// NOT here: a second tab as such (its writes are made here, in the same rows, without a nudge), and the arrival side that will
// send 'held' (nothing in the app writes a hold record on arrival yet).
// Run: npx tsx --test src/lib/trust/know-fill-event.test.ts
import 'fake-indexeddb/auto';
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact,
  issueGatePass, setOutboundGatePass, blockLatchPortsFor, setPairKey, deletePairKey, createCarrierKeyPorts,
  createIdentityHoldPorts, recordFirstIdentity, knowSharedReadStampKeys, linkedOrThrow, knowSharedReadStamp, readIssuedGatePasses,
  removeGatePassesOfPeer, deleteOutboundGatePass, _writeSecondSetsForTests, removeContact, createKnowOwedPorts,
} from '@/lib/identity/client-store';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, KNOW_EVENT_READ_MAX_AGE_MS, type KnowFillCarrier, type KnowFillOptions } from './know-fill';
import { generateKey, readPrivateKey } from 'openpgp';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { extractRawSign } from '@/lib/identity/raw-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { encodeFirst, readFirst } from '@/lib/identity/identity-chain';
import { planHoldWrite, readHold, readHoldIndex, HOLD_ROW_FAMILY, type HoldRecord } from '@/lib/identity/identity-hold-store';
import { keysUnsettled } from '@/lib/identity/identity-hold-reader';
import { H2, start } from '@/lib/identity/identity-hold-test-kit';

// Store transactions opened, whoever opens them.
let TX = 0;
{
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: { transaction: (...a: unknown[]) => unknown } } }).IDBDatabase.prototype;
  const open = proto.transaction;
  proto.transaction = function (this: unknown, ...a: unknown[]) { TX += 1; return open.apply(this, a); };
}

let alice: HybridRecipient;
const A = () => alice.fingerprint;
const NOT_LATCHED = async () => false;
beforeEach(async () => {
  alice = await mintHybridRecipient();
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});
const body = (p: HybridRecipient, name: string) => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' as const });
const show = async (fp: string) => { const r = (await getContactByFingerprint(A(), fp))!; await updateContact(r.id, { metadata: applyVisibility(r.metadata, true) } as never); };
let passes = 0;
const link = async (fp: string) => {
  await issueGatePass(A(), fp);
  const n = (++passes % 250).toString(16).padStart(2, '0');
  await setOutboundGatePass(A(), { peer: fp, passId: n.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${n.repeat(32)}`, seq: 1 }, NOT_LATCHED);
};
const keyOf = (i: number) => (i + 1).toString(16).padStart(2, '0').repeat(32);
/** N contacts, each linked, shown and with a pair key: every one a viewer who is planned to the end. */
async function people(n: number): Promise<string[]> {
  const made = await Promise.all(Array.from({ length: n }, () => mintHybridRecipient()));
  for (const [i, p] of made.entries()) {
    await addContact(A(), body(p, `P${i}`) as never); await link(p.fingerprint); await show(p.fingerprint);
    assert.equal(await setPairKey(A(), p.fingerprint, keyOf(i)), 'stored');
  }
  return made.map((p) => p.fingerprint);
}

/** A carrier that keeps what it is handed and sends nothing; `onSend` runs inside each send. */
function keeping(onSend?: (peer: string, nth: number) => Promise<void>) {
  const sent: string[] = [];
  const carrier: KnowFillCarrier = {
    async send(out) { sent.push(out.peer); await onSend?.(out.peer, sent.length); return { seq: BigInt(sent.length) }; },
    onDeliver() {},
    onRowReset() {},
    onPhoneAcked() {},
  };
  return { carrier, sent };
}
function counted(opts: KnowFillOptions = {}) {
  const reads = { book: 0, rows: 0, own: 0, sets: 0 };
  const clock = { at: 1_700_000_000_000 };
  const hooks: { onRead: null | ((kind: keyof typeof reads) => void | Promise<void>) } = { onRead: null };
  const options: KnowFillOptions = { pause: async () => {}, now: () => clock.at, ...opts, onRead: (kind) => { reads[kind] += 1; return hooks.onRead?.(kind); } };
  return { reads, clock, hooks, options };
}

test('EV1 one event reads the book once and each contact\'s key sets once; its store transactions grow with the book, not with its square', { timeout: 600_000 }, async (t) => {
  const tx: number[] = [];
  for (const N of [6, 12, 24]) {
    lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
    const ids = await people(N);
    const c = counted();
    const k = keeping();
    const fill = createKnowFill(A(), k.carrier, c.options);
    const t0 = TX;
    await fill.filler.nudge({ kind: 'shown' });
    tx.push(TX - t0);
    t.diagnostic(`EV1 N=${N}: ${TX - t0} store transactions; book reads ${c.reads.book}, key-set reads ${c.reads.sets}, own reads ${c.reads.own}, single-person reads ${c.reads.rows}; letters ${k.sent.length}`);
    assert.deepEqual([...new Set(k.sent)].sort(), [...ids].sort(), 'CONTROL: every viewer was planned to the end and got a letter');
    assert.equal(c.reads.book, 1, 'the whole book is read once for the event');
    assert.equal(c.reads.sets, N, 'each contact\'s key sets are read once for the event');
    assert.ok(c.reads.own >= N, 'every plan reads its own viewer');
    assert.equal(c.reads.rows, 0, 'no key read inside a plan looks a single person up in the rows');
    // 53 a viewer: 51 for the plan and its letter, and 2 for the walk's stored place (the lap row read and written as the walk passes them).
    assert.ok(TX - t0 <= 53 * N + 8, `at most 53 store transactions per viewer and a few (${TX - t0} for ${N}): the book read opens each of the two pass lists once, not once per contact`);
    const again = TX;
    c.reads.book = 0; c.reads.sets = 0;
    await fill.filler.nudge({ kind: 'shown' });
    t.diagnostic(`EV1 N=${N}, the same event again with nothing changed: ${TX - again} store transactions; book reads ${c.reads.book}, key-set reads ${c.reads.sets}`);
    assert.equal(c.reads.book, 1, 'a second event reads for itself, once');
    assert.equal(c.reads.sets, N, 'and each contact\'s key sets once again');
  }
  // In proportion to the book: twice the contacts, at most twice the transactions and a little. A square would be four times.
  assert.ok(tx[1] <= 2 * tx[0] + 24, `twice the book costs about twice the transactions (${tx[0]} at 6, ${tx[1]} at 12)`);
  assert.ok(tx[1] < 3 * tx[0], `not the square (${tx[0]} at 6, ${tx[1]} at 12)`);
  assert.ok(tx[2] <= 2 * tx[1] + 24, `and again at the third size (${tx[1]} at 12, ${tx[2]} at 24)`);
  assert.ok(tx[2] < 3 * tx[1], `not the square (${tx[1]} at 12, ${tx[2]} at 24)`);
});

test('EV2 a viewer latched after the event\'s book read gets no letter: their own link and latch are read at their own plan', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const c = counted();
  let latched = '';
  const k = keeping(async (peer, nth) => {
    if (nth !== 1) return;
    latched = ids.find((p) => p !== peer)!;
    const { pairIdFor, latch } = blockLatchPortsFor(A());
    await latch.setLatched(await pairIdFor(latched), 'local'); // no nudge, no key row written, the clock stands: only their own read can see it
  });
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.notEqual(latched, '', 'CONTROL: a first letter went and the latch was set in the middle');
  assert.equal(c.reads.book, 1, 'CONTROL: the book was not read again, so the shared read still says linked and not latched');
  assert.equal(k.sent.includes(latched), false, 'no letter for the one latched in the middle');
  assert.equal(new Set(k.sent).size, 2, 'the other two got theirs');
});

test('EV3 the age limit: a plan that starts later than the limit after the shared read began reads again; at the limit it does not', { timeout: 300_000 }, async () => {
  await people(3);
  const c = counted();
  const fill = createKnowFill(A(), keeping().carrier, c.options);
  let step = KNOW_EVENT_READ_MAX_AGE_MS;
  let moved = false;
  c.hooks.onRead = (kind) => { if (kind === 'own' && !moved) { moved = true; c.clock.at += step; } };
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(moved, true);
  assert.equal(c.reads.book, 1, 'exactly at the limit the shared read is still used');
  c.reads.book = 0; moved = false; step = KNOW_EVENT_READ_MAX_AGE_MS + 1;
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(moved, true);
  assert.equal(c.reads.book, 2, 'one millisecond past the limit the next plan reads again, and that read serves the rest');
});

test('EV4 a drop: the next plan reads again; a read under way when the drop came is not kept; two events never share a read', { timeout: 300_000 }, async () => {
  await people(3);
  const c = counted();
  const fill = createKnowFill(A(), keeping().carrier, c.options);
  // (a) a drop between two plans
  let done = false;
  c.hooks.onRead = (kind) => { if (kind === 'own' && !done) { done = true; fill.drop(); } };
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(done, true);
  assert.equal(c.reads.book, 2, 'after the drop the next plan read the book again');
  // (b) a drop while the event's first read is under way: that read lists the viewers and is not kept
  c.reads.book = 0; done = false;
  c.hooks.onRead = (kind) => { if (kind === 'book' && !done) { done = true; fill.drop(); } };
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(done, true);
  assert.equal(c.reads.book, 2, 'the read the drop overtook was not kept: the first plan read again');
  // (c) two events, nothing in between
  c.reads.book = 0; c.hooks.onRead = null;
  await fill.filler.nudge({ kind: 'shown' });
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(c.reads.book, 2, 'each event reads for itself');
});

test('EV5 a key row written in the middle of an event: the next plan reads again', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const c = counted();
  let gone = '';
  const k = keeping(async (peer, nth) => {
    if (nth !== 1) return;
    gone = ids.find((p) => p !== peer)!;
    assert.equal(await deletePairKey(A(), gone), 'deleted'); // no nudge; the clock stands
  });
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.notEqual(gone, '');
  assert.equal(c.reads.book, 2, 'the pair keys\' row changed, so the next plan read again');
  assert.equal(k.sent.includes(gone), false, 'the one whose pair key went gets no letter');
});

test('EV6 a key-set read that fails is not kept: the next plan asks again', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const real = createCarrierKeys(createCarrierKeyPorts(A()));
  const asked = new Map<string, number>();
  let failed = '';
  const c = counted({
    rawKeySets: async (peer) => {
      asked.set(peer, (asked.get(peer) ?? 0) + 1);
      if (failed === '' && asked.get(peer) === 1 && c.reads.sets > 0) { failed = peer; throw new Error('the key list could not be read'); }
      return real(peer);
    },
  });
  const k = keeping();
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.notEqual(failed, '', 'CONTROL: one contact\'s key sets failed once');
  assert.equal(c.reads.book, 1, 'CONTROL: one shared read for the whole event');
  assert.equal(c.reads.sets, ids.length + 1, 'the failed answer was not kept: that contact was asked once more, the others once');
});

test('EV7 the viewer\'s own key sets are read at every one of their plans, never taken from the shared read', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const real = createCarrierKeys(createCarrierKeyPorts(A()));
  let asked = 0;
  const c = counted({ rawKeySets: async (peer) => { asked += 1; return real(peer); } });
  const fill = createKnowFill(A(), keeping().carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(c.reads.sets, ids.length, 'CONTROL: each contact once for the shared read');
  assert.ok(c.reads.own >= ids.length, 'CONTROL: every viewer was planned');
  assert.equal(asked, c.reads.sets + c.reads.own, 'one more read of the key list for every plan: the viewer\'s own');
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

test('EV8 the hold\'s event: after a hold record for a contact, \'held\' plans everybody again and sends that contact nothing; cleared, the others are planned again', { timeout: 300_000 }, async () => {
  const ids = await people(2);
  const [daily, root, authority] = await Promise.all([chainKeys(), chainKeys(), chainKeys()]);
  const made = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret, everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(made.ok);
  const parsed = readFirst(made.value.first);
  assert.ok(parsed.ok);
  const did = Buffer.from(parsed.value.did).toString('hex');
  const erin = daily.card.fingerprint;
  await addContact(A(), daily.card as never);
  assert.equal(await recordFirstIdentity(A(), made.value.first, made.value.firstKeys), 'recorded');
  await link(erin); await show(erin);
  assert.equal(await setPairKey(A(), erin, 'ee'.repeat(32)), 'stored');

  const c = counted();
  const k = keeping();
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.deepEqual([...new Set(k.sent)].sort(), [...ids, erin].sort(), 'CONTROL: with no hold record all three get a letter, the held-to-be one too');

  await writeHold({ did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false });
  k.sent.length = 0; c.reads.book = 0;
  await fill.filler.nudge({ kind: 'held', contact: erin });
  assert.equal(c.reads.book, 1, 'the event read the book for itself');
  assert.equal(k.sent.includes(erin), false, 'nothing is sealed to the one whose key is unsettled');
  assert.deepEqual([...new Set(k.sent)].sort(), [...ids].sort(), 'the other two are sent a table without that contact');

  await writeHold({ did, input: start({ mark: true }), owesAsk: false, leftOut: [H2], leftOutMore: false });
  k.sent.length = 0;
  await fill.filler.nudge({ kind: 'held', contact: erin });
  assert.deepEqual([...new Set(k.sent.filter((p) => p !== erin))].sort(), [...ids].sort(), 'settled again: the other two are sent a table with that contact back');
});

test('EV9 one viewer run alone reads the book at every plan; the unlock repair is one event whose plans share one read', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const c = counted();
  const fill = createKnowFill(A(), keeping().carrier, c.options);
  await fill.sender.run(ids[0]);
  const first = c.reads.book;
  assert.ok(first >= 1, 'CONTROL: the run planned');
  await fill.sender.run(ids[0]);
  assert.equal(c.reads.book, first + 1, 'a second run alone, with nothing to send, is one plan and one more read of the book');
  assert.equal(c.reads.sets, 0, 'no key sets are read for a shared read');
  assert.equal(c.reads.own, 0, 'and no viewer is read apart from the book');
  c.reads.book = 0;
  await fill.filler.repair();
  assert.equal(c.reads.book, 2, `the repair lists the viewers, then its plans share ONE read (${c.reads.book} reads for ${ids.length} viewers)`);
  assert.equal(c.reads.sets, ids.length, 'as in EV1: each contact\'s key sets are read once for the event');
  assert.ok(c.reads.own >= ids.length, 'as in EV1: every plan reads its own viewer');
});

test('EV10 a lock and an unlock in the middle of an event: the read made before the lock is not used after it', { timeout: 300_000 }, async () => {
  await people(3);
  const c = counted();
  let relocked = false;
  const k = keeping(async (_peer, nth) => {
    if (nth !== 1) return;
    lockSession();
    await initSessionKey('session-pass');
    await setActiveFingerprint(alice.fingerprint);
    relocked = true; // the clock stands and no key row was written: only the lock itself can tell
  });
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(relocked, true);
  assert.ok(c.reads.book >= 2, `the first plan after the unlock read the book again (${c.reads.book} reads)`);
});

/** A contact with a recorded identity (so a hold record can stand for them), linked, shown, with a pair key. */
async function withIdentity(): Promise<{ fp: string; did: string }> {
  const [daily, root, authority] = await Promise.all([chainKeys(), chainKeys(), chainKeys()]);
  const made = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret, everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(made.ok);
  const parsed = readFirst(made.value.first);
  assert.ok(parsed.ok);
  await addContact(A(), daily.card as never);
  assert.equal(await recordFirstIdentity(A(), made.value.first, made.value.firstKeys), 'recorded');
  await link(daily.card.fingerprint); await show(daily.card.fingerprint);
  assert.equal(await setPairKey(A(), daily.card.fingerprint, 'ee'.repeat(32)), 'stored');
  return { fp: daily.card.fingerprint, did: Buffer.from(parsed.value.did).toString('hex') };
}

test('EV11 a key row written after the compared forms are taken and before the shared read: the next plan reads again', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const c = counted();
  let wrote = false;
  c.hooks.onRead = async (kind) => {
    if (kind !== 'book' || wrote) return;
    wrote = true;
    assert.equal(await deletePairKey(A(), ids[2]), 'deleted'); // lands inside the event's first shared read; no nudge
  };
  const k = keeping();
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(wrote, true);
  assert.equal(c.reads.book, 2, 'the forms were taken before the write, so the second plan saw a difference and read again');
});

test('EV12 a hold record written in the middle of an event with no nudge: the next plan reads again and nothing more is sealed to that contact', { timeout: 300_000 }, async () => {
  const ids = await people(2);
  const erin = await withIdentity();
  const c = counted();
  let held = false;
  const k = keeping(async (_peer, nth) => {
    if (nth !== 1) return;
    await writeHold({ did: erin.did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false }); // as another tab would: no nudge; the clock stands
    held = true;
  });
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(held, true);
  assert.equal(c.reads.book, 2, 'the hold\'s index changed, so the next plan read again');
  assert.equal(k.sent.slice(1).includes(erin.fp), false, 'after the hold record nothing is sealed to the one whose key is unsettled');
  assert.ok(ids.every((p) => k.sent.includes(p)), 'CONTROL: the other two still get their letters');
});

test('EV13 a key read that names a viewer with no plan in progress gets nothing, also while another viewer\'s plan is in progress', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const stranger = 'f'.repeat(40);
  const c = counted();
  const k = keeping();
  const fill = createKnowFill(A(), k.carrier, c.options);
  const asked: Array<Promise<{ viewer: string; got: unknown }>> = [];
  let once = false;
  c.hooks.onRead = (kind) => {
    if (kind !== 'sets' || once) return; // inside a plan's key-set read: some viewer's plan is in progress now
    once = true;
    for (const viewer of [...ids, stranger]) asked.push(fill.planKeySets(ids[0], viewer).then((got) => ({ viewer, got })));
    asked.push(fill.planKeySets(ids[0]).then((got) => ({ viewer: '(none)', got })));
  };
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(once, true);
  const answers = await Promise.all(asked);
  const given = answers.filter((a) => a.got !== null).map((a) => a.viewer);
  assert.ok(given.length >= 1, 'CONTROL: the viewer whose plan was in progress is answered');
  assert.ok(given.length < ids.length, 'a contact with no plan in progress is not answered from another viewer\'s book');
  assert.equal(given.includes(stranger), false, 'a name that is nobody\'s plan gets nothing');
  assert.equal(given.includes('(none)'), false, 'no viewer named gets nothing');
});

test('EV14 PIN: the settings rows read for a key list, for "linked" and by the hold\'s reader are the compared ones, or named here with what covers them', { timeout: 300_000 }, async () => {
  const ids = await people(2);
  const erin = await withIdentity();
  await writeHold({ did: erin.did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false });
  const seen = new Set<string>();
  const elsewhere = new Set<string>(); // any other store, and any index of any store
  type Fn = (...a: unknown[]) => unknown;
  type Store = { name: string } & Record<string, Fn>;
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: Store } }).IDBObjectStore.prototype;
  const READS = ['get', 'getAll', 'getAllKeys', 'getKey', 'openCursor', 'openKeyCursor', 'count', 'index'] as const;
  const real = Object.fromEntries(READS.map((m) => [m, proto[m]])) as Record<(typeof READS)[number], Fn>;
  const lower = (q: unknown) => (q && typeof q === 'object' && 'lower' in q ? `${String((q as { lower: unknown }).lower)}*` : q === undefined ? '*' : String(q));
  for (const m of READS) {
    proto[m] = function (this: Store, ...a: unknown[]) {
      if (m === 'index') elsewhere.add(`${this.name}.index(${String(a[0])})`);
      else if (this.name !== 'settings') elsewhere.add(`${this.name}.${m}`);
      else seen.add(lower(a[0]));
      return real[m].apply(this, a);
    };
  }
  try {
    const sets = createCarrierKeys(createCarrierKeyPorts(A()));
    for (const p of [...ids, erin.fp]) { assert.notEqual(await sets(p), null, 'CONTROL: a key list is read'); assert.equal(await linkedOrThrow(A(), p), true, 'CONTROL: linked is read'); }
    assert.deepEqual(await keysUnsettled(A(), [erin.did]), [true], 'CONTROL: the hold is read');
  } finally {
    Object.assign(proto, real);
  }
  const compared = new Set(knowSharedReadStampKeys(A()));
  // Read, and not compared, each with what covers it. A new entry here is a decision, not a fix.
  const covered: Array<[RegExp, string]> = [
    [new RegExp(`^${HOLD_ROW_FAMILY}`), 'a hold record: every write of one seals the hold\'s index again, and the index is compared'],
    [/^beacon_latch:/, 'a latch row: a nudge drops the shared read, the viewer\'s own latch is read new at their own plan, and the age limit bounds the rest'],
  ];
  const other = [...seen].filter((k) => !compared.has(k) && !covered.some(([re]) => re.test(k))).map((k) => k.split(A()).join('<owner>')).sort();
  assert.deepEqual(other, [], 'a settings row is read that the compare does not cover');
  assert.deepEqual([...elsewhere].sort(), [], 'a reader went to another store or through an index: the compare covers settings rows only');
  assert.ok([...compared].filter((k) => seen.has(k)).length >= 4, 'CONTROL: the compared rows were really read');
});

test('EV15 a key row written between two events: the second event reads again and the one whose pair key went gets no letter', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  const c = counted();
  const k = keeping();
  const fill = createKnowFill(A(), k.carrier, c.options);
  await fill.filler.nudge({ kind: 'shown' });
  assert.deepEqual([...new Set(k.sent)].sort(), [...ids].sort(), 'CONTROL: the first event sends to all three');
  assert.equal(await deletePairKey(A(), ids[1]), 'deleted'); // between the events; the clock stands
  k.sent.length = 0; c.reads.book = 0;
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(c.reads.book, 1, 'the second event read the book for itself');
  assert.equal(k.sent.includes(ids[1]), false, 'the one whose pair key went gets no letter in the second event');
});

test('EV16 each of the eight compared rows, written, changes the compared form; with no write between, two forms are equal', { timeout: 300_000 }, async () => {
  const ids = await people(2);
  const erin = await withIdentity();
  const keys = knowSharedReadStampKeys(A());
  assert.equal(keys.length, 8);
  const forms = async () => JSON.parse(await knowSharedReadStamp(A())) as unknown[];
  assert.equal(await knowSharedReadStamp(A()), await knowSharedReadStamp(A()), 'CONTROL: with no write between, two forms are equal');
  const changes = async (row: number, label: string, write: () => Promise<unknown>) => {
    const before = await forms();
    await write();
    const after = await forms();
    assert.notDeepEqual(after[row], before[row], `${label}: the write changed that row's form`);
    assert.equal(await knowSharedReadStamp(A()), JSON.stringify(after), `${label}: and it then stands still`);
  };
  const issued = await readIssuedGatePasses(A());
  assert.equal(issued.state, 'ok');
  const passId = issued.state === 'ok' ? issued.value.find((e) => e.peer === ids[0])!.passId : '';
  await changes(0, 'pair keys', async () => assert.equal(await deletePairKey(A(), ids[0]), 'deleted'));
  // The app's writers of this row are not exported; this one seals through the same sealer.
  await changes(1, 'second sets', () => _writeSecondSetsForTests(A(), [{ peer: ids[0], passId, key: 'ab'.repeat(32), state: 'leaving' }]));
  await changes(2, 'passes issued', async () => assert.ok((await removeGatePassesOfPeer(A(), ids[1])) >= 1));
  await changes(3, 'passes held', () => deleteOutboundGatePass(A(), ids[0]));
  await changes(4, 'the hold\'s index', () => writeHold({ did: erin.did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false }));
  // The marker's own writer runs once, at unlock. Here the row is taken away or put by hand: the form must show either.
  await changes(5, 'the row-id marker', async () => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    try {
      await new Promise<void>((res, rej) => {
        const tx = db.transaction('settings', 'readwrite');
        const store = tx.objectStore('settings');
        const got = store.get(keys[5]);
        got.onsuccess = () => { if (got.result === undefined) store.put({ key: keys[5], value: 2 }); else store.delete(keys[5]); };
        tx.oncomplete = () => res(); tx.onabort = () => rej(tx.error);
      });
    } finally { db.close(); }
  });
  await changes(6, 'the identity list', () => withIdentity());
  await changes(7, 'the walk\'s mark', async () => {
    const p = createKnowOwedPorts(A());
    assert.notEqual(await p.renew(await p.peek()), null, 'the mark was written');
  });
});

test('EV17 a clock set back in the middle of an event: the next plan reads again', { timeout: 300_000 }, async () => {
  await people(3);
  const c = counted();
  const fill = createKnowFill(A(), keeping().carrier, c.options);
  let moved = false;
  c.hooks.onRead = (kind) => { if (kind === 'own' && !moved) { moved = true; c.clock.at -= 10_000; } };
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(moved, true);
  assert.equal(c.reads.book, 2, 'a read that the clock says was made in the future is too old: the next plan read again');
});

const READ_TAKES = KNOW_EVENT_READ_MAX_AGE_MS + 2_000; // one book read, by the test's clock: longer than the limit

test('EV18 the age counts from the end of the shared read: a read slower than the limit is still used; at the limit after its end it is used, a millisecond later it is read again', { timeout: 300_000 }, async () => {
  await people(3);
  // (i) a read that takes longer than the limit, and nothing else moves the clock
  let c = counted();
  c.hooks.onRead = (kind) => { if (kind === 'book') c.clock.at += READ_TAKES; };
  await createKnowFill(A(), keeping().carrier, c.options).filler.nudge({ kind: 'shown' });
  assert.equal(c.reads.book, 1, 'a read slower than the limit is not too old the moment it ends: every plan of the event used it');
  // (ii) the same, and exactly the limit passes after the read's end
  c = counted();
  let moved = false;
  let step = KNOW_EVENT_READ_MAX_AGE_MS;
  c.hooks.onRead = (kind) => {
    if (kind === 'book') c.clock.at += READ_TAKES;
    if (kind === 'own' && !moved) { moved = true; c.clock.at += step; }
  };
  await createKnowFill(A(), keeping().carrier, c.options).filler.nudge({ kind: 'shown' });
  assert.equal(moved, true);
  assert.equal(c.reads.book, 1, 'exactly the limit after the read\'s end it is still used');
  // (iii) one millisecond more
  const d = counted();
  moved = false; step = KNOW_EVENT_READ_MAX_AGE_MS + 1;
  d.hooks.onRead = (kind) => {
    if (kind === 'book') d.clock.at += READ_TAKES;
    if (kind === 'own' && !moved) { moved = true; d.clock.at += step; }
  };
  await createKnowFill(A(), keeping().carrier, d.options).filler.nudge({ kind: 'shown' });
  assert.equal(moved, true);
  assert.equal(d.reads.book, 2, 'a millisecond past the limit after the read\'s end the next plan reads again, and that read serves the rest');
});

test('EV19 a long read does not cover what happened during it: a key row written during it, and a drop during it, each make the next plan read again', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  // (a) a pair key deleted while the long read is under way
  const c = counted();
  let wrote = false;
  c.hooks.onRead = async (kind) => {
    if (kind !== 'book') return;
    c.clock.at += READ_TAKES;
    if (wrote) return;
    wrote = true;
    assert.equal(await deletePairKey(A(), ids[2]), 'deleted');
  };
  await createKnowFill(A(), keeping().carrier, c.options).filler.nudge({ kind: 'shown' });
  assert.equal(wrote, true);
  assert.equal(c.reads.book, 2, 'the row changed during the read, so the next plan read again, however new the read\'s end time');
  // (b) a drop while the long read is under way
  const d = counted();
  const fill = createKnowFill(A(), keeping().carrier, d.options);
  let dropped = false;
  d.hooks.onRead = (kind) => {
    if (kind !== 'book') return;
    d.clock.at += READ_TAKES;
    if (!dropped) { dropped = true; fill.drop(); }
  };
  await fill.filler.nudge({ kind: 'shown' });
  assert.equal(dropped, true);
  assert.equal(d.reads.book, 2, 'the read the drop overtook was not kept, however new its end time');
});

test('EV20 a read the age alone made keeps the key sets already read: the book is read again, no contact\'s key sets a second time', { timeout: 300_000 }, async () => {
  const ids = await people(3);
  // With the clock standing, one event reads the book once and each contact's key sets once (EV1). Here the clock passes the limit
  // after the first letter, and nothing is written.
  const c = counted();
  const k = keeping(async (_peer, nth) => { if (nth === 1) c.clock.at += KNOW_EVENT_READ_MAX_AGE_MS + 1; });
  await createKnowFill(A(), k.carrier, c.options).filler.nudge({ kind: 'shown' });
  assert.equal(k.sent.length, ids.length, 'CONTROL: every viewer got a letter');
  assert.equal(c.reads.book, 2, 'the book was read again once the age passed');
  assert.equal(c.reads.sets, ids.length, 'no contact\'s key sets were read a second time');
});

test('EV21 after a read the age made, a compare difference still reads both: the book, and every key set from the start', { timeout: 300_000 }, async () => {
  const ids = await people(4);
  const real = createCarrierKeys(createCarrierKeyPorts(A()));
  const asked = new Map<string, number>();
  const answers: Array<{ peer: string; found: boolean; after: boolean }> = [];
  let written = false;
  let first = '';
  const c = counted({
    rawKeySets: async (peer) => {
      asked.set(peer, (asked.get(peer) ?? 0) + 1);
      const got = await real(peer);
      answers.push({ peer, found: got !== null, after: written });
      return got;
    },
  });
  let before = -1;
  let setsAtWrite = -1;
  const k = keeping(async (peer, nth) => {
    if (nth === 1) { first = peer; c.clock.at += KNOW_EVENT_READ_MAX_AGE_MS + 1; } // the second plan's read is made by the age alone
    if (nth === 2) {
      // The first viewer's key sets are in the shared read by now (the second plan asked for them). Their pair key goes: no nudge.
      before = asked.get(first) ?? 0;
      setsAtWrite = c.reads.sets;
      assert.equal(await deletePairKey(A(), first), 'deleted');
      written = true;
    }
  });
  await createKnowFill(A(), k.carrier, c.options).filler.nudge({ kind: 'shown' });
  assert.notEqual(first, '');
  assert.equal(new Set(k.sent).size, ids.length, 'CONTROL: every viewer got a letter');
  assert.equal(c.reads.book, 3, 'the event\'s read, the age\'s read, and the read the changed key row made');
  assert.ok((asked.get(first) ?? 0) > before, 'the one whose pair key went was asked again after the write: the kept answer was thrown away');
  assert.equal(answers.some((a) => a.peer === first && a.after && a.found), false, 'a deleted pair key is never served');
  assert.equal(setsAtWrite, ids.length, 'CONTROL: before the write each contact\'s key sets were read once, the age\'s read included');
  assert.equal(c.reads.sets - setsAtWrite, ids.length, 'after the compare difference each contact\'s key sets were read once more, from the start');
});

test('EV22 a person the refreshed book no longer has loses the kept key sets: back in the book, they are asked again', { timeout: 300_000 }, async () => {
  const made = await Promise.all(Array.from({ length: 4 }, () => mintHybridRecipient()));
  for (const [i, p] of made.entries()) {
    await addContact(A(), body(p, `P${i}`) as never); await link(p.fingerprint); await show(p.fingerprint);
    assert.equal(await setPairKey(A(), p.fingerprint, keyOf(i)), 'stored');
  }
  const real = createCarrierKeys(createCarrierKeyPorts(A()));
  const asked = new Map<string, number>();
  const c = counted({ rawKeySets: async (peer) => { asked.set(peer, (asked.get(peer) ?? 0) + 1); return real(peer); } });
  let first = '';
  let before = -1;
  let booksAtReturn = -1;
  const k = keeping(async (peer, nth) => {
    if (nth === 1) first = peer;
    if (nth === 2) {
      // The first viewer's key sets are in the shared read. Their contact row goes; no compared row changes; the age passes.
      const stamp = await knowSharedReadStamp(A());
      await removeContact((await getContactByFingerprint(A(), first))!.id);
      assert.equal(await knowSharedReadStamp(A()), stamp, 'CONTROL: removing a contact row changes none of the compared rows');
      c.clock.at += KNOW_EVENT_READ_MAX_AGE_MS + 1;
    }
    if (nth === 3) {
      // Back in the book, shown, with the same passes and pair key as before; the age passes again.
      const stamp = await knowSharedReadStamp(A());
      const p = made.find((m) => m.fingerprint === first)!;
      await addContact(A(), body(p, 'back') as never); await show(first);
      assert.equal(await knowSharedReadStamp(A()), stamp, 'CONTROL: adding the contact row back changes none of the compared rows');
      assert.equal(await linkedOrThrow(A(), first), true, 'CONTROL: back in the book they are linked as before');
      before = asked.get(first) ?? 0;
      booksAtReturn = c.reads.book;
      c.clock.at += KNOW_EVENT_READ_MAX_AGE_MS + 1;
    }
  });
  await createKnowFill(A(), k.carrier, c.options).filler.nudge({ kind: 'shown' });
  assert.equal(new Set(k.sent).size, 4, 'CONTROL: every viewer got a letter');
  assert.equal(c.reads.book, booksAtReturn + 1, 'CONTROL: the last plan\'s read was made by the age');
  assert.equal(asked.get(first), before + 1, 'their key sets were asked again: the answer kept before they left the book was not used');
});

/** One nudge over three people; at the first letter somebody else is hidden, with no nudge. The book reads made by the first letter to another viewer. */
async function hiddenElsewhere(): Promise<{ readsAtNext: number; owedAtEnd: boolean | undefined }> {
  const ids = await people(3);
  const c = counted();
  let first = '';
  let readsAtNext = 0;
  const k = keeping(async (peer) => {
    if (first === '') {
      first = peer;
      const r = (await getContactByFingerprint(A(), ids.find((p) => p !== peer)!))!;
      await updateContact(r.id, { metadata: applyVisibility(r.metadata, false) } as never);
    } else if (peer !== first && readsAtNext === 0) readsAtNext = c.reads.book;
  });
  await createKnowFill(A(), k.carrier, c.options).filler.nudge({ kind: 'shown' });
  const p = createKnowOwedPorts(A());
  return { readsAtNext, owedAtEnd: (await p.open(await p.peek()))?.owed };
}
test('EV23 CONTROL Know off: a hide with no nudge writes no mark, and the next plan uses the shared read', { timeout: 300_000 }, async () => {
  assert.equal((await hiddenElsewhere()).readsAtNext, 1);
});
test('EV23 Know on: somebody hidden in another tab in the middle of a walk: the next plan reads the book again, and the walk ends with nothing owed', { timeout: 300_000 }, async () => {
  process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = 'true';
  try {
    assert.deepEqual(await hiddenElsewhere(), { readsAtNext: 2, owedAtEnd: false });
  } finally { delete process.env.NEXT_PUBLIC_KNOW_TEST_BUILD; }
});
