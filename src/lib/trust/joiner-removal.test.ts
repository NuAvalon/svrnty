// src/lib/trust/joiner-removal.test.ts
// When the user DECLINES, REMOVES or BLOCKS someone who joined through a link, the person leaves every issued-code row on the device in the same step, and their place stays USED as a count.
// "Nothing the user removed outlives the removal just so a notice can be quieter". Every pin here is on the REAL stores (fake IndexedDB, real client-store, real Gate, real contact book, real
// block wiring). A BLOCK keeps the id as `turnedAway` (the id is on the sealed block list too), so that a blocked person never uses a second place; a decline and a Remove keep no name. The oracle is the SHIPPED seam over the REAL loader's map, never a hand-made one.
//
// Named bound, pinned: on a MULTI-USE link a removed person CAN take another free place (the device cannot tell it is them without their fingerprint): visible as a Gate arrival, never silent.
// BLOCK is the control that keeps someone out: it latches a contact that still exists.
// Run: npx tsx --test src/lib/trust/joiner-removal.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, pqBundleOf, type HybridRecipient } from '../sync/hybrid-test-fixture';
import {
  initSessionKey,
  lockSession,
  storeKey,
  storePQKeys,
  storeIdentity,
  addContact,
  addContactFromProvenRestore,
  getContactByFingerprint,
  getAllContacts,
  recordIssuedGrowCode,
  recordAcceptedJoiner,
  releaseAcceptedJoiner,
  loadIssuedCodeMap,
  getGateArrival,
  alreadyAccepted,
} from '../identity/client-store';
import { acceptJoinerAtGate, admitGateArrival, dismissGateArrival } from './grow-gate';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from './block-latch-wiring';
import { buildJoinerResponse, isPendingJoiner, type PendingJoiner } from './joiner-response';
import { buildJoinerSeam } from '../sync/live-book-poll';
import { encryptJoinerResponseClassicalFixture } from '../messaging/seal-classical-fixture';
import { base64ToUint8 } from '../crypto/pq';
import { atRestPayloadText, atrestRowKey } from '../identity/atrest-test-fixture';
import { isMintedInviteCode } from '@/lib/invite/minted-code';

const DAY = 24 * 60 * 60 * 1000;
const issuedRowKey = (): string => atrestRowKey('atrest:codes', alice.fingerprint);
let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient;
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
  carol = await mintHybridRecipient();
});

async function fresh(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('pw-removal-test');
  // The owner rows are what the unlock repair enumerates. A Remove deletes the owner's only contact in some tests, so key rows alone must not be the device's whole evidence that the owner exists.
  await storeIdentity(alice.fingerprint, { identity: { fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored } } as never);
  await storeIdentity(carol.fingerprint, { identity: { fingerprint: carol.fingerprint, public_key: carol.publicKeyArmored } } as never);
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storeKey(carol.fingerprint, carol.privateKeyArmored, carol.passphrase); // D11 uses carol as a second owner on this device
}
async function withClock<T>(offsetMs: number, f: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => real() + offsetMs;
  try {
    return await f();
  } finally {
    Date.now = real;
  }
}
async function rawIssued(): Promise<string> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await atRestPayloadText(db, 'pw-removal-test', 'atrest:codes', alice.fingerprint);
  } finally {
    db.close();
  }
}
const owner = () => ({ fingerprint: alice.fingerprint, publicKeyArmored: alice.publicKeyArmored, privateKeyArmored: alice.privateKeyArmored, passphrase: alice.passphrase });

/** bob's genuine reply to `code`, sealed to alice (classical fixture: the seam opens it with her classical key). */
async function replyFrom(who: HybridRecipient, code: string): Promise<string> {
  assert.ok(isMintedInviteCode(code), `test code ${code} is not a code the relay mints (its alphabet has no O, I, l, 0 or 1), so the reply check would refuse it`);
  const signed = await buildJoinerResponse(
    { joinerFp: who.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: who.publicKeyArmored, joinerName: 'Joiner', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: who.pqKemPublicKey, joinerPqSigPublicKey: who.pqSigPublicKey },
    who.privateKeyArmored,
    who.passphrase,
  );
  return encryptJoinerResponseClassicalFixture(signed, alice.publicKeyArmored);
}
const pendingFor = (who: HybridRecipient, code: string): PendingJoiner => ({
  fingerprint: who.fingerprint,
  epoch: 0,
  publicKeyArmored: who.publicKeyArmored,
  pqKemPublicKey: base64ToUint8(who.pqKemPublicKey),
  pqSigningPublicKey: base64ToUint8(who.pqSigPublicKey),
  displayName: 'Joiner',
  inviteNonce: code,
  ts: '2026-12-01T00:00:00Z',
});
/** What the poll does for one reply: the shipped seam over the REAL loader's map, then the real accept. Returns what happened. */
async function pollReply(blob: string): Promise<{ result: 'new-joiner' | 'duplicate' | 'refused' | 'class'; arrival: boolean }> {
  const seam = buildJoinerSeam(owner() as never, await loadIssuedCodeMap(alice.fingerprint));
  const r = await seam.verify(blob);
  if (r === null) return { result: 'refused', arrival: false };
  if (!isPendingJoiner(r)) return { result: r.replay === 'duplicate' ? 'duplicate' : 'class', arrival: false };
  const accepted = await seam.accept(r);
  return { result: 'new-joiner', arrival: accepted !== null };
}
/** A joiner accepted through the REAL Gate on `code`: an arrival is queued and the accept is recorded on the code row. */
async function acceptedViaGate(who: HybridRecipient, code: string, cap: number): Promise<void> {
  await recordIssuedGrowCode(alice.fingerprint, code, cap, 'remote');
  const codes = await loadIssuedCodeMap(alice.fingerprint);
  const r = await acceptJoinerAtGate(alice.fingerprint, pendingFor(who, code), codes);
  assert.deepEqual(r, { ignited: true }, 'control: the real Gate queued an arrival');
  assert.equal(alreadyAccepted(await loadIssuedCodeMap(alice.fingerprint), alice.fingerprint, code, who.fingerprint), true, 'control: the accept is on the code row');
}
const addContactFor = (who: HybridRecipient) => addContact(alice.fingerprint, { name: 'Joiner', email: '', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
/** A Block is the one release that keeps a name, and only as "turned away": out of the accepted ones, once, by the id their keys give, with exactly one place counted. */
async function turnedAwayOnce(code: string, after: string): Promise<void> {
  const row = (await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code];
  assert.deepEqual([row?.accepted, row?.turnedAway, row?.consumed], [[], [bob.fingerprint], 1], after);
}
const consumedOf = async (code: string): Promise<number> => ((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code] as { consumed?: number } | undefined)?.consumed ?? 0;

test('D1 (i)(ii) DECLINE at the Gate: the person leaves the code row in the same step, the cap-1 link stays spent, and nothing names them in the window or after it; their reply, re-sent or redelivered, is not a new joiner and no Gate arrival appears', async () => {
  await fresh();
  const blob = await replyFrom(bob, 'DECaxx');
  await acceptedViaGate(bob, 'DECaxx', 1);
  assert.equal((await rawIssued()).includes(bob.fingerprint), true, 'control: the stored row names bob before he is declined');
  await dismissGateArrival(alice.fingerprint, bob.fingerprint);
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'the arrival is gone');
  assert.equal((await rawIssued()).includes(bob.fingerprint), false, '(i) the stored issued-code row no longer names him');
  assert.equal(await consumedOf('DECaxx'), 1, '(iii) the place stays USED as a number');
  assert.equal((await withClock(8 * DAY, async () => rawIssued())).includes(bob.fingerprint), false, '(i) and after the window');
  const again = await pollReply(blob);
  assert.deepEqual(again, { result: 'class', arrival: false }, '(ii) his reply is not a new joiner: the cap-1 link is SPENT, so it is classed (and counted) and no arrival appears');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'and the Gate holds nothing for him');
});

test('D2 (i)(ii) REMOVE a contact: the delete and the strip are ONE commit (a single transaction spans the contact and the issued-code row), nothing names the person afterwards, and a cap-1 link stays spent', async () => {
  await fresh();
  const blob = await replyFrom(bob, 'REMaxx');
  await recordIssuedGrowCode(alice.fingerprint, 'REMaxx', 1, 'remote');
  const contact = await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'REMaxx', bob.fingerprint);
  assert.equal((await rawIssued()).includes(bob.fingerprint), true, 'control');
  // spy on the REAL puts to the issued-code row: in which transaction (which stores) did it land?
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  const landed: string[][] = [];
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (this.name === 'settings' && (v as { key?: string } | null)?.key === issuedRowKey()) landed.push(Array.from(this.transaction.objectStoreNames));
    return realPut.call(this, v, k);
  };
  try {
    await removeContactWithLatch(alice.fingerprint, contact.id, bob.fingerprint);
  } finally {
    proto.put = realPut;
  }
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null, 'the contact is gone');
  assert.equal((await rawIssued()).includes(bob.fingerprint), false, '(i) the issued-code row no longer names him');
  assert.equal(landed.length, 1, 'the issued-code row was written exactly once');
  assert.ok(landed[0].includes('contacts'), 'and in the SAME transaction as the contact delete (all or nothing), not a separate write after it');
  assert.equal(await consumedOf('REMaxx'), 1);
  assert.deepEqual(await pollReply(blob), { result: 'class', arrival: false }, '(ii) cap 1: his reply is not a new joiner (SPENT: classed and counted), and no arrival appears');
});

test('D3 (i)(ii) BLOCK: the person leaves the code row, and the BLOCK PIN on real stores: a blocked contact\'s reply through an OUTSTANDING multi-use link (cap 5, places free) gives NO Gate arrival (the contact still exists, so the Gate\'s existing-contact check stops it)', async () => {
  await fresh();
  const blob = await replyFrom(bob, 'BLK5xx');
  await recordIssuedGrowCode(alice.fingerprint, 'BLK5xx', 5, 'remote');
  await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'BLK5xx', bob.fingerprint);
  let flagWrites = 0;
  const r = await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => { flagWrites++; });
  assert.equal(flagWrites, 1);
  assert.equal(r.finished !== undefined, true);
  await turnedAwayOnce('BLK5xx', '(i) the blocked person is no longer accepted on the row, only turned away');
  assert.equal(await consumedOf('BLK5xx'), 1, '(iii) one place used as a number; the link still has 4 free places');
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), 'the blocked contact still exists: that is the latch');
  const again = await pollReply(blob);
  assert.equal(again.arrival, false, 'THE BLOCK PIN: his reply through the still-open link makes NO Gate arrival');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null);
});

test('D4 NAMED BOUND (pinned, not hidden): after REMOVE on a MULTI-USE link with free places, the removed person\'s re-sent reply CAN arrive again as a Gate arrival: visible, never silent; BLOCK is what keeps someone out', async () => {
  await fresh();
  const blob = await replyFrom(bob, 'BND5xx');
  await recordIssuedGrowCode(alice.fingerprint, 'BND5xx', 5, 'remote');
  const contact = await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'BND5xx', bob.fingerprint);
  await removeContactWithLatch(alice.fingerprint, contact.id, bob.fingerprint);
  assert.equal((await rawIssued()).includes(bob.fingerprint), false, 'nothing names him');
  const again = await pollReply(blob);
  assert.deepEqual(again, { result: 'new-joiner', arrival: true }, 'the device cannot tell it is him: a free place makes a visible Gate arrival');
  assert.ok(await getGateArrival(alice.fingerprint, bob.fingerprint), 'it is in the Gate for the user to decline again');
});

test('D5 ADMIT does not release: admitting an arrival moves the person INTO the contact book, so the code row still names them (the strip is for the user\'s decline, remove and block only)', async () => {
  await fresh();
  await acceptedViaGate(bob, 'ADMaxx', 1);
  const arrival = await getGateArrival(alice.fingerprint, bob.fingerprint);
  assert.ok(arrival);
  await admitGateArrival(alice.fingerprint, arrival!);
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), 'admitted: a contact');
  assert.equal((await rawIssued()).includes(bob.fingerprint), true, 'the accepted joiner is still recorded (it is how a redelivery is recognised)');
  assert.equal(await consumedOf('ADMaxx'), 0);
});

test('D6 a release for someone ELSE does not touch the others: carol stays on the row while bob is removed (the strip is targeted across codes)', async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'TGT5xx', 5, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'TGT5xx', bob.fingerprint);
  await recordAcceptedJoiner(alice.fingerprint, 'TGT5xx', carol.fingerprint);
  await releaseAcceptedJoiner(alice.fingerprint, bob.fingerprint);
  const raw = await rawIssued();
  assert.equal(raw.includes(bob.fingerprint), false);
  assert.equal(raw.includes(carol.fingerprint), true);
  assert.equal(await consumedOf('TGT5xx'), 1);
});

test('D7 the issued-code row has ONE atomic read-modify-write: an accept for someone else and a release running at the same time BOTH persist (the released fingerprint is gone AND the accepted one is present), across many interleavings and across issue + release', async () => {
  await fresh();
  for (let i = 0; i < 12; i++) {
    const code = `RACE-${i}`;
    await recordIssuedGrowCode(alice.fingerprint, code, 5, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, code, bob.fingerprint);
    // an accept for carol and the release of bob, started together. EVERY call opens its OWN IndexedDB connection (openDB), so this Promise.all IS the two-handles case (a second tab behaves the same):
    // the IndexedDB readwrite transaction is the serializer, not a JS lock. Both read before either could write, if they were separate transactions.
    await Promise.all(i % 2 === 0 ? [recordAcceptedJoiner(alice.fingerprint, code, carol.fingerprint), releaseAcceptedJoiner(alice.fingerprint, bob.fingerprint)] : [releaseAcceptedJoiner(alice.fingerprint, bob.fingerprint), recordAcceptedJoiner(alice.fingerprint, code, carol.fingerprint)]);
    const raw = await rawIssued();
    assert.equal(raw.includes(bob.fingerprint), false, `round ${i}: the release survived (it was written back by a stale accept when the two were not one transaction)`);
    assert.equal(raw.includes(carol.fingerprint), true, `round ${i}: the accept survived too`);
    // carol is on this code again next round: release her so each round starts with only bob... (a fresh code per round keeps the rounds independent)
  }
  // issue + release together: a new code issued while a release runs must not be lost
  await recordIssuedGrowCode(alice.fingerprint, 'RACUEA', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'RACUEA', carol.fingerprint);
  await Promise.all([recordIssuedGrowCode(alice.fingerprint, 'RACUEB', 1, 'remote'), releaseAcceptedJoiner(alice.fingerprint, carol.fingerprint)]);
  const map = await loadIssuedCodeMap(alice.fingerprint);
  assert.ok(map[alice.fingerprint]['RACUEB'], 'the new code survived the release');
  assert.equal((await rawIssued()).includes(carol.fingerprint), false);
});

/** Make every write to the issued-code row FAIL (a real IndexedDB fault at that put), so the failure paths of the three actions are exercised on the real stores. */
function failIssuedWrites(): () => void {
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (this.name === 'settings' && (v as { key?: string } | null)?.key === issuedRowKey()) throw new Error('simulated IndexedDB fault on the issued-code row');
    return realPut.call(this, v, k);
  };
  return () => { proto.put = realPut; };
}

test('D8 UNBLOCK never strips anyone: unblocking a person who joined through a link leaves the code row exactly as it was', async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'UNB5xx', 5, 'remote');
  await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'UNB5xx', bob.fingerprint);
  const before = await rawIssued();
  await setContactBlocked(alice.fingerprint, bob.fingerprint, false, async () => {});
  assert.equal(await rawIssued(), before, 'unblock changes nothing on the code row');
  assert.equal(await consumedOf('UNB5xx'), 0);
});

test('D9 BLOCK whose release FAILS is UNFINISHED, never a thrown error and never silently skipped: it reports finished:false, and a retry (the release is safe to repeat) finishes it', async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'FAiL5x', 5, 'remote');
  await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'FAiL5x', bob.fingerprint);
  const restore = failIssuedWrites();
  let r: { finished: boolean };
  try {
    r = await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {});
  } finally {
    restore();
  }
  assert.equal(r.finished, false, 'the screen shows its existing "unfinished, try again" path');
  assert.equal((await rawIssued()).includes(bob.fingerprint), true, 'the strip did not happen (and nothing pretends it did)');
  const retry = await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {});
  assert.equal(retry.finished, true, 'the retry finishes');
  await turnedAwayOnce('FAiL5x', 'and now he is only turned away');
  assert.equal(await consumedOf('FAiL5x'), 1, 'the place was counted once, not twice');
});

test('D10 DECLINE whose release FAILS leaves the arrival in the Gate (so the user can retry); the strip comes FIRST, so a decline can never succeed while the fingerprint lingers', async () => {
  await fresh();
  await acceptedViaGate(bob, 'FAiLax', 1);
  const restore = failIssuedWrites();
  try {
    await assert.rejects(dismissGateArrival(alice.fingerprint, bob.fingerprint), /simulated IndexedDB fault/);
  } finally {
    restore();
  }
  assert.ok(await getGateArrival(alice.fingerprint, bob.fingerprint), 'the arrival is still there: nothing was half-done');
  await dismissGateArrival(alice.fingerprint, bob.fingerprint);
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'the retry declines');
  assert.equal((await rawIssued()).includes(bob.fingerprint), false);
});

test('D11 TWO IDENTITIES on one device both accepted the same person: identity A removes them, A\'s rows lose them, and B\'s rows are exactly as they were (accepted AND consumed), through the real Remove path and the real Gate decline', async () => {
  await fresh();
  const bobsCode = 'TWoAxx';
  await recordIssuedGrowCode(alice.fingerprint, bobsCode, 5, 'remote');
  await recordIssuedGrowCode(carol.fingerprint, 'TWoBxx', 5, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, bobsCode, bob.fingerprint);
  await recordAcceptedJoiner(carol.fingerprint, 'TWoBxx', bob.fingerprint);
  const contact = await addContactFor(bob); // in ALICE's book
  await removeContactWithLatch(alice.fingerprint, contact.id, bob.fingerprint);
  const map = await loadIssuedCodeMap(alice.fingerprint);
  const mapB = await loadIssuedCodeMap(carol.fingerprint);
  assert.equal(JSON.stringify(map[alice.fingerprint]).includes(bob.fingerprint), false, 'A\'s rows no longer name him');
  assert.equal((map[alice.fingerprint][bobsCode] as { consumed?: number }).consumed, 1);
  assert.deepEqual(mapB[carol.fingerprint]['TWoBxx'].accepted, [bob.fingerprint], 'B\'s rows are unchanged: accepted');
  assert.equal((mapB[carol.fingerprint]['TWoBxx'] as { consumed?: number }).consumed, undefined, 'and consumed');
  // the Gate decline is owner-scoped the same way
  await recordIssuedGrowCode(alice.fingerprint, 'TWoA2x', 1, 'remote');
  const codes = await loadIssuedCodeMap(alice.fingerprint);
  await acceptJoinerAtGate(alice.fingerprint, pendingFor(bob, 'TWoA2x'), codes);
  await dismissGateArrival(alice.fingerprint, bob.fingerprint);
  const afterB = await loadIssuedCodeMap(carol.fingerprint);
  assert.deepEqual(afterB[carol.fingerprint]['TWoBxx'].accepted, [bob.fingerprint], 'B is still untouched after A declines');
});

test('D12 FINGERPRINT FORM end to end: a person admitted through the REAL Gate path, then removed with the fingerprint READ BACK from the stored contact (as ContactManagement does), leaves the issued-code row; their place stays used', async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'FoRMax', 1, 'remote');
  const codes = await loadIssuedCodeMap(alice.fingerprint);
  assert.deepEqual(await acceptJoinerAtGate(alice.fingerprint, pendingFor(bob, 'FoRMax'), codes), { ignited: true }, 'control: the real Gate queued an arrival');
  const arrival = await getGateArrival(alice.fingerprint, bob.fingerprint);
  assert.ok(arrival, 'control: the arrival exists');
  const contact = await admitGateArrival(alice.fingerprint, arrival!); // the real admit: the contact record is built from the arrival and stored by addContact
  assert.equal((await rawIssued()).includes(bob.fingerprint), true, 'control: D5, admit does not release, the row still names him');
  // ContactManagement.tsx reads the fingerprint from the contact it LISTED (the stored, decrypted record), never from the arrival or the pending joiner
  const stored = (await getAllContacts(alice.fingerprint)).find((c) => c.id === contact.id);
  assert.ok(stored, 'control: the stored contact is in the book the Contacts screen lists');
  const readBack = stored!.fingerprint;
  assert.equal(readBack, bob.fingerprint, 'the stored form of the fingerprint equals the form the issued-code row carries (a form change in addContact breaks the strip silently)');
  await removeContactWithLatch(alice.fingerprint, contact.id, readBack);
  assert.equal((await getAllContacts(alice.fingerprint)).some((c) => c.id === contact.id), false, 'the contact is gone');
  assert.equal((await rawIssued()).toLowerCase().includes(bob.fingerprint.toLowerCase()), false, 'the persisted row does not name them, in any letter case');
  assert.equal(await consumedOf('FoRMax'), 1, 'and their place stays used as a number');
});

/** A genuine reply from `who` whose claimed id is written as `claimed` (any spelling the key check accepts: capitals, separators, a 16+ hex prefix). */
async function replyFromAs(who: HybridRecipient, code: string, claimed: string): Promise<string> {
  assert.ok(isMintedInviteCode(code), `test code ${code} is not a code the relay mints (its alphabet has no O, I, l, 0 or 1), so the reply check would refuse it`);
  const signed = await buildJoinerResponse(
    { joinerFp: claimed, joinerEpoch: 0, joinerPubKeyArmored: who.publicKeyArmored, joinerName: 'Joiner', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: who.pqKemPublicKey, joinerPqSigPublicKey: who.pqSigPublicKey },
    who.privateKeyArmored,
    who.passphrase,
  );
  return encryptJoinerResponseClassicalFixture(signed, alice.publicKeyArmored);
}
const spellingsOf = (fp: string): string[] => [fp.toUpperCase(), (fp.match(/.{1,2}/g) || []).join(':'), fp.slice(0, 20), fp];
for (const path of ['decline', 'remove', 'block'] as const) {
  test(`D13 (${path}) ONE PERSON, FOUR SPELLINGS of their id on a link with places free: the first reply is one new joiner, the other three are redeliveries (no second arrival, no second place), the row holds ONE id (the one derived from the keys), and a ${path} leaves ${path === 'block' ? 'that one id, as turned away' : 'nothing of them in any spelling'}`, async () => {
    await fresh();
    await recordIssuedGrowCode(alice.fingerprint, 'SPLaxx', 5, 'remote');
    const spellings = spellingsOf(bob.fingerprint);
    const first = await pollReply(await replyFromAs(bob, 'SPLaxx', spellings[0]));
    assert.deepEqual(first, { result: 'new-joiner', arrival: true }, 'control: the first reply (in capitals) is a new joiner');
    const accepted = (await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.['SPLaxx']?.accepted;
    assert.deepEqual(accepted, [bob.fingerprint], 'the row holds the id derived from the keys, not the capitals the sender typed');
    for (const s of spellings.slice(1)) {
      assert.deepEqual(await pollReply(await replyFromAs(bob, 'SPLaxx', s)), { result: 'duplicate', arrival: false }, `the same person written as "${s.slice(0, 24)}" is a redelivery`);
    }
    assert.deepEqual((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.['SPLaxx']?.accepted, [bob.fingerprint], 'still one id on the row: no second spelling, no second place');
    if (path === 'decline') {
      await dismissGateArrival(alice.fingerprint, bob.fingerprint);
    } else {
      const arrival = await getGateArrival(alice.fingerprint, bob.fingerprint);
      assert.ok(arrival, 'control: the arrival exists');
      const contact = await admitGateArrival(alice.fingerprint, arrival!);
      if (path === 'remove') await removeContactWithLatch(alice.fingerprint, contact.id, bob.fingerprint);
      else await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {});
    }
    const raw = (await rawIssued()).toLowerCase();
    if (path === 'block') await turnedAwayOnce('SPLaxx', 'after the block: turned away, by one id');
    else for (const s of spellings) assert.equal(raw.includes(s.toLowerCase()), false, `after the ${path}, the stored row does not carry "${s.slice(0, 24)}" in any letter case`);
    assert.equal(await consumedOf('SPLaxx'), 1, 'and the one place stays used as a number');
  });
}

test('D14 the order does not matter, and a FULL link does not turn a redelivery into a "used up" reply: the plain id first, then the same person in capitals, on a link with places free and on a cap-1 link', async () => {
  for (const cap of [5, 1]) {
    await fresh();
    const code = cap === 5 ? 'QRDaxx' : 'QRDbxx';
    await recordIssuedGrowCode(alice.fingerprint, code, cap, 'remote');
    assert.deepEqual(await pollReply(await replyFromAs(bob, code, bob.fingerprint)), { result: 'new-joiner', arrival: true }, `control (cap ${cap}): the plain id is a new joiner`);
    const again = await pollReply(await replyFromAs(bob, code, bob.fingerprint.toUpperCase()));
    assert.deepEqual(again, { result: 'duplicate', arrival: false }, `cap ${cap}: the same person in capitals is a redelivery, never a second place and never counted as a reply to a full link`);
    assert.deepEqual((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code]?.accepted, [bob.fingerprint], `cap ${cap}: one id on the row`);
  }
});

// An older row keeps the spelling it was saved under. An add of today files a person under the full id, so the row comes in by the owner's own restore, which puts it back as it was.
const addContactSavedAs = (who: HybridRecipient, saved: string) => addContactFromProvenRestore(alice.fingerprint, { name: 'Joiner', email: '', fingerprint: saved, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
/** Bob's id written the way an old or imported contact may carry it. Called inside a test, after `before` has minted him. */
function bobSpelling(kind: 'upper' | 'colons' | 'short'): () => string {
  return () => (kind === 'upper' ? bob.fingerprint.toUpperCase() : kind === 'colons' ? (bob.fingerprint.match(/.{1,2}/g) || []).join(':') : bob.fingerprint.slice(0, 20));
}
const SPELLED = [['capitals', bobSpelling('upper')], ['colons', bobSpelling('colons')], ['shortened', bobSpelling('short')]] as const;
const acceptedOn = async (code: string): Promise<string[]> => ((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code] as { accepted?: string[] } | undefined)?.accepted ?? [];
async function rowHoldsNoSpellingOfBob(after: string): Promise<void> {
  const raw = (await rawIssued()).toLowerCase();
  for (const s of spellingsOf(bob.fingerprint)) assert.equal(raw.includes(s.toLowerCase()), false, `${after}: the row does not carry "${s.slice(0, 24)}" in any letter case`);
}

// REMOVE hands over the spelling the contact was saved under, on both screens.
for (const [label, saved] of SPELLED) {
  test(`D15 (remove, contact saved ${label}) the row names the person by the id their keys give: removing their only entry leaves nothing of them on the row in any spelling, in the same step`, async () => {
    await fresh();
    const spelled = saved();
    await recordIssuedGrowCode(alice.fingerprint, 'SVDaxx', 5, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, 'SVDaxx', bob.fingerprint); // what a reply leaves on the row (D13): the id derived from the keys
    const contact = await addContactSavedAs(bob, spelled);
    assert.equal(contact.fingerprint, spelled, 'control: the contact is stored under the other spelling');
    assert.notEqual(spelled, bob.fingerprint, 'control: it is not the plain id');
    assert.equal((await rawIssued()).includes(bob.fingerprint), true, 'control: the row names him by the plain id');
    await removeContactWithLatch(alice.fingerprint, contact.id, spelled);
    assert.equal((await getAllContacts(alice.fingerprint)).some((c) => c.id === contact.id), false, 'the contact is gone');
    await rowHoldsNoSpellingOfBob('after the remove');
    assert.equal(await consumedOf('SVDaxx'), 1, 'and the one place stays used as a number');
  });
}

// BLOCK: the Contacts screen hands over the id DERIVED from the keys, the map hands over the saved spelling.
for (const [label, saved] of SPELLED) {
  test(`D15 (block from the Contacts screen, given the derived id, contact saved ${label}) the person stays on the row only as turned away, by one id`, async () => {
    await fresh();
    await recordIssuedGrowCode(alice.fingerprint, 'SVBaxx', 5, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, 'SVBaxx', bob.fingerprint);
    await addContactSavedAs(bob, saved());
    const r = await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {});
    assert.equal(r.finished, true, 'the block finished');
    await turnedAwayOnce('SVBaxx', 'after the block');
  });
}
for (const [label, saved] of SPELLED.slice(0, 2)) {
  test(`D15 (block from the map, given the saved spelling, contact saved ${label}) the person stays on the row only as turned away, by one id`, async () => {
    await fresh();
    const spelled = saved();
    await recordIssuedGrowCode(alice.fingerprint, 'SVMaxx', 5, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, 'SVMaxx', bob.fingerprint);
    await addContactSavedAs(bob, spelled);
    const r = await setContactBlocked(alice.fingerprint, spelled, true, async () => {});
    assert.equal(r.finished, true, 'the block finished');
    await turnedAwayOnce('SVMaxx', 'after the block');
  });
}

test('D16 an OLD row that holds the saved spelling as well as the plain id: Block (derived id given) and Remove (saved spelling given) both take BOTH off, and each is one place used', async () => {
  for (const path of ['block', 'remove'] as const) {
    await fresh();
    const spelled = bob.fingerprint.toUpperCase();
    await recordIssuedGrowCode(alice.fingerprint, 'OLDaxx', 5, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, 'OLDaxx', bob.fingerprint);
    await recordAcceptedJoiner(alice.fingerprint, 'OLDaxx', spelled);
    const contact = await addContactSavedAs(bob, spelled);
    assert.deepEqual((await acceptedOn('OLDaxx')).sort(), [bob.fingerprint, spelled].sort(), `control (${path}): the row holds both`);
    if (path === 'block') await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {});
    else await removeContactWithLatch(alice.fingerprint, contact.id, spelled);
    assert.deepEqual(await acceptedOn('OLDaxx'), [], `${path}: neither is left`);
    assert.equal(await consumedOf('OLDaxx'), 2, `${path}: both places stay used as a number`);
  }
});

/** Runs `f` while every read of the contact book fails. The fault is lifted afterwards, whatever happens. */
async function withUnreadableBook<T>(f: () => Promise<T>, onlyFirst = false): Promise<{ result?: T; error?: unknown; hits: number }> {
  const proto = (globalThis as unknown as { IDBIndex: { prototype: { getAll: (this: IDBIndex, ...a: unknown[]) => IDBRequest } } }).IDBIndex.prototype;
  const realGetAll = proto.getAll;
  let hits = 0;
  proto.getAll = function (this: IDBIndex, ...a: unknown[]) {
    if (this.objectStore.name === 'contacts' && !(onlyFirst && hits > 0)) { hits++; throw new Error('read failed (test)'); }
    return realGetAll.apply(this, a);
  };
  try {
    return { result: await f(), hits };
  } catch (error) {
    return { error, hits };
  } finally {
    proto.getAll = realGetAll;
  }
}

test('D17a the release of a BLOCK reads the contact book WITHOUT a catch: when the read fails, the release rejects and the row is untouched; the retry releases', async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'RDFaxx', 5, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'RDFaxx', bob.fingerprint);
  await addContactSavedAs(bob, bob.fingerprint.toUpperCase());
  const failed = await withUnreadableBook(() => releaseAcceptedJoiner(alice.fingerprint, bob.fingerprint), true);
  assert.ok(failed.hits >= 1, 'control: the fault was hit');
  assert.match(String((failed.error as Error)?.message), /read failed/, 'the release does not swallow a failed read');
  assert.deepEqual(await acceptedOn('RDFaxx'), [bob.fingerprint], 'the row is untouched');
  assert.equal(await releaseAcceptedJoiner(alice.fingerprint, bob.fingerprint) > 0, true, 'the retry releases');
  await rowHoldsNoSpellingOfBob('after the retry');
});

test('D17b a BLOCK while the contact book cannot be read is never reported as finished, and leaves the id on the row; the retry finishes and takes it off (D9: a release that fails is unfinished, never skipped)', async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'RDBaxx', 5, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'RDBaxx', bob.fingerprint);
  await addContactSavedAs(bob, bob.fingerprint.toUpperCase());
  const during = await withUnreadableBook(() => setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {}));
  assert.ok(during.hits >= 1, 'control: the fault was hit');
  const finished = during.error === undefined ? (during.result as { finished: boolean }).finished : false; // a Block that throws is not finished either
  assert.equal(finished, false, 'not finished while the book cannot be read');
  assert.deepEqual(await acceptedOn('RDBaxx'), [bob.fingerprint], 'the id is still on the row');
  assert.equal((await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => {})).finished, true, 'the retry finishes');
  await turnedAwayOnce('RDBaxx', 'after the retry');
});

type RawSettingsRow = { key: string; value: { ciphertext?: unknown; [field: string]: unknown } };
async function rawSettingValue(key: string): Promise<RawSettingsRow | null> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise((res, rej) => {
      const q = db.transaction('settings', 'readonly').objectStore('settings').get(key);
      q.onsuccess = () => res((q.result ?? null) as RawSettingsRow | null);
      q.onerror = () => rej(q.error);
    });
  } finally { db.close(); }
}
async function putSettingValue(key: string, value: unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    await new Promise<void>((res, rej) => {
      const tx = db.transaction('settings', 'readwrite');
      tx.objectStore('settings').put({ key, value });
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  } finally { db.close(); }
}
async function corruptIssuedRow(): Promise<{ key: string; good: unknown; corruptText: string }> {
  const key = issuedRowKey();
  const row = await rawSettingValue(key);
  if (!row || typeof row.value.ciphertext !== 'string') throw new Error('control: the sealed issued-code row exists');
  const good = row.value;
  await putSettingValue(key, { ...good, ciphertext: 'AAAA' + row.value.ciphertext.slice(4) });
  const corrupt = await rawSettingValue(key);
  if (!corrupt) throw new Error('control: the corrupt row exists');
  return { key, good, corruptText: JSON.stringify(corrupt.value) };
}
async function restoreIssuedRow(good: unknown): Promise<void> {
  await putSettingValue(issuedRowKey(), good);
}

test('D18 a corrupt issued-code row does not stop BLOCK: latch/flag/suppression finish, the row stays byte-identical, and the next unlock repair releases the person when it opens again', async () => {
  await fresh();
  await storePQKeys(alice.fingerprint, pqBundleOf(alice)); // the unlock repair runs only for an owner this session verifies
  await recordIssuedGrowCode(alice.fingerprint, 'CRBaxx', 5, 'remote');
  const contact = await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'CRBaxx', bob.fingerprint);
  const corrupt = await corruptIssuedRow();

  const r = await setContactBlocked(alice.fingerprint, bob.fingerprint, true, async () => blockContactWithSets(alice.fingerprint, contact.id, bob.fingerprint));
  assert.equal(r.finished, true, 'the Block itself finishes: only the row-local release is deferred');
  assert.equal(r.inviteDeferred, true, 'and the screen can say that invite step is deferred, not silently call the whole act complete');
  assert.equal((await getContactByFingerprint(alice.fingerprint, bob.fingerprint))?.blocked, true, 'the block flag is in place');
  const held = await rawSettingValue(corrupt.key);
  assert.ok(held, 'the corrupt row is still present');
  assert.equal(JSON.stringify(held.value), corrupt.corruptText, 'the corrupt row is never overwritten or guessed away');

  await restoreIssuedRow(corrupt.good);
  lockSession();
  await initSessionKey('pw-removal-test');
  await turnedAwayOnce('CRBaxx', 'the unlock repair finishes the deferred release');
  assert.equal(await consumedOf('CRBaxx'), 1, 'the place is counted exactly once');
});

test('D19 a corrupt issued-code row does not stop REMOVE: the durable removal and contact delete finish, the row stays byte-identical, and the next unlock repair releases the person when it opens again', async () => {
  await fresh();
  await storePQKeys(alice.fingerprint, pqBundleOf(alice)); // the unlock repair runs only for an owner this session verifies
  await recordIssuedGrowCode(alice.fingerprint, 'CRMxxx', 5, 'remote');
  const contact = await addContactFor(bob);
  await recordAcceptedJoiner(alice.fingerprint, 'CRMxxx', bob.fingerprint);
  const corrupt = await corruptIssuedRow();

  const r = await removeContactWithLatch(alice.fingerprint, contact.id, bob.fingerprint);
  assert.equal(r.finished, true, 'the Remove itself finishes: only the row-local release is deferred');
  assert.equal(r.inviteDeferred, true, 'and the screen can say that invite step is deferred, not silently call the whole act complete');
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null, 'the contact is gone');
  const held = await rawSettingValue(corrupt.key);
  assert.ok(held, 'the corrupt row is still present');
  assert.equal(JSON.stringify(held.value), corrupt.corruptText, 'the corrupt row is never overwritten or guessed away');

  await restoreIssuedRow(corrupt.good);
  lockSession();
  await initSessionKey('pw-removal-test');
  assert.equal((await rawIssued()).includes(bob.fingerprint), false, 'the unlock repair finishes the deferred release');
  assert.equal(await consumedOf('CRMxxx'), 1, 'the place is counted exactly once');
});
