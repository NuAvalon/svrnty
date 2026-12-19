// src/lib/trust/joiner-removal-entries.test.ts
// One person can have SEVERAL entries in the contact book (an older build stored them under different spellings), and an entry's keys can be damaged. What the owner's Remove, Block and Decline do to the issued-code row then:
//   - Remove keeps the person on the row while another entry of them (the same id from READABLE keys) stays, so their reply again is still a redelivery and never a false "used up" reply; the last entry's removal takes them off.
//   - An entry whose keys can't be read is not "another entry" and never makes a Remove fail.
//   - Decline does not read the contact book: one damaged contact can't stop the owner from declining a stranger.
// The books here are written as an older build left them (raw rows, sealed by the unlock like any old book), because an add of today refuses to make a second row for one person.
// Run: npx tsx --test src/lib/trust/joiner-removal-entries.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '../sync/hybrid-test-fixture';
import {
  initSessionKey,
  lockSession,
  storeIdentity,
  storeKey,
  getAllContacts,
  recordIssuedGrowCode,
  recordAcceptedJoiner,
  loadIssuedCodeMap,
  getGateArrival,
} from '../identity/client-store';
import { acceptJoinerAtGate, dismissGateArrival } from './grow-gate';
import { removeContactWithLatch } from './block-latch-wiring';
import { buildJoinerResponse, isPendingJoiner, type PendingJoiner } from './joiner-response';
import { buildJoinerSeam } from '../sync/live-book-poll';
import { encryptJoinerResponseClassicalFixture } from '../messaging/seal-classical-fixture';
import { base64ToUint8 } from '../crypto/pq';
import { isMintedInviteCode } from '@/lib/invite/minted-code';

const PASS = 'pw-entries-test';
const ISSUED_KEY = 'issued_grow_codes';
let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient;
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
  carol = await mintHybridRecipient();
});
const O = () => alice.fingerprint;
const owner = () => ({ fingerprint: alice.fingerprint, publicKeyArmored: alice.publicKeyArmored, privateKeyArmored: alice.privateKeyArmored, passphrase: alice.passphrase });

async function openDb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function write(storeName: string, f: (o: IDBObjectStore) => void): Promise<void> {
  const d = await openDb();
  try {
    await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); f(t.objectStore(storeName)); t.oncomplete = () => res(); t.onabort = () => rej(t.error); });
  } finally {
    d.close();
  }
}
const rawPut = (v: unknown) => write('contacts', (o) => { o.put(v); });
async function rawRows(): Promise<Array<Record<string, unknown> & { id: string }>> {
  const d = await openDb();
  try {
    return await new Promise((res, rej) => { const q = d.transaction('contacts', 'readonly').objectStore('contacts').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  } finally {
    d.close();
  }
}
async function rawIssued(): Promise<string> {
  const d = await openDb();
  try {
    const rec = await new Promise<{ value?: string } | undefined>((res, rej) => { const r = d.transaction('settings', 'readonly').objectStore('settings').get(ISSUED_KEY); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    return rec?.value ?? '';
  } finally {
    d.close();
  }
}
async function relock(): Promise<void> {
  lockSession();
  await initSessionKey(PASS);
  await new Promise((r) => setTimeout(r, 200)); // the unlock's own migrations (it seals an old book) finish
}
/** A fresh device whose contact book is exactly `rows`, as an older build left them: raw rows that the unlock then seals. */
async function book(...rows: object[]): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeIdentity(O(), { name: 'owner' });
  await storeKey(O(), 'private-key-material', 'p');
  await relock();
  lockSession();
  for (const r of rows) await rawPut(r);
  await relock();
  assert.ok((await rawRows()).every((r) => typeof r.ciphertext === 'string'), 'CONTROL: every old row was sealed by the unlock');
}
const keysOf = (who: HybridRecipient) => ({ public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey });
const oldRow = (id: string, name: string, fingerprint: string, k: object) => ({ id, owner_fingerprint: O(), name, email: '', fingerprint, ...k, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' });
/** Keys that give no id: one of the post-quantum halves is damaged. */
const damaged = (who: HybridRecipient) => ({ ...keysOf(who), pq_kem_public_key: 'AAAA' });

const acceptedOn = async (code: string): Promise<string[]> => ((await loadIssuedCodeMap())[O()]?.[code] as { accepted?: string[] } | undefined)?.accepted ?? [];
const consumedOn = async (code: string): Promise<number> => ((await loadIssuedCodeMap())[O()]?.[code] as { consumed?: number } | undefined)?.consumed ?? 0;

/** who's genuine reply to `code`, sealed to alice. */
async function replyFrom(who: HybridRecipient, code: string): Promise<string> {
  assert.ok(isMintedInviteCode(code), `test code ${code} is not a code the relay mints (its alphabet has no O, I, l, 0 or 1), so the reply check would refuse it`);
  const signed = await buildJoinerResponse(
    { joinerFp: who.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: who.publicKeyArmored, joinerName: 'Joiner', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: who.pqKemPublicKey, joinerPqSigPublicKey: who.pqSigPublicKey },
    who.privateKeyArmored,
    who.passphrase,
  );
  return encryptJoinerResponseClassicalFixture(signed, alice.publicKeyArmored);
}
/** What the poll does with one reply (the shipped seam over the REAL loader's map): what it was classed as. */
async function classOf(blob: string): Promise<string> {
  const seam = buildJoinerSeam(owner() as never, await loadIssuedCodeMap());
  const r = await seam.verify(blob);
  if (r === null) return 'refused';
  return isPendingJoiner(r) ? 'new-joiner' : r.replay;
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

test('E1 TWO ENTRIES of one person on a FULL link (2 places, both used): removing one keeps them on the row, so their reply again is a redelivery and NOT a "used up" reply; removing the last entry takes every spelling off and the place stays used', async () => {
  await book(oldRow('1-plain', 'Bob', bob.fingerprint, keysOf(bob)), oldRow('2-caps', 'Bob typed', bob.fingerprint.toUpperCase(), keysOf(bob)));
  await recordIssuedGrowCode(O(), 'TWQaxx', 2, 'remote');
  await recordAcceptedJoiner(O(), 'TWQaxx', bob.fingerprint);
  await recordAcceptedJoiner(O(), 'TWQaxx', carol.fingerprint); // the link is full: both places are used
  const blob = await replyFrom(bob, 'TWQaxx');
  assert.equal(await classOf(blob), 'duplicate', 'control: before any removal their reply is a redelivery');
  await removeContactWithLatch(O(), '1-plain', bob.fingerprint);
  assert.equal((await getAllContacts(O())).some((c) => c.id === '1-plain'), false, 'control: one entry is gone');
  assert.equal((await getAllContacts(O())).some((c) => c.id === '2-caps'), true, 'control: the other stays');
  assert.deepEqual((await acceptedOn('TWQaxx')).sort(), [bob.fingerprint, carol.fingerprint].sort(), 'nothing was released while the other entry stays');
  assert.equal(await consumedOn('TWQaxx'), 0, 'no place was released');
  assert.equal(await classOf(blob), 'duplicate', 'their reply again is a redelivery: not "used up", so the owner is told nothing false');
  await removeContactWithLatch(O(), '2-caps', bob.fingerprint.toUpperCase());
  assert.equal((await getAllContacts(O())).length, 0, 'control: both entries are gone');
  assert.deepEqual(await acceptedOn('TWQaxx'), [carol.fingerprint], 'the last entry went: the person went, and only the other joiner is left');
  assert.equal(await consumedOn('TWQaxx'), 1, 'and their place stays used as a number');
  const raw = (await rawIssued()).toLowerCase();
  assert.equal(raw.includes(bob.fingerprint.toLowerCase()), false, 'the stored row names them in no spelling');
});

test('E2 an entry whose keys are DAMAGED, alone: the Remove goes through and the saved spelling it carries is released', async () => {
  await book(oldRow('1-bad', 'Bob', bob.fingerprint, damaged(bob)));
  await recordIssuedGrowCode(O(), 'BADaxx', 5, 'remote');
  await recordAcceptedJoiner(O(), 'BADaxx', bob.fingerprint);
  await removeContactWithLatch(O(), '1-bad', bob.fingerprint);
  assert.equal((await getAllContacts(O())).length, 0, 'the Remove went through');
  assert.deepEqual(await acceptedOn('BADaxx'), [], 'the spelling it carried is off the row');
  assert.equal(await consumedOn('BADaxx'), 1);
});

test('E3 a damaged entry BESIDE a good entry of the same person: removing the GOOD one takes the person off the row (the damaged entry is not "another entry")', async () => {
  await book(oldRow('1-good', 'Bob', bob.fingerprint, keysOf(bob)), oldRow('2-bad', 'Bob old', bob.fingerprint.toUpperCase(), damaged(bob)));
  await recordIssuedGrowCode(O(), 'GODaxx', 5, 'remote');
  await recordAcceptedJoiner(O(), 'GODaxx', bob.fingerprint);
  await removeContactWithLatch(O(), '1-good', bob.fingerprint);
  assert.equal((await getAllContacts(O())).some((c) => c.id === '1-good'), false, 'the good entry is gone');
  assert.deepEqual(await acceptedOn('GODaxx'), [], 'and the id went: a damaged entry does not keep it');
});

test('E4 the other way round: removing a DAMAGED entry (saved as the full id, in capitals) while a GOOD entry of that person stays leaves them on the row', async () => {
  await book(oldRow('1-good', 'Bob', bob.fingerprint, keysOf(bob)), oldRow('2-bad', 'Bob old', bob.fingerprint.toUpperCase(), damaged(bob))); // capitals: the index on the saved text is unique, and 64 characters once normalized is still the full id
  await recordIssuedGrowCode(O(), 'BADbxx', 5, 'remote');
  await recordAcceptedJoiner(O(), 'BADbxx', bob.fingerprint);
  await removeContactWithLatch(O(), '2-bad', bob.fingerprint.toUpperCase());
  assert.equal((await getAllContacts(O())).some((c) => c.id === '2-bad'), false, 'the damaged entry is gone');
  assert.deepEqual(await acceptedOn('BADbxx'), [bob.fingerprint], 'the person is still on the row: a readable entry of them stays');
  assert.equal(await consumedOn('BADbxx'), 0);
});

test('E6 a DAMAGED saved id is not another person: the removed entry has unreadable keys and a saved text that is Bob\'s 64 hex plus a foreign letter, and Bob\'s good entry stays: only the damaged text is released, Bob stays on the row (a loose cleaner would turn that text into Bob\'s id and keep the damaged text)', async () => {
  const damagedText = bob.fingerprint + 'Z'; // 65 characters: not an id, though dropping the foreign letter would leave Bob's
  await book(oldRow('1-good', 'Bob', bob.fingerprint, keysOf(bob)), oldRow('2-dmg', 'Bob damaged', damagedText, damaged(bob)));
  await recordIssuedGrowCode(O(), 'DMGaxx', 5, 'remote');
  await recordAcceptedJoiner(O(), 'DMGaxx', bob.fingerprint);
  await recordAcceptedJoiner(O(), 'DMGaxx', damagedText);
  assert.deepEqual((await acceptedOn('DMGaxx')).sort(), [bob.fingerprint, damagedText].sort(), 'control: the row holds both texts');
  await removeContactWithLatch(O(), '2-dmg', damagedText);
  assert.equal((await getAllContacts(O())).some((c) => c.id === '2-dmg'), false, 'the damaged entry is gone');
  assert.equal((await getAllContacts(O())).some((c) => c.id === '1-good'), true, 'control: the good entry stays');
  assert.deepEqual(await acceptedOn('DMGaxx'), [bob.fingerprint], 'the damaged text is released and Bob stays: it did not count as Bob');
  assert.equal(await consumedOn('DMGaxx'), 1, 'one place stays used for the released text');
});

test('E5 DECLINE does not read the contact book: with one contact whose sealed row is damaged, declining a stranger at the Gate still goes through and takes them off the row', async () => {
  await book(oldRow('1-bob', 'Bob', bob.fingerprint, keysOf(bob)));
  await recordIssuedGrowCode(O(), 'DECaxx', 1, 'remote');
  const codes = await loadIssuedCodeMap();
  assert.deepEqual(await acceptJoinerAtGate(O(), pendingFor(carol, 'DECaxx'), codes), { ignited: true }, 'control: carol is at the Gate');
  assert.ok(await getGateArrival(O(), carol.fingerprint), 'control: the arrival exists');
  const sealed = (await rawRows()).find((r) => r.id === '1-bob')!;
  await rawPut({ ...sealed, ciphertext: 'AAAA' }); // the sealed row can no longer be opened
  await assert.rejects(getAllContacts(O()), () => true, 'CONTROL: with that row damaged the book cannot be read as a whole');
  await dismissGateArrival(O(), carol.fingerprint);
  assert.equal(await getGateArrival(O(), carol.fingerprint), null, 'the arrival is gone');
  assert.equal((await rawIssued()).includes(carol.fingerprint), false, 'and she is off the row');
});
