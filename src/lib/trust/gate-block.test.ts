// src/lib/trust/gate-block.test.ts
// Block at the Gate. The owner blocks somebody who keeps coming to the Gate. It writes TODAY's hard Block by reusing the own-file Block road
// (addContactFromFile + blockPatch, then setContactBlocked: latch, flag, suppression); the person leaves the Gate in the commit of the Block.
// No new store, no new kind of block. A card whose id doesn't match its keys is refused before anything is written: a Block must never land on
// somebody else's id because a stranger claimed it at the Gate.
//
// Real client-store on fake IndexedDB, the real Gate, the real suppression record.
// Run: node --import tsx --test src/lib/trust/gate-block.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '../sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, getGateArrival, getAllContacts, getContactByFingerprint,
  getSuppressionRecord, setSuppressionRecord, writeVisibilityDefault, updateContact, addContact, addContactFromProvenRestore,
  AdmitBlockedError, loadIssuedCodeMap, readHeldAnswers, recordIssuedGrowCode,
} from '../identity/client-store';
import { readVisibility, readKnowChoice } from '@/lib/contacts/contact-visibility';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { subscribeContactChanges } from '@/lib/contacts/contact-events';
import { isContactBlocked } from '@/components/trust-actions/trust-actions';
import { admitPerson } from './admit-person';
import { acceptJoinerAtGate, buildAdmitRecord } from './grow-gate';
import { blockContactWithSets } from './block-latch-wiring';
import { admitWithVisibility, pendingVisibilityFor, recordPendingVisibility } from '@/lib/contacts/pending-visibility';
import type { JoinerCarriedPass } from './joiner-response';
import { blockGateArrival } from './gate-block';
import { emptySuppression } from './suppression';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([1, 2, 3].map(() => mintHybridRecipient())); });
const A = () => alice.fingerprint;
const arrivalOf = (p: HybridRecipient, over: Record<string, unknown> = {}) => ({ fingerprint: p.fingerprint, displayName: 'Gate Name', publicKeyArmored: p.publicKeyArmored, pqKemPublicKey: p.pqKemPublicKey, pqSigPublicKey: p.pqSigPublicKey, epoch: 0, inviteNonce: 'n', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound', ...over });

beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
  await setSuppressionRecord(alice.fingerprint, emptySuppression()); // what the unlock genesis writes on a real device (piece2-genesis.ts): an ABSENT record refuses every write, fail-closed
});

const rowsOf = async (p: HybridRecipient) => (await getAllContacts(A())).filter((r) => r.fingerprint === p.fingerprint);
const suppressed = async (p: HybridRecipient) => ((await getSuppressionRecord(A()))?.persons ?? []).includes(p.fingerprint);

for (const dflt of ['on', 'off', 'unset'] as const) {
  test(`T1 a new person, default ${dflt}: one row, blocked, hidden, with the Gate name, not the owner's answer; suppressed by durable id; gone from the Gate`, async () => {
    if (dflt !== 'unset') await writeVisibilityDefault(A(), { v: 1, value: dflt });
    await enqueueGateArrival(A(), arrivalOf(bob) as never);
    await blockGateArrival(A(), arrivalOf(bob) as never);
    const rows = await rowsOf(bob);
    assert.equal(rows.length, 1, 'exactly one row');
    assert.equal(isContactBlocked(rows[0]), true, 'blocked');
    assert.equal(readVisibility(rows[0].metadata), 'hidden', 'hidden');
    assert.notEqual(readKnowChoice(rows[0].metadata), 'shown', 'no answer given by a block');
    assert.equal(rows[0].name, 'Gate Name', 'the name the person gave at the Gate');
    assert.equal(await suppressed(bob), true, 'the suppression record holds the durable id');
    assert.equal(await getGateArrival(A(), bob.fingerprint), null, 'gone from the Gate');
  });

  test(`T6 Unblock afterwards, default ${dflt}: still hidden, never shown (the owner has not answered)`, async () => {
    if (dflt !== 'unset') await writeVisibilityDefault(A(), { v: 1, value: dflt });
    await enqueueGateArrival(A(), arrivalOf(bob) as never);
    await blockGateArrival(A(), arrivalOf(bob) as never);
    const row = (await getContactByFingerprint(A(), bob.fingerprint))!;
    await updateContact(row.id, (held) => blockPatch(held, false) as never);
    const after = (await getContactByFingerprint(A(), bob.fingerprint))!;
    assert.equal(isContactBlocked(after), false);
    assert.equal(readVisibility(after.metadata), 'hidden');
    assert.notEqual(readKnowChoice(after.metadata), 'shown');
  });
}

test('T2 somebody already in the book: no second row; that row is blocked; its visibility is not changed by the block', async () => {
  await addContact(A(), buildAdmitRecord(arrivalOf(bob, { displayName: 'Bob Real' }) as never, {}) as never);
  const before = (await getContactByFingerprint(A(), bob.fingerprint))!;
  await enqueueGateArrival(A(), arrivalOf(bob) as never); // the Gate name ('Gate Name') is whatever the arrival chose
  await blockGateArrival(A(), arrivalOf(bob) as never);
  const rows = await rowsOf(bob);
  assert.equal(rows.length, 1, 'no second row');
  assert.equal(rows[0].id, before.id, 'the same row');
  assert.equal(isContactBlocked(rows[0]), true);
  assert.equal(readVisibility(rows[0].metadata), readVisibility(before.metadata), 'visibility untouched by the block');
  assert.equal(rows[0].name, 'Bob Real', 'the name the owner holds is kept: a name chosen at the Gate never overwrites a contact');
  assert.equal(readKnowChoice(rows[0].metadata), readKnowChoice(before.metadata), 'the owner\'s answer is untouched');
  assert.equal(rows[0].public_key, before.public_key, 'keys untouched');
  assert.equal(await suppressed(bob), true);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null);
});

test('T3 the owner\'s own id at the Gate: refused, nothing written', async () => {
  await enqueueGateArrival(A(), arrivalOf(alice) as never);
  await assert.rejects(blockGateArrival(A(), arrivalOf(alice) as never));
  assert.equal((await getAllContacts(A())).length, 0);
  assert.equal(await suppressed(alice), false);
  assert.ok(await getGateArrival(A(), alice.fingerprint), 'still at the Gate');
});

test('T4 a contact who was admitted is not admitted after a Block at the Gate (the same check the mail path uses)', async () => {
  await addContact(A(), buildAdmitRecord(arrivalOf(bob) as never, {}) as never);
  assert.equal(admitPerson(await getAllContacts(A()), bob.fingerprint), true, 'control: admitted before the block');
  await enqueueGateArrival(A(), arrivalOf(bob) as never);
  await blockGateArrival(A(), arrivalOf(bob) as never);
  assert.equal(admitPerson(await getAllContacts(A()), bob.fingerprint), false);
});

test('T5b the block list is not written: it throws "unfinished"; they are blocked and off the Gate all the same, and a second Block finishes it with no second entry', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob) as never);
  const half = async (row: { id: string }): Promise<boolean> => { await blockContactWithSets(A(), row.id, bob.fingerprint); return false; };
  await assert.rejects(blockGateArrival(A(), arrivalOf(bob) as never, half), (e: unknown) => (e as { code?: string }).code === 'block-unfinished');
  assert.equal(isContactBlocked((await getContactByFingerprint(A(), bob.fingerprint))!), true);
  assert.equal(await suppressed(bob), false, 'control: the list has nothing yet');
  assert.equal(await getGateArrival(A(), bob.fingerprint), null);
  await blockGateArrival(A(), arrivalOf(bob) as never);
  assert.equal((await rowsOf(bob)).length, 1);
  assert.equal(await suppressed(bob), true);
});
test('T5c the Block fails before its commit: the entry is blocked already, the person still waits at the Gate, and an Admit of them is refused; a retry finishes it', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob) as never);
  await assert.rejects(blockGateArrival(A(), arrivalOf(bob) as never, async () => { throw new Error('planted: no latch'); }), /planted/);
  const waiting = await getGateArrival(A(), bob.fingerprint);
  assert.ok(waiting, 'still listed: the owner tries again');
  await assert.rejects(admitWithVisibility(waiting, false, { name: 'Bob', tags: [], notes: '' }, 'off', { answered: false }), AdmitBlockedError);
  await blockGateArrival(A(), arrivalOf(bob) as never);
  assert.equal((await rowsOf(bob)).length, 1, 'the retry adds no second entry');
  assert.equal(isContactBlocked((await rowsOf(bob))[0]), true);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null);
});
test('T9 a card whose id is somebody else\'s (carol\'s id, bob\'s keys): refused, nothing written, carol is NOT blocked', async () => {
  const forged = arrivalOf(bob, { fingerprint: carol.fingerprint });
  await enqueueGateArrival(A(), forged as never);
  await assert.rejects(blockGateArrival(A(), forged as never), (e: unknown) => (e as { code?: string; reason?: string }).code === 'contact-refused' && (e as { reason?: string }).reason === 'binding');
  assert.equal((await getAllContacts(A())).length, 0, 'no row');
  assert.equal(await suppressed(carol), false, 'carol is not suppressed');
  assert.equal(await suppressed(bob), false);
});

test('T9b the same forged card when carol is already in the book: carol\'s row is NOT blocked', async () => {
  await addContact(A(), buildAdmitRecord(arrivalOf(carol) as never, {}) as never);
  const forged = arrivalOf(bob, { fingerprint: carol.fingerprint });
  await enqueueGateArrival(A(), forged as never);
  await assert.rejects(blockGateArrival(A(), forged as never));
  assert.equal(isContactBlocked((await getContactByFingerprint(A(), carol.fingerprint))!), false);
  assert.equal(await suppressed(carol), false);
});

test('T7 (source) no new store, settings key or block field: it reuses the own-file Block ports', () => {
  const src = readFileSync(new URL('./gate-block.ts', import.meta.url), 'utf8');
  assert.ok(src.includes('blockedPortsFor'), 'the own-file Block road');
  assert.ok(src.includes('verifiedFingerprintOf'), 'the card is checked against its keys');
  for (const banned of ['objectStore(', 'settings', 'txGet', 'txPut', 'sealedCommit', 'blocked:', 'block_kind', 'soft_block', 'removeGateArrival(', 'addContact(']) {
    assert.equal(src.includes(banned), false, `gate-block.ts must not use ${banned}`);
  }
});

test('T10 the words, byte for byte; the title clamps the name the arrival gave', async () => {
  const { GATE_COPY, gateBlockConfirmTitle } = await import('./grow-gate');
  assert.equal(GATE_COPY.block, 'Block');
  assert.equal(GATE_COPY.blockConfirmLine, "They'll be blocked and hidden. To undo it, open them in your contacts and choose Unblock.");
  assert.equal(GATE_COPY.blockCancel, 'Cancel');
  assert.equal(gateBlockConfirmTitle('Bob'), 'Block "Bob"?', 'quoted, like the switch lines');
  assert.equal(gateBlockConfirmTitle(''), 'Block this person?');
  assert.equal(gateBlockConfirmTitle('\u200b '), 'Block this person?', 'a name that shows nothing');
  assert.equal(gateBlockConfirmTitle('Cleo? Admit instead. Block'), 'Block "Cleo? Admit instead. Block"?', 'a name that is a sentence stays inside the quotes');
  assert.ok(!gateBlockConfirmTitle('a\u202eb').includes('\u202e'), 'bidi controls go');
  assert.equal(gateBlockConfirmTitle('x" then "y'), "Block \"x' then 'y\"?", 'a quote in the name cannot close ours');
  const { visibilitySwitchFill } = await import('@/components/contacts/visibility-switch-copy');
  for (const n of ['Bob', '', '\u200b', 'a\u202eb', 'x"y', 'Cleo? Admit instead. Block', 42]) assert.equal(gateBlockConfirmTitle(n), visibilitySwitchFill('Block {name}?', n), `filled like the switch: ${JSON.stringify(n)}`);
});

test('T11 somebody in the book under another spelling of the same id (capitals): still one row, THAT row, blocked; the person is not admitted', async () => {
  const upper = { ...buildAdmitRecord(arrivalOf(bob, { displayName: 'Bob Upper' }) as never, {}), fingerprint: bob.fingerprint.toUpperCase() };
  // An older row keeps the spelling it was saved under. An add of today files a person under the full id, so the row comes in by the owner's own restore, which puts it back as it was.
  await addContactFromProvenRestore(A(), upper as never);
  const all0 = await getAllContacts(A());
  assert.equal(all0.length, 1, 'control: one row');
  const storedAs = all0[0].fingerprint;
  assert.notEqual(storedAs, bob.fingerprint, 'control: the store kept the other spelling, so the lookup by the verified spelling really misses it');
  assert.equal(admitPerson(all0, bob.fingerprint), true, 'control: admitted before');
  await enqueueGateArrival(A(), arrivalOf(bob) as never);
  await blockGateArrival(A(), arrivalOf(bob) as never);
  const all = await getAllContacts(A());
  assert.equal(all.length, 1, 'no second row for the same person');
  assert.equal(all[0].id, all0[0].id, 'the existing row');
  assert.equal(all[0].fingerprint, storedAs, 'its spelling is kept');
  assert.equal(all[0].name, 'Bob Upper', 'its name is kept');
  assert.equal(isContactBlocked(all[0]), true, 'and it is blocked');
  assert.equal(admitPerson(all, bob.fingerprint), false, 'the person is not admitted');
  assert.equal(await suppressed(bob), true);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null);
});

const bytesOf = (b64: string) => new Uint8Array(Buffer.from(b64, 'base64'));
const hx = (n: number, bytes: number) => n.toString(16).padStart(2, '0').repeat(bytes);
const link = (n: number): JoinerCarriedPass => ({ pass: hx(n, 32), passId: hx(n, 16), seq: n, mailboxId: 'mbx2_' + hx(n + 64, 32), pairKey: hx(n + 128, 32) });
const answers = (who: HybridRecipient, invite: string, carriedPass?: JoinerCarriedPass) => acceptJoinerAtGate(A(), {
  fingerprint: who.fingerprint, epoch: 0, publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: bytesOf(who.pqKemPublicKey), pqSigningPublicKey: bytesOf(who.pqSigPublicKey), displayName: 'Bob', inviteNonce: invite,
  ts: '2026-12-26T00:00:00.000Z', ...(carriedPass ? { carriedPass } : {}),
}, {});
const waiting = async (who: HybridRecipient) => (await getGateArrival(A(), who.fingerprint))!;

test('T12 through the real Gate: one place on the invite, the held link gone, and neither the old invite nor a new one brings them back; the next person still gets in', async () => {
  for (const c of ['i1', 'i2']) await recordIssuedGrowCode(A(), c, 2);
  await answers(bob, 'i1', link(1));
  const before = await readHeldAnswers(A());
  assert.equal(before.state === 'ok' && before.value.some((e) => e.peer === bob.fingerprint), true, 'control: their link is held');
  await blockGateArrival(A(), await waiting(bob));
  const after = await readHeldAnswers(A());
  assert.equal(after.state === 'ok' && after.value.some((e) => e.peer === bob.fingerprint), false, 'nothing of the link stays');
  const place = async (c: string) => { const e = (await loadIssuedCodeMap(A()))[A()][c]; return [e.accepted, e.consumed ?? 0, e.turnedAway ?? []]; };
  assert.deepEqual(await place('i1'), [[], 1, [bob.fingerprint]]);
  for (const c of ['i1', 'i2', 'i2']) assert.equal(await answers(bob, c, link(2)), null);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null, 'they never come back to the Gate');
  assert.deepEqual([await place('i1'), await place('i2')], [[[], 1, [bob.fingerprint]], [[], 1, [bob.fingerprint]]], 'one place each, however often');
  assert.deepEqual(await answers(carol, 'i1'), { ignited: true });
});
test('T13 the switch saved for them at the Gate goes too', async () => {
  await recordIssuedGrowCode(A(), 'i1', 2);
  await answers(bob, 'i1');
  const a = await waiting(bob);
  await recordPendingVisibility(a, true, 'none');
  assert.equal(await pendingVisibilityFor(a), 'on', 'control: it is saved');
  await blockGateArrival(A(), a);
  assert.equal(await pendingVisibilityFor(a), 'none');
});
test('T14 an older identity with no block list: the Block at the Gate makes the list, with this person on it', async () => {
  await new Promise<void>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => { const t = r.result.transaction('settings', 'readwrite'); t.objectStore('settings').delete(`suppression:${A()}`); t.oncomplete = () => { r.result.close(); res(); }; t.onabort = () => rej(t.error); }; r.onerror = () => rej(r.error); });
  assert.equal(await getSuppressionRecord(A()), null, 'control: no list');
  await enqueueGateArrival(A(), arrivalOf(bob) as never);
  await blockGateArrival(A(), arrivalOf(bob) as never);
  assert.equal(await suppressed(bob), true);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null);
});
test('T15 the owner\'s own card in their book: a Block at the Gate still never lands on the owner', async () => {
  await addContact(A(), buildAdmitRecord(arrivalOf(alice) as never, {}) as never);
  await assert.rejects(blockGateArrival(A(), arrivalOf(alice) as never));
  assert.equal(isContactBlocked((await getContactByFingerprint(A(), alice.fingerprint))!), false);
  assert.equal(await suppressed(alice), false);
});
test('T16 the other screens hear of it, after a finished Block and after one that failed half way', async () => {
  const heard: string[][] = [];
  const stop = subscribeContactChanges((c) => { heard.push([...(c?.ids ?? [])]); });
  try {
    for (const finish of [async () => { throw new Error('planted'); }, undefined]) {
      heard.length = 0;
      await blockGateArrival(A(), arrivalOf(bob) as never, finish).catch(() => {});
      const { id } = (await getContactByFingerprint(A(), bob.fingerprint))!;
      assert.ok(heard.some((ids) => ids.includes(id)));
    }
  } finally {
    stop();
  }
});
for (const [how, spell] of [['in capitals', (f: string) => f.toUpperCase()], ['cut to its first 16 characters', (f: string) => f.slice(0, 16)]] as const) {
  test(`T17 a card with the right keys and its id ${how}: refused, and nothing is written, so no Block is left half done under a spelling the list can't hold`, async () => {
    await assert.rejects(blockGateArrival(A(), arrivalOf(bob, { fingerprint: spell(bob.fingerprint) }) as never), (e: unknown) => (e as { code?: string }).code === 'contact-refused');
    assert.deepEqual([(await getAllContacts(A())).length, await suppressed(bob)], [0, false]);
  });
}
