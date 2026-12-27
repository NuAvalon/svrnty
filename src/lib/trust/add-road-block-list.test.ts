// src/lib/trust/add-road-block-list.test.ts
// Adding somebody by hand or from a card asks the owner's block list, inside the commit that would add them; Unblock beside the refusal; and every Unblock writes the list first, then the flag.
// The real client-store on fake-indexeddb (a test double: real-browser behaviour is not covered here), the real Block, Remove and Unblock. The screens are pinned at the end by their source.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  AddBlockedError, AdmitBlockedError, ContactAlreadyHere, addContact, addContactByHand, blockStanding, getAllContacts, getContactByFingerprint, initSessionKey, refuseIfBlocked, lockSession, setActiveFingerprint, storeKey, unblockPerson,
  getSuppressionRecord, updateSuppressionRecord, knowViewerPassSettled,
} from '@/lib/identity/client-store';
import { readKnowChoice, readKnowOrigin, readVisibility } from '@/lib/contacts/contact-visibility';
import { contactFailureMessage } from '@/components/contact-management-copy';
import { allowedRowShouldExist } from '@/lib/sync/allowed-sync';
import { consentFromRecord } from '@/lib/contacts/share-settings-patch';
import { fingerprintMatchesKey } from '@/lib/identity/fingerprint';
import { decideGenesisInit } from './piece2-genesis';
import { applyBlockSuppression } from './block-suppression';
import { ADD_BLOCK_COPY, UnblockUnfinishedError, acceptBlockedMessage, addBlockedMessage } from './block-list-error';
import { afterUnblock } from './unblock-before-adding';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked, unblockBeforeAdding } from './block-latch-wiring';

let me: HybridRecipient; let bob: HybridRecipient; let eve: HybridRecipient;
before(async () => { [me, bob, eve] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const PASS = 'session-pass';
const fresh = async (list = true) => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeKey(me.fingerprint, me.privateKeyArmored, me.passphrase);
  await setActiveFingerprint(me.fingerprint);
  if (list) await updateSuppressionRecord(me.fingerprint)(decideGenesisInit); // the empty list a new identity starts with
};
beforeEach(() => fresh());

const O = () => me.fingerprint;
const card = (who: HybridRecipient) => ({ name: 'Bob', email: '', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'unverified' as const });
const add = async (who = bob, c: Record<string, unknown> = {}) => {
  const heard: string[] = [];
  const row = await addContactByHand(O(), { ...card(who), ...c } as never, (why) => heard.push(why));
  return { row, heard };
};
const old = (who = bob) => addContact(O(), card(who) as never);
const block = async (id: string, who = bob) => { assert.equal((await setContactBlocked(O(), who.fingerprint, true, () => blockContactWithSets(O(), id, who.fingerprint))).finished, true); await knowViewerPassSettled(O()); };
const unblock = (id: string, flag: () => Promise<void> = () => unblockPerson(O(), id), who = bob) => setContactBlocked(O(), who.fingerprint, false, flag);
// The Remove starts the viewer clearing pass in the background; the setup waits for it, so a snapshot sees only what the add does.
const removedOnly = async (who = bob) => { const c = await old(who); await removeContactWithLatch(O(), c.id, who.fingerprint); await knowViewerPassSettled(O()); };
const blockedAndGone = async (who = bob) => { const c = await old(who); await block(c.id, who); await removeContactWithLatch(O(), c.id, who.fingerprint); await knowViewerPassSettled(O()); };
const kind = async (who = bob) => { const s = await blockStanding(O(), who.fingerprint); return [s.kind, s.latch]; };
const refused = (standing: string) => (e: unknown) => e instanceof AddBlockedError && e.standing === standing && e.person === bob.fingerprint;

async function db<T>(store: string, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await new Promise<T>((res, rej) => { const t = d.transaction(store, 'readwrite'); const q = f(t.objectStore(store)); t.oncomplete = () => res(q.result); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
const everything = async () => JSON.stringify([await db('contacts', (s) => s.getAll()), await db('settings', (s) => s.getAll())]);
const contactsCount = async () => (await getAllContacts(O())).length;
async function listRow(): Promise<{ key: string }> {
  const row = (await db('settings', (s) => s.getAll()) as Array<{ key: string }>).find((r) => r.key.includes('suppression') && r.key.includes(O()));
  assert.ok(row, 'control: there is a list');
  return row;
}
const damageList = async () => { const row = await listRow(); await db('settings', (s) => s.put({ ...row, value: { broken: true } })); };
const emptyList = async () => { const { key } = await listRow(); await db('settings', (s) => s.put({ key, value: null })); };
const dropList = async () => { const { key } = await listRow(); await db('settings', (s) => s.delete(key)); };
/** Runs `between` once, inside the add's own work, at its first sealing. */
async function during<T>(between: () => Promise<unknown>, run: () => Promise<T>): Promise<T> {
  const real = globalThis.crypto.subtle.encrypt.bind(globalThis.crypto.subtle);
  let hit = false;
  (globalThis.crypto.subtle as { encrypt: unknown }).encrypt = async (...a: Parameters<typeof real>) => { if (!hit) { hit = true; await between(); } return real(...a); };
  try { return await run(); } finally { (globalThis.crypto.subtle as { encrypt: unknown }).encrypt = real; assert.equal(hit, true, 'control: it landed inside'); }
}

// ---------------------------------------------------------------- the add asks

test('R1 blocked, then removed: the add is refused with the agreed sentence, and nothing at all is written', async () => {
  await blockedAndGone();
  const before = await everything();
  const e = await add().then(() => null, (x: unknown) => x);
  assert.ok(refused('on-list')(e));
  assert.equal(await everything(), before);
  const line = "You can't add this person. They were blocked previously. Unblock them before you add them again.";
  assert.deepEqual([addBlockedMessage(e), contactFailureMessage(e, 'add'), contactFailureMessage(e, 'import')], [line, line, line]);
});

test('R2 another spelling of the id on the card changes nothing: the keys say who it is', async () => {
  await blockedAndGone();
  const spelled = bob.fingerprint.toUpperCase().match(/.{4}/g)!.join(' ');
  await assert.rejects(add(bob, { fingerprint: spelled }), (e: unknown) => e instanceof AddBlockedError);
  assert.equal(await contactsCount(), 0);
});

test('R3 only removed: added as before, private and unanswered, by the hand road; the latch stays and nothing is said', async () => {
  await removedOnly();
  assert.deepEqual(await kind(), ['clear', 'removed'], 'control');
  const { row, heard } = await add();
  assert.deepEqual([readKnowChoice(row.metadata), readVisibility(row.metadata), readKnowOrigin(row.metadata), heard], ['pending', 'hidden', 'hand', []]);
  assert.deepEqual(await kind(), ['clear', 'removed']);
});

test('R4 still in the book and blocked: refused as blocked, not as "already here", and the row is what it was', async () => {
  const c = await old();
  await block(c.id);
  const before = await everything();
  await assert.rejects(add(), refused('on-list'));
  assert.equal(await everything(), before);
});

test('R5 still in the book and open: "already here", also when the list can\'t be asked and they were removed once', async () => {
  await removedOnly();
  await add();
  await assert.rejects(add(), ContactAlreadyHere);
  await damageList();
  assert.deepEqual(await kind(), ['cannot-tell', 'removed'], 'control');
  await assert.rejects(add(), ContactAlreadyHere);
});

for (const [name, spoil] of [['a damaged list', () => damageList()], ['no list', () => dropList()]] as const) {
  test(`R5b ${name} and a contact whose own entry says blocked: the Block's sentence, not "already here" and not the can't-tell line`, async () => {
    const c = await old();
    await block(c.id);
    await spoil();
    const before = await everything();
    await assert.rejects(add(), refused('on-list'));
    assert.equal(await everything(), before);
  });
  test(`R5c ${name} and an open contact who was removed once: "already here", and nothing of the card is merged into the entry`, async () => {
    await removedOnly();
    await addContact(O(), { ...card(bob), email: '' } as never);
    await spoil();
    assert.deepEqual(await kind(), ['cannot-tell', 'removed'], 'control');
    const before = await everything();
    await assert.rejects(add(bob, { name: 'Another name', email: 'new@example.org', mailbox_id: 'mbx-new', notes: 'from the card' }), ContactAlreadyHere);
    assert.equal(await everything(), before);
  });
}

for (const [name, spoil, standing, refusedLine, addedLine] of [
  ['a damaged list', damageList, 'cannot-tell', ADD_BLOCK_COPY.cannotTell, 'cannot-tell'],
  ['no list', dropList, 'no-list', ADD_BLOCK_COPY.noList, 'no-list'],
] as const) {
  test(`R6 ${name}, and they were blocked or removed here before: refused with its own words, nothing written`, async () => {
    await removedOnly();
    await spoil();
    const before = await everything();
    const e = await add().then(() => null, (x: unknown) => x);
    assert.ok(refused(standing)(e));
    assert.equal(addBlockedMessage(e), refusedLine);
    assert.equal(await everything(), before);
  });
  test(`R7 ${name}, and nothing here says they were ever blocked or removed: added, and the caller hears why nobody could be asked`, async () => {
    await spoil();
    const { heard } = await add();
    assert.deepEqual([heard, await contactsCount()], [[addedLine], 1]);
  });
}

test('R8 a Block that lands between the look and the write: refused, no entry', async () => {
  await assert.rejects(during(() => applyBlockSuppression(O(), bob.fingerprint, true), () => add()), refused('on-list'));
  assert.equal(await contactsCount(), 0);
});

test('R9 an Unblock that lands there after a refusal: the next add goes through; somebody else is never held up', async () => {
  await blockedAndGone();
  await add(eve);
  await assert.rejects(add(), refused('on-list'));
  await applyBlockSuppression(O(), bob.fingerprint, false);
  await add();
  assert.equal(await contactsCount(), 2);
});

test('R10 no keys at all: no id, so nothing is asked and nothing is said, whatever the list', async () => {
  await damageList();
  const { heard } = await add(bob, { fingerprint: '', public_key: '', pq_kem_public_key: undefined, pq_sig_public_key: undefined });
  assert.deepEqual([heard, await contactsCount()], [[], 1]);
});

test('R11 a lock during the look is an error, never "can\'t tell", and nothing is written', async () => {
  await blockedAndGone();
  const real = globalThis.crypto.subtle.decrypt.bind(globalThis.crypto.subtle);
  let hit = false;
  (globalThis.crypto.subtle as { decrypt: unknown }).decrypt = async (...a: Parameters<typeof real>) => { if (!hit) { hit = true; lockSession(); } return real(...a); };
  try { await assert.rejects(add(), (e: unknown) => !(e instanceof AddBlockedError)); } finally { (globalThis.crypto.subtle as { decrypt: unknown }).decrypt = real; }
  assert.equal(hit, true);
  await initSessionKey(PASS);
  assert.equal(await contactsCount(), 0);
});

test('R12 an entry whose keys give no id, filed under this person and blocked: the add is refused, and the entry is what it was', async () => {
  const row = { id: 't3', owner_fingerprint: O(), name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: 'AAAA', pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z', blocked: true };
  await db('contacts', (s) => s.put(row));
  await assert.rejects(add(), refused('on-list')); // the first write to an old book seals it; from here on nothing may change
  assert.deepEqual([(await getSuppressionRecord(O()))!.persons, await contactsCount()], [[], 1], 'control: the entry alone says it, the list names nobody');
  const before = await everything();
  await assert.rejects(add(), refused('on-list'));
  assert.equal(await everything(), before);
  // The Unblock beside the refusal reaches this entry too, so its advice leads out: afterwards the add is never refused by the list again.
  assert.equal((await unblockBeforeAdding(O(), bob.fingerprint)).end, 'done');
  assert.deepEqual([(await kind())[0], (await getAllContacts(O())).filter((c) => (c as { blocked?: boolean }).blocked === true).length], ['clear', 0]);
  const after = await add().then(() => 'added', (e: unknown) => (e instanceof ContactAlreadyHere ? 'here' : String(e)));
  assert.equal(after, 'added', 'the entry with unreadable keys is not this person\'s contact, so the card makes a new one');
});

test('R12b the same entry filed under only the start of the id: the block on it still holds', async () => {
  const row = { id: 't3b', owner_fingerprint: O(), name: 'Bob', email: '', fingerprint: bob.fingerprint.slice(0, 32), public_key: bob.publicKeyArmored, pq_kem_public_key: 'AAAA', pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z', blocked: true };
  await db('contacts', (s) => s.put(row));
  await assert.rejects(add(), refused('on-list')); // the first write to an old book seals it
  assert.deepEqual([(await getSuppressionRecord(O()))!.persons, await contactsCount()], [[], 1], 'control: the entry alone says it, the list names nobody');
  const before = await everything();
  await assert.rejects(add(), refused('on-list'));
  assert.equal(await everything(), before);
});
test('R13 a phone that never had a list, and somebody only removed on it: refused as "no list", because nothing here tells a Remove from a Block', async () => {
  await fresh(false);
  await removedOnly();
  assert.deepEqual(await kind(), ['cannot-tell', 'removed']);
  await assert.rejects(add(), refused('no-list'));
});

test('R14 a list that lost its value is a damaged one, not "no list"', async () => {
  await removedOnly();
  await emptyList();
  await assert.rejects(add(), refused('cannot-tell'));
});

test('R15 the question a card asks before it touches an entry: blocked in the book or on the list = refused; open, unknown, or a list that can\'t be asked = it goes on; nothing is written', async () => {
  await refuseIfBlocked(O(), card(bob));
  const c = await old();
  await refuseIfBlocked(O(), card(bob));
  await block(c.id);
  const before = await everything();
  await assert.rejects(refuseIfBlocked(O(), card({ ...bob, fingerprint: bob.fingerprint.toUpperCase() } as HybridRecipient)), refused('on-list'));
  assert.equal(await everything(), before);
  await unblock(c.id);
  await damageList();
  await refuseIfBlocked(O(), card(bob));
});

for (const [name, spelled, stored] of [
  ['a slash inside the full id', (f: string) => `${f.slice(0, 32)}/${f.slice(32)}`, (f: string) => f],
  ['only the first 20 characters, and an old entry stored the same way', (f: string) => f.slice(0, 20), (f: string) => f.slice(0, 20)],
] as const) test(`R16 the id as the card writes it decides nothing (${name}): the look-up would find the blocked entry, so the question must refuse`, async () => {
  await db('contacts', (s) => s.put({ ...card(bob), id: 'b1', owner_fingerprint: O(), fingerprint: stored(bob.fingerprint), trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z', blocked: true }));
  const written = { ...card(bob), fingerprint: spelled(bob.fingerprint) };
  assert.equal(await fingerprintMatchesKey(written.fingerprint, written.public_key, { kem_public_key: written.pq_kem_public_key, sig_public_key: written.pq_sig_public_key }), true, 'control: the card check accepts it');
  assert.ok(await getContactByFingerprint(O(), written.fingerprint), 'control: the look-up finds the entry');
  await assert.rejects(refuseIfBlocked(O(), written), refused('on-list'));
});

test('R17 a card whose keys give no id is refused as a card that doesn\'t fit, never passed over', async () => {
  await assert.rejects(refuseIfBlocked(O(), { ...card(bob), pq_kem_public_key: 'AAAA' }), (e: unknown) => (e as { reason?: string }).reason === 'binding');
});

// ---------------------------------------------------------------- Unblock, right there

test('U1 only the list names them: Unblock takes them off it, makes no entry, keeps the latch; then the add works, and a lock and an unlock change nothing', async () => {
  await blockedAndGone();
  assert.deepEqual(await unblockBeforeAdding(O(), bob.fingerprint), { end: 'done', inContacts: false });
  assert.deepEqual([await kind(), await contactsCount()], [['clear', 'removed'], 0]);
  lockSession(); await initSessionKey(PASS);
  assert.deepEqual(await kind(), ['clear', 'removed']);
  const { row } = await add();
  assert.deepEqual([readKnowChoice(row.metadata), readVisibility(row.metadata)], ['pending', 'hidden']);
});

test('U2 a blocked entry: the same tap is the ordinary Unblock, list and flag', async () => {
  const c = await old();
  await block(c.id);
  assert.deepEqual(await unblockBeforeAdding(O(), bob.fingerprint), { end: 'done', inContacts: true });
  assert.equal((await kind())[0], 'clear');
  assert.notEqual((await getContactByFingerprint(O(), bob.fingerprint) as { blocked?: boolean }).blocked, true);
  await assert.rejects(add(), ContactAlreadyHere);
});

test('U3 the list write doesn\'t land: nothing has changed, it is said, the add is still refused, and a second tap works', async () => {
  await blockedAndGone();
  const before = await everything();
  const put = IDBObjectStore.prototype.put;
  IDBObjectStore.prototype.put = function () { throw new Error('disk'); } as never;
  let end: string;
  try { ({ end } = await unblockBeforeAdding(O(), bob.fingerprint)); } finally { IDBObjectStore.prototype.put = put; }
  assert.equal(end, 'unchanged');
  assert.equal(await everything(), before);
  await assert.rejects(add(), refused('on-list'));
  assert.deepEqual(await unblockBeforeAdding(O(), bob.fingerprint), { end: 'done', inContacts: false });
});

test('U4 the contact screen\'s Unblock, list write failing: the flag stays, so the contact still says blocked; a second one works', async () => {
  const c = await old();
  await block(c.id);
  const put = IDBObjectStore.prototype.put;
  let flag = 0;
  IDBObjectStore.prototype.put = function () { throw new Error('disk'); } as never;
  let r: Awaited<ReturnType<typeof unblock>>;
  try { r = await unblock(c.id, async () => { flag++; }); } finally { IDBObjectStore.prototype.put = put; }
  assert.deepEqual([r.finished, r.unblock, flag], [false, 'unchanged', 0]);
  assert.equal((await getContactByFingerprint(O(), bob.fingerprint) as { blocked?: boolean }).blocked, true);
  assert.deepEqual(await unblock(c.id), { finished: true, unblock: 'done' });
});

test('U5 the flag write fails after the list write: said as still blocked, and they are; the second tap finishes', async () => {
  const c = await old();
  await block(c.id);
  let listed: boolean | null = null;
  const r = await unblock(c.id, async () => { listed = (await getSuppressionRecord(O()))!.persons.includes(bob.fingerprint); throw new Error('no'); }); // a contact lock that times out ends here, too
  assert.equal(listed, false, 'the list was written BEFORE the step that can time out, so "still blocked" is the flag\'s doing');
  assert.deepEqual([r.finished, r.unblock], [false, 'still-blocked']);
  assert.equal((await kind())[0], 'on-list', 'by the flag');
  assert.deepEqual(await unblock(c.id), { finished: true, unblock: 'done' });
  assert.equal((await kind())[0], 'clear');
});

test('U6 no list on this phone: a contact blocked by its flag alone can be unblocked, and that is finished', async () => {
  const c = await old();
  await block(c.id);
  await dropList();
  assert.deepEqual(await unblock(c.id), { finished: true, unblock: 'done' });
  assert.notEqual((await getContactByFingerprint(O(), bob.fingerprint) as { blocked?: boolean }).blocked, true);
});

test('U7 a damaged list: the flag goes, but it is not finished, and somebody new with a latch is still refused', async () => {
  const c = await old();
  await block(c.id);
  await damageList();
  assert.deepEqual(await unblock(c.id), { finished: false, unblock: 'unchecked' });
  assert.notEqual((await getContactByFingerprint(O(), bob.fingerprint) as { blocked?: boolean }).blocked, true);
  assert.equal((await kind())[0], 'cannot-tell');
});

test('U8 a list that lost its value: the flag goes, but it is never called finished', async () => {
  const c = await old();
  await block(c.id);
  await emptyList();
  assert.deepEqual(await unblock(c.id), { finished: false, unblock: 'unchecked' });
});

test('U9 an Unblock beside the add gives nothing back at the relay: the person\'s consent allows no row there, before and after', async () => {
  const c = await old();
  await block(c.id);
  const allows = async () => allowedRowShouldExist(consentFromRecord((await getContactByFingerprint(O(), bob.fingerprint))! as never));
  assert.equal(await allows(), false);
  assert.equal((await unblockBeforeAdding(O(), bob.fingerprint)).end, 'done');
  assert.equal(await allows(), false);
});

for (const own of [false, true]) test(`U10 an old blocked entry that names Eve AND Bob (Bob ${own ? 'has a blocked entry of his own, too' : 'has no other'}): Unblock for Bob writes nothing, Eve stays blocked, and the contact screen is the way out`, async () => {
  const entry = (id: string, name: string, who: HybridRecipient, filed = who) => ({ id, owner_fingerprint: O(), name, email: '', fingerprint: filed.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z', blocked: true });
  for (const row of [entry('1-eve', 'Eve', eve), entry('2-both', 'Eve', bob, { ...eve, fingerprint: eve.fingerprint.toUpperCase().match(/.{2}/g)!.join(':') } as HybridRecipient), ...(own ? [entry('3-bob', 'Bob', bob)] : [])]) await db('contacts', (s) => s.put(row));
  await assert.rejects(add(), refused('on-list')); // this seals the old book
  const before = await everything();
  const r = await unblockBeforeAdding(O(), bob.fingerprint);
  assert.deepEqual([r.end, afterUnblock(r, 'x').offer], ['other-entry', false]);
  assert.equal(await everything(), before);
  assert.equal((await kind(eve))[0], 'on-list');
  assert.equal((await unblock('2-both')).finished, true); // the owner opens that entry and unblocks it there
  if (own) assert.deepEqual(await unblockBeforeAdding(O(), bob.fingerprint), { end: 'done', inContacts: true });
  assert.equal((await kind())[0], 'clear');
});

// ---------------------------------------------------------------- words and screens

test('W1 what the notice shows after an Unblock, by how it ended; only a write that didn\'t land is offered again', () => {
  const after = (end: 'done' | 'unchecked' | 'unchanged' | 'still-blocked', inContacts = false) => afterUnblock({ end, inContacts }, ADD_BLOCK_COPY.unblockedTyped);
  assert.deepEqual(after('done'), { line: 'Unblocked. Tap Add as Known to add them.', offer: false });
  assert.deepEqual(after('done', true), { line: "Unblocked. They're in your contacts already.", offer: false });
  for (const end of ['unchecked', 'unchanged', 'still-blocked'] as const) assert.deepEqual(after(end, true), after(end), 'not finished: never "they\'re in your contacts already"');
  assert.deepEqual(after('unchanged'), { line: "Unblocking didn't finish, and nothing was changed. Try Unblock again.", offer: true });
  assert.deepEqual(after('still-blocked'), { line: "Unblocking didn't finish, so they're still blocked. Try Unblock again.", offer: true });
  assert.deepEqual(after('unchecked'), { line: "Unblocked on this contact. svrnty can't check your block list on this phone, so they may still be refused until it can check.", offer: false });
  assert.deepEqual(afterUnblock({ end: 'other-entry', inContacts: false }, 'x'), { line: "Unblocking didn't finish. An older entry in your contacts is filed under someone else as well, so it wasn't changed here. Open your contacts to check it.", offer: false });
  assert.equal(contactFailureMessage(new UnblockUnfinishedError('unchanged'), 'unblock'), after('unchanged').line, 'the contact screen and the trust map say the same');
});

test('W2 the invite screen\'s Accept is an add: the add\'s sentences, never the Gate\'s "admitted"', () => {
  assert.deepEqual((['on-list', 'cannot-tell', 'no-list'] as const).map((s) => acceptBlockedMessage(new AdmitBlockedError(s))), [ADD_BLOCK_COPY.onList, ADD_BLOCK_COPY.cannotTell, ADD_BLOCK_COPY.noList]);
  assert.equal(acceptBlockedMessage(new Error('x')), null);
  for (const line of Object.values(ADD_BLOCK_COPY)) assert.doesNotMatch(line, /admit/i);
});

const src = (p: string) => readFileSync(new URL(`../../../${p}`, import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
test('W3 (source) both dialogs hear the refusal, draw the notice, and an Unblock never adds by itself', () => {
  const c = src('src/components/ContactManagement.tsx');
  assert.equal(c.split('refusedByList(err)').length - 1, 2, 'typed by hand, and from a card');
  assert.equal(c.split('<BlockedAddNotice ').length - 1, 2);
  const a = c.indexOf('const handleUnblockBeforeAdding'); const fn = c.slice(a, c.indexOf('\n  };\n', a));
  assert.match(fn, /assertBookOpens\(fingerprint\)[\s\S]*unblockBeforeAdding\(fingerprint, person\)/);
  assert.doesNotMatch(fn, /addContactByHand|handleAddContact|handleImportExchange/);
});
test('W3b (source) the buttons the lines name exist: "Add as Known" on the typed dialog, "Verify & Import" on the card dialog, and each dialog gets its own line', () => {
  const c = src('src/components/ContactManagement.tsx');
  assert.match(c, /showAddDialog \? ADD_BLOCK_COPY\.unblockedTyped : ADD_BLOCK_COPY\.unblockedCard/);
  for (const [line, button] of [[ADD_BLOCK_COPY.unblockedTyped, 'Add as Known'], [ADD_BLOCK_COPY.unblockedCard, 'Verify & Import']]) { assert.ok(line.includes(`Tap ${button} to`)); assert.ok(c.includes(`/>${button}</>`), button); }
});
test('W3b (source) the card dialog asks the block list before it looks for an entry, so before every write', () => {
  const c = src('src/components/ContactManagement.tsx');
  const a = c.indexOf('const handleImportExchange'); const fn = c.slice(a, c.indexOf('\n  };\n', a));
  const at = (x: string) => { const i = fn.indexOf(x); assert.ok(i > 0, x); return i; };
  const ask = at('await refuseIfBlocked(fingerprint, contactIdentity);');
  for (const later of ['const existing = await getContactByFingerprint(', 'updateContact(', 'backfillContactBeaconKey(', 'backfillContactBeaconSigner(', 'replaceContactBeaconKey(', 'addContactByHand(']) assert.ok(ask < at(later), later);
});
test('W4 (source) the invite screen: both ends of Accept ask for the list\'s words first, and Unblock draws the sheet again without accepting', () => {
  const j = src('src/components/JoinerCeremony.tsx');
  assert.match(j, /if \(refusedByList\(end\.error\)\) return;\s*setError\(visibilityStopMessage\(end\.error\)/);
  assert.match(j, /if \(refusedByList\(err\)\) return;\s*setError\(describeAtRestError\(err\)/);
  const a = j.indexOf('const unblockThenAccept'); const fn = j.slice(a, j.indexOf('}, [', a));
  assert.match(fn, /if \(end === 'done'\) await drawSheet\(\);/);
  assert.doesNotMatch(fn, /acceptPick|acceptSheet/);
});
test('W5 (source) both Unblock taps say how it ended: the contact screen and the trust map', () => {
  for (const f of ['src/components/ContactManagement.tsx', 'app/page.tsx']) assert.match(src(f), /if \(unblock && unblock !== 'done'\) throw new UnblockUnfinishedError\(unblock\);\s*if \(!finished\) throw new BlockUnfinishedError\(\);/, f);
});
