// src/lib/identity/person-sets-leave.test.ts
// M4 (plan v8:142): a Remove or a Block takes the person's WHOLE set in the SAME commit as the delete or the flag: every pass this owner issued to them, the pass they
// issued to this owner, the pair key K, and a waiting or leaving set. K-2: a stale K can never meet a pass issued after an Unblock, because K left with the Block.
// Another entry of the same person keeps everything (an entry was removed, not the person). An unreadable record is reset, never a refusal; locked refuses before anything.
// Runs the real client-store against fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/person-sets-leave.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { casRetry } from '@/lib/identity/contact-cas';
import { blockContactWithSets } from '@/lib/trust/block-latch-wiring';

const PASS = 'person-sets-leave-passphrase';
type Keys = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
async function keyset(name: string): Promise<Keys> {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'person@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function write(s: string, f: (o: IDBObjectStore) => void): Promise<void> {
  const d = await db();
  try { await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); f(t.objectStore(s)); t.oncomplete = () => res(); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
async function rawSetting(key: string): Promise<unknown> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction('settings', 'readonly').objectStore('settings').get(key); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}

const O = 'ee'.repeat(32);
const card = (name: string, k: object) => ({ name, email: '', ...k, trust_level: 'known', metadata: {} }) as never;
const hex64 = (c: string): string => c.repeat(64).slice(0, 64);
const mbx = (c: string): string => `mbx2_${hex64(c)}`;
async function relock() { store.lockSession(); await store.initSessionKey(PASS); await new Promise((r) => setTimeout(r, 200)); }
async function fresh() {
  store.lockSession();
  for (const s of ['contacts', 'settings', 'keys', 'identities']) { const d = await db().catch(() => null); const has = d?.objectStoreNames.contains(s); d?.close(); if (has) await write(s, (o) => { o.clear(); }); }
  await store.initSessionKey(PASS);
  await store.storeIdentity(O, { name: 'owner' }); await store.storeKey(O, 'private-key-material', 'p');
  await relock();
}

const keys = (async () => [await keyset('ann'), await keyset('bob')])();

/** Plant a person's whole set: a pass I issued them, the pass they issued me, K, and a waiting second set (its own pass in the book). */
async function plantSet(peer: string, c: string): Promise<{ passIds: string[] }> {
  const a = await store.issueGatePass(O, peer);
  const b = await store.issueGatePass(O, peer);
  await store.setOutboundGatePass(O, { peer, passId: c.repeat(32).slice(0, 32), pass: hex64(c), peerMailboxId: mbx(c), seq: 3 }, async () => false);
  assert.equal(await store.setPairKey(O, peer, hex64(c)), 'stored');
  const held = await store.readSecondSets(O);
  const list = held.state === 'ok' ? held.value : [];
  await store._writeSecondSetsForTests(O, [...list, { peer, passId: b.passId, key: hex64(c === 'a' ? 'd' : 'e'), state: 'waiting' }]);
  return { passIds: [a.passId, b.passId] };
}
async function setOf(peer: string): Promise<{ issued: number; outbound: boolean; k: string | null; second: boolean }> {
  const book = await store.readIssuedGatePasses(O);
  const issued = (book.state === 'ok' ? book.value : []).filter((e: { peer: string }) => e.peer === peer).length;
  return { issued, outbound: (await store.getOutboundGatePass(O, peer)) !== null, k: await store.getPairKey(O, peer), second: (await store.secondSetFor(O, peer)) !== null };
}
const NONE = { issued: 0, outbound: false, k: null, second: false };

test('R1 Remove takes the WHOLE set of that person (both passes, K, the waiting set) and leaves another person\'s set and the pass mark alone', async () => {
  const [ann, bob] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string }; await store.addContact(O, card('Bob', bob));
  await plantSet(ann.fingerprint, 'a'); await plantSet(bob.fingerprint, 'b');
  const hwmBefore = await store.readGateHighWater(O);
  await store.removeContact(a.id, { releaseJoinerFp: ann.fingerprint, personSetsOf: ann.fingerprint });
  assert.deepEqual(await setOf(ann.fingerprint), NONE, 'nothing of Ann\'s set is left');
  assert.deepEqual(await setOf(bob.fingerprint), { issued: 2, outbound: true, k: hex64('b'), second: true }, 'Bob keeps his whole set');
  assert.equal(await store.readGateHighWater(O), hwmBefore, 'the mark stays: a later issue never goes lower');
});

test('R2 Remove of ONE entry while another entry of the same person stays takes NOTHING person-level', async () => {
  const [ann] = await keys; await fresh();
  // Two entries of one person only come from an older book (an add of today never makes a second row): plaintext rows, sealed whole by the next unlock.
  store.lockSession();
  const oldRow = (id: string, name: string, fingerprint: string) => ({ id, owner_fingerprint: O, name, email: '', ...ann, fingerprint, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' });
  await write('contacts', (o) => { o.put(oldRow('c-ann', 'Ann', ann.fingerprint)); o.put(oldRow('c-ann-work', 'Ann at work', ann.fingerprint.toUpperCase().match(/.{2}/g)!.join(':'))); });
  await relock();
  assert.equal((await store.getAllContacts(O)).length, 2, 'CONTROL: two entries of Ann');
  await plantSet(ann.fingerprint, 'a');
  await store.removeContact('c-ann', { releaseJoinerFp: ann.fingerprint, personSetsOf: ann.fingerprint });
  assert.equal((await store.getAllContacts(O)).length, 1, 'CONTROL: one entry went');
  assert.deepEqual(await setOf(ann.fingerprint), { issued: 2, outbound: true, k: hex64('a'), second: true });
});

test('B1 Block takes the WHOLE set in the flag write: flag set, nothing of the set left', async () => {
  const [ann, bob] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string }; await store.addContact(O, card('Bob', bob));
  await plantSet(ann.fingerprint, 'a'); await plantSet(bob.fingerprint, 'b');
  await blockContactWithSets(O, a.id, ann.fingerprint);
  const row = await store.getContact(a.id, O) as { blocked?: boolean } | null;
  assert.equal(row?.blocked, true, 'the flag is set');
  assert.deepEqual(await setOf(ann.fingerprint), NONE);
  assert.deepEqual(await setOf(bob.fingerprint), { issued: 2, outbound: true, k: hex64('b'), second: true });
});

test('K2 a stale K never meets a pass issued after an Unblock: Block, Unblock, then a new Grow makes a NEW K and a new pass id', async () => {
  const [ann] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string };
  const { passIds } = await plantSet(ann.fingerprint, 'a');
  await blockContactWithSets(O, a.id, ann.fingerprint);
  await store.unblockPerson(O, a.id);
  assert.equal(await store.getPairKey(O, ann.fingerprint), null, 'after the Unblock there is no K at all');
  let decided: store.JoinerSetDecision | 'leaving' | null = null;
  await casRetry('k2', () => store.commitExtra(() => store.joinerSetRows(O, ann.fingerprint, store.makeFreshJoinerSet(), (d) => { decided = d; })));
  const d = decided as unknown as store.JoinerSetDecision;
  assert.ok(d && (d as unknown) !== 'leaving');
  assert.equal(d.reused, false, 'a fresh set, never the old waiting one');
  assert.notEqual(d.key, hex64('a')); assert.notEqual(d.key, hex64('d'));
  assert.ok(!passIds.includes(d.passId), 'a new pass id');
  assert.equal(await store.getPairKey(O, ann.fingerprint), null, 'the old K did not come back with the new pass');
});

test('U1 an UNREADABLE record is reset in the same commit (a Remove is never stoppable by our own storage fault); the readable ones still lose the person', async () => {
  const [ann] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string };
  await plantSet(ann.fingerprint, 'a');
  await write('settings', (o) => { o.put({ key: `pair_keys:${O}`, value: { enc_version: 1, iv: 'AAAA', ciphertext: 'AAAA' } }); });
  let lost: string[] = [];
  const x = await store.personSetsLeaveRows(O, ann.fingerprint, (r) => { lost = r; });
  assert.deepEqual(lost, ['pair-keys']);
  await store.removeContact(a.id, { personSetsOf: ann.fingerprint });
  assert.equal(await rawSetting(`pair_keys:${O}`), undefined, 'the unreadable row is gone');
  assert.deepEqual({ ...(await setOf(ann.fingerprint)), k: null }, NONE);
  assert.ok(x.ops.length >= 4);
});

test('L1 locked: the builder THROWS before reading anything (a locked session reads every record as unreadable and must never reset one)', async () => {
  const [ann] = await keys; await fresh();
  await store.addContact(O, card('Ann', ann));
  await plantSet(ann.fingerprint, 'a');
  store.lockSession();
  await assert.rejects(() => store.personSetsLeaveRows(O, ann.fingerprint));
  await store.initSessionKey(PASS);
  assert.equal((await setOf(ann.fingerprint)).k, hex64('a'), 'nothing was reset');
});

test('N1 a keyless person id gives no rows', async () => {
  await fresh();
  assert.deepEqual(await store.personSetsLeaveRows(O, 'not-a-canonical-id'), { expects: [], ops: [] });
});

test('S1 ONE commit: removeContact has one sealedCommit and the set rows join its compare set and ops; the Block flag write carries them through updateContactIfWithin; both screens and the file road use it', () => {
  const src = readFileSync('src/lib/identity/client-store.ts', 'utf8');
  const body = src.slice(src.indexOf('export async function removeContact('), src.indexOf('async function decryptContactIfNeeded('));
  assert.equal(body.match(/sealedCommit\(/g)?.length, 1, 'the sealed road has one commit');
  assert.match(body, /const sets = await personSetsLeaveRows\(owner, opts\.personSetsOf\);\s*expected\.push\(\.\.\.sets\.expects\);\s*ops\.push\(\.\.\.sets\.ops\);/);
  assert.doesNotMatch(body, /deletePairKey|removeGatePassesOfPeer|commitExtra/, 'never a second write');
  const w = readFileSync('src/lib/trust/block-latch-wiring.ts', 'utf8');
  assert.match(w, /updateContactIfWithin\(contactId, \(fresh\) => blockPatch\(fresh, true\), async \(\) => \{\s*const sets = await personSetsLeaveRows\(ownerFingerprint, durableId \?\? ''\);/);
  assert.match(w, /removeContact\(contactId, \{ releaseJoinerFp: durableId \?\? undefined, personSetsOf: durableId \?\? undefined \}\)/);
  assert.match(readFileSync('src/components/ContactManagement.tsx', 'utf8'), /blocked \? blockContactWithSets\(fingerprint, contact\.id, durableId\)/);
  assert.match(readFileSync('src/lib/contacts/own-file-blocks-wiring.ts', 'utf8'), /blockContactWithSets\(ownerFingerprint, row\.id, fingerprint\)/);
});

// The trust-evidence mirror (trust/effective-trust.ts) is told after a COMMITTED write to the pass book or the outbound list; a Remove or Block that
// takes a person's passes is such a write, a Remove of someone with nothing there is not.
const fired: string[] = [];
store.onTrustEvidenceChange((o) => { fired.push(o); });

test('M1 the mirror hears of a Remove and of a Block that took a person\'s passes, once each, after the commit; a Remove with nothing to take tells it nothing', async () => {
  const [ann, bob] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string };
  const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  await plantSet(ann.fingerprint, 'a'); await plantSet(bob.fingerprint, 'b');
  fired.length = 0;
  await store.removeContact(a.id, { releaseJoinerFp: ann.fingerprint, personSetsOf: ann.fingerprint });
  assert.deepEqual(fired, [O], 'one notice after the Remove');
  fired.length = 0;
  await blockContactWithSets(O, b.id, bob.fingerprint);
  assert.deepEqual(fired, [O], 'one notice after the Block');
  const c = await store.addContact(O, card('Ann again', ann)) as { id: string };
  fired.length = 0;
  await store.removeContact(c.id, { releaseJoinerFp: ann.fingerprint, personSetsOf: ann.fingerprint });
  assert.deepEqual(fired, [], 'nothing of the person was there: no notice');
});
