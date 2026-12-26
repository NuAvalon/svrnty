// src/lib/identity/person-sets-leave.test.ts
// M4 (plan v8:142): a Remove or a Block takes the person's WHOLE set in the SAME commit as the delete or the flag: every pass this owner issued to them, the pass they
// issued to this owner, the pair key K, and a waiting or leaving set. K-2: a stale K can never meet a pass issued after an Unblock, because K left with the Block.
// Another entry of the same person keeps everything (an entry was removed, not the person). An unreadable record is reset, never a refusal; locked refuses before anything.
// Runs the real client-store against fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/person-sets-leave.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { casRetry } from '@/lib/identity/contact-cas';
import { blockContactWithSets, removeContactWithLatch } from '@/lib/trust/block-latch-wiring';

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

/** Plant a person's whole set: a pass I issued them, the pass they issued me, K, and two waiting and two leaving sets (plan v10), each with its own pass in the book. */
async function plantSet(peer: string, c: string): Promise<{ passIds: string[] }> {
  const a = await store.issueGatePass(O, peer);
  const others = [];
  for (const state of ['waiting', 'waiting', 'leaving', 'leaving'] as const) others.push({ peer, passId: (await store.issueGatePass(O, peer)).passId, key: hex64(c === 'a' ? 'd' : 'e'), state });
  await store.setOutboundGatePass(O, { peer, passId: c.repeat(32).slice(0, 32), pass: hex64(c), peerMailboxId: mbx(c), seq: 3 }, async () => false);
  assert.equal(await store.setPairKey(O, peer, hex64(c)), 'stored');
  const held = await store.readSecondSets(O);
  const list = held.state === 'ok' ? held.value : [];
  await store._writeSecondSetsForTests(O, [...list, ...others]);
  return { passIds: [a.passId, ...others.map((e) => e.passId)] };
}
async function setOf(peer: string): Promise<{ issued: number; outbound: boolean; k: string | null; second: number }> {
  const book = await store.readIssuedGatePasses(O);
  const issued = (book.state === 'ok' ? book.value : []).filter((e: { peer: string }) => e.peer === peer).length;
  return { issued, outbound: (await store.getOutboundGatePass(O, peer)) !== null, k: await store.getPairKey(O, peer), second: (await store.secondSetsFor(O, peer)).length };
}
const NONE = { issued: 0, outbound: false, k: null, second: 0 };

test('R1 Remove takes the WHOLE set of that person (both passes, K, the waiting set) and leaves another person\'s set and the pass mark alone', async () => {
  const [ann, bob] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string }; await store.addContact(O, card('Bob', bob));
  await plantSet(ann.fingerprint, 'a'); await plantSet(bob.fingerprint, 'b');
  const hwmBefore = await store.readGateHighWater(O);
  await store.removeContact(a.id, { releaseJoinerFp: ann.fingerprint, personSetsOf: ann.fingerprint });
  assert.deepEqual(await setOf(ann.fingerprint), NONE, 'nothing of Ann\'s set is left');
  assert.deepEqual(await setOf(bob.fingerprint), { issued: 5, outbound: true, k: hex64('b'), second: 4 }, 'Bob keeps his whole set');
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
  assert.deepEqual(await setOf(ann.fingerprint), { issued: 5, outbound: true, k: hex64('a'), second: 4 });
});

test('B1 Block takes the WHOLE set in the flag write: flag set, nothing of the set left', async () => {
  const [ann, bob] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string }; await store.addContact(O, card('Bob', bob));
  await plantSet(ann.fingerprint, 'a'); await plantSet(bob.fingerprint, 'b');
  await blockContactWithSets(O, a.id, ann.fingerprint);
  const row = await store.getContact(a.id, O) as { blocked?: boolean } | null;
  assert.equal(row?.blocked, true, 'the flag is set');
  assert.deepEqual(await setOf(ann.fingerprint), NONE);
  assert.deepEqual(await setOf(bob.fingerprint), { issued: 5, outbound: true, k: hex64('b'), second: 4 });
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
  assert.match(body, /const sets = await personSetsLeaveRows\(owner, opts\.personSetsOf, undefined, snap\);\s*expected\.push\(\.\.\.sets\.expects\);\s*ops\.push\(\.\.\.sets\.ops\);/);
  const sealedRoad = body.slice(body.indexOf('await casRetry(id, async () => {'));
  assert.doesNotMatch(sealedRoad, /deletePairKey|removeGatePassesOfPeer|commitExtra/, 'never a second write on the sealed road (the road of a book that cannot be sealed has its own, L2)');
  const w = readFileSync('src/lib/trust/block-latch-wiring.ts', 'utf8');
  assert.match(w, /updateContactIfWithin\(contactId, \(fresh\) => blockPatch\(fresh, true\), async \(snap\) => \{\s*const sets = await personSetsLeaveRows\(ownerFingerprint, durableId \?\? '', undefined, snap\);/);
  assert.match(w, /removeContact\(contactId, \{ releaseJoinerFp: durableId \?\? undefined, personSetsOf: person \?\? undefined \}\)/);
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

// ── Review fixes: the map's Block road, the id spelling, every read pinned, a reset said out loud ─────────────────────────────

test('C1 a contact saved in capitals with colons still loses the whole set (the id is cleaned by canonicalPersonId first)', async () => {
  const [ann] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string };
  await plantSet(ann.fingerprint, 'a');
  const spelled = ann.fingerprint.toUpperCase().match(/.{2}/g)!.join(':');
  await blockContactWithSets(O, a.id, spelled);
  assert.deepEqual(await setOf(ann.fingerprint), NONE);
  assert.deepEqual(await store.personSetsLeaveRows(O, `${ann.fingerprint}zz`), { expects: [], ops: [] }, 'a string that is still not a person id after cleaning gives no rows');
});

test('P1 every record is pinned, also absent or not holding the person: a pass or K for them written between the read and the commit makes that commit lose', async () => {
  const [ann, bob] = await keys; await fresh();
  await store.addContact(O, card('Ann', ann)); await store.addContact(O, card('Bob', bob));
  const absent = await store.personSetsLeaveRows(O, ann.fingerprint); // nothing planted yet: all seven records absent
  assert.equal(absent.ops.length, 0);
  assert.equal(absent.expects.filter((e) => e.store === 'settings' && !('snap' in e) && e.expected === null).length, 7, 'seven absent records, each pinned as absent');
  assert.equal(await store.setPairKey(O, ann.fingerprint, hex64('a')), 'stored');
  assert.equal(await store.commitExtra(async () => absent), false, 'K appeared after the read: the commit refuses, it does not land without taking it');
  await plantSet(bob.fingerprint, 'b'); // four of the records now exist and hold Bob (and Ann's K)
  const notHolding = await store.personSetsLeaveRows(O, `${'1'.repeat(64)}`);
  assert.equal(notHolding.ops.length, 0);
  assert.equal(notHolding.expects.filter((e) => e.store === 'settings' && !('snap' in e)).length, 7, 'seven records that do not hold this person, each pinned');
  await store.issueGatePass(O, '1'.repeat(64));
  assert.equal(await store.commitExtra(async () => notHolding), false, 'a pass issued to them after the read: the commit refuses');
});

test('W1 a reset with no listener is said in ONE console line that counts record kinds and names no person', async () => {
  const [ann] = await keys; await fresh();
  await store.addContact(O, card('Ann', ann));
  await plantSet(ann.fingerprint, 'a');
  await write('settings', (o) => { o.put({ key: `pair_keys:${O}`, value: { enc_version: 1, iv: 'AAAA', ciphertext: 'AAAA' } }); });
  const said: string[] = []; const was = console.warn; console.warn = (...a: unknown[]) => { said.push(a.map(String).join(' ')); };
  try { await store.personSetsLeaveRows(O, ann.fingerprint); } finally { console.warn = was; }
  assert.equal(said.length, 1);
  assert.match(said[0], /reset 1 unreadable record\(s\): pair-keys/);
  assert.ok(!said[0].includes(ann.fingerprint) && !/[0-9a-f]{64}/.test(said[0]), 'no person id in the line');
});

/** Every Block FLAG write in app/ and src/ (non-test) takes the set: no updateContact(...blockPatch(...)) anywhere, and each `blockPatch(fresh, true)` sits in an
 *  updateContactIfWithin whose extra is personSetsLeaveRows. Record BUILDS ({ ...record, ...blockPatch(record, true) }) are new rows of an import, not a write of a held contact. */
export function blockFlagWritesWithoutSets(files: Record<string, string>): string[] {
  const bad: string[] = [];
  for (const [f, src] of Object.entries(files)) {
    if (/updateContact\(\s*[^)]*?,\s*\([^)]*\)\s*=>\s*blockPatch\(/.test(src)) bad.push(`${f}: updateContact with blockPatch`);
    const writes = /\([a-z]+\)\s*=>\s*blockPatch\([a-z]+, true\)/g; // an UPDATER (the held record in, the flag out): a write of a contact already here
    for (let m = writes.exec(src); m !== null; m = writes.exec(src)) {
      const i = m.index; const before = src.slice(Math.max(0, i - 80), i); const after = src.slice(i, i + 400);
      if (!before.includes('updateContactIfWithin(') || !after.includes('personSetsLeaveRows(')) bad.push(`${f}: flag write without the set`);
    }
  }
  // a hand-built flag in an updater (no blockPatch): updateContact / updateContactIf / updateContactIfWithin whose patch sets blocked: true must carry the set too
  for (const [f, src] of Object.entries(files)) {
    const calls = /updateContact(?:If|IfWithin)?\(/g;
    for (let m = calls.exec(src); m !== null; m = calls.exec(src)) {
      const call = src.slice(m.index, m.index + 320);
      if (/blocked:\s*true/.test(call) && !src.slice(m.index, m.index + 700).includes('personSetsLeaveRows(')) bad.push(`${f}: updater sets blocked: true without the set`);
    }
  }
  return bad;
}
function sourceFiles(): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = `${d}/${e.name}`; if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p); } else if (/\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name)) out[p] = readFileSync(p, 'utf8'); } };
  walk('app'); walk('src');
  return out;
}

test('MAP1 the Trust Map\'s Block takes the set like the contact screen (blockContactWithSets, the id from the row\'s keys), and NO Block flag write anywhere leaves the set behind', () => {
  const files = sourceFiles();
  assert.deepEqual(blockFlagWritesWithoutSets(files), []);
  const page = files['app/page.tsx'];
  const h = page.slice(page.indexOf('onBlockContact={'), page.indexOf('onBlockContact={') + 2500);
  assert.match(h, /blockContactWithSets\(identity\.identity\.fingerprint, edge\.id, durableId\)/);
  assert.match(h, /derivedIdOfStoredRow\(clickedRow\)/);
  // planted: the old map line, and the old restore-road line, must each be caught
  const oldMap = page.replace('blockContactWithSets(identity.identity.fingerprint, edge.id, durableId)', 'updateContact(edge.id, (fresh) => blockPatch(fresh, true))');
  assert.ok(blockFlagWritesWithoutSets({ 'app/page.tsx': oldMap }).length > 0, 'CONTROL: the old map line is caught');
  assert.ok(blockFlagWritesWithoutSets({ x: 'await updateContactIfWithin(id, (fresh) => blockPatch(fresh, true), async () => ({ expects: [], ops: [] }));' }).length > 0, 'CONTROL: a flag write whose extra is not the set is caught');
  assert.ok(blockFlagWritesWithoutSets({ x: "const t = await updateContactIf(id, (ex) => (ex.blocked ? null : { blocked: true, metadata: { ...ex.metadata, blocked: true } }));" }).length > 0, 'CONTROL: the old hand-built import Block is caught');
});

test('I1 a Block that comes from the owner\'s plaintext backup (importPlaintextContacts) takes the person\'s set in its commit', async () => {
  const [ann, bob] = await keys; await fresh();
  const a = await store.addContact(O, card('Ann', ann)) as { id: string; fingerprint: string }; await store.addContact(O, card('Bob', bob));
  await plantSet(ann.fingerprint, 'a'); await plantSet(bob.fingerprint, 'b');
  const fromBackup = { ...(await store.getContact(a.id, O) as object), blocked: true, metadata: { blocked: true } } as never;
  const r = await store.importPlaintextContacts(O, [fromBackup]);
  assert.equal(r.blockTightened, 1, 'CONTROL: the backup tightened Ann to blocked');
  assert.deepEqual(await setOf(ann.fingerprint), NONE);
  assert.deepEqual(await setOf(bob.fingerprint), { issued: 5, outbound: true, k: hex64('b'), second: 4 });
});

test('P3 a Remove of a row saved as a SHORT PREFIX (keys readable) takes the person\'s set: the person comes from the row\'s keys, not the saved string', async () => {
  const [ann] = await keys; await fresh();
  store.lockSession();
  await write('contacts', (o) => { o.put({ id: 'c-ann-prefix', owner_fingerprint: O, name: 'Ann', email: '', ...ann, fingerprint: ann.fingerprint.slice(0, 16), trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' }); });
  await relock();
  await plantSet(ann.fingerprint, 'a');
  await removeContactWithLatch(O, 'c-ann-prefix', ann.fingerprint.slice(0, 16));
  assert.equal(await store.getContact('c-ann-prefix', O), null, 'CONTROL: the row is gone');
  assert.deepEqual(await setOf(ann.fingerprint), NONE);
});

test('L2 Remove on a book that cannot be sealed: the set leaves in a second commit right after the delete, and a set that stays is said in one console line', () => {
  const s = readFileSync('src/lib/identity/client-store.ts', 'utf8');
  const i = s.indexOf("if ((await healOwnerBook(owner).catch(() => 'lost' as const)) === 'lost') {");
  const lost = s.slice(i, s.indexOf('throw new Error(\'the contacts of this device could not be sealed just now', i));
  assert.match(lost, /commitExtra\(\(snap\) => personSetsLeaveRows\(owner, opts\.personSetsOf!, undefined, snap\)\)/);
  assert.match(lost, /if \(ok\) fireTrustEvidenceChange\(owner\)/);
  assert.match(lost, /console\.warn\('\[contacts\] a Remove on a book that could not be sealed left the person\\'s set in place'\)/);
});
