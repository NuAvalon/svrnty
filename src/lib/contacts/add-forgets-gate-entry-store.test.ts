// A2: only the Gate's own Admit reads a saved Gate switch. Every other road that adds a person (by hand, from a file, by an introduction) starts them at the owner's default and, in the SAME
// commit as the contact, removes that person's entry from the saved Gate switches (both spellings of the id). The owner's own restore is the one road that leaves them alone.
//   H1  a saved No for the person, added by hand: the DEFAULT decides (on shown, off private, not set pending), and the entry is gone
//   H2  a file: pending as always, and the entry is gone
//   H3  an entry of 31 days or 400 days is gone too (nothing runs out, because nothing is kept); P1: the write for somebody else does not bring it back or hide it
//   H4  somebody else's entry, and the record's loss mark, are untouched (an add is not a pruning write)
//   H5  a record that will not open is left exactly as it is, and the add goes on (pending when the default would show them)
//   H6  the entry is under the card's own spelling as well as the id the keys give: both go
//   H7  the owner's own restore (addContactFromProvenRestore) leaves the entry alone
//   H8  a person who is here already is not touched: no write, the entry stays
//   H9  ADMIT AFTER PRUNE: the screen carried 'off'; a later write for somebody else dropped that entry at 30 days; the Admit is refused (choice-changed) and nothing is written
//   H12 somebody with NO entry is added by hand: the saved-choices row is left byte for byte as it was (the forget writes only when it removes something)
//   H11 (source) addContactWithin (the one road that skips the forget, because its caller cleans up its own rows) has exactly ONE non-test caller, and that caller calls admitCleanupRows
//   H10 (source) the forget runs inside addContactChecked's commit attempt (read, pinned, written in the same sealedCommit), not as a step after it
// Run: node --import tsx --test src/lib/contacts/add-forgets-gate-entry-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, addContact, addContactFromFile, addContactFromProvenRestore, writeVisibilityDefault,
  readPendingVisibilityRecord, pendingVisibilityPutOp, pendingVisibilitySettingKey, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility, pendingVisibilityFor, VisibilityChoiceChanged } from './pending-visibility';
import { readKnowChoice, readVisibility } from './contact-visibility';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const DAY = 24 * 3600 * 1000;
const arrivalOf = (who: HybridRecipient): GateArrival => ({ fingerprint: who.fingerprint, displayName: 'Arrival', publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: who.pqKemPublicKey, pqSigPublicKey: who.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
  await enqueueGateArrival(A(), arrivalOf(bob)); await enqueueGateArrival(A(), arrivalOf(carol));
});
const body = (p: HybridRecipient, over: Record<string, unknown> = {}) => ({ name: 'P', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, ...over });
const byHand = (p: HybridRecipient, over: Record<string, unknown> = {}) => addContact(A(), body(p, { trust_level: 'unverified', metadata: { connection_method: 'manual' }, ...over }) as never);
const fromFile = (p: HybridRecipient) => addContactFromFile(A(), body(p, { trust_level: 'known', epoch: 0, version: 0 }) as never);
const rowOf = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))!;
const choiceOf = async (p: HybridRecipient) => readKnowChoice((await rowOf(p)).metadata);
const seenOf = async (p: HybridRecipient) => readVisibility((await rowOf(p)).metadata);
type Def = 'unset' | 'off' | 'on';
const setDefault = async (def: Def) => { if (def !== 'unset') await writeVisibilityDefault(A(), { v: 1, value: def }); };
const saveNo = async (p: HybridRecipient) => { await recordPendingVisibility(arrivalOf(p), false, 'none'); assert.equal(await pendingVisibilityFor(arrivalOf(p)), 'off', 'PRECONDITION: the No is saved'); };

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawPut(store: string, row: unknown): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}
async function rawGet(store: string, key: string): Promise<unknown> {
  const db = await rawDb();
  try { return await new Promise((ok, no) => { const q = db.transaction(store, 'readonly').objectStore(store).get(key); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); }); } finally { db.close(); }
}
const putSaved = async (map: Record<string, { v: 'on' | 'off'; at: number }>, lostAt: number | null) =>
  rawPut('settings', ((await pendingVisibilityPutOp(A(), map, lostAt)) as { value: unknown }).value);
const savedMap = async () => { const r = await readPendingVisibilityRecord(A()); assert.equal(r.state, 'ok'); return r.state === 'ok' ? { ...r.map } : {}; };

const START: Record<Def, { choice: string; seen: string }> = { on: { choice: 'shown', seen: 'visible' }, off: { choice: 'private', seen: 'hidden' }, unset: { choice: 'pending', seen: 'hidden' } };
for (const def of ['unset', 'off', 'on'] as const) {
  test(`H1 default ${def}: a saved No, then added by hand => the DEFAULT decides (${START[def].choice}), and the saved No is gone`, async () => {
    await setDefault(def); await saveNo(bob);
    await byHand(bob);
    assert.equal(await choiceOf(bob), START[def].choice);
    assert.equal(await seenOf(bob), START[def].seen);
    assert.equal(bob.fingerprint in (await savedMap()), false, 'the entry left in the same commit');
  });
}

test('H2 a FILE adds them: pending, hidden (as every file), and the saved No is gone', async () => {
  await setDefault('on'); await saveNo(bob);
  await fromFile(bob);
  assert.equal(await choiceOf(bob), 'pending'); assert.equal(await seenOf(bob), 'hidden');
  assert.equal(bob.fingerprint in (await savedMap()), false);
});

test('H3 P1: an entry of 31 days and one of 400 days are gone on the add; a fresh write for somebody else neither brings back nor hides anything', async () => {
  await setDefault('on');
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() - 31 * DAY }, [carol.fingerprint]: { v: 'off', at: Date.now() - 400 * DAY } }, null);
  await byHand(bob); await byHand(carol);
  assert.deepEqual(await savedMap(), {}, 'nothing of either person is kept');
  assert.equal(await choiceOf(bob), 'shown'); assert.equal(await choiceOf(carol), 'shown', 'the default decides: no old No holds them back');
  const dave = await mintHybridRecipient();
  await recordPendingVisibility(arrivalOf(dave), true, 'none'); // a later write for somebody else at the Gate
  assert.deepEqual(Object.keys(await savedMap()), [dave.fingerprint], 'only the new write is there: the two old entries do not come back');
  assert.equal(await choiceOf(bob), 'shown');
});

test('H4 somebody else\'s entry (even a 31-day one) and the loss mark are untouched: the add is not a pruning write', async () => {
  const lostAt = Date.now() - 1000; const old = Date.now() - 31 * DAY; const dave = await mintHybridRecipient();
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() }, [dave.fingerprint]: { v: 'off', at: old } }, lostAt);
  await byHand(bob);
  const r = await readPendingVisibilityRecord(A());
  assert.equal(r.state, 'ok');
  if (r.state === 'ok') {
    assert.deepEqual(Object.keys(r.map), [dave.fingerprint], 'only bob\'s entry left');
    assert.equal(r.map[dave.fingerprint].at, old, 'the old entry of somebody else is kept as it was');
    assert.equal(r.lostAt, lostAt, 'the loss mark is carried');
  }
});

test('H4b a person who has no entry: the add writes no saved-choices row at all', async () => {
  assert.equal((await readPendingVisibilityRecord(A())).state, 'absent');
  await byHand(bob);
  assert.equal((await readPendingVisibilityRecord(A())).state, 'absent', 'still no row');
});

test('H5 a saved-choices record that will not open is left exactly as it is; the add goes on and the default alone decides (no pending from a record nobody reads)', async () => {
  await setDefault('on');
  const bad = { key: pendingVisibilitySettingKey(A()), value: { iv: 'x', ciphertext: 'y' } };
  await rawPut('settings', bad);
  await byHand(bob);
  assert.deepEqual(await rawGet('settings', pendingVisibilitySettingKey(A())), bad, 'not rewritten: every other entry in it would be lost');
  assert.equal((await readPendingVisibilityRecord(A())).state, 'unreadable');
  assert.equal(await seenOf(bob), 'visible', 'the start rule does not read the record any more: the default decides');
  assert.equal(await choiceOf(bob), 'shown');
});

test('H6 the entry under the card\'s own spelling goes too, together with the one under the id the keys give', async () => {
  const dave = await mintHybridRecipient(); const spelled = bob.fingerprint.toUpperCase();
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() }, [dave.fingerprint]: { v: 'off', at: Date.now() } }, null);
  await byHand(bob, { fingerprint: spelled });
  const m = await savedMap();
  assert.equal(bob.fingerprint in m, false); assert.equal(spelled in m, false);
  assert.ok(dave.fingerprint in m, 'somebody else stays');
});

test('H7 the owner\'s own restore leaves the saved entry alone (it puts back what the owner had)', async () => {
  await saveNo(bob);
  await addContactFromProvenRestore(A(), body(bob, { trust_level: 'unverified', metadata: { connection_method: 'manual' } }) as never);
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off', 'the restore does not forget a Gate entry');
});

test('H8 a person who is here already is not touched: nothing is written and a saved entry made after stays', async () => {
  await byHand(bob);
  const before = await rowOf(bob);
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() } }, null); // an entry that is there AFTER the contact exists (a second card at the Gate)
  await byHand(bob);
  assert.equal((await savedMap())[bob.fingerprint]?.v, 'off', 'the add found them here and wrote nothing');
  assert.equal((await rowOf(bob)).id, before.id);
});

test('H9 ADMIT AFTER PRUNE: the screen carried "off"; a later write for somebody else dropped that entry at 30 days; the Admit is refused and nothing is written', async () => {
  await saveNo(bob);
  const carried = await pendingVisibilityFor(arrivalOf(bob)); assert.equal(carried, 'off', 'PRECONDITION: the screen carried this');
  // time passes: the same entry is now 31 days old, and a write for somebody else prunes the record
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() - 31 * DAY } }, null);
  await recordPendingVisibility(arrivalOf(carol), false, 'none');
  assert.equal(bob.fingerprint in (await savedMap()), false, 'PRECONDITION: bob\'s entry was dropped by the later write');
  await assert.rejects(() => admitWithVisibility(arrivalOf(bob), true, { name: 'Arrival', tags: [], notes: '' }, carried, { answered: true }), VisibilityChoiceChanged);
  assert.equal(await getContactByFingerprint(A(), bob.fingerprint), null, 'nobody was added');
  assert.ok((await loadGateArrivals(A())).some((a) => a.fingerprint === bob.fingerprint), 'the arrival is still waiting: the screen draws again with the default');
});

test('H12 an add of somebody with NO entry leaves the saved-choices row byte for byte unchanged: no re-seal, no write, so another tab pinning that row has nothing to retry', async () => {
  await setDefault('on'); await saveNo(carol);
  const before = JSON.stringify(await rawGet('settings', pendingVisibilitySettingKey(A())));
  assert.ok(before.length > 20, 'PRECONDITION: a saved-choices row is there (it holds carol)');
  await byHand(bob);
  assert.equal(await choiceOf(bob), 'shown', 'CONTROL: the add went through');
  assert.equal(JSON.stringify(await rawGet('settings', pendingVisibilitySettingKey(A()))), before);
});

test('H10 (source) the forget is read, pinned and written INSIDE the commit attempt of addContactChecked, and the start rule no longer reads the saved choices', () => {
  const src = readFileSync(new URL('../identity/client-store.ts', import.meta.url), 'utf8');
  const start = src.indexOf('async function addContactChecked'); const end = src.indexOf('An update to a contact: a patch');
  const body = src.slice(start, end);
  assert.ok(body.includes('forgetGateEntry'), 'names the forget step');
  assert.ok(body.includes('!keepStamp && !extra ? await forgetGateEntry'), 'runs on every road but the owner\'s restore (keepStamp) and the Admit (extra, which cleans up its own rows)');
  assert.equal(body.includes('startKnowChoiceWithSaved'), false, 'the start rule is the default alone');
  assert.equal(/pendingChoicesLost\(/.test(body), false, 'and does not look at the loss mark');
  const attempt = body.slice(body.indexOf('await casRetry(record.id'));
  assert.ok(attempt.indexOf('forgetGateEntry') > 0 && attempt.indexOf('forgetGateEntry') < attempt.indexOf('return sealedCommit('), 'inside the attempt, before the one sealedCommit');
});

test('H11 (source) addContactWithin has exactly one caller outside tests, admitWithVisibility, and that call goes through admitCleanupRows: a new caller turns this red and forces the review of the forget', () => {
  const root = new URL('../../../', import.meta.url).pathname; // the repo root: code ships from src/ AND app/
  const callers: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) { if (!['node_modules', '.next', '.git', 'e2e', 'tests'].includes(name)) walk(full); continue; }
      if (!/\.(ts|tsx)$/.test(name) || /\.test\.(ts|tsx)$/.test(name)) continue;
      const text = readFileSync(full, 'utf8');
      for (const m of text.matchAll(/addContactWithin\(/g)) {
        const before = text.slice(Math.max(0, m.index! - 40), m.index!);
        if (/function\s+$/.test(before)) continue; // the definition itself
        callers.push(full.slice(root.length));
      }
    }
  };
  walk(root);
  assert.deepEqual(callers, ['src/lib/contacts/pending-visibility.ts'], 'exactly one caller outside tests');
  const src = readFileSync(new URL('./pending-visibility.ts', import.meta.url), 'utf8');
  const at = src.indexOf('addContactWithin(');
  assert.ok(at > 0 && src.slice(at, at + 400).includes('admitCleanupRows('), 'the caller passes admitCleanupRows as its extra rows');
});
