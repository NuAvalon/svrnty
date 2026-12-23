// src/lib/trust/dismiss-gate-clears-switch.test.ts
// A No at the Gate keeps nothing. The saved Gate switch ('off' / 'on' for somebody still waiting) is the Gate screen's own state, not a list of people
// the owner said No to. When the owner declines an arrival, that person's switch entry leaves in the SAME commit as the arrival, so nothing about the
// person is left on the device (no entry to expire, no entry to read by any other road).
//
// Real client-store on fake IndexedDB, the real Gate, the real saved-choices record.
// Run: node --import tsx --test src/lib/trust/dismiss-gate-clears-switch.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '../sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, getGateArrival, readPendingVisibilityRecord, pendingVisibilityPutOp, pendingVisibilitySettingKey,
} from '../identity/client-store';
import { recordPendingVisibility } from '@/lib/contacts/pending-visibility';
import { dismissGateArrival } from './grow-gate';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient; let dave: HybridRecipient;
before(async () => { [alice, bob, carol, dave] = await Promise.all([1, 2, 3, 4].map(() => mintHybridRecipient())); });
const A = () => alice.fingerprint;
const DAY = 24 * 3600 * 1000;
const arrivalOf = (p: HybridRecipient) => ({ fingerprint: p.fingerprint, displayName: 'x', publicKeyArmored: p.publicKeyArmored, pqKemPublicKey: p.pqKemPublicKey, pqSigPublicKey: p.pqSigPublicKey, epoch: 0, inviteNonce: 'n', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound' });

beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawPut(store: string, row: unknown): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}
const wait = async (p: HybridRecipient, visible: boolean) => { await enqueueGateArrival(A(), arrivalOf(p) as never); await recordPendingVisibility(arrivalOf(p), visible, 'none'); };
const putSaved = async (map: Record<string, { v: 'on' | 'off'; at: number }>, lostAt: number | null) =>
  rawPut('settings', ((await pendingVisibilityPutOp(A(), map, lostAt)) as { value: unknown }).value);
const savedMap = async () => { const r = await readPendingVisibilityRecord(A()); assert.equal(r.state, 'ok'); return r.state === 'ok' ? { ...r.map } : {}; };

test('G1 a No (decline) clears the person\'s saved switch AND their arrival; nothing about them is left', async () => {
  await wait(bob, false);
  assert.equal((await savedMap())[bob.fingerprint]?.v, 'off', 'control: the switch entry is there before the decline');
  await dismissGateArrival(A(), bob.fingerprint);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null, 'the arrival is gone');
  assert.equal(bob.fingerprint in (await savedMap()), false, 'and so is the switch entry');
});

test('G2 an entry of 31 days or of 400 days goes too (nothing runs out, because nothing is kept)', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob) as never); await enqueueGateArrival(A(), arrivalOf(carol) as never);
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() - 31 * DAY }, [carol.fingerprint]: { v: 'off', at: Date.now() - 400 * DAY } }, null);
  await dismissGateArrival(A(), bob.fingerprint);
  await dismissGateArrival(A(), carol.fingerprint);
  assert.deepEqual(await savedMap(), {}, 'both stale entries are gone');
});

test('G3 somebody else\'s waiting arrival and switch are untouched, and the record\'s loss mark is kept', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob) as never); await enqueueGateArrival(A(), arrivalOf(carol) as never);
  const lostAt = Date.now() - 1000;
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() }, [carol.fingerprint]: { v: 'off', at: Date.now() } }, lostAt);
  await dismissGateArrival(A(), bob.fingerprint);
  const r = await readPendingVisibilityRecord(A());
  assert.equal(r.state, 'ok');
  if (r.state === 'ok') {
    assert.deepEqual(Object.keys(r.map), [carol.fingerprint], 'only carol\'s entry is left');
    assert.equal(r.map[carol.fingerprint].v, 'off');
    assert.equal(r.lostAt, lostAt, 'the loss mark is carried');
  }
  assert.ok(await getGateArrival(A(), carol.fingerprint), 'carol is still waiting');
});

test('G8 a decline also drops OTHER waiting people\'s entries older than 30 days: carol keeps waiting, her switch reads as the default (stated as the behaviour it is)', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob) as never); await enqueueGateArrival(A(), arrivalOf(carol) as never);
  await putSaved({ [bob.fingerprint]: { v: 'off', at: Date.now() }, [carol.fingerprint]: { v: 'off', at: Date.now() - 31 * DAY } }, null);
  await dismissGateArrival(A(), bob.fingerprint);
  assert.ok(await getGateArrival(A(), carol.fingerprint), 'carol is still waiting');
  assert.equal(carol.fingerprint in (await savedMap()), false, 'her 31-day entry went with the same cleanup the Admit uses: the Gate shows her at the default');
});

test('G4 a person who never had a switch entry: the decline writes no saved-choices row at all', async () => {
  await enqueueGateArrival(A(), arrivalOf(dave) as never);
  const before = await readPendingVisibilityRecord(A());
  assert.equal(before.state, 'absent');
  await dismissGateArrival(A(), dave.fingerprint);
  assert.equal(await getGateArrival(A(), dave.fingerprint), null);
  assert.equal((await readPendingVisibilityRecord(A())).state, 'absent', 'still no row');
});

test('G5 a saved-choices record that will not open is left exactly as it is, and the decline still removes the arrival', async () => {
  await enqueueGateArrival(A(), arrivalOf(bob) as never);
  const bad = { key: pendingVisibilitySettingKey(A()), value: { iv: 'x', ciphertext: 'y' } };
  await rawPut('settings', bad);
  await dismissGateArrival(A(), bob.fingerprint);
  assert.equal(await getGateArrival(A(), bob.fingerprint), null);
  assert.equal((await readPendingVisibilityRecord(A())).state, 'unreadable', 'not rewritten: every other entry in it would be lost');
});

test('G7 a switch saved for somebody else at the same moment does not stop the decline: the lost attempt is run again and BOTH end up right (30 rounds)', async () => {
  for (let i = 0; i < 30; i++) {
    lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
    await wait(bob, false);
    await enqueueGateArrival(A(), arrivalOf(carol) as never);
    await Promise.all([dismissGateArrival(A(), bob.fingerprint), recordPendingVisibility(arrivalOf(carol), false, 'none')]);
    assert.equal(await getGateArrival(A(), bob.fingerprint), null, `round ${i}: bob's arrival is gone`);
    const map = await savedMap();
    assert.equal(bob.fingerprint in map, false, `round ${i}: bob's entry is gone`);
    assert.equal(map[carol.fingerprint]?.v, 'off', `round ${i}: carol's own switch is kept`);
  }
});

test('G6 (source) the decline removes the arrival and the entry through the SAME cleanup the Admit uses, in one commit; it does not call removeGateArrival alone', () => {
  const src = readFileSync(new URL('./grow-gate.ts', import.meta.url), 'utf8');
  const body = src.slice(src.indexOf('export async function dismissGateArrival'), src.indexOf('function pqToB64'));
  assert.ok(body.includes('admitCleanupRows'), 'uses the shared cleanup rows');
  assert.ok(body.includes('commitExtra'), 'and commits them as one');
  assert.ok(body.includes('casRetry'), 'and runs a lost attempt again (a plain commitExtra returns false on a lost compare and would leave the arrival)');
  assert.equal(/removeGateArrival\(/.test(body), false, 'the arrival is not removed in a separate step');
});
