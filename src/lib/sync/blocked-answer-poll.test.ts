// src/lib/sync/blocked-answer-poll.test.ts
// Somebody on the block list answers an invite, on the REAL poll and the real stores (fake IndexedDB, a test double; only the relay's fetch is faked): nothing arrives, one place is used however often they
// answer, the relay sees the same requests as for anybody, and a full or past link raises no notice because of them.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, pqBundleOf, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, setActiveFingerprint, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap, getGateArrival, addContact, updateSuppressionRecord, blockStanding } from '@/lib/identity/client-store';
import { pollLiveBookOnce } from './live-book-poll';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { isMintedInviteCode } from '@/lib/invite/minted-code';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';
import { decideGenesisInit } from '@/lib/trust/piece2-genesis';
import { applyBlockSuppression } from '@/lib/trust/block-suppression';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from '@/lib/trust/block-latch-wiring';
import { clearAllHolds, takeGateReports } from '@/lib/trust/carried-pass-hold';

let me: HybridRecipient; let bob: HybridRecipient; let eve: HybridRecipient;
before(async () => { [me, bob, eve] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const PASS = 'session-pass';
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeKey(me.fingerprint, me.privateKeyArmored, me.passphrase);
  await storePQKeys(me.fingerprint, pqBundleOf(me));
  await setActiveFingerprint(me.fingerprint);
  await updateSuppressionRecord(me.fingerprint)(decideGenesisInit); // an empty block list
  clearAllHolds();
});
const identity = () => ({ identity: { fingerprint: me.fingerprint, public_key: me.publicKeyArmored }, post_quantum: { kem_public_key: me.pqKemPublicKey, sig_public_key: me.pqSigPublicKey } });
async function reply(who: HybridRecipient, code: string): Promise<string> {
  assert.ok(isMintedInviteCode(code), `${code} is not a code this app mints, so the reply check would refuse it for that`);
  const signed = await buildJoinerResponse(
    { joinerFp: who.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: who.publicKeyArmored, joinerName: 'x', giverFp: me.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: who.pqKemPublicKey, joinerPqSigPublicKey: who.pqSigPublicKey },
    who.privateKeyArmored, who.passphrase);
  return encryptJoinerResponseTo(signed, me.publicKeyArmored, me.pqKemPublicKey);
}
let n = 0;
/** One poll that finds one new letter. Gives back every request the relay saw, in order, with this letter's own id written as ID. */
async function arrives(who: HybridRecipient, code: string): Promise<string[]> {
  const id = `env-${++n}`;
  const blob = await reply(who, code);
  const calls: string[] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = String(url);
    calls.push(`${init?.method ?? 'GET'} ${u} ${String(init?.body ?? '')}`.replaceAll(id, 'ID'));
    if (u.includes('/queue')) return new Response(JSON.stringify([{ envelope_id: id, blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) return new Response('{"deleted":1}', { status: 200 });
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  await pollLiveBookOnce(identity(), { fetchImpl });
  return calls;
}
const row = async (code: string) => (await loadIssuedCodeMap(me.fingerprint))[me.fingerprint][code];
const place = async (code: string) => { const e = await row(code); assert.ok((e.turnedAway?.length ?? 0) <= (e.consumed ?? 0)); return [e.accepted.length, e.consumed ?? 0, e.replaySpent ?? 0]; };
const acked = (calls: string[]) => calls.filter((c) => c.includes('/ack')).length;
const waits = async (who: HybridRecipient) => (await getGateArrival(me.fingerprint, who.fingerprint)) !== null;
async function blockedAndGone(who: HybridRecipient): Promise<void> {
  const c = await addContact(me.fingerprint, { name: 'x', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey } as never);
  assert.equal((await setContactBlocked(me.fingerprint, who.fingerprint, true, () => blockContactWithSets(me.fingerprint, c.id, who.fingerprint))).finished, true);
  await removeContactWithLatch(me.fingerprint, c.id, who.fingerprint);
  assert.equal((await blockStanding(me.fingerprint, who.fingerprint)).kind, 'on-list', 'control: they are on the list');
}
async function damageList(): Promise<void> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    let hit = 0;
    await new Promise<void>((res, rej) => {
      const t = d.transaction('settings', 'readwrite'); const s = t.objectStore('settings'); const all = s.getAll();
      all.onsuccess = () => { for (const r of all.result as Array<{ key: string }>) if (r.key.includes('suppression') && r.key.includes(me.fingerprint)) { hit++; s.put({ ...r, value: { broken: true } }); } };
      t.oncomplete = () => res(); t.onabort = () => rej(t.error);
    });
    assert.equal(hit, 1, 'control: there was one list to damage');
  } finally { d.close(); }
}

test('V1 five answers to a link for five, with a lock and an unlock in between: one place, no notice, and somebody else still gets in', async () => {
  await recordIssuedGrowCode(me.fingerprint, 'FVExxx', 5, 'remote');
  await blockedAndGone(bob);
  for (let i = 1; i <= 5; i++) {
    assert.equal(acked(await arrives(bob, 'FVExxx')), 1, 'the letter leaves the relay');
    assert.deepEqual(await place('FVExxx'), [0, 1, 0]);
    if (i === 3) { lockSession(); await initSessionKey(PASS); }
  }
  assert.deepEqual([await waits(bob), takeGateReports(), await listDeadLetters()], [false, [], []]);
  await arrives(eve, 'FVExxx');
  assert.equal(await waits(eve), true);
  assert.deepEqual(await place('FVExxx'), [1, 1, 0]);
});

test('V2 the relay sees the same requests for a blocked person\'s answer as for anybody\'s', async () => {
  await recordIssuedGrowCode(me.fingerprint, 'SAMExx', 5, 'remote');
  await blockedAndGone(bob);
  const normal = await arrives(eve, 'SAMExx');
  const blocked = await arrives(bob, 'SAMExx');
  assert.deepEqual([await waits(eve), await waits(bob)], [true, false], 'control: one arrived and the other did not');
  assert.ok(acked(normal) === 1 && normal.length >= 2, 'control: there are requests to compare');
  assert.deepEqual(blocked, normal);
});

test('V3 a full link and a past one: a blocked person\'s answer is acked and counts nothing; anybody else\'s counts', async () => {
  await recordIssuedGrowCode(me.fingerprint, 'FULxxx', 1, 'remote');
  await recordAcceptedJoiner(me.fingerprint, 'FULxxx', 'cd'.repeat(32));
  await recordIssuedGrowCode(me.fingerprint, 'PASTxx', 5, 'remote');
  await blockedAndGone(bob);
  const until = (await row('PASTxx')).acceptUntil;
  const now = Date.now;
  for (const [code, at, spentPlaces] of [['FULxxx', null, 1], ['PASTxx', until + 1000, 0]] as const) {
    if (at !== null) Date.now = () => at;
    try {
      const b = await arrives(bob, code);
      assert.deepEqual([acked(b), await place(code)], [1, [spentPlaces, 0, 0]], `${code}: nothing about him`);
      const e = await arrives(eve, code);
      assert.deepEqual([acked(e), await place(code)], [1, [spentPlaces, 0, 1]], `${code}: control, she counts`);
      assert.deepEqual([await waits(bob), await waits(eve)], [false, false]);
    } finally { Date.now = now; }
  }
  assert.deepEqual(await listDeadLetters(), []);
});

test('V4 the list doesn\'t open: nobody can say it was a blocked person, so the answer to a full link counts as anybody\'s', async () => {
  await recordIssuedGrowCode(me.fingerprint, 'FULxxx', 1, 'remote');
  await recordAcceptedJoiner(me.fingerprint, 'FULxxx', 'cd'.repeat(32));
  await blockedAndGone(bob);
  await damageList();
  assert.equal((await blockStanding(me.fingerprint, bob.fingerprint)).kind, 'cannot-tell', 'control');
  assert.equal(acked(await arrives(bob, 'FULxxx')), 1);
  assert.deepEqual(await place('FULxxx'), [1, 0, 1]);
});

test('V5 a single-use link: blocked and answered, unblocked and answered again: they wait at the Gate with the one place, and a stranger still finds it full', async () => {
  await recordIssuedGrowCode(me.fingerprint, 'SNGxxx', 1, 'remote');
  await blockedAndGone(bob);
  await arrives(bob, 'SNGxxx');
  assert.deepEqual([await waits(bob), await place('SNGxxx')], [false, [0, 1, 0]]);
  await applyBlockSuppression(me.fingerprint, bob.fingerprint, false);
  await arrives(eve, 'SNGxxx');
  assert.deepEqual([await waits(eve), await place('SNGxxx')], [false, [0, 1, 1]], 'the stranger: full, and counted');
  await arrives(bob, 'SNGxxx');
  assert.deepEqual([await waits(bob), await place('SNGxxx')], [true, [1, 0, 1]]);
});
