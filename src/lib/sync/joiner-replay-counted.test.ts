// src/lib/sync/joiner-replay-counted.test.ts
// On the REAL poll and the real stores (fake IndexedDB; only the relay's fetch is faked): a joiner reply that opens, is joiner-shaped and names a code that EXISTS on this device but is SPENT is
// COUNTED against that code (`replays`, saturating, written once per cycle) and acked: no dead-letter row, no loss, no "couldn't be opened". A code with no row at all (UNKNOWN) keeps today's generic path.
// the reviewer's RED: remove a joiner, redeliver their ORIGINAL reply -> 0 notices, 0 dead-letter rows, replays +1.
// Run: npx tsx --test src/lib/sync/joiner-replay-counted.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap, getGateArrival, recordJoinerReplays, ISSUED_REPLAYS_CEILING } from '@/lib/identity/client-store';
import { pollLiveBookOnce } from './live-book-poll';
import { dismissGateArrival } from '@/lib/trust/grow-gate';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
});

async function resetWorld(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass-replay');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storePQKeys(alice.fingerprint, { pq_kem_secret_key: alice.kemSecretKeyB64 });
}
const identity = () => ({ identity: { fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored }, post_quantum: { kem_public_key: alice.pqKemPublicKey, sig_public_key: alice.pqSigPublicKey } });
async function replyFromBob(code: string): Promise<string> {
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: bob.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: bob.pqKemPublicKey, joinerPqSigPublicKey: bob.pqSigPublicKey },
    bob.privateKeyArmored,
    bob.passphrase,
  );
  return encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey);
}
/** The fake relay: lists the SAME envelope on every poll (an ack that never lands), records acks. */
function relay(id: string, blob: string) {
  const acks: string[][] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = String(url);
    if (u.includes('/queue')) return new Response(JSON.stringify([{ envelope_id: id, blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) { acks.push(JSON.parse(String(init?.body ?? '{}')).envelope_ids); return new Response('{"deleted":1}', { status: 200 }); }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  return { fetchImpl, acks };
}
const poll = (fetchImpl: typeof fetch) => pollLiveBookOnce(identity(), { fetchImpl });
const rowOf = async (code: string) => (await loadIssuedCodeMap())[alice.fingerprint]?.[code] as { replays?: number; consumed?: number; accepted: string[] } | undefined;

test('P1 on the REAL poll: accept a joiner, DECLINE them, redeliver their ORIGINAL reply: 0 dead-letter rows, replays +1 per cycle, acked each time; before the decline a redelivery is a duplicate and counts nothing', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RPL-1', 1, 'remote');
  const r = relay('env-1', await replyFromBob('RPL-1'));
  await poll(r.fetchImpl); // the joiner is accepted through the real consume path
  assert.ok(await getGateArrival(alice.fingerprint, bob.fingerprint), 'control: the real poll queued an arrival');
  await poll(r.fetchImpl); // a redelivery BEFORE the user acts: an authenticated duplicate
  assert.equal((await rowOf('RPL-1'))?.replays ?? 0, 0, 'a duplicate is NOT a replay count');
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row for the duplicate');
  await dismissGateArrival(alice.fingerprint, bob.fingerprint); // the user declines: bob leaves the row, the place stays used
  assert.equal((await rowOf('RPL-1'))?.accepted.includes(bob.fingerprint), false);
  await poll(r.fetchImpl); // the SAME reply, redelivered after the decline
  assert.deepEqual(await listDeadLetters(), [], '0 dead-letter rows: no "couldn\'t be opened"');
  assert.equal((await rowOf('RPL-1'))?.replays, 1, 'counted against the code');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'and no Gate arrival');
  await poll(r.fetchImpl);
  assert.equal((await rowOf('RPL-1'))?.replays, 2, 'once per CYCLE: the next poll adds one');
  assert.ok(r.acks.length >= 4 && r.acks.every((a) => a.length === 1 && a[0] === 'env-1'), 'every poll acked the envelope');
});

test('P2 a reply to a code this device NEVER issued (no row: UNKNOWN) keeps today\'s generic path: a dead-letter row, exactly as before this slice', async () => {
  await resetWorld();
  const r = relay('env-9', await replyFromBob('NEVER-ISSUED'));
  await poll(r.fetchImpl);
  const rows = await listDeadLetters();
  assert.equal(rows.length, 1, 'unknown stays a loss row (the generic line)');
  assert.equal(rows[0].reason, 'decrypt-failed');
  assert.equal(Object.keys((await loadIssuedCodeMap())[alice.fingerprint] ?? {}).length, 0, 'and nothing is invented on the issued codes');
});

test('P3 a stranger replaying a link that is SPENT (a real reply, but the code is used up by someone else) is counted, acked, no row', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RPL-3', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'RPL-3', 'cd'.repeat(32)); // someone else used the single place
  const r = relay('env-3', await replyFromBob('RPL-3'));
  await poll(r.fetchImpl);
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row');
  assert.equal((await rowOf('RPL-3'))?.replays, 1);
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'and bob is not queued');
  assert.deepEqual(r.acks[0], ['env-3']);
});

test('P4 the persisted count SATURATES at a fixed ceiling, is ignored for a code with no row, and one cycle is ONE write however many codes it counted', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'SAT-1', 1, 'remote');
  await recordIssuedGrowCode(alice.fingerprint, 'SAT-2', 1, 'remote');
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  let writes = 0;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (this.name === 'settings' && (v as { key?: string } | null)?.key === 'issued_grow_codes') writes++;
    return realPut.call(this, v, k);
  };
  try {
    await recordJoinerReplays(alice.fingerprint, { 'SAT-1': 3, 'SAT-2': 5 });
    assert.equal(writes, 1, 'two codes in one cycle = ONE write');
    await recordJoinerReplays(alice.fingerprint, { 'NO-SUCH-CODE': 9 });
    assert.equal(writes, 1, 'a code with no row writes nothing');
    await recordJoinerReplays(alice.fingerprint, {});
    assert.equal(writes, 1, 'an empty cycle writes nothing');
  } finally {
    proto.put = realPut;
  }
  assert.deepEqual([(await rowOf('SAT-1'))?.replays, (await rowOf('SAT-2'))?.replays], [3, 5]);
  // read the PERSISTED row itself: the loader clamps on read, which would hide a write path that does not saturate (the stored number would grow without bound underneath)
  const stored = async (code: string): Promise<number | undefined> => {
    const db: IDBDatabase = await new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    try {
      const rec = await new Promise<{ value?: string } | undefined>((res, rej) => { const r = db.transaction('settings', 'readonly').objectStore('settings').get('issued_grow_codes'); r.onsuccess = () => res(r.result as { value?: string } | undefined); r.onerror = () => rej(r.error); });
      return (JSON.parse(rec?.value ?? '{}')[alice.fingerprint]?.[code] as { replays?: number } | undefined)?.replays;
    } finally {
      db.close();
    }
  };
  await recordJoinerReplays(alice.fingerprint, { 'SAT-1': ISSUED_REPLAYS_CEILING * 2 });
  assert.equal(await stored('SAT-1'), ISSUED_REPLAYS_CEILING, 'the PERSISTED number saturates at the ceiling, never grows without bound');
  await recordJoinerReplays(alice.fingerprint, { 'SAT-1': 1 });
  assert.equal(await stored('SAT-1'), ISSUED_REPLAYS_CEILING, 'and stays there');
});

test('P5 (source pin) EVERY v1 consume call in the poll file is followed by the replay flush, so the scheduled poll counts exactly like the one-shot poll; a planted consume without a flush is found', () => {
  const sites = (t: string): { consumes: number; flushes: number } => ({
    consumes: (t.match(/await consumeInboundContactUpdates\(deps\)/g) ?? []).length,
    flushes: (t.match(/await flushJoinerReplays\(deps\.owner\.fingerprint, summary\)/g) ?? []).length,
  });
  const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
  const src = noComments(readFileSync(join(__dirname, 'live-book-poll.ts'), 'utf8'));
  const real = sites(src);
  assert.equal(real.consumes, 2, 'the one-shot poll and the scheduled poll (the v2 cycle consumes with its own deps, which have no joiner seam)');
  assert.equal(real.flushes, real.consumes, 'each v1 consume is followed by the flush');
  const planted = sites(src + '\nconst s = await consumeInboundContactUpdates(deps);');
  assert.notEqual(planted.flushes, planted.consumes, 'control: a third consume without a flush is found');
});
