// src/lib/sync/joiner-replay-counted.test.ts
// On the REAL poll and the real stores (fake IndexedDB; only the relay's fetch is faked): a joiner reply that opens, is joiner-shaped and names a code that EXISTS on this device but is SPENT is
// COUNTED against that code (three saturating numbers, `replaySpent` / `replayForged` / `replayFailed`, written once per cycle) and acked: no dead-letter row, no loss, no "couldn't be opened". A code with no row at all (UNKNOWN) keeps today's generic path.
// the reviewer's RED: remove a joiner, redeliver their ORIGINAL reply -> 0 notices, 0 dead-letter rows, replays +1.
// Run: npx tsx --test src/lib/sync/joiner-replay-counted.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { mintHybridRecipient, pqBundleOf, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap, getGateArrival, recordJoinerReplays, ISSUED_REPLAYS_CEILING } from '@/lib/identity/client-store';
import { pollLiveBookOnce, buildConsumeDeps } from './live-book-poll';
import { dismissGateArrival } from '@/lib/trust/grow-gate';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';
import { isMintedInviteCode } from '@/lib/invite/minted-code';
import { atrestRowKey, openAtRestRow } from '@/lib/identity/atrest-test-fixture';

let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient;
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
  carol = await mintHybridRecipient();
});

async function resetWorld(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass-replay');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storePQKeys(alice.fingerprint, pqBundleOf(alice));
}
const identity = () => ({ identity: { fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored }, post_quantum: { kem_public_key: alice.pqKemPublicKey, sig_public_key: alice.pqSigPublicKey } });
async function replyFromBob(code: string): Promise<string> {
  assert.ok(isMintedInviteCode(code), `test code ${code} is not a code the relay mints (its alphabet has no O, I, l, 0 or 1), so the reply check would refuse it`);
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
const rowOf = async (code: string) => (await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code] as { replaySpent?: number; replayForged?: number; replayFailed?: number; consumed?: number; accepted: string[] } | undefined;
const sealedIssuedKey = (): string => atrestRowKey('atrest:codes', alice.fingerprint);

test('P1 on the REAL poll: accept a joiner, DECLINE them, redeliver their ORIGINAL reply: 0 dead-letter rows, counted ONCE however often it is redelivered, acked each time; before the decline a redelivery is a duplicate and counts nothing', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RPLaxx', 1, 'remote');
  const r = relay('env-1', await replyFromBob('RPLaxx'));
  await poll(r.fetchImpl); // the joiner is accepted through the real consume path
  assert.ok(await getGateArrival(alice.fingerprint, bob.fingerprint), 'control: the real poll queued an arrival');
  await poll(r.fetchImpl); // a redelivery BEFORE the user acts: an authenticated duplicate
  assert.equal((await rowOf('RPLaxx'))?.replaySpent ?? 0, 0, 'a duplicate is NOT a replay count');
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row for the duplicate');
  await dismissGateArrival(alice.fingerprint, bob.fingerprint); // the user declines: bob leaves the row, the place stays used
  assert.equal((await rowOf('RPLaxx'))?.accepted.includes(bob.fingerprint), false);
  await poll(r.fetchImpl); // the SAME reply, redelivered after the decline
  assert.deepEqual(await listDeadLetters(), [], '0 dead-letter rows: no "couldn\'t be opened"');
  assert.equal((await rowOf('RPLaxx'))?.replaySpent, 1, 'counted against the code');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'and no Gate arrival');
  await poll(r.fetchImpl);
  assert.equal((await rowOf('RPLaxx'))?.replaySpent, 1, 'the SAME reply redelivered again is not counted again: one envelope counts once');
  assert.ok(r.acks.length >= 4 && r.acks.every((a) => a.length === 1 && a[0] === 'env-1'), 'every poll acked the envelope');
});

test('P2 a reply to a code this device NEVER issued (no row: UNKNOWN) keeps today\'s generic path: a dead-letter row, exactly as before this slice', async () => {
  await resetWorld();
  const r = relay('env-9', await replyFromBob('NEVUED'));
  await poll(r.fetchImpl);
  const rows = await listDeadLetters();
  assert.equal(rows.length, 1, 'unknown stays a loss row (the generic line)');
  assert.equal(rows[0].reason, 'decrypt-failed');
  assert.equal(Object.keys((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint] ?? {}).length, 0, 'and nothing is invented on the issued codes');
});

test('P3 a stranger replaying a link that is SPENT (a real reply, but the code is used up by someone else) is counted, acked, no row', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RPL3xx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'RPL3xx', 'cd'.repeat(32)); // someone else used the single place
  const r = relay('env-3', await replyFromBob('RPL3xx'));
  await poll(r.fetchImpl);
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row');
  assert.equal((await rowOf('RPL3xx'))?.replaySpent, 1);
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'and bob is not queued');
  assert.deepEqual(r.acks[0], ['env-3']);
});

test('P3b a reply that VERIFIED before the last place was taken, but loses the accept race, is counted spent and acked — never held forever', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RAC3xx', 1, 'remote');
  const r = relay('race-3', await replyFromBob('RAC3xx'));
  const fillAfterVerify = (async (id: unknown, o: { fetchImpl?: typeof fetch }) => {
    const d = await buildConsumeDeps(id, o);
    if (d?.joiner) {
      const realVerify = d.joiner.verify;
      d.joiner.verify = async (blob: string) => {
        const out = await realVerify(blob);
        if (out && !('replay' in out)) await recordAcceptedJoiner(alice.fingerprint, 'RAC3xx', 'cd'.repeat(32)); // another joiner commits in the verify/accept gap
        return out;
      };
    }
    return d;
  }) as typeof buildConsumeDeps;
  await pollLiveBookOnce(identity(), { fetchImpl: r.fetchImpl, buildDeps: fillAfterVerify });
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row');
  assert.equal((await rowOf('RAC3xx'))?.replaySpent, 1, 'the losing reply is counted spent');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'and the loser is not queued');
  assert.deepEqual((await rowOf('RAC3xx'))?.accepted, ['cd'.repeat(32)], 'only the winner holds the one place');
  assert.deepEqual(r.acks[0], ['race-3'], 'the reply is acked rather than retried forever');
});

test('P4 the persisted count SATURATES at a fixed ceiling, is ignored for a code with no row, and one cycle is ONE write however many codes it counted', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'SATaxx', 1, 'remote');
  await recordIssuedGrowCode(alice.fingerprint, 'SAT2xx', 1, 'remote');
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  let writes = 0;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (this.name === 'settings' && (v as { key?: string } | null)?.key === sealedIssuedKey()) writes++;
    return realPut.call(this, v, k);
  };
  try {
    await recordJoinerReplays(alice.fingerprint, { 'SATaxx': { spent: 3 }, 'SAT2xx': { spent: 5, forged: 2, failed: 1 } });
    assert.equal(writes, 1, 'two codes in one cycle = ONE write');
    await recordJoinerReplays(alice.fingerprint, { 'NoSoDE': { spent: 9 } });
    assert.equal(writes, 1, 'a code with no row writes nothing');
    await recordJoinerReplays(alice.fingerprint, {});
    assert.equal(writes, 1, 'an empty cycle writes nothing');
  } finally {
    proto.put = realPut;
  }
  assert.deepEqual([(await rowOf('SATaxx'))?.replaySpent, (await rowOf('SAT2xx'))?.replaySpent], [3, 5]);
  assert.deepEqual([(await rowOf('SAT2xx'))?.replayForged, (await rowOf('SAT2xx'))?.replayFailed, (await rowOf('SATaxx'))?.replayForged], [2, 1, undefined], 'each class is its own number; an absent class stays absent');
  // read the PERSISTED row itself: the loader clamps on read, which would hide a write path that does not saturate (the stored number would grow without bound underneath)
  const stored = async (code: string, field: 'replaySpent' | 'replayForged' | 'replayFailed' = 'replaySpent'): Promise<number | undefined> => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    try {
      const bag = await openAtRestRow(db, 'session-pass-replay', 'atrest:codes', alice.fingerprint) as Record<string, Record<string, number | undefined>> | null;
      return bag?.[code]?.[field];
    } finally {
      db.close();
    }
  };
  await recordJoinerReplays(alice.fingerprint, { 'SATaxx': { spent: ISSUED_REPLAYS_CEILING * 2, forged: ISSUED_REPLAYS_CEILING * 2, failed: ISSUED_REPLAYS_CEILING * 2 } });
  for (const f of ['replaySpent', 'replayForged', 'replayFailed'] as const) assert.equal(await stored('SATaxx', f), ISSUED_REPLAYS_CEILING, `the PERSISTED ${f} saturates at the ceiling, never grows without bound`);
  await recordJoinerReplays(alice.fingerprint, { 'SATaxx': { spent: 1, forged: 1, failed: 1 } });
  for (const f of ['replaySpent', 'replayForged', 'replayFailed'] as const) assert.equal(await stored('SATaxx', f), ISSUED_REPLAYS_CEILING, `${f} stays there`);
});

/** A reply that CLAIMS bob's fingerprint but carries carol's key: it passes the solicited gate (the code is outstanding) and fails step 5. */
async function wrongKeyReplyClaimingBob(code: string): Promise<string> {
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: carol.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: carol.pqKemPublicKey, joinerPqSigPublicKey: carol.pqSigPublicKey },
    carol.privateKeyArmored,
    carol.passphrase,
  );
  return encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey);
}

test('P6 (slice 4a) a reply to an OUTSTANDING link that fails a check (the failed-check class) is counted as FAILED, acked, no dead-letter row, no arrival; the same reply redelivered counts once', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FAiLax', 3, 'remote');
  const r = relay('env-f', await wrongKeyReplyClaimingBob('FAiLax'));
  await poll(r.fetchImpl);
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row: not "couldn\'t be opened" (the reply DID open)');
  const row = await rowOf('FAiLax');
  assert.equal(row?.replayFailed, 1, 'counted as failed');
  assert.equal(row?.replaySpent, undefined, 'not as spent');
  assert.equal(row?.replayForged, undefined, 'and not as forged');
  assert.deepEqual(row?.accepted, [], 'nobody was accepted');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'no Gate arrival');
  assert.deepEqual(r.acks[0], ['env-f'], 'acked');
  await poll(r.fetchImpl);
  assert.equal((await rowOf('FAiLax'))?.replayFailed, 1, 'the SAME reply redelivered is not counted again');
});

test('P7 (slice 4a) the three classes are SEPARATE numbers: a forged claim on an accepted pair, a spent link and a failed check each land in their own field and no other', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'SEPaxx', 1, 'remote');
  await poll(relay('env-a', await replyFromBob('SEPaxx')).fetchImpl); // bob accepted (the single place)
  await poll(relay('env-b', await wrongKeyReplyClaimingBob('SEPaxx')).fetchImpl); // claims bob's accepted pair, fails the checks: FORGED
  let row = await rowOf('SEPaxx');
  assert.deepEqual([row?.replaySpent, row?.replayForged, row?.replayFailed], [undefined, 1, undefined], 'forged only');
  await recordIssuedGrowCode(alice.fingerprint, 'SEP2xx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'SEP2xx', 'cd'.repeat(32));
  await poll(relay('env-c', await replyFromBob('SEP2xx')).fetchImpl); // spent
  row = await rowOf('SEP2xx');
  assert.deepEqual([row?.replaySpent, row?.replayForged, row?.replayFailed], [1, undefined, undefined], 'spent only');
});

test('P8 (slice 4a) re-issuing a code keeps all three counts (a person cannot be un-counted by issuing the link again)', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'KEEP3x', 2, 'remote');
  await recordJoinerReplays(alice.fingerprint, { 'KEEP3x': { spent: 2, forged: 3, failed: 4 } });
  await recordIssuedGrowCode(alice.fingerprint, 'KEEP3x', 2, 'remote');
  const row = await rowOf('KEEP3x');
  assert.deepEqual([row?.replaySpent, row?.replayForged, row?.replayFailed], [2, 3, 4]);
});

test('P5 (source pin) EVERY ack-chunk site of the consume loop counts BEFORE it acks, and the poll has no end-of-pass count: counting is not left to a step a lost answer or a closed tab can skip; a planted site without the count is found', () => {
  const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
  const consume = noComments(readFileSync(join(__dirname, 'consume-mailbox.ts'), 'utf8'));
  const poll = noComments(readFileSync(join(__dirname, 'live-book-poll.ts'), 'utf8'));
  const sites = (t: string): { settles: number; counts: number } => ({ settles: (t.match(/await settleChunk\(/g) ?? []).length, counts: (t.match(/await countChunk\(/g) ?? []).length });
  const real = sites(consume);
  assert.equal(real.settles, 2, 'two ack-chunk sites: the full chunks and the last partial one');
  assert.equal(real.counts, real.settles, 'each one is followed by the count');
  assert.match(consume, /await settleChunk\(chunk\);\s*await countChunk\(chunk\);\s*if \(chunk\.length > 0\) await flushAckChunk\(chunk\);/, 'full chunks: settle, count, then the ack');
  assert.match(consume, /await settleChunk\(toAck\);\s*await countChunk\(toAck\);/, 'the last chunk: settle, then count, then the ack loop below it');
  assert.doesNotMatch(poll + consume, /flushJoinerReplays|takeReplayCounts|summary\.joinerReplays/, 'no end-of-pass count is left');
  const planted = sites(consume.replace('await countChunk(chunk);', ''));
  assert.notEqual(planted.counts, planted.settles, 'control: a site without the count is found');
});

// ---- COUNT BEFORE THE ACK: a lost answer, a refused ack or a failed save must not lose the count or double it ----
/** A relay that lists the SAME envelope on every poll. mode 'refused': /ack answers 503 (nothing deleted). mode 'lost': it deletes, but its answer never arrives (the fetch throws). */
function relayWithAck(id: string, blob: string, mode: 'refused' | 'lost') {
  let held = true;
  let acks = 0;
  const fetchImpl = (async (url: string) => {
    const u = String(url);
    if (u.includes('/queue')) return new Response(JSON.stringify(held ? [{ envelope_id: id, blob }] : []), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) {
      acks++;
      if (mode === 'refused') return new Response('busy', { status: 503 });
      held = false;
      throw new TypeError('fetch failed');
    }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  return { fetchImpl, acksTried: () => acks };
}
for (const kind of ['spent', 'failed'] as const) {
  const make = async (code: string): Promise<string> => {
    if (kind === 'spent') {
      await recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote');
      await recordAcceptedJoiner(alice.fingerprint, code, 'cd'.repeat(32));
      return replyFromBob(code);
    }
    await recordIssuedGrowCode(alice.fingerprint, code, 3, 'remote');
    return wrongKeyReplyClaimingBob(code);
  };
  const field = kind === 'spent' ? 'replaySpent' : 'replayFailed';
  test(`P9 (${kind}) a REFUSED ack: the relay keeps listing the same reply, and it is counted ONCE, not once per poll`, async () => {
    await resetWorld();
    const r = relayWithAck(`rf-${kind}`, await make('RFSaxx'), 'refused');
    for (let n = 0; n < 3; n++) await poll(r.fetchImpl);
    assert.ok(r.acksTried() >= 3, 'control: the ack was tried every poll and refused');
    assert.equal((await rowOf('RFSaxx'))?.[field], 1, 'one reply, one count');
    assert.deepEqual(await listDeadLetters(), [], 'and no dead-letter row');
  });
  test(`P10 (${kind}) the answer to the ack is LOST: the relay deleted the reply, the count was already saved`, async () => {
    await resetWorld();
    const r = relayWithAck(`la-${kind}`, await make('LAKaxx'), 'lost');
    await poll(r.fetchImpl).catch(() => undefined); // the poll may throw: the ack's answer never came
    await poll(r.fetchImpl); // the next poll: the relay has nothing left
    assert.equal((await rowOf('LAKaxx'))?.[field], 1, 'counted, before the ack');
  });
}
test('P11 a SAVE that fails once: the replies of that chunk are NOT acked and stay on the relay; the next poll counts them (once) and acks', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'SVFaxx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'SVFaxx', 'cd'.repeat(32));
  const r = relay('sv-1', await replyFromBob('SVFaxx'));
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  let failNext = true;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (failNext && this.name === 'settings' && (v as { key?: string } | null)?.key === sealedIssuedKey()) {
      failNext = false;
      throw new Error('disk full');
    }
    return realPut.call(this, v, k);
  };
  try {
    await poll(r.fetchImpl);
  } finally {
    proto.put = realPut;
  }
  assert.equal(failNext, false, 'control: the save was refused once');
  assert.equal((await rowOf('SVFaxx'))?.replaySpent, undefined, 'nothing was counted');
  assert.deepEqual(r.acks, [], 'and the envelope was NOT acked: it stays on the relay');
  await poll(r.fetchImpl);
  assert.equal((await rowOf('SVFaxx'))?.replaySpent, 1, 'the next poll counts it once');
  assert.deepEqual(r.acks[0], ['sv-1'], 'and acks it');
});

test('P12 a pass CUT OFF between the check of a reply and its ack counts NOTHING and acks nothing (the reply stays on the relay); the next pass counts it once', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'CUTaxx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'CUTaxx', 'cd'.repeat(32)); // the link is full: a signed reply is a spent one
  const r = relay('cut-1', await replyFromBob('CUTaxx'));
  const cutOff = (async (id: unknown, o: { fetchImpl?: typeof fetch }) => {
    const d = await buildConsumeDeps(id, o);
    if (d?.joiner) {
      const real = d.joiner.verify;
      d.joiner.verify = async (blob: string) => {
        const out = await real(blob);
        d.owner.cycle?.drop(); // the identity is locked right after the check, before the ack
        return out;
      };
    }
    return d;
  }) as typeof buildConsumeDeps;
  await pollLiveBookOnce(identity(), { fetchImpl: r.fetchImpl, buildDeps: cutOff });
  assert.equal((await rowOf('CUTaxx'))?.replaySpent, undefined, 'the cut-off pass counted nothing');
  assert.deepEqual(r.acks, [], 'and acked nothing: the reply is still on the relay');
  await poll(r.fetchImpl);
  assert.equal((await rowOf('CUTaxx'))?.replaySpent, 1, 'the next pass counts it once');
  assert.deepEqual(r.acks[0], ['cut-1'], 'and acks it');
});

test('P13 a chunk with TWO replies to two different links and one ordinary mail, and the save fails once: the ordinary mail is acked, both replies stay on the relay, and the next poll counts each once', async () => {
  await resetWorld();
  for (const code of ['TWQaxx', 'TWQbxx']) {
    await recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, code, 'cd'.repeat(32)); // both links are full: a signed reply is a spent one
  }
  const envs = [
    { envelope_id: 'two-a', blob: await replyFromBob('TWQaxx') },
    { envelope_id: 'two-b', blob: await replyFromBob('TWQbxx') },
    { envelope_id: 'two-m', blob: 'not an envelope at all' }, // ordinary mail that needs no count: it is acked whatever happens to the save
  ];
  const acks: string[][] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = String(url);
    if (u.includes('/queue')) return new Response(JSON.stringify(envs), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) {
      acks.push(JSON.parse(String(init?.body ?? '{}')).envelope_ids as string[]);
      return new Response('{"deleted":1}', { status: 200 });
    }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  let failNext = true;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (failNext && this.name === 'settings' && (v as { key?: string } | null)?.key === sealedIssuedKey()) {
      failNext = false;
      throw new Error('disk full');
    }
    return realPut.call(this, v, k);
  };
  try {
    await poll(fetchImpl);
  } finally {
    proto.put = realPut;
  }
  assert.equal(failNext, false, 'control: the save was refused once');
  assert.deepEqual([(await rowOf('TWQaxx'))?.replaySpent, (await rowOf('TWQbxx'))?.replaySpent], [undefined, undefined], 'nothing was counted');
  assert.deepEqual(acks.flat().sort(), ['two-m'], 'only the ordinary mail was acked; both replies stay on the relay');
  acks.length = 0;
  await poll(fetchImpl);
  assert.deepEqual([(await rowOf('TWQaxx'))?.replaySpent, (await rowOf('TWQbxx'))?.replaySpent], [1, 1], 'the next poll counts each reply once');
  assert.deepEqual(acks.flat().sort(), ['two-a', 'two-b', 'two-m'], 'and acks all three');
});

test('P-BLOCK a genuine reply to a full link from somebody on the block list is acked and counts nothing; when that can\'t be told it counts; when the question fails it stays on the relay', async () => {
  for (const [why, ask, spent, acked] of [
    ['on the list', async () => true, 0, 1],
    ['not on it, or it can\'t be told', async () => false, 1, 1],
    ['the question fails', async () => { throw new Error('locked'); }, 0, 0],
  ] as Array<[string, () => Promise<boolean>, number, number]>) {
    await resetWorld();
    await recordIssuedGrowCode(alice.fingerprint, 'RPLbbb', 1, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, 'RPLbbb', carol.fingerprint); // the one place is taken
    const r = relay('env-b', await replyFromBob('RPLbbb'));
    const asked: string[] = [];
    const buildDeps = (async (id: unknown, o: { fetchImpl?: typeof fetch }) => {
      const d = await buildConsumeDeps(id, o);
      if (d?.joiner) d.joiner.onBlockList = async (fp: string) => { asked.push(fp); return ask(); };
      return d;
    }) as typeof buildConsumeDeps;
    await pollLiveBookOnce(identity(), { fetchImpl: r.fetchImpl, buildDeps });
    assert.deepEqual(asked, [bob.fingerprint], `${why}: asked once, about the proven sender`);
    assert.equal((await rowOf('RPLbbb'))?.replaySpent ?? 0, spent, `${why}: counted`);
    assert.equal(r.acks.length, acked, `${why}: acked`);
    assert.deepEqual(await listDeadLetters(), [], why);
  }
});
