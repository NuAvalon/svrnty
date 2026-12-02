// src/lib/sync/joiner-notice-flag.test.ts
// Slice 4b, tests for the failed-check notice, on the REAL poll and the real stores (fake IndexedDB; only the relay's fetch is faked). A reply to an OUTSTANDING link that opened and failed a check is counted (slice 4a); the FIRST one on a code also sets a
// once-per-code flag on that code's row, never cleared by traffic. The notice is ONE line however many codes and replies. A dismissal stores the failed count it covered (dismissedAtFailed): the notice comes back ONLY on NEW failed replies, as one line, never
// as many. A notice for a link that expired before the owner looked is kept up to 30 days past expiry, then counted (a per-owner number) and dropped. Spent and forged replies are counted only (no flag, no line): that is the DECISION these tests pin; if the owner
// rules for a second notice (spent), N4 is the test that flips on purpose. NOTHING IS WIRED: no screen reads these functions yet.
// Run: npx tsx --test src/lib/sync/joiner-notice-flag.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap, getGateArrival, listPendingJoinerNotices, dismissJoinerNotices, readJoinerNotices, countExpiredJoinerNotices, recordJoinerReplays, isNoticePending, pruneIssuedCodes, ISSUED_NOTICE_KEEP_MS, type IssuedCodeMap } from '@/lib/identity/client-store';
import { pollLiveBookOnce } from './live-book-poll';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';
import { composeJoinerReplyNotices, formatNoticeDay, joinerNoticeForOneLink, joinerNoticeForOneLinkAgain, joinerNoticeForManyLinks, expiredNoticeSentence, expiredOnlyNotice } from '@/components/notes/joiner-reply-notice';

let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient;
const PASS = 'session-pass-notice';
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
  carol = await mintHybridRecipient();
});

async function unlock(): Promise<void> {
  await initSessionKey(PASS);
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storePQKeys(alice.fingerprint, { pq_kem_secret_key: alice.kemSecretKeyB64 });
}
async function resetWorld(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await unlock();
}
/** A restart: the session is locked and unlocked again over the SAME database. */
async function restart(): Promise<void> {
  lockSession();
  await initSessionKey(PASS);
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
/** Claims bob's fingerprint but carries carol's key: passes the solicited gate (the code is outstanding), fails step 5: the FAILED class. */
async function failedReply(code: string): Promise<string> {
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: carol.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: carol.pqKemPublicKey, joinerPqSigPublicKey: carol.pqSigPublicKey },
    carol.privateKeyArmored,
    carol.passphrase,
  );
  return encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey);
}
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
type Row = { replaySpent?: number; replayForged?: number; replayFailed?: number; noticedFailed?: boolean; dismissedAtFailed?: number; accepted: string[]; consumed?: number };
const rowOf = async (code: string) => (await loadIssuedCodeMap())[alice.fingerprint]?.[code] as Row | undefined;
const DAY = () => 'Dec 1';
const ONE = joinerNoticeForOneLink('Dec 1');
const AGAIN = joinerNoticeForOneLinkAgain('Dec 1');
const lines = async () => composeJoinerReplyNotices(await listPendingJoinerNotices(alice.fingerprint), await countExpiredJoinerNotices(alice.fingerprint), DAY);
const pendingCount = async (fp: string) => (await listPendingJoinerNotices(fp)).length;
/** The user's click on a screen that was read just before it: nothing lands in between (the tests for what does are in joiner-notice-seen.test.ts). */
const dismissAll = async (fp: string) => dismissJoinerNotices(fp, (await readJoinerNotices(fp)).seen);

const ADVICE_TEXT = 'If you were expecting someone, check with them another way you trust.';
test('N0 the words are the agreed copy, exactly: every form is pinned by value; the re-armed form never says someone or new about the reply; every form carries the advice; zero or unusable input shows nothing; no fingerprint, name or code text can appear', () => {
  assert.equal(joinerNoticeForOneLink('Dec 1'), `Someone used your link from Dec 1, but their reply failed a check, so they weren't added. ${ADVICE_TEXT}`);
  assert.equal(joinerNoticeForOneLinkAgain('Dec 1'), `Your link from Dec 1 got a reply that failed a check again, so no one was added. ${ADVICE_TEXT}`);
  assert.equal(joinerNoticeForManyLinks(3), `Replies to 3 of your links failed a check, so they weren't added. ${ADVICE_TEXT}`);
  assert.equal(expiredNoticeSentence(1), 'One older notice like this expired before you saw it.');
  assert.equal(expiredNoticeSentence(4), '4 older notices like this expired before you saw them.');
  assert.equal(expiredOnlyNotice(1), `A notice about a failed reply to one of your links expired before you saw it. ${ADVICE_TEXT}`);
  assert.equal(expiredOnlyNotice(4), `4 notices about failed replies to your links expired before you saw them. ${ADVICE_TEXT}`);
  const beforeAdvice = joinerNoticeForOneLinkAgain('Dec 1').replace(ADVICE_TEXT, '');
  for (const t of ['someone used', 'another', 'new']) assert.equal(beforeAdvice.toLowerCase().includes(t), false, `the re-armed form never says ${t} about the reply`);
  // composition
  assert.deepEqual(composeJoinerReplyNotices([], 0, DAY), []);
  assert.deepEqual(composeJoinerReplyNotices([{ issuedAt: 1 }], 0, DAY), [joinerNoticeForOneLink('Dec 1')]);
  assert.deepEqual(composeJoinerReplyNotices([{ issuedAt: 1, again: true }], 0, DAY), [joinerNoticeForOneLinkAgain('Dec 1')], 'one re-armed link');
  assert.deepEqual(composeJoinerReplyNotices([{ issuedAt: 1 }, { issuedAt: 2 }], 0, DAY), [joinerNoticeForManyLinks(2)], 'two links: the count form');
  assert.deepEqual(composeJoinerReplyNotices([{ issuedAt: 1, again: true }, { issuedAt: 2 }, { issuedAt: 3, again: true }], 0, DAY), [joinerNoticeForManyLinks(3)], 'any mix of new and re-armed: the count form, never claiming newness');
  assert.deepEqual(composeJoinerReplyNotices([{ issuedAt: 1 }], 1, DAY), [`${joinerNoticeForOneLink('Dec 1')} ${expiredNoticeSentence(1)}`], 'the expired sentence follows the advice, in the same line');
  assert.deepEqual(composeJoinerReplyNotices([{ issuedAt: 1 }, { issuedAt: 2 }], 4, DAY), [`${joinerNoticeForManyLinks(2)} ${expiredNoticeSentence(4)}`]);
  assert.deepEqual(composeJoinerReplyNotices([], 1, DAY), [expiredOnlyNotice(1)], 'nothing pending, one expired: a line by itself');
  assert.deepEqual(composeJoinerReplyNotices([], 4, DAY), [expiredOnlyNotice(4)]);
  for (const line of [joinerNoticeForOneLink('Dec 1'), joinerNoticeForOneLinkAgain('Dec 1'), joinerNoticeForManyLinks(3), expiredOnlyNotice(1), expiredOnlyNotice(4)]) assert.ok(line.endsWith(ADVICE_TEXT), 'every form ends with the advice (the expired sentence only ever follows it)');
  // unusable input
  for (const bad of [{ issuedAt: NaN }, { issuedAt: Infinity }, { issuedAt: undefined as unknown as number }]) assert.deepEqual(composeJoinerReplyNotices([bad], 0, DAY), [], 'an entry without a usable date is not shown');
  for (const bad of [-1, NaN, Infinity, 1.5, undefined as unknown as number, '3' as unknown as number]) assert.deepEqual(composeJoinerReplyNotices([], bad, DAY), [], `an unusable expired count shows nothing: ${String(bad)}`);
  assert.deepEqual(composeJoinerReplyNotices(undefined as unknown as [], 0, DAY), []);
  // no identity in any form
  const leaky = [{ issuedAt: 1, again: true, code: 'SECRETCODE', fingerprint: 'ab'.repeat(32), name: 'Bob Example' } as never];
  for (const line of [...composeJoinerReplyNotices(leaky, 2, DAY), ...composeJoinerReplyNotices([], 2, DAY)]) for (const t of ['SECRETCODE', 'abab', 'Bob']) assert.equal(line.includes(t), false, `no line carries ${t}`);
  assert.match(formatNoticeDay(new Date(2026, 11, 1, 12).getTime()), /1/, 'the default formatter names the day in the device locale');
});

test('N1 the FIRST failed reply on a code sets the flag in the same cycle that counts it, and five more replies change nothing about the line: ONE line, replayFailed counts them all', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGaxx', 3, 'remote');
  assert.deepEqual(await lines(), [], 'control: no line before any reply');
  await poll(relay('n-1', await failedReply('FLGaxx')).fetchImpl);
  assert.equal((await rowOf('FLGaxx'))?.noticedFailed, true, 'the flag is set by the FIRST counted failure');
  assert.equal((await rowOf('FLGaxx'))?.replayFailed, 1);
  assert.deepEqual(await lines(), [ONE]);
  for (let i = 2; i <= 5; i++) await poll(relay(`n-${i}`, await failedReply('FLGaxx')).fetchImpl);
  assert.equal((await rowOf('FLGaxx'))?.replayFailed, 5, 'every reply is counted');
  assert.deepEqual(await lines(), [ONE], 'still ONE line');
});

test('N2 the NEG sequence: five failed replies -> one line; the user dismisses; NO new failures -> still none, across a restart; five MORE failures -> ONE line again (re-armed, not five); dismiss again -> none', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGbxx', 3, 'remote');
  for (let i = 1; i <= 5; i++) await poll(relay(`m-${i}`, await failedReply('FLGbxx')).fetchImpl);
  assert.deepEqual(await lines(), [ONE]);
  assert.equal(await dismissAll(alice.fingerprint), 1, 'one code dismissed');
  assert.deepEqual(await lines(), [], 'dismissed: no line');
  assert.equal((await rowOf('FLGbxx'))?.dismissedAtFailed, 5, 'the dismissal stores the failed count it covered');
  await restart();
  assert.deepEqual(await lines(), [], 'a restart with no new failure: still none');
  assert.equal((await rowOf('FLGbxx'))?.dismissedAtFailed, 5);
  for (let i = 6; i <= 10; i++) await poll(relay(`m-${i}`, await failedReply('FLGbxx')).fetchImpl);
  assert.equal((await rowOf('FLGbxx'))?.replayFailed, 10, 'every reply is counted');
  assert.deepEqual(await lines(), [AGAIN], 'NEW failures after the dismissal bring the notice back: ONE line (the again form), not five');
  assert.equal((await listPendingJoinerNotices(alice.fingerprint))[0].again, true, 'marked as a re-arm, so the copy can say again');
  assert.equal((await rowOf('FLGbxx'))?.noticedFailed, true, 'the flag was never cleared');
  assert.equal(await dismissAll(alice.fingerprint), 1);
  assert.equal((await rowOf('FLGbxx'))?.dismissedAtFailed, 10);
  assert.deepEqual(await lines(), [], 'dismissed again: none');
  await restart();
  assert.deepEqual(await lines(), [], 'and across a restart');
});

test('N3 a SECOND code is its own notice, and a dismissal covers every code pending at that moment: after a dismissal, a failure on a NEW code shows the line; a failure on the OLD code re-arms it, and two pending links read as the count form', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGcxx', 3, 'remote');
  await recordIssuedGrowCode(alice.fingerprint, 'FLGdxx', 3, 'remote');
  await poll(relay('p-1', await failedReply('FLGcxx')).fetchImpl);
  await dismissAll(alice.fingerprint);
  assert.deepEqual(await lines(), []);
  await poll(relay('p-2', await failedReply('FLGdxx')).fetchImpl);
  assert.deepEqual(await lines(), [ONE], 'a different code: its own first notice');
  assert.equal(await pendingCount(alice.fingerprint), 1, 'only the second is pending; the first stays dismissed');
  await poll(relay('p-3', await failedReply('FLGcxx')).fetchImpl);
  assert.equal(await pendingCount(alice.fingerprint), 2, 'a NEW failure on the dismissed code re-arms it');
  assert.deepEqual(await lines(), [joinerNoticeForManyLinks(2)], 'two pending links: one line, the count form');
  assert.equal(await dismissAll(alice.fingerprint), 2);
  assert.deepEqual(await lines(), []);
  assert.equal(await dismissAll(alice.fingerprint), 0, 'dismissing with nothing pending changes nothing');
});

test('N3b (two links pending at the moment of dismissal) one dismissal covers BOTH: none left pending, both rows record their count; then a new failure re-arms ONLY the link it failed on, and a failure on the other makes it two', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGkxx', 3, 'remote');
  await recordIssuedGrowCode(alice.fingerprint, 'FLGmxx', 3, 'remote');
  await poll(relay('t-1', await failedReply('FLGkxx')).fetchImpl);
  await poll(relay('t-2', await failedReply('FLGmxx')).fetchImpl);
  await poll(relay('t-3', await failedReply('FLGmxx')).fetchImpl);
  assert.equal(await pendingCount(alice.fingerprint), 2, 'control: both pending');
  assert.equal(await dismissAll(alice.fingerprint), 2, 'one dismissal, two links');
  assert.equal(await pendingCount(alice.fingerprint), 0);
  assert.deepEqual(await lines(), [], 'the line is gone');
  assert.deepEqual([(await rowOf('FLGkxx'))?.dismissedAtFailed, (await rowOf('FLGmxx'))?.dismissedAtFailed], [1, 2], 'each row recorded ITS OWN count');
  await poll(relay('t-4', await failedReply('FLGkxx')).fetchImpl);
  assert.deepEqual((await listPendingJoinerNotices(alice.fingerprint)).length, 1, 'only the link that failed again is pending');
  assert.deepEqual(await lines(), [joinerNoticeForOneLinkAgain('Dec 1')], 'one re-armed link: its own form');
  await poll(relay('t-5', await failedReply('FLGmxx')).fetchImpl);
  assert.deepEqual(await lines(), [joinerNoticeForManyLinks(2)], 'the other one failing too: two links, the count form');
});

test('N4 (the DECISION these tests pin) a SPENT reply and a FORGED claim are counted but never flag and never show a line; a code with no failures has no flag', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGexx', 1, 'remote');
  await poll(relay('s-1', await replyFromBob('FLGexx')).fetchImpl); // bob accepted: the single place
  await poll(relay('s-2', await failedReply('FLGexx')).fetchImpl); // claims bob's accepted pair, fails the checks: FORGED
  await recordIssuedGrowCode(alice.fingerprint, 'FLGfxx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'FLGfxx', 'cd'.repeat(32));
  await poll(relay('s-3', await replyFromBob('FLGfxx')).fetchImpl); // the link is used up by someone else: SPENT
  assert.equal((await rowOf('FLGexx'))?.replayForged, 1);
  assert.equal((await rowOf('FLGfxx'))?.replaySpent, 1);
  assert.equal((await rowOf('FLGexx'))?.noticedFailed, undefined, 'forged: no flag');
  assert.equal((await rowOf('FLGfxx'))?.noticedFailed, undefined, 'spent: no flag');
  assert.deepEqual(await lines(), [], 'and no line');
});

test('N5 the failed path WRITES nothing but the counts and the flag: nobody queued at the Gate, nobody accepted, no contact, no dead-letter row; the row differs from before only by replayFailed and noticedFailed', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGgxx', 3, 'remote');
  const before = { ...(await rowOf('FLGgxx')) } as Record<string, unknown>;
  const r = relay('w-1', await failedReply('FLGgxx'));
  await poll(r.fetchImpl);
  const after = { ...(await rowOf('FLGgxx')) } as Record<string, unknown>;
  const changed = Object.keys({ ...before, ...after }).filter((k) => JSON.stringify(before[k]) !== JSON.stringify(after[k])).sort();
  assert.deepEqual(changed, ['noticedFailed', 'replayFailed'], 'only these two fields moved');
  assert.deepEqual(after.accepted, []);
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'no Gate arrival');
  assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row');
  assert.deepEqual(r.acks[0], ['w-1'], 'acked');
});

test('N6 re-issuing a code keeps the flag and the dismissal (a person cannot un-notice, and a dismissal cannot be undone, by issuing the link again); only a NEW failure re-arms', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGhxx', 3, 'remote');
  await poll(relay('i-1', await failedReply('FLGhxx')).fetchImpl);
  await recordIssuedGrowCode(alice.fingerprint, 'FLGhxx', 3, 'remote');
  assert.equal((await rowOf('FLGhxx'))?.noticedFailed, true);
  await dismissAll(alice.fingerprint);
  await recordIssuedGrowCode(alice.fingerprint, 'FLGhxx', 3, 'remote');
  assert.equal((await rowOf('FLGhxx'))?.dismissedAtFailed, 1, 'the dismissal and the count it covered survive a re-issue');
  assert.deepEqual(await lines(), [], 'a re-issue alone does not re-arm');
  await poll(relay('i-2', await failedReply('FLGhxx')).fetchImpl);
  assert.deepEqual(await lines(), [AGAIN], 'a NEW failure after the re-issue does');
});

test('N7 another owner\'s rows are never read or dismissed: pending counts and dismissals are per owner fingerprint', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGixx', 3, 'remote');
  await poll(relay('o-1', await failedReply('FLGixx')).fetchImpl);
  const other = 'ef'.repeat(32);
  assert.equal(await pendingCount(other), 0);
  assert.equal(await dismissAll(other), 0);
  assert.equal(await pendingCount(alice.fingerprint), 1, 'alice still has hers');
  for (const key of ['', '__proto__', 'constructor']) {
    assert.equal(await pendingCount(key), 0, `${JSON.stringify(key)}: nothing`);
    assert.equal(await dismissAll(key), 0);
  }
  assert.equal(({} as Record<string, unknown>).dismissedAtFailed, undefined, 'no prototype touched');
});

test('N8 the issue date a notice names is the code\'s own: the window end minus the window, so a notice made now names today', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGjxx', 3, 'remote');
  const before = Date.now();
  await poll(relay('d-1', await failedReply('FLGjxx')).fetchImpl);
  const [one] = await listPendingJoinerNotices(alice.fingerprint);
  assert.ok(Math.abs(one.issuedAt - before) < 60_000, 'issued within the last minute');
  assert.deepEqual(Object.keys(one), ['issuedAt'], 'nothing but a date: no code, no fingerprint');
});

test('N9 the issue date is right for EVERY channel: a remote link and an in-person code both name today (one window, set in one place)', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGnxx', 3, 'remote');
  await recordIssuedGrowCode(alice.fingerprint, 'FLGpxx', 1, 'in_person');
  const t = Date.now();
  await poll(relay('c-1', await failedReply('FLGnxx')).fetchImpl);
  await poll(relay('c-2', await failedReply('FLGpxx')).fetchImpl);
  const got = await listPendingJoinerNotices(alice.fingerprint);
  assert.equal(got.length, 2, 'both channels flagged');
  for (const g of got) assert.ok(Math.abs(g.issuedAt - t) < 60_000, 'each names the day it was issued');
});

// ---- RETENTION: a row that carries an UNDISMISSED notice outlives its window, up to ISSUED_NOTICE_KEEP_MS (30 days) past expiry ----
const DAY_MS = 24 * 60 * 60 * 1000;
test('R0 pruneIssuedCodes at the boundary: a PENDING notice is kept until the ceiling, pruned AT it; a dismissed one (count covered) or no notice is pruned as before; a RE-ARMED one is pending again; the kept row holds counts, the flag and dates and no fingerprint', () => {
  const T0 = 1_000_000_000_000;
  const row = (extra: Record<string, unknown>) => ({ acceptUntil: T0, accepted: [], cap: 1, channel: 'remote', ...extra }) as never;
  const map = (): IssuedCodeMap => ({ own: {
    NOTICE: row({ replayFailed: 3, noticedFailed: true }),
    DISMIS: row({ replayFailed: 3, noticedFailed: true, dismissedAtFailed: 3 }),
    REARMD: row({ replayFailed: 4, noticedFailed: true, dismissedAtFailed: 3 }),
    PLAINX: row({ replayFailed: 3 }),
    FUTURE: { ...(row({ noticedFailed: true }) as object), acceptUntil: T0 + 10 * DAY_MS } as never,
  } });
  const at = (now: number) => Object.keys(pruneIssuedCodes(map(), now).own ?? {}).sort();
  assert.deepEqual(at(T0 - 1), ['DISMIS', 'FUTURE', 'NOTICE', 'PLAINX', 'REARMD'], 'inside the window everything is kept');
  assert.deepEqual(at(T0 + 1), ['FUTURE', 'NOTICE', 'REARMD'], 'past the window: pending notices (and the still-open link) stay');
  assert.deepEqual(at(T0 + ISSUED_NOTICE_KEEP_MS - 1), ['FUTURE', 'NOTICE', 'REARMD'], 'one millisecond before the ceiling: kept');
  assert.deepEqual(at(T0 + ISSUED_NOTICE_KEEP_MS), ['FUTURE'], 'AT the ceiling: pruned (and the still-open link is untouched)');
  assert.deepEqual(at(T0 + ISSUED_NOTICE_KEEP_MS + 1), ['FUTURE']);
  const kept = pruneIssuedCodes(map(), T0 + 1).own.NOTICE as unknown as Record<string, unknown>;
  assert.deepEqual(Object.keys(kept).sort(), ['accepted', 'acceptUntil', 'cap', 'channel', 'noticedFailed', 'replayFailed'].sort(), 'the kept row holds the counts, the flag and the dates, nothing else');
  assert.deepEqual(kept.accepted, [], 'no fingerprint');
  const m = map().own;
  assert.deepEqual([isNoticePending(m.NOTICE), isNoticePending(m.DISMIS), isNoticePending(m.REARMD), isNoticePending(m.PLAINX)], [true, false, true, false], 'pending = flagged and (never dismissed, or failed since the dismissal)');
});

async function atOffset<T>(days: number, run: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => real() + days * DAY_MS;
  try { return await run(); } finally { Date.now = real; }
}
const touch = (code: string) => recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote'); // any write runs a prune pass

test('R1 on the real store: a used link whose reply failed and which EXPIRED before the owner looked keeps its notice (15 days on, the next write has pruned nothing), and the line names the issue date', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RETaxx', 3, 'remote');
  await poll(relay('r-1', await failedReply('RETaxx')).fetchImpl);
  const issued = (await listPendingJoinerNotices(alice.fingerprint))[0].issuedAt;
  await atOffset(15, async () => {
    await touch('RETbxx');
    assert.equal((await rowOf('RETaxx'))?.replayFailed, 1, 'the expired row is still there');
    assert.deepEqual((await listPendingJoinerNotices(alice.fingerprint)).map((p) => p.issuedAt), [issued], 'and still pending, with its own issue date');
    assert.deepEqual(await lines(), [ONE]);
  });
});

test('R2 dismissing releases it: once dismissed, an expired row is no longer kept (a read prunes it at once; the stored bytes go on the next write), and it stays gone', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RETcxx', 3, 'remote');
  await poll(relay('r-2', await failedReply('RETcxx')).fetchImpl);
  await atOffset(15, async () => {
    await touch('RETdxx');
    assert.ok(await rowOf('RETcxx'), 'control: undismissed, 15 days on, it is kept');
    assert.equal(await dismissAll(alice.fingerprint), 1);
    assert.equal(await rowOf('RETcxx'), undefined, 'dismissed: no longer kept');
    assert.deepEqual(await lines(), []);
    await touch('RETexx');
    assert.equal(await rowOf('RETcxx'), undefined, 'and a later write does not bring it back');
  });
});

test('R3 the ceiling: 31 days past the expiry (38 days after issue) the undismissed row is pruned and its line is gone; 29 days past expiry it was still there', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RETfxx', 3, 'remote');
  await poll(relay('r-3', await failedReply('RETfxx')).fetchImpl);
  await atOffset(7 + 29, async () => { await touch('RETgxx'); assert.ok(await rowOf('RETfxx'), '29 days past expiry: kept'); assert.equal((await lines()).length, 1); });
  await atOffset(7 + 31, async () => { await touch('RETgxx'); assert.equal(await rowOf('RETfxx'), undefined, '31 days past expiry: pruned'); assert.equal((await listPendingJoinerNotices(alice.fingerprint)).length, 0, 'no pending link'); assert.deepEqual(await lines(), [expiredOnlyNotice(1)], 'but the owner is told one notice expired unseen'); });
});

test('R4 THE CONSEQUENCE, stated: a reply to a link that has expired but is kept for its notice is COUNTED as spent and acked with no dead-letter row (before this, with the row pruned, it fell to the generic couldn\'t-be-opened path)', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'REThxx', 3, 'remote');
  await poll(relay('r-4', await failedReply('REThxx')).fetchImpl);
  await atOffset(15, async () => {
    await touch('RETixx');
    const r = relay('r-5', await replyFromBob('REThxx'));
    await poll(r.fetchImpl);
    assert.equal((await rowOf('REThxx'))?.replaySpent, 1, 'counted as spent (past its window)');
    assert.deepEqual(await listDeadLetters(), [], 'no dead-letter row');
    assert.deepEqual(r.acks[0], ['r-5']);
  });
});

// ---- RE-ARM: a notice comes back only on NEW failed replies ----
test('RA1 only a NEW FAILED reply re-arms: spent and forged counts after a dismissal do not; one failed reply does, as one line; the same sequence again is silent after the next dismissal', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RAAaxx', 3, 'remote');
  await poll(relay('a-1', await failedReply('RAAaxx')).fetchImpl);
  await dismissAll(alice.fingerprint);
  await recordJoinerReplays(alice.fingerprint, { RAAaxx: { spent: 5, forged: 5 } });
  assert.deepEqual(await lines(), [], 'spent and forged counts do not re-arm');
  await poll(relay('a-2', await failedReply('RAAaxx')).fetchImpl);
  assert.deepEqual(await lines(), [AGAIN], 'one more failed reply: the notice is back');
  await dismissAll(alice.fingerprint);
  assert.deepEqual(await lines(), [], 'dismiss again: silent');
  assert.equal((await rowOf('RAAaxx'))?.dismissedAtFailed, 2);
});

test('RA2 a failed count that only EQUALS the dismissed count is not new: re-recording nothing, or a zero, changes nothing', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RABaxx', 3, 'remote');
  await poll(relay('b-1', await failedReply('RABaxx')).fetchImpl);
  await dismissAll(alice.fingerprint);
  await recordJoinerReplays(alice.fingerprint, { RABaxx: { failed: 0 } });
  await recordJoinerReplays(alice.fingerprint, {});
  assert.deepEqual(await lines(), []);
  assert.equal((await rowOf('RABaxx'))?.replayFailed, 1);
});

// ---- THE EXPIRED COUNTER: a notice dropped at the ceiling leaves a number, per owner, until the owner dismisses ----
test('E1 a notice dropped at the 30-day ceiling is COUNTED once: a read before any write already reports it; the write that persists the drop does not double it; later writes do not either', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'EXPaxx', 3, 'remote');
  await poll(relay('e-1', await failedReply('EXPaxx')).fetchImpl);
  assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 0, 'control: nothing expired yet');
  await atOffset(7 + 31, async () => {
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 1, 'before any write: the row is hidden and already counted');
    assert.deepEqual(await listPendingJoinerNotices(alice.fingerprint), [], 'no longer a pending link');
    assert.deepEqual(await lines(), [expiredOnlyNotice(1)], 'and the line says so');
    await touch('EXPbxx');
    assert.equal(await rowOf('EXPaxx'), undefined, 'the write dropped it');
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 1, 'the persisted counter and the dropped row are not both counted');
    await touch('EXPcxx');
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 1, 'later writes add nothing');
  });
});

test('E2 only an UNSEEN notice leaves a count: a dismissed one, a link that never had a failed reply, and a pending one inside the ceiling leave none', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'EXPdxx', 3, 'remote'); // dismissed
  await recordIssuedGrowCode(alice.fingerprint, 'EXPexx', 3, 'remote'); // never failed
  await recordIssuedGrowCode(alice.fingerprint, 'EXPfxx', 3, 'remote'); // pending, dropped later
  await poll(relay('x-1', await failedReply('EXPdxx')).fetchImpl);
  await dismissAll(alice.fingerprint);
  await poll(relay('x-2', await failedReply('EXPfxx')).fetchImpl);
  await atOffset(7 + 20, async () => { await touch('EXPgxx'); assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 0, 'inside the ceiling: still a pending link, not an expired count'); });
  await atOffset(7 + 31, async () => { await touch('EXPhxx'); assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 1, 'exactly one: the pending one'); });
});

test('E3 the user\'s dismissal clears the count (and it counts from zero afterwards); the count is per owner', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'EXPixx', 3, 'remote');
  await poll(relay('y-1', await failedReply('EXPixx')).fetchImpl);
  await atOffset(7 + 31, async () => {
    await touch('EXPjxx');
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 1);
    assert.equal(await countExpiredJoinerNotices('ef'.repeat(32)), 0, 'another owner has none');
    assert.equal(await dismissAll(alice.fingerprint), 0, 'nothing pending to dismiss, but the expired count is still cleared');
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 0, 'dismissed: cleared');
    assert.deepEqual(await lines(), [], 'and the line is gone');
    await touch('EXPkxx');
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 0, 'and it stays cleared');
  });
  for (const key of ['', '__proto__', 'constructor']) assert.equal(await countExpiredJoinerNotices(key), 0, JSON.stringify(key));
});
