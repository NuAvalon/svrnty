// src/lib/sync/joiner-notice-flag.test.ts
// Slice 4b, tests for the failed-check notice, on the REAL poll and the real stores (fake IndexedDB; only the relay's fetch is faked). A reply to an OUTSTANDING link that opened and failed a check is counted (slice 4a); the FIRST one on a code also sets a
// once-per-code flag on that code's row, never cleared by traffic. The notice is ONE line however many codes and replies. A dismissal stores the failed count it covered (dismissedAtFailed): the notice comes back ONLY on NEW failed replies, as one line, never
// as many. A notice for a link that expired before the owner looked is kept up to 30 days past expiry, then counted (a per-owner number) and dropped. Spent and forged replies are counted only (no flag, no line): that is the DECISION these tests pin; if the owner
// rules for a second notice (spent), N4 is the test that flips on purpose. NOTHING IS WIRED: no screen reads these functions yet.
// Run: npx tsx --test src/lib/sync/joiner-notice-flag.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, pqBundleOf, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap, getGateArrival, listPendingJoinerNotices, dismissJoinerNotices, readJoinerNotices, countExpiredJoinerNotices, countExpiredSpentNotices, recordJoinerReplays, isNoticePending, isSpentNoticePending, pruneIssuedCodes, ISSUED_NOTICE_KEEP_MS, type IssuedCodeMap } from '@/lib/identity/client-store';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { _resetRequestSharesForTests, pollLiveBookOnce } from './live-book-poll';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';
import { addContact } from '@/lib/identity/client-store';
import { removeContactWithLatch } from '@/lib/trust/block-latch-wiring';
import { composeJoinerReplyNotices, expiryTense, formatNoticeDay, joinerNoticeForOneLink, joinerNoticeForOneLinkAgain, joinerNoticeForManyLinks, expiredNoticeSentence, expiredOnlyNotice, spentNoticeLinkOpen, spentNoticeLinkPast, expiredSpentNotice, spentNoticeLinksOpen, spentNoticeLinksPast } from '@/components/notes/joiner-reply-notice';

// These tests poll far faster than real time: every look at the clock is a new minute, so this app's own limit of requests is not what they meet (consume-mailbox-pages.test.ts has it).
let minute = 0;
_resetRequestSharesForTests(() => (minute += 61_000));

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
  await storePQKeys(alice.fingerprint, pqBundleOf(alice));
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
type Row = { replaySpent?: number; replayForged?: number; replayFailed?: number; noticedFailed?: boolean; dismissedAtFailed?: number; noticedSpent?: boolean; dismissedSpent?: boolean; acceptUntil: number; accepted: string[]; consumed?: number };
const rowOf = async (code: string) => (await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code] as Row | undefined;
const DAY = () => 'Dec 1';
const ONE = joinerNoticeForOneLink('Dec 1', 'expires'); // the links in the store tests are fresh: their expiry is ahead
const AGAIN = joinerNoticeForOneLinkAgain('Dec 1', 'expires');
const lines = async () => composeJoinerReplyNotices(await listPendingJoinerNotices(alice.fingerprint), await countExpiredJoinerNotices(alice.fingerprint), DAY, Date.now(), await countExpiredSpentNotices(alice.fingerprint));
const pendingCount = async (fp: string) => (await listPendingJoinerNotices(fp)).length;
/** The user's click on a screen that was read just before it: nothing lands in between (the tests for what does are in joiner-notice-seen.test.ts). */
const dismissAll = async (fp: string) => dismissJoinerNotices(fp, (await readJoinerNotices(fp)).seen);

const ADVICE_TEXT = 'If you were expecting someone, check with them another way you trust.';
const SPENT_ADVICE_TEXT = 'If you were expecting someone, send them a new link.';
const NOW = Date.UTC(2026, 11, 1, 12); // a fixed clock for the words
const AHEAD = NOW + 5 * 86_400_000; // an expiry still ahead of NOW
const PAST = NOW - 86_400_000; // an expiry that has passed
const F = (expiresAt: number, again?: true) => ({ expiresAt, kind: 'failed' as const, ...(again ? { again } : {}) });
const SP = (expiresAt: number) => ({ expiresAt, kind: 'spent' as const });
test('N0 the words are the agreed copy, exactly: every form is pinned by value; a link is named by its EXPIRY and the tense follows the clock; the re-armed form never says someone or new about the reply; every form carries its advice; the spent class is one line per link; zero or unusable input shows nothing; no fingerprint, name, code text, count or list can appear', () => {
  // the failed class, named by expiry
  assert.equal(joinerNoticeForOneLink('Dec 1', 'expires'), `Someone used your link that expires Dec 1, but their reply failed a check, so they weren't added. ${ADVICE_TEXT}`);
  assert.equal(joinerNoticeForOneLink('Dec 1', 'expired'), `Someone used your link that expired Dec 1, but their reply failed a check, so they weren't added. ${ADVICE_TEXT}`);
  assert.equal(joinerNoticeForOneLinkAgain('Dec 1', 'expires'), `Your link that expires Dec 1 got a reply that failed a check again, so no one was added. ${ADVICE_TEXT}`);
  assert.equal(joinerNoticeForOneLinkAgain('Dec 1', 'expired'), `Your link that expired Dec 1 got a reply that failed a check again, so no one was added. ${ADVICE_TEXT}`);
  assert.equal(joinerNoticeForManyLinks(3), `Replies to 3 of your links failed a check, so they weren't added. ${ADVICE_TEXT}`);
  assert.equal(expiredNoticeSentence(1), 'One older notice like this expired before you dismissed it.');
  assert.equal(expiredNoticeSentence(4), '4 older notices like this expired before you dismissed them.');
  assert.equal(expiredOnlyNotice(1), `A notice about a failed reply to one of your links expired before you dismissed it. ${ADVICE_TEXT}`);
  assert.equal(expiredOnlyNotice(4), `4 notices about failed replies to your links expired before you dismissed them. ${ADVICE_TEXT}`);
  // the spent class: the link was full or had expired when the reply was read
  assert.equal(spentNoticeLinkOpen('Dec 1'), `Someone replied to your link that expires Dec 1, but the link was already used up, so they weren't added. ${SPENT_ADVICE_TEXT}`);
  assert.equal(spentNoticeLinkPast('Dec 1'), `Someone replied to your link that expired Dec 1, but when their reply was read, the link was used up or had expired, so they weren't added. ${SPENT_ADVICE_TEXT}`);
  // the tense is decided by the expiry against the clock, at the boundary too
  assert.equal(expiryTense(NOW + 1, NOW), 'expires');
  assert.equal(expiryTense(NOW, NOW), 'expired', 'an expiry that is exactly now has passed');
  assert.equal(expiryTense(NOW - 1, NOW), 'expired');
  const beforeAdvice = joinerNoticeForOneLinkAgain('Dec 1', 'expired').replace(ADVICE_TEXT, '');
  for (const t of ['someone used', 'another', 'new']) assert.equal(beforeAdvice.toLowerCase().includes(t), false, `the re-armed form never says ${t} about the reply`);
  // composition, with a fixed now
  assert.deepEqual(composeJoinerReplyNotices([], 0, DAY, NOW), []);
  assert.deepEqual(composeJoinerReplyNotices([F(AHEAD)], 0, DAY, NOW), [joinerNoticeForOneLink('Dec 1', 'expires')], 'expiry ahead: expires');
  assert.deepEqual(composeJoinerReplyNotices([F(PAST)], 0, DAY, NOW), [joinerNoticeForOneLink('Dec 1', 'expired')], 'expiry passed: expired');
  assert.deepEqual(composeJoinerReplyNotices([F(AHEAD, true)], 0, DAY, NOW), [joinerNoticeForOneLinkAgain('Dec 1', 'expires')], 'one re-armed link');
  assert.deepEqual(composeJoinerReplyNotices([F(PAST, true)], 0, DAY, NOW), [joinerNoticeForOneLinkAgain('Dec 1', 'expired')]);
  assert.deepEqual(composeJoinerReplyNotices([F(PAST), F(AHEAD)], 0, DAY, NOW), [joinerNoticeForManyLinks(2)], 'two links: the count form, which names no day');
  assert.deepEqual(composeJoinerReplyNotices([F(PAST, true), F(AHEAD), F(AHEAD, true)], 0, DAY, NOW), [joinerNoticeForManyLinks(3)], 'any mix of new and re-armed: the count form, never claiming newness');
  assert.deepEqual(composeJoinerReplyNotices([F(AHEAD)], 1, DAY, NOW), [`${joinerNoticeForOneLink('Dec 1', 'expires')} ${expiredNoticeSentence(1)}`], 'the expired sentence follows the advice, in the same line');
  assert.deepEqual(composeJoinerReplyNotices([F(PAST), F(AHEAD)], 4, DAY, NOW), [`${joinerNoticeForManyLinks(2)} ${expiredNoticeSentence(4)}`]);
  assert.deepEqual(composeJoinerReplyNotices([], 1, DAY, NOW), [expiredOnlyNotice(1)], 'nothing pending, one expired: a line by itself');
  assert.deepEqual(composeJoinerReplyNotices([], 4, DAY, NOW), [expiredOnlyNotice(4)]);
  // the spent class: ONE LINE PER LINK, after the failed line, in the order given (soonest expiry first, as the store lists them)
  assert.deepEqual(composeJoinerReplyNotices([SP(AHEAD)], 0, DAY, NOW), [spentNoticeLinkOpen('Dec 1')], 'a full link, expiry ahead');
  assert.deepEqual(composeJoinerReplyNotices([SP(PAST)], 0, DAY, NOW), [spentNoticeLinkPast('Dec 1')], 'an expired link');
  assert.deepEqual(composeJoinerReplyNotices([SP(PAST), SP(AHEAD)], 0, DAY, NOW), [spentNoticeLinkPast('Dec 1'), spentNoticeLinkOpen('Dec 1')], 'two spent links in DIFFERENT tenses: two lines (same day and tense would be one line, SP6)');
  assert.deepEqual(composeJoinerReplyNotices([F(AHEAD), SP(PAST), SP(AHEAD)], 2, DAY, NOW), [`${joinerNoticeForOneLink('Dec 1', 'expires')} ${expiredNoticeSentence(2)}`, spentNoticeLinkPast('Dec 1'), spentNoticeLinkOpen('Dec 1')], 'failed line first (with its expired sentence), then one line per spent link');
  assert.deepEqual(composeJoinerReplyNotices([SP(AHEAD)], 1, DAY, NOW), [expiredOnlyNotice(1), spentNoticeLinkOpen('Dec 1')], 'nothing failed pending, one expired: that line, then the spent line');
  for (const line of [joinerNoticeForOneLink('Dec 1', 'expires'), joinerNoticeForOneLinkAgain('Dec 1', 'expired'), joinerNoticeForManyLinks(3), expiredOnlyNotice(1), expiredOnlyNotice(4)]) assert.ok(line.endsWith(ADVICE_TEXT), 'every failed-class form ends with its advice (the expired sentence only ever follows it)');
  for (const line of [spentNoticeLinkOpen('Dec 1'), spentNoticeLinkPast('Dec 1')]) assert.ok(line.endsWith(SPENT_ADVICE_TEXT), 'every spent form ends with its advice');
  // nothing in a spent sentence speaks of a number, a count, a list, "too late" or the 7 days, and nothing names who
  for (const line of [spentNoticeLinkOpen('Dec 1'), spentNoticeLinkPast('Dec 1')]) {
    assert.equal(/\d/.test(line.replace('Dec 1', '')), false, 'no digit apart from the day');
    for (const w of ['count', 'list', 'number', 'too late', 'days', 'from ']) assert.equal(line.toLowerCase().includes(w), false, `a spent sentence never says "${w}"`);
  }
  // unusable input
  for (const bad of [{ expiresAt: NaN, kind: 'failed' as const }, { expiresAt: Infinity, kind: 'spent' as const }, { expiresAt: undefined as unknown as number, kind: 'failed' as const }]) assert.deepEqual(composeJoinerReplyNotices([bad], 0, DAY, NOW), [], 'an entry without a usable date is not shown');
  for (const bad of [-1, NaN, Infinity, 1.5, undefined as unknown as number, '3' as unknown as number]) assert.deepEqual(composeJoinerReplyNotices([], bad, DAY, NOW), [], `an unusable expired count shows nothing: ${String(bad)}`);
  assert.deepEqual(composeJoinerReplyNotices(undefined as unknown as [], 0, DAY, NOW), []);
  // no identity in any form
  const leaky = [{ expiresAt: AHEAD, kind: 'failed' as const, again: true as const, code: 'SECRETCODE', fingerprint: 'ab'.repeat(32), name: 'Bob Example' } as never, { expiresAt: PAST, kind: 'spent' as const, code: 'SECRETCODE', fingerprint: 'ab'.repeat(32), name: 'Bob Example' } as never];
  for (const line of [...composeJoinerReplyNotices(leaky, 2, DAY, NOW), ...composeJoinerReplyNotices([], 2, DAY, NOW)]) for (const t of ['SECRETCODE', 'abab', 'Bob']) assert.equal(line.includes(t), false, `no line carries ${t}`);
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
  assert.deepEqual(await lines(), [joinerNoticeForOneLinkAgain('Dec 1', 'expires')], 'one re-armed link: its own form');
  await poll(relay('t-5', await failedReply('FLGmxx')).fetchImpl);
  assert.deepEqual(await lines(), [joinerNoticeForManyLinks(2)], 'the other one failing too: two links, the count form');
});

test('N4 (the DECISION these tests pin) a FORGED claim is counted but never flags and never shows a line; a SIGNED reply to a link that is full is counted and flags the SPENT notice (one line, naming the link\'s expiry); a code with no failures has no failed flag', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGexx', 1, 'remote');
  await poll(relay('s-1', await replyFromBob('FLGexx')).fetchImpl); // bob accepted: the single place
  await poll(relay('s-2', await failedReply('FLGexx')).fetchImpl); // claims bob's accepted pair, fails the checks: FORGED
  await recordIssuedGrowCode(alice.fingerprint, 'FLGfxx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'FLGfxx', 'cd'.repeat(32));
  await poll(relay('s-3', await replyFromBob('FLGfxx')).fetchImpl); // the link is used up by someone else: SPENT
  assert.equal((await rowOf('FLGexx'))?.replayForged, 1);
  assert.equal((await rowOf('FLGfxx'))?.replaySpent, 1);
  assert.equal((await rowOf('FLGexx'))?.noticedFailed, undefined, 'forged: no failed flag');
  assert.equal((await rowOf('FLGexx'))?.noticedSpent, undefined, 'forged: no spent flag either');
  assert.equal((await rowOf('FLGfxx'))?.noticedFailed, undefined, 'spent: no failed flag');
  assert.equal((await rowOf('FLGfxx'))?.noticedSpent, true, 'spent: the spent flag, set in the write that counted it');
  assert.deepEqual(await lines(), [spentNoticeLinkOpen('Dec 1')], 'and ONE line, for the full link only: the forged claim shows nothing');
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

test('N6b re-issuing a code keeps the SPENT flag and its dismissal; nothing re-arms it', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'SPNaxx', 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'SPNaxx', 'cd'.repeat(32));
  await poll(relay('sp-1', await replyFromBob('SPNaxx')).fetchImpl);
  await recordIssuedGrowCode(alice.fingerprint, 'SPNaxx', 1, 'remote');
  assert.equal((await rowOf('SPNaxx'))?.noticedSpent, true, 'the flag survives a re-issue');
  await dismissAll(alice.fingerprint);
  await recordIssuedGrowCode(alice.fingerprint, 'SPNaxx', 1, 'remote');
  assert.equal((await rowOf('SPNaxx'))?.dismissedSpent, true, 'the dismissal survives a re-issue');
  assert.deepEqual(await lines(), [], 'a re-issue alone shows nothing');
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

test('N8 the day a notice names is the link\'s own EXPIRY: the row\'s window end, never a date worked out from it', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGjxx', 3, 'remote');
  await poll(relay('d-1', await failedReply('FLGjxx')).fetchImpl);
  const [one] = await listPendingJoinerNotices(alice.fingerprint);
  assert.equal(one.expiresAt, (await rowOf('FLGjxx'))?.acceptUntil, 'the notice carries the row\'s own window end');
  assert.equal(one.kind, 'failed');
  assert.deepEqual(Object.keys(one).sort(), ['expiresAt', 'kind'], 'a date and a class: no code, no fingerprint');
});

test('N9 the expiry is right for EVERY channel: a remote link and an in-person code each name their own row\'s window end (one window, set in one place)', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'FLGnxx', 3, 'remote');
  await recordIssuedGrowCode(alice.fingerprint, 'FLGpxx', 1, 'in_person');
  await poll(relay('c-1', await failedReply('FLGnxx')).fetchImpl);
  await poll(relay('c-2', await failedReply('FLGpxx')).fetchImpl);
  const got = await listPendingJoinerNotices(alice.fingerprint);
  assert.equal(got.length, 2, 'both channels flagged');
  assert.deepEqual(got.map((g) => g.expiresAt).sort(), [(await rowOf('FLGnxx'))?.acceptUntil, (await rowOf('FLGpxx'))?.acceptUntil].sort(), 'each names the window end of its own row');
});

// ---- RETENTION: a row that carries an UNDISMISSED notice outlives its window, up to ISSUED_NOTICE_KEEP_MS (30 days) past expiry ----
const DAY_MS = 24 * 60 * 60 * 1000;
test('R0 pruneIssuedCodes at the boundary: EVERY row is kept until its expiry plus the relay hold; a PENDING notice (failed or spent) is kept until the LONGER of the hold and its own keep time, pruned AT it (a short, an equal and a longer hold); a dismissed one (count covered) or no notice is pruned at the hold; a RE-ARMED one is pending again; the kept row holds counts, the flag and dates and no fingerprint', () => {
  const T0 = 1_000_000_000_000;
  const row = (extra: Record<string, unknown>) => ({ acceptUntil: T0, accepted: [], cap: 1, channel: 'remote', ...extra }) as never;
  const map = (): IssuedCodeMap => ({ own: {
    NOTICE: row({ replayFailed: 3, noticedFailed: true }),
    DISMIS: row({ replayFailed: 3, noticedFailed: true, dismissedAtFailed: 3 }),
    REARMD: row({ replayFailed: 4, noticedFailed: true, dismissedAtFailed: 3 }),
    PLAINX: row({ replayFailed: 3 }),
    SPENTP: row({ replaySpent: 2, noticedSpent: true }),
    SPDISM: row({ replaySpent: 2, noticedSpent: true, dismissedSpent: true }),
    FUTURE: { ...(row({ noticedFailed: true }) as object), acceptUntil: T0 + 10 * DAY_MS } as never,
  } });
  const at = (now: number, hold?: number) => Object.keys(pruneIssuedCodes(map(), now, hold).own ?? {}).sort();
  const ALL = ['DISMIS', 'FUTURE', 'NOTICE', 'PLAINX', 'REARMD', 'SPDISM', 'SPENTP'];
  assert.deepEqual(at(T0 - 1), ALL, 'inside the window everything is kept');
  assert.deepEqual(at(T0 + 1), ALL, 'past the window, within the relay hold: EVERY row is kept (a reply can still arrive for it), used or not');
  const FAR = 90 * DAY_MS;
  for (const hold of [7 * DAY_MS, ISSUED_NOTICE_KEEP_MS, FAR]) {
    const m2 = (now: number) => at(now, hold).filter((k) => k !== 'FUTURE'); // FUTURE has its own later window; it is checked below
    const ceiling = Math.max(hold, ISSUED_NOTICE_KEEP_MS);
    const name = `hold ${hold / DAY_MS} days`;
    assert.deepEqual(m2(T0 + hold - 1), ALL.filter((k) => k !== 'FUTURE'), `${name}: one millisecond before the hold is over, every row is kept`);
    assert.deepEqual(m2(T0 + hold), hold < ceiling ? ['NOTICE', 'REARMD', 'SPENTP'] : [], `${name}: AT the hold, rows with no pending notice go; a pending one stays while its keep time runs`);
    assert.deepEqual(m2(T0 + ceiling - 1).filter((k) => ['NOTICE', 'REARMD', 'SPENTP'].includes(k)), ['NOTICE', 'REARMD', 'SPENTP'], `${name}: one millisecond before the ceiling, a pending notice is kept`);
    assert.deepEqual(m2(T0 + ceiling), [], `${name}: AT the ceiling, pruned`);
    assert.ok(at(T0 + hold + 10 * DAY_MS - 1, hold).includes('FUTURE'), `${name}: the later link has its own hold`);
  }
  assert.deepEqual(at(T0 + RELAY_ENVELOPE_HOLD_MS - 1), ALL, 'the default is the relay\'s own hold');
  assert.equal(at(T0 + RELAY_ENVELOPE_HOLD_MS).includes('PLAINX'), false, 'the default is the relay\'s own hold, to the millisecond');
  const kept = pruneIssuedCodes(map(), T0 + 1).own.NOTICE as unknown as Record<string, unknown>;
  assert.deepEqual(Object.keys(kept).sort(), ['accepted', 'acceptUntil', 'cap', 'channel', 'noticedFailed', 'replayFailed'].sort(), 'the kept row holds the counts, the flag and the dates, nothing else');
  assert.deepEqual(kept.accepted, [], 'no fingerprint');
  const m = map().own;
  assert.deepEqual([isNoticePending(m.NOTICE), isNoticePending(m.DISMIS), isNoticePending(m.REARMD), isNoticePending(m.PLAINX)], [true, false, true, false], 'pending = flagged and (never dismissed, or failed since the dismissal)');
  assert.deepEqual([isSpentNoticePending(m.SPENTP), isSpentNoticePending(m.SPDISM), isSpentNoticePending(m.PLAINX)], [true, false, false], 'a spent notice is pending from its flag until a dismissal, and never again: more spent replies do not re-arm it');
});

async function atOffset<T>(days: number, run: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => real() + days * DAY_MS;
  try { return await run(); } finally { Date.now = real; }
}
const touch = (code: string) => recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote'); // any write runs a prune pass

test('R1 on the real store: a used link whose reply failed and which EXPIRED before the owner looked keeps its notice (15 days on, the next write has pruned nothing), and the line names its expiry, in the past tense', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RETaxx', 3, 'remote');
  await poll(relay('r-1', await failedReply('RETaxx')).fetchImpl);
  const expires = (await listPendingJoinerNotices(alice.fingerprint))[0].expiresAt;
  await atOffset(15, async () => {
    await touch('RETbxx');
    assert.equal((await rowOf('RETaxx'))?.replayFailed, 1, 'the expired row is still there');
    assert.deepEqual((await listPendingJoinerNotices(alice.fingerprint)).map((p) => p.expiresAt), [expires], 'and still pending, with its own expiry');
    assert.deepEqual(await lines(), [joinerNoticeForOneLink('Dec 1', 'expired')], 'the link has expired by now: the past tense');
  });
});

test('R2 dismissing releases it: the line is gone at once and stays gone; the row itself stays for the relay hold (a late reply must still find it), then goes like any other and is never counted as a notice that expired unseen', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RETcxx', 3, 'remote');
  await poll(relay('r-2', await failedReply('RETcxx')).fetchImpl);
  await atOffset(15, async () => {
    await touch('RETdxx');
    assert.equal((await lines()).length, 1, 'control: undismissed, 15 days on, it shows');
    assert.equal(await dismissAll(alice.fingerprint), 1);
    assert.deepEqual(await lines(), [], 'dismissed: nothing to show');
    assert.ok(await rowOf('RETcxx'), 'the relay can still hand over a reply to this link: the row is kept');
    await touch('RETexx');
    assert.deepEqual(await lines(), [], 'and a later write does not bring the line back');
  });
  await atOffset(7 + 31, async () => {
    await touch('RETjxx');
    assert.equal(await rowOf('RETcxx'), undefined, 'past the hold: gone');
    assert.deepEqual(await lines(), [], 'and not reported as expired unseen: the owner had seen it');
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
test('RA1 only a NEW FAILED reply re-arms the failed notice: spent and forged counts after a dismissal do not (a first spent count shows its OWN line, once); one failed reply re-arms, as one line; the same sequence again is silent after the next dismissal', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'RAAaxx', 3, 'remote');
  await poll(relay('a-1', await failedReply('RAAaxx')).fetchImpl);
  await dismissAll(alice.fingerprint);
  await recordJoinerReplays(alice.fingerprint, { RAAaxx: { spent: 5, forged: 5 } });
  assert.deepEqual(await lines(), [spentNoticeLinkOpen('Dec 1')], 'spent and forged counts do not re-arm the FAILED notice; the first spent count shows its own spent line');
  await poll(relay('a-2', await failedReply('RAAaxx')).fetchImpl);
  assert.deepEqual(await lines(), [AGAIN, spentNoticeLinkOpen('Dec 1')], 'one more failed reply: the failed notice is back, ahead of the (not yet dismissed) spent line');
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

// ---- THE SPENT NOTICE: one per link, for good (a count is kept on that link and ONE notice is shown per link; the count is stored, its screen is a later step) ----
const fullLink = async (code: string) => {
  await recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, code, 'cd'.repeat(32)); // someone else took the single place: the link is full
};

test('SP1 two correct replies to ONE full link: the stored number is 2 and the owner is told ONCE (one line, no number in it)', async () => {
  await resetWorld();
  await fullLink('SPNbxx');
  await poll(relay('q-1', await replyFromBob('SPNbxx')).fetchImpl);
  await poll(relay('q-2', await replyFromBob('SPNbxx')).fetchImpl);
  assert.equal((await rowOf('SPNbxx'))?.replaySpent, 2, 'both are counted');
  assert.deepEqual(await lines(), [spentNoticeLinkOpen('Dec 1')], 'ONE notice for the link');
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'nobody lands at the Gate');
});

test('SP2 after the owner dismisses it, a THIRD correct reply raises the number to 3 and shows NO notice: nothing re-arms it', async () => {
  await resetWorld();
  await fullLink('SPNcxx');
  await poll(relay('t-1', await replyFromBob('SPNcxx')).fetchImpl);
  await poll(relay('t-2', await replyFromBob('SPNcxx')).fetchImpl);
  assert.equal(await dismissAll(alice.fingerprint), 1, 'one link dismissed');
  assert.equal((await rowOf('SPNcxx'))?.dismissedSpent, true);
  await poll(relay('t-3', await replyFromBob('SPNcxx')).fetchImpl);
  assert.equal((await rowOf('SPNcxx'))?.replaySpent, 3, 'the third reply is counted');
  assert.deepEqual(await lines(), [], 'and nothing is shown');
  assert.equal((await listPendingJoinerNotices(alice.fingerprint)).length, 0);
});

test('SP3 a correct reply read after an UNUSED link expired, within the extra 7 days, is counted and noticed in the past tense; nobody lands at the Gate', async () => {
  await resetWorld();
  await recordIssuedGrowCode(alice.fingerprint, 'SPNdxx', 3, 'remote'); // nobody ever joined through it
  await atOffset(8, async () => {
    await poll(relay('u-1', await replyFromBob('SPNdxx')).fetchImpl);
    assert.equal((await rowOf('SPNdxx'))?.replaySpent, 1, 'counted on that link');
    assert.deepEqual(await lines(), [spentNoticeLinkPast('Dec 1')], 'the link had expired when the reply was read: the past tense, no "too late"');
  });
  assert.equal(await getGateArrival(alice.fingerprint, bob.fingerprint), null, 'nobody lands at the Gate');
});

test('SP4 a pending spent notice is kept to the ceiling; past it the owner is told ONCE that it expired unseen, in the spent class\'s own words, and after a dismissal it is silent for good', async () => {
  await resetWorld();
  await fullLink('SPNexx');
  await poll(relay('v-1', await replyFromBob('SPNexx')).fetchImpl);
  await atOffset(15, async () => {
    await touch('SPNfxx');
    assert.equal((await rowOf('SPNexx'))?.noticedSpent, true, 'still there 15 days on');
    assert.equal((await listPendingJoinerNotices(alice.fingerprint)).filter((p) => p.kind === 'spent').length, 1, 'and still pending');
    assert.equal(await countExpiredSpentNotices(alice.fingerprint), 0, 'nothing has expired unseen yet');
  });
  await atOffset(40, async () => { // the window is 7 days and the ceiling 30 days past it: day 37
    assert.equal(await countExpiredSpentNotices(alice.fingerprint), 1, 'past the ceiling the notice counts as expired unseen even before any write has dropped the row');
    assert.deepEqual(await lines(), [expiredSpentNotice(1)], 'and the owner is told, in the spent class\'s own words');
    await touch('SPNgxx');
    assert.equal(await rowOf('SPNexx'), undefined, 'the row is gone at the ceiling');
    assert.equal((await listPendingJoinerNotices(alice.fingerprint)).length, 0, 'no link is pending');
    assert.equal(await countExpiredSpentNotices(alice.fingerprint), 1, 'the write that dropped the row kept the count: still one');
    assert.deepEqual(await lines(), [expiredSpentNotice(1)], 'and the same single line');
    assert.equal(await countExpiredJoinerNotices(alice.fingerprint), 0, 'the failed-check count is untouched: this class never feeds it');
    assert.equal(await dismissAll(alice.fingerprint), 0, 'no link to dismiss, but the count the screen showed comes off');
    assert.equal(await countExpiredSpentNotices(alice.fingerprint), 0);
    assert.deepEqual(await lines(), [], 'told once: silent after the dismissal');
  });
});

test('SP5 the expired-unseen line of the spent class: the two sentences by value, one and many, no link, no day, no number for one; never folded into the failed-check sentence; placed after the lines it follows', () => {
  const ONE_LINE = 'A notice about a reply to one of your earlier links expired before you dismissed it. If you were expecting someone, send them a new link.';
  const MANY_LINE = (n: number) => `${n} notices about replies to your earlier links expired before you dismissed them. If you were expecting someone, send them a new link.`;
  assert.equal(expiredSpentNotice(1), ONE_LINE);
  assert.equal(expiredSpentNotice(2), MANY_LINE(2));
  assert.equal(expiredSpentNotice(40), MANY_LINE(40));
  assert.deepEqual(composeJoinerReplyNotices([], 0, DAY, NOW, 1), [ONE_LINE], 'by itself');
  assert.deepEqual(composeJoinerReplyNotices([], 0, DAY, NOW, 3), [MANY_LINE(3)]);
  assert.deepEqual(composeJoinerReplyNotices([SP(AHEAD)], 0, DAY, NOW, 1), [spentNoticeLinkOpen('Dec 1'), ONE_LINE], 'after the spent line');
  assert.deepEqual(
    composeJoinerReplyNotices([F(AHEAD), SP(PAST)], 2, DAY, NOW, 1),
    [`${joinerNoticeForOneLink('Dec 1', 'expires')} ${expiredNoticeSentence(2)}`, spentNoticeLinkPast('Dec 1'), ONE_LINE],
    'failed line first (with its own expired sentence, untouched), then the spent line, then the spent class\'s own expired line',
  );
  assert.deepEqual(composeJoinerReplyNotices([], 4, DAY, NOW, 1), [expiredOnlyNotice(4), ONE_LINE], 'the two expired classes stay two separate lines');
  for (const bad of [0, -1, NaN, Infinity, 1.5, undefined as unknown as number, '2' as unknown as number]) assert.deepEqual(composeJoinerReplyNotices([], 0, DAY, NOW, bad), [], `a count that is not a positive whole number is ignored: ${String(bad)}`);
  for (const text of [ONE_LINE, MANY_LINE(2)]) {
    assert.ok(!/like this/.test(text), 'never the failed-check "like this" wording');
    assert.ok(!/check with them another way/.test(text), 'never the failed-check advice');
    assert.ok(!/Dec|Jan|\b7 days\b|too late|used up|link that/.test(text), 'no day, no window, no "too late", no single link named');
  }
  assert.ok(!/\d/.test(ONE_LINE), 'the single form carries no digit');
});

// ---- REMOVING A CONTACT MUST NOT LOSE AN UNSEEN NOTICE ----
// The removal commit reads the issued-code record, takes the person off it and writes it back in the same commit as the delete. It does not touch the expired-unseen counts, so if that value had been pruned on the way, a link
// past its 30 days that still carried an unseen notice would vanish without being counted, and the owner would never hear about it.
const rmContact = (p: HybridRecipient) => addContact(alice.fingerprint, { fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, display_name: 'Bob' } as never);
async function rmOldNotice(kind: 'spent' | 'failed', code: string) {
  await resetWorld();
  if (kind === 'spent') {
    await fullLink(code);
    await poll(relay('rm-1', await replyFromBob(code)).fetchImpl);
  } else {
    await recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote');
    await poll(relay('rm-1', await failedReply(code)).fetchImpl);
  }
}
const rmCount = (kind: 'spent' | 'failed') => (kind === 'spent' ? countExpiredSpentNotices : countExpiredJoinerNotices)(alice.fingerprint);
for (const kind of ['spent', 'failed'] as const) {
  test(`RM1 (${kind}) control: a notice past its 30 days is counted, and an ordinary write to the record keeps the count`, async () => {
    await rmOldNotice(kind, 'RMaaxx');
    await atOffset(40, async () => {
      assert.equal(await rmCount(kind), 1, 'counted before any write');
      await touch('RMbbxx');
      assert.equal(await rmCount(kind), 1, 'and still one after the write that drops the row');
    });
  });
  test(`RM2 (${kind}) the first write after the 30 days is the owner removing a contact who joined through ANOTHER link: the unseen notice is still counted`, async () => {
    await rmOldNotice(kind, 'RMaaxx');
    let id = '';
    await atOffset(36, async () => {
      await recordIssuedGrowCode(alice.fingerprint, 'RMccxx', 1, 'remote');
      id = (await rmContact(bob)).id;
      await recordAcceptedJoiner(alice.fingerprint, 'RMccxx', bob.fingerprint);
      assert.equal(await rmCount(kind), 0, 'day 36: still pending, not expired');
    });
    await atOffset(40, async () => {
      assert.equal(await rmCount(kind), 1, 'before the removal the owner would be told');
      await removeContactWithLatch(alice.fingerprint, id, bob.fingerprint);
      assert.equal((await rowOf('RMccxx'))?.consumed, 1, 'the removal did write the record: the place stays used as a count');
      assert.equal(await rmCount(kind), 1, 'after the removal the owner must still be told');
    });
  });
}

test('SP6 two or more full links with the SAME expiry day and the SAME tense make ONE line in the several-form: the verb is plural, {n} counts links, one link keeps its own form, and the same day in the other tense stays a separate line', () => {
  const SEND = 'If you were expecting someone, send them a new link.';
  const label = (ms: number) => new Date(ms).toISOString().slice(5, 10); // a day label that tells days apart (the clock NOW is 12-01 at 12:00 UTC)
  const A1 = AHEAD; // 12-06 12:00
  const A2 = AHEAD + 3_600_000; // 12-06 13:00: the same day, still ahead
  const P1 = PAST; // 11-30 12:00
  const P2 = PAST + 3_600_000; // 11-30 13:00: the same day, passed
  const compose = (pending: Parameters<typeof composeJoinerReplyNotices>[0]) => composeJoinerReplyNotices(pending, 0, label, NOW);
  const OPEN2 = `2 of your links that expire 12-06 got replies, but they were already used up, so no one was added. ${SEND}`;
  const PAST2 = `2 of your links that expired 11-30 got replies, but when the replies were read, those links were used up or had expired, so no one was added. ${SEND}`;
  assert.equal(spentNoticeLinksOpen(2, '12-06'), OPEN2, 'the future form, by value');
  assert.equal(spentNoticeLinksPast(2, '11-30'), PAST2, 'the past form, by value');
  assert.deepEqual(compose([SP(A1), SP(A2)]), [OPEN2], 'two links, one future day: one line');
  assert.deepEqual(compose([SP(P1), SP(P2)]), [PAST2], 'two links, one past day: one line');
  assert.deepEqual(compose([SP(A1), SP(A2), SP(AHEAD + 7_200_000)]), [OPEN2.replace('2 of', '3 of')], 'three links: the number counts links');
  assert.deepEqual(compose([SP(P1)]), [spentNoticeLinkPast('11-30')], 'one link keeps its own form');
  assert.deepEqual(compose([SP(P1), SP(A1)]), [spentNoticeLinkPast('11-30'), spentNoticeLinkOpen('12-06')], 'two links on different days: two lines');
  assert.deepEqual(compose([SP(P1), SP(P2), SP(A1), SP(A2)]), [PAST2, OPEN2], 'two groups: the earlier group first');
  const SAME_DAY_PAST = Date.UTC(2026, 11, 1, 9); // 12-01 09:00, before NOW
  const SAME_DAY_AHEAD = Date.UTC(2026, 11, 1, 18); // 12-01 18:00, after NOW
  assert.deepEqual(compose([SP(SAME_DAY_PAST), SP(SAME_DAY_AHEAD)]), [spentNoticeLinkPast('12-01'), spentNoticeLinkOpen('12-01')], 'one calendar day, two tenses: two lines, never merged');
  assert.deepEqual(compose([F(AHEAD), SP(P1), SP(P2), SP(A1)]), [`${joinerNoticeForOneLink('12-06', 'expires')}`, PAST2, spentNoticeLinkOpen('12-06')], 'the failed line first, then the groups');
  for (const text of [OPEN2, PAST2]) {
    assert.ok(!/like this|check with them another way/.test(text), 'never the failed-check wording or advice');
    assert.ok(!/links that expires /.test(text), 'the verb is plural');
    assert.ok(!/7 days|too late|\bone of\b/.test(text), 'no window, no "too late"');
  }
  assert.ok(/links that expire /.test(OPEN2) && !/links that expires /.test(OPEN2), 'future: "expire" (plural), not the singular "expires"');
});

// ---- THE SAME REPLY IS NOT A NEW ONE: told once, dismissed, then listed again by a relay that answers the ack, or refuses it ----
const ackRelay = (id: string, blob: string, mode: 'ok' | 'refused') => {
  let acks = 0; // 'ok': the relay answers that it deleted the reply but, having lost the delete, lists it again; 'refused': it answers 503 and keeps listing it
  const fetchImpl = (async (url: string) => {
    const u = String(url);
    if (u.includes('/queue')) return new Response(JSON.stringify([{ envelope_id: id, blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) {
      acks++;
      if (mode === 'refused') return new Response('busy', { status: 503 });
      return new Response('{"deleted":1}', { status: 200 });
    }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  return { fetchImpl, acks: () => acks };
};
for (const kind of ['failed', 'spent'] as const) {
  for (const mode of ['ok', 'refused'] as const) {
    test(`AK (${kind}, ack ${mode}) told once, dismissed, then the same reply is listed again: the dismissed notice stays dismissed`, async () => {
      await resetWorld();
      if (kind === 'spent') await fullLink('AKaaxx');
      else await recordIssuedGrowCode(alice.fingerprint, 'AKaaxx', 1, 'remote');
      const r = ackRelay('ak-1', kind === 'spent' ? await replyFromBob('AKaaxx') : await failedReply('AKaaxx'), mode);
      await poll(r.fetchImpl);
      assert.equal(await pendingCount(alice.fingerprint), 1, 'the owner is told once');
      await dismissAll(alice.fingerprint);
      assert.equal(await pendingCount(alice.fingerprint), 0, 'dismissed');
      await poll(r.fetchImpl);
      await poll(r.fetchImpl);
      assert.equal(await pendingCount(alice.fingerprint), 0, 'the same reply is not a new one: nothing to tell');
      assert.deepEqual(await lines(), [], 'and no line');
      assert.ok(r.acks() >= 3, 'control: the reply was listed again after the first acknowledgement, and the relay was asked to delete it again on each later poll');
    });
  }
}
