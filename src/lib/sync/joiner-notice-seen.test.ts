// src/lib/sync/joiner-notice-seen.test.ts
// The failed-check notice is dismissed by what the owner SAW, not by what is pending when the button is pressed. The screen reads the store up to 15 seconds before the click; whatever lands in between must not be
// dismissed unseen. A read hands back an opaque token (the failed count of each link it showed, and the expired count it showed); the dismissal covers up to that and no further. On the real store (fake IndexedDB).
//   S1 a NEW failed reply on a link whose line was shown, arriving after the read and before the click: the next read brings the line back (the again form), not silence.
//   S2 a link that was NOT pending when the screen was read, and becomes pending before the click: its line shows afterwards.
//   S3 a notice that expires after the read and before the click: the expired line shows with a count of one, not zero.
//   S8 (below) the expired-unseen SPENT count follows what was seen too, like S3 does for the failed class.
//   S9 (below) the two expired counts share one stored object and never a key: every key is a hex fingerprint or the prefix plus one, so a fingerprint format that is not hex fails here first.
//   S3b (S7 below) a SPENT notice is dismissed by what was seen too: the one on the screen is cleared, one that landed after the read stays pending, and more spent replies never bring a dismissed one back.
//   S4 controls: nothing arrives between read and click -> everything shown is dismissed, the expired count shown is cleared; a token from another owner, or no token, changes nothing.
// Run: npx tsx --test src/lib/sync/joiner-notice-seen.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, pqBundleOf, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, recordIssuedGrowCode, recordJoinerReplays, readJoinerNotices, dismissJoinerNotices, loadIssuedCodeMap, countExpiredJoinerNotices, countExpiredSpentNotices, listPendingJoinerNotices } from '@/lib/identity/client-store';
import { composeJoinerReplyNotices, joinerNoticeForOneLink, joinerNoticeForOneLinkAgain, expiredOnlyNotice, expiredSpentNotice, spentNoticeLinkOpen } from '@/components/notes/joiner-reply-notice';

let alice: HybridRecipient;
const PASS = 'session-pass-seen';
before(async () => {
  alice = await mintHybridRecipient();
});
async function resetWorld(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storePQKeys(alice.fingerprint, pqBundleOf(alice));
}
const DAY_MS = 24 * 60 * 60 * 1000;
async function atOffset<T>(days: number, run: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => real() + days * DAY_MS;
  try { return await run(); } finally { Date.now = real; }
}
const DAY = () => 'Dec 1';
const ONE = joinerNoticeForOneLink('Dec 1', 'expires');
const AGAIN = joinerNoticeForOneLinkAgain('Dec 1', 'expires');
const SPENT = spentNoticeLinkOpen('Dec 1');
const owner = () => alice.fingerprint;
const failed = (code: string, n = 1) => recordJoinerReplays(owner(), { [code]: { failed: n } });
const issue = (code: string) => recordIssuedGrowCode(owner(), code, 3, 'remote');
/** What the screen would show for a fresh read (dates pinned so the words compare). */
const shown = async () => { const r = await readJoinerNotices(owner()); return composeJoinerReplyNotices(r.pending, r.expired, DAY, Date.now(), r.expiredSpent); };

test('S0 control: a read returns the same pending links and expired count as the two plain readers, and a token that names no link, no fingerprint and no code text in anything the screen can render', async () => {
  await resetWorld();
  await issue('SEEaxx');
  await failed('SEEaxx', 2);
  const r = await readJoinerNotices(owner());
  assert.deepEqual(r.pending, await listPendingJoinerNotices(owner()));
  assert.equal(r.expired, await countExpiredJoinerNotices(owner()));
  assert.deepEqual(composeJoinerReplyNotices(r.pending, r.expired, DAY), [ONE]);
  const rendered = JSON.stringify([r.pending, r.expired, composeJoinerReplyNotices(r.pending, r.expired, DAY)]);
  assert.equal(rendered.includes('SEEaxx'), false, 'no code text in what is shown');
  assert.equal(rendered.includes(owner()), false, 'no fingerprint in what is shown');
  const none = await readJoinerNotices('');
  assert.deepEqual([none.pending, none.expired], [[], 0], 'an empty owner has nothing');
});

test('S1 a NEW failed reply on a shown link, landing after the read and before the click, is NOT dismissed: the next read shows the again line', async () => {
  await resetWorld();
  await issue('SEEbxx');
  await failed('SEEbxx', 1);
  const r1 = await readJoinerNotices(owner());
  assert.deepEqual(composeJoinerReplyNotices(r1.pending, r1.expired, DAY), [ONE], 'the screen showed one line');
  await failed('SEEbxx', 3); // 3 more failed replies, after the screen read
  assert.equal(await dismissJoinerNotices(owner(), r1.seen), 1, 'the one shown link is dismissed');
  const row = (await loadIssuedCodeMap(owner()))[owner()]?.SEEbxx as { dismissedAtFailed?: number; replayFailed?: number };
  assert.equal(row.dismissedAtFailed, 1, 'the dismissal covers the ONE failure the screen showed, not the four now stored');
  assert.equal(row.replayFailed, 4);
  assert.deepEqual(await shown(), [AGAIN], 'and the failures nobody saw bring ONE line back, in the again form');
});

test('S2 a link that was not pending when the screen was read, and becomes pending before the click, is NOT dismissed', async () => {
  await resetWorld();
  await issue('SEEcxx');
  await issue('SEEdxx');
  await failed('SEEcxx', 1);
  const r1 = await readJoinerNotices(owner());
  assert.equal(r1.pending.length, 1, 'only the first link was shown');
  await failed('SEEdxx', 1); // the second link fails its first check after the read
  assert.equal(await dismissJoinerNotices(owner(), r1.seen), 1, 'only the shown link is dismissed');
  const rows = (await loadIssuedCodeMap(owner()))[owner()] as Record<string, { dismissedAtFailed?: number }>;
  assert.equal(rows.SEEcxx.dismissedAtFailed, 1);
  assert.equal(rows.SEEdxx.dismissedAtFailed, undefined, 'the link nobody saw carries no dismissal');
  assert.deepEqual(await shown(), [ONE], 'its line is on the next read');
});

test('S3 a notice that EXPIRES after the read and before the click is NOT cleared: the expired line shows with a count of one', async () => {
  await resetWorld();
  await issue('SEExxx'); // fails now; past its ceiling at day 7 + 30
  await failed('SEExxx', 1);
  await atOffset(10, async () => { await issue('SEEyxx'); await failed('SEEyxx', 1); }); // issued on day 10; past its ceiling at day 47
  const r1 = await atOffset(40, async () => {
    const r = await readJoinerNotices(owner()); // the read the screen showed, on day 40
    assert.equal(r.expired, 1, 'the first notice is already gone at day 40');
    assert.equal(r.pending.length, 1, 'the second is still a pending link');
    return r;
  });
  await atOffset(50, async () => {
    // between the read and the click, the second notice passes its ceiling too
    assert.equal(await dismissJoinerNotices(owner(), r1.seen), 0, 'the shown link is gone by now: nothing left to dismiss');
    assert.equal(await countExpiredJoinerNotices(owner()), 1, 'ONE notice expired unseen since the read: it is still counted (the one the screen showed is cleared)');
    const r2 = await readJoinerNotices(owner());
    assert.deepEqual(composeJoinerReplyNotices(r2.pending, r2.expired, DAY), [expiredOnlyNotice(1)], 'and the line says so');
  });
});

test('S4 controls: a token from another owner, no token and a made-up token change nothing; with nothing landing between the read and the click, every shown link is dismissed and the shown expired count is cleared', async () => {
  await resetWorld();
  await issue('SEEfxx');
  await failed('SEEfxx', 2);
  await issue('SEEgxx');
  await failed('SEEgxx', 1);
  // another owner with a link of the SAME code text and a pending notice: its token names a code this owner has too
  const OTHER = 'ef'.repeat(32);
  await storeKey(OTHER, 'private-key-material', 'p');
  await recordIssuedGrowCode(OTHER, 'SEEfxx', 3, 'remote');
  await recordJoinerReplays(OTHER, { SEEfxx: { failed: 1 } });
  const other = await readJoinerNotices(OTHER);
  assert.equal(other.pending.length, 1, 'the other owner has one pending link, named by the same code text');
  assert.equal(await dismissJoinerNotices(owner(), other.seen), 0, 'a token from another owner dismisses nothing, even for a code this owner also has');
  assert.equal(await dismissJoinerNotices(owner(), undefined as never), 0, 'no token dismisses nothing');
  assert.equal(await dismissJoinerNotices(owner(), {} as never), 0, 'a made-up token dismisses nothing');
  assert.equal(await dismissJoinerNotices(owner(), { owner: owner(), failed: { SEEfxx: 1 }, expired: 0 } as never), 0, 'a token that names this owner but whose failed counts are not the ones a read returns dismisses nothing and does not throw');
  assert.equal(await dismissJoinerNotices('', other.seen), 0);
  assert.equal((await readJoinerNotices(owner())).pending.length, 2, 'both links are still pending after those refusals');
  const r1 = await readJoinerNotices(owner());
  assert.equal(await dismissJoinerNotices(owner(), r1.seen), 2, 'both shown links are dismissed');
  assert.deepEqual(await shown(), [], 'and nothing is left');
  // the expired count: shown, nothing else lands, cleared
  await issue('SEEixx');
  await failed('SEEixx', 1);
  await atOffset(40, async () => {
    const r2 = await readJoinerNotices(owner());
    assert.equal(r2.expired, 1);
    assert.equal(await dismissJoinerNotices(owner(), r2.seen), 0);
    assert.equal(await countExpiredJoinerNotices(owner()), 0, 'the shown expired count is cleared when nothing else landed');
    assert.deepEqual(await shown(), [], 'and the line is gone');
  });
});

/** The expired counter exactly as it sits in the store (the reader that parses it would hide a bad value). */
const rawExpiredCounter = () => new Promise<string | undefined>((resolve, reject) => {
  const open = indexedDB.open('svrnty');
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const get = open.result.transaction('settings', 'readonly').objectStore('settings').get('issued_grow_notices_expired');
    get.onerror = () => reject(get.error);
    get.onsuccess = () => { open.result.close(); resolve((get.result as { value?: string } | undefined)?.value); };
  };
});

test('S5 the expired count a dismissal leaves is never below zero: a token that reported more expired notices than are now stored (another tab dismissed first, then one more expired) leaves 0, not a negative number that would hide the next real expiry', async () => {
  await resetWorld();
  await issue('SEEkxx');
  await failed('SEEkxx', 1); // past its ceiling at day 37
  await issue('SEElxx');
  await failed('SEElxx', 1);
  await atOffset(36, () => issue('SEEnxx')); // a link whose window is still open at day 38, with no failed reply yet
  const r1 = await atOffset(38, () => readJoinerNotices(owner())); // this tab's screen: two notices already expired
  assert.equal(r1.expired, 2);
  await atOffset(38, async () => { await dismissJoinerNotices(owner(), (await readJoinerNotices(owner())).seen); }); // the other tab dismisses first: the count is cleared
  await failed('SEEnxx', 1); // that link now carries a notice; its ceiling is day 73
  await atOffset(100, async () => {
    await issue('SEEoxx'); // a write: the drop of the notice above is persisted
    assert.equal(await countExpiredJoinerNotices(owner()), 1, 'control: one notice expired since the other tab dismissed');
    await failed('SEEoxx', 1); // the next link to carry a notice, past its ceiling at day 137
    await dismissJoinerNotices(owner(), r1.seen); // this tab's token says 2
    assert.equal(await countExpiredJoinerNotices(owner()), 0, 'never negative');
    const stored = JSON.parse((await rawExpiredCounter()) ?? '{}') as Record<string, unknown>;
    assert.ok(Object.values(stored).every((v) => Number.isSafeInteger(v) && (v as number) > 0), `the stored counter holds only positive whole numbers: ${JSON.stringify(stored)}`);
  });
  await atOffset(200, async () => {
    await issue('SEEpxx'); // a write, long after: the notice on the link above has expired
    assert.equal(await countExpiredJoinerNotices(owner()), 1, 'and the next real expiry is counted as one, not hidden by a negative balance');
  });
});

test('S6 a made-up token cannot hide a later failure or move the expired count the wrong way: a huge failed count is held to what is stored now, and a negative expired count takes nothing off', async () => {
  await resetWorld();
  await issue('SEEqxx');
  await failed('SEEqxx', 2);
  const forged = { owner: owner(), failed: new Map([['SEEqxx', 999_999_999]]), spent: new Set<string>(), expired: -5 } as never;
  assert.equal(await dismissJoinerNotices(owner(), forged), 1, 'the listed link is dismissed');
  const row = (await loadIssuedCodeMap(owner()))[owner()]?.SEEqxx as { dismissedAtFailed?: number };
  assert.equal(row.dismissedAtFailed, 2, 'the dismissal covers the count stored now, never a larger number a token claims');
  await failed('SEEqxx', 1);
  assert.deepEqual(await shown(), [AGAIN], 'so a failure after it still brings the line back');
  await issue('SEErxx');
  await failed('SEErxx', 1);
  await atOffset(40, async () => {
    assert.equal(await countExpiredJoinerNotices(owner()), 2, 'control: both links carry a notice (the re-armed one and the new one) and both have expired');
    await dismissJoinerNotices(owner(), { owner: owner(), failed: new Map(), spent: new Set<string>(), expired: -5 } as never);
    assert.equal(await countExpiredJoinerNotices(owner()), 2, 'a negative expired count takes nothing off, and adds nothing');
  });
});

test('S7 a SPENT notice is dismissed by what was seen too: the one on the screen is cleared, one that landed after the read stays pending, and more spent replies never bring a dismissed one back', async () => {
  await resetWorld();
  await issue('SEEsxx');
  await issue('SEEtxx');
  await recordJoinerReplays(owner(), { SEEsxx: { spent: 1 } });
  const read = await readJoinerNotices(owner());
  assert.deepEqual(composeJoinerReplyNotices(read.pending, read.expired, DAY), [SPENT], 'control: the read shows the one spent line');
  await recordJoinerReplays(owner(), { SEEtxx: { spent: 1 } }); // lands after the read, before the click
  assert.equal(await dismissJoinerNotices(owner(), read.seen), 1, 'only the link the screen listed is dismissed');
  assert.deepEqual(await shown(), [SPENT], 'the spent notice that landed after the read is still pending: its line shows');
  await recordJoinerReplays(owner(), { SEEsxx: { spent: 3 } });
  assert.deepEqual(await shown(), [SPENT], 'more spent replies on the dismissed link do not bring it back: only the one still pending shows');
  await dismissJoinerNotices(owner(), (await readJoinerNotices(owner())).seen);
  assert.deepEqual(await shown(), [], 'dismiss what is now on the screen: silent');
});

test('S8 the expired-unseen SPENT count follows what was seen too: the count the screen showed comes off, a spent notice that expires after the read stays counted and shows next', async () => {
  await resetWorld();
  await issue('SEEuxx');
  await recordJoinerReplays(owner(), { SEEuxx: { spent: 1 } }); // a pending spent notice; past its ceiling at day 7 + 30
  await atOffset(10, async () => { await issue('SEEvxx'); await recordJoinerReplays(owner(), { SEEvxx: { spent: 1 } }); }); // issued on day 10; past its ceiling at day 47
  const r1 = await atOffset(40, async () => {
    const r = await readJoinerNotices(owner()); // the read the screen showed, on day 40
    assert.equal(r.expiredSpent, 1, 'the first spent notice is already gone at day 40');
    assert.equal(r.expired, 0, 'and it is not counted as a failed-check notice');
    assert.equal(r.pending.filter((p) => p.kind === 'spent').length, 1, 'the second is still a pending link');
    return r;
  });
  await atOffset(50, async () => {
    // between the read and the click, the second notice passes its ceiling too
    assert.equal(await dismissJoinerNotices(owner(), r1.seen), 0, 'the shown link is gone by now: nothing left to dismiss');
    assert.equal(await countExpiredSpentNotices(owner()), 1, 'ONE spent notice expired unseen since the read: it is still counted (the one the screen showed is cleared)');
    const r2 = await readJoinerNotices(owner());
    assert.deepEqual(composeJoinerReplyNotices(r2.pending, r2.expired, DAY, Date.now(), r2.expiredSpent), [expiredSpentNotice(1)], 'and the line says so, in the spent class\'s own words');
  });
});

test('S9 the two expired counts share one stored object and never a key: every key is a hex fingerprint or "spent:" plus one, so a fingerprint format that is not hex fails here first', async () => {
  await resetWorld();
  await issue('SEEfxx');
  await failed('SEEfxx', 1); // a pending failed-check notice
  await issue('SEEgxx');
  await recordJoinerReplays(owner(), { SEEgxx: { spent: 1 } }); // and a pending spent notice
  await atOffset(60, async () => { await issue('SEEhxx'); }); // a write 60 days on: both rows are past their ceiling, are dropped, and each lands in its own count
  const stored = JSON.parse((await rawExpiredCounter()) ?? '{}') as Record<string, number>;
  const keys = Object.keys(stored).sort();
  assert.deepEqual(keys, [owner(), `spent:${owner()}`].sort(), 'one key per class and nothing else');
  assert.ok(keys.every((k) => /^(spent:)?[0-9a-f]+$/i.test(k)), `every key is a hex fingerprint, with the prefix or without: ${keys.join(' | ')}`);
  assert.ok(!/^[0-9a-f]*$/i.test('spent:'), 'the prefix is not hex-shaped, so no hex fingerprint can equal a prefixed key');
  assert.deepEqual([stored[owner()], stored[`spent:${owner()}`]], [1, 1], 'each class counted its own notice once');
  assert.equal(await countExpiredJoinerNotices(owner()), 1);
  assert.equal(await countExpiredSpentNotices(owner()), 1);
});
