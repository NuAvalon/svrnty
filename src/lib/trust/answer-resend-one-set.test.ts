// The joiner's done screen caps its wait for the answer (answerWithin). Past the cap it says the answer didn't reach the giver and asks them to open the link again,
// even if the first send lands late. That is safe only if opening the link again sends the SAME set, and the giver's side treats a second delivery of it as a replay.
// This test ties the two together: a first Accept whose answer lands late, then the link opened again; the giver ends with ONE set, not two, and files no conflict.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initSessionKey, commitExtra, joinerSetRows, joinerSetIsStored, makeFreshJoinerSet, readHeldAnswers, recordIssuedGrowCode, storeKey } from '@/lib/identity/client-store';
import { acceptJoinerSheet, type JoinerAcceptDeps } from './joiner-accept';
import { acceptJoinerAtGate } from './grow-gate';
import { clearAllHolds, takeGateReports } from './carried-pass-hold';
import type { PendingJoiner } from './joiner-response';

const JOINER = 'a1'.repeat(32);
const GIVER = 'b2'.repeat(32);
const NONCE = 'invite-1';

// The joiner's Accept with pass exchange switched on (it is a constant false until go-live): the real set rows, commit and read-back.
const joinerDeps = (): JoinerAcceptDeps => ({
  live: () => true,
  mailboxId: async () => 'mbx2_' + 'c3'.repeat(32),
  fresh: makeFreshJoinerSet,
  setRows: (owner, peer, fresh, decided) => joinerSetRows(owner, peer, fresh, decided, undefined, undefined, false, NONCE), // the same invite again carries the same set
  admit: async (more) => { if (more) await commitExtra(more); },
  stored: (owner, peer, d) => joinerSetIsStored(owner, peer, d),
  evidenceChanged: () => undefined,
});

const pj = (carried: PendingJoiner['carriedPass']): PendingJoiner => ({ fingerprint: JOINER, epoch: 0, publicKeyArmored: 'PUB', displayName: 'Joiner', inviteNonce: NONCE, ts: new Date().toISOString(), carriedPass: carried });
/** The set the giver holds for the joiner, field by field as it was carried. */
async function heldSet() {
  const h = await readHeldAnswers(GIVER);
  assert.equal(h.state, 'ok');
  const mine = h.state === 'ok' ? h.value.filter((e) => e.peer === JOINER) : [];
  assert.equal(mine.length, 1, 'ONE set held');
  const { pass, passId, seq, mailboxId, pairKey } = mine[0];
  return { pass, passId, seq, mailboxId, pairKey };
}

test('R1 a late first answer, then the link opened again: the joiner carries the same set twice, and the giver holds ONE set and reports nothing', async () => {
  await initSessionKey('pass');
  await storeKey(GIVER, 'private-key-material', 'p');
  await recordIssuedGrowCode(GIVER, NONCE, 1);
  clearAllHolds();
  const first = await acceptJoinerSheet(JOINER, GIVER, joinerDeps());
  assert.equal(first.why, 'new-set');
  // The first answer reached the giver after the screen's cap: the giver puts the joiner at the Gate and holds the set.
  assert.ok(first.carried);
  assert.deepEqual(await acceptJoinerAtGate(GIVER, pj(first.carried), {}), { ignited: true });
  // The screen said "didn't reach them, open the link again"; they do. The person is in their book now, so the second Accept is "Keep as it is" over the same set.
  const again = await acceptJoinerSheet(JOINER, GIVER, joinerDeps());
  assert.equal(again.why, 'same-set', 'opening the link again never makes a second set');
  assert.deepEqual(again.carried, first.carried, 'the same pass, id, seq, mailbox and K');
  for (const repeat of [false, true]) assert.equal(await acceptJoinerAtGate(GIVER, pj(again.carried), {}, undefined, undefined, repeat), null, 'the second delivery is a redelivery of the same arrival');
  assert.deepEqual(takeGateReports(), []);
  assert.deepEqual(await heldSet(), first.carried);
  // CONTROL: had the joiner minted a second set, the giver would hold that one now.
  const other = { ...first.carried, passId: 'ee'.repeat(16), seq: first.carried.seq + 1 };
  await acceptJoinerAtGate(GIVER, pj(other), {}, undefined, undefined, true);
  assert.deepEqual(await heldSet(), other);
});
// Two answers through two invites, and a replaced one that comes back (plan v10, rule 15 a): held-answers-store.test.ts N2, N5, N8.
