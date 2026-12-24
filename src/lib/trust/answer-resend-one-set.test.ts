// The joiner's done screen caps its wait for the answer (answerWithin). Past the cap it says the answer didn't reach the giver and asks them to open the link again,
// even if the first send lands late. That is safe only if opening the link again sends the SAME set, and the giver's side treats a second delivery of it as a replay.
// This test ties the two together: a first Accept whose answer lands late, then the link opened again; the giver ends with ONE set, not two, and files no conflict.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initSessionKey, commitExtra, joinerSetRows, joinerSetIsStored, makeFreshJoinerSet, type GateArrival } from '@/lib/identity/client-store';
import { acceptJoinerSheet, type JoinerAcceptDeps } from './joiner-accept';
import { acceptJoinerAtGate } from './grow-gate';
import { clearAllHolds, takeGateReports, takeHeld } from './carried-pass-hold';
import type { PendingJoiner } from './joiner-response';

const JOINER = 'a1'.repeat(32);
const GIVER = 'b2'.repeat(32);
const NONCE = 'invite-1';

// The joiner's Accept with pass exchange switched on (it is a constant false until go-live): the real set rows, commit and read-back.
const joinerDeps = (): JoinerAcceptDeps => ({
  live: () => true,
  mailboxId: async () => 'c3'.repeat(16),
  fresh: makeFreshJoinerSet,
  setRows: (owner, peer, fresh, decided) => joinerSetRows(owner, peer, fresh, decided),
  admit: async (more) => { if (more) await commitExtra(more); },
  stored: (owner, peer, d) => joinerSetIsStored(owner, peer, d),
  evidenceChanged: () => undefined,
});

test('R1 a late first answer, then the link opened again: the joiner carries the same set twice, and the giver holds ONE set with no conflict filed', async () => {
  await initSessionKey('pass');
  clearAllHolds();
  takeGateReports();
  const first = await acceptJoinerSheet(JOINER, GIVER, joinerDeps());
  assert.equal(first.why, 'new-set');
  // The first answer reached the giver after the screen's cap: the giver puts the joiner at the Gate and holds the set.
  const gate = new Map<string, GateArrival>();
  const store = {
    getContactByFingerprint: async () => null,
    getGateArrival: async (_o: string, fp: string) => gate.get(fp) ?? null,
    enqueueGateArrival: async (_o: string, a: GateArrival) => { gate.set(a.fingerprint, a); },
    recordAcceptedJoiner: async () => undefined,
  } as never;
  const pj = (carried: NonNullable<typeof first.carried>): PendingJoiner => ({ fingerprint: JOINER, epoch: 0, publicKeyArmored: 'PUB', displayName: 'Joiner', inviteNonce: NONCE, ts: new Date().toISOString(), carriedPass: carried });
  assert.ok(first.carried);
  assert.deepEqual(await acceptJoinerAtGate(GIVER, pj(first.carried), {}, store), { ignited: true });
  // The screen said "didn't reach them, open the link again"; they do. The person is in their book now, so the second Accept is "Keep as it is" over the same set.
  const again = await acceptJoinerSheet(JOINER, GIVER, joinerDeps());
  assert.equal(again.why, 'same-set', 'opening the link again never makes a second set');
  assert.deepEqual(again.carried, first.carried, 'the same pass, id, seq, mailbox and K');
  assert.ok(again.carried);
  assert.equal(await acceptJoinerAtGate(GIVER, pj(again.carried), {}, store), null, 'the second delivery is a redelivery of the same arrival');
  assert.deepEqual(takeGateReports(), [], 'no conflict filed: the giver read it as a replay');
  assert.deepEqual(takeHeld(GIVER, NONCE, JOINER), first.carried, 'ONE set held');
  assert.equal(takeHeld(GIVER, NONCE, JOINER), null, 'and only one');
});

test('R1-NEG CONTROL: a DIFFERENT set for the same arrival is filed as a conflict and the first one kept (what R1 would see if the joiner minted a second set)', async () => {
  await initSessionKey('pass');
  clearAllHolds();
  takeGateReports();
  const first = await acceptJoinerSheet('d4'.repeat(32), GIVER, joinerDeps());
  assert.ok(first.carried);
  const other = { ...first.carried, passId: 'ee'.repeat(16) };
  const gate = new Map<string, GateArrival>();
  const store = {
    getContactByFingerprint: async () => null,
    getGateArrival: async (_o: string, fp: string) => gate.get(fp) ?? null,
    enqueueGateArrival: async (_o: string, a: GateArrival) => { gate.set(a.fingerprint, a); },
    recordAcceptedJoiner: async () => undefined,
  } as never;
  const pj = (c: typeof other): PendingJoiner => ({ fingerprint: 'd4'.repeat(32), epoch: 0, publicKeyArmored: 'PUB', displayName: 'Joiner', inviteNonce: NONCE, ts: new Date().toISOString(), carriedPass: c });
  await acceptJoinerAtGate(GIVER, pj(first.carried), {}, store);
  await acceptJoinerAtGate(GIVER, pj(other), {}, store);
  assert.deepEqual(takeGateReports().map((r) => r.kind), ['hold-conflict']);
  assert.deepEqual(takeHeld(GIVER, NONCE, 'd4'.repeat(32)), first.carried, 'the first set is kept');
});
