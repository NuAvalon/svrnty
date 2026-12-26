// The joiner's done screen caps its wait for the answer (answerWithin). Past the cap it says the answer didn't reach the giver and asks them to open the link again,
// even if the first send lands late. That is safe only if opening the link again sends the SAME set, and the giver's side treats a second delivery of it as a replay.
// This test ties the two together: a first Accept whose answer lands late, then the link opened again; the giver ends with ONE set, not two, and files no conflict.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initSessionKey, commitExtra, joinerSetRows, joinerSetIsStored, makeFreshJoinerSet, type GateArrival } from '@/lib/identity/client-store';
import { acceptJoinerSheet, type JoinerAcceptDeps } from './joiner-accept';
import { acceptJoinerAtGate } from './grow-gate';
import { clearAllHolds, dropHeld, takeGateReports, takeHeld } from './carried-pass-hold';
import type { PendingJoiner } from './joiner-response';

const JOINER = 'a1'.repeat(32);
const GIVER = 'b2'.repeat(32);
const NONCE = 'invite-1';

// The joiner's Accept with pass exchange switched on (it is a constant false until go-live): the real set rows, commit and read-back.
const joinerDeps = (): JoinerAcceptDeps => ({
  live: () => true,
  mailboxId: async () => 'c3'.repeat(16),
  fresh: makeFreshJoinerSet,
  setRows: (owner, peer, fresh, decided) => joinerSetRows(owner, peer, fresh, decided, undefined, undefined, false, NONCE), // the same invite again carries the same set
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

// Plan v10, rule 15 a: an answer that was replaced must not be admitted later. Today the gate itself sees to it: it keeps ONE entry per person (the first), and takes no pass from
// somebody who is already in the book. THIS STOPS BEING ENOUGH the day the gate takes the NEWEST answer, or takes a pass from somebody already in the book: then the
// replaced answer's set id goes into the used answers in the same commit, and whoever builds either of them brings that as code.
test('R2 two answers from one person through two invites: the gate keeps the first and drops the second one\'s pass; after a Dismiss the second is taken, and the first, sent again, is dropped once the person is in the book', async () => {
  const J = 'e5'.repeat(32);
  const carried = (c: string) => ({ pass: c.repeat(64), passId: c.repeat(32), seq: 1, mailboxId: 'mbx2_' + c.repeat(64), pairKey: c.repeat(64) }) as never;
  const pj = (invite: string, c: string): PendingJoiner => ({ fingerprint: J, epoch: 0, publicKeyArmored: 'PUB', displayName: 'Joiner', inviteNonce: invite, ts: new Date().toISOString(), carriedPass: carried(c) });
  const world = () => {
    clearAllHolds();
    takeGateReports();
    const gate = new Map<string, GateArrival>();
    const book = new Set<string>();
    const store = {
      getContactByFingerprint: async (_o: string, fp: string) => (book.has(fp) ? { id: fp } : null),
      getGateArrival: async (_o: string, fp: string) => gate.get(fp) ?? null,
      enqueueGateArrival: async (_o: string, a: GateArrival) => { gate.set(a.fingerprint, a); },
      recordAcceptedJoiner: async () => undefined,
    } as never;
    return { gate, book, come: (invite: string, c: string) => acceptJoinerAtGate(GIVER, pj(invite, c), {}, store) };
  };
  // 1: the first waits, the second comes.
  const w1 = world();
  await w1.come('i1', 'a');
  assert.equal(await w1.come('i2', 'b'), null);
  assert.deepEqual(takeGateReports().map((r) => r.kind), ['other-arrival']);
  assert.deepEqual([w1.gate.size, w1.gate.get(J)?.inviteNonce, takeHeld(GIVER, 'i2', J), takeHeld(GIVER, 'i1', J)], [1, 'i1', null, carried('a')]);
  // 2: the first is dismissed, the second is admitted, the first comes again.
  const w2 = world();
  await w2.come('i1', 'a');
  w2.gate.delete(J); // a Dismiss takes the entry and its hold
  dropHeld(GIVER, 'i1', J);
  assert.deepEqual(await w2.come('i2', 'b'), { ignited: true });
  assert.deepEqual(takeHeld(GIVER, 'i2', J), carried('b'));
  w2.gate.delete(J);
  w2.book.add(J); // the Admit
  assert.equal(await w2.come('i1', 'a'), null);
  assert.deepEqual([takeGateReports().map((r) => r.kind), w2.gate.size, takeHeld(GIVER, 'i1', J)], [['existing-contact'], 0, null]);
});
