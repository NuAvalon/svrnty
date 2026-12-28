import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sheetArrival, sheetCommit, type SheetCommitDeps } from './joiner-sheet-commit';
import type { SheetGo } from './joiner-sheet-accept';
import type { LensReassignPlan } from '@/lib/lenses/lens-plan';
import type { OwnerCardBag } from './identity/owner-card';

const CARD = { name: 'Ana', fingerprint: 'FP-ANA', publicKey: 'PUB', pq: { pq_kem_public_key: 'KEM', pq_sig_public_key: 'SIG' } };
const NOW = new Date('2026-12-23T09:00:00Z');
const GO: SheetGo = { on: true, expected: 'none', answer: { answered: false, defaultState: 'on', discardSaved: { savedRow: null } } };
const BAG: OwnerCardBag = { methods: [], lenses: [{ id: 'L1', name: 'Friends' } as never], defaultLensId: 'L1' };
const PLAN: LensReassignPlan = { fingerprint: 'FP-ANA', toLensId: 'L1', added: [], removed: [], widening: false };

test('S1 the arrival is the one the old tap wrote: scanned, remote, epoch 0, the code, pq and pin only when present', () => {
  assert.deepEqual(sheetArrival(CARD, 'Ana', 'CODE', 'PIN', NOW), {
    fingerprint: 'FP-ANA', displayName: 'Ana', publicKeyArmored: 'PUB', epoch: 0, inviteNonce: 'CODE', mintChannel: 'remote',
    arrivedAt: '2026-12-23T09:00:00.000Z', direction: 'scanned_giver', pqKemPublicKey: 'KEM', pqSigPublicKey: 'SIG', nextAuthorityCommitment: 'PIN',
  });
  const bare = sheetArrival({ ...CARD, pq: null }, 'Ana', 'CODE', null, NOW);
  assert.equal('pqKemPublicKey' in bare, false);
  assert.equal('nextAuthorityCommitment' in bare, false);
});

function harness() {
  const calls: Record<string, unknown[]> = { accept: [], admit: [], lensRows: [] };
  const rows = async () => ({ expects: [], ops: [] });
  const deps: SheetCommitDeps = {
    accept: async (owner, peer, d, lensRows) => {
      calls.accept.push({ owner, peer, lensRows });
      await d.admit(undefined);
      return { carried: null, why: 'not-live' };
    },
    acceptDeps: (admit) => ({ admit } as never),
    admit: async (...args) => { calls.admit.push(args); },
    lensRows: (...args) => { calls.lensRows.push(args); return rows; },
  };
  return { calls, deps, rows };
}

test('S2 the commit passes the attempt\'s visibility answer as it is, the clamped name, empty tags and notes, to the ONE admit', async () => {
  const h = harness();
  const arrival = sheetArrival(CARD, 'Ana', 'CODE', null, NOW);
  await sheetCommit('OWNER', arrival, null, h.deps)(GO);
  assert.equal(h.calls.admit.length, 1);
  assert.deepEqual(h.calls.admit[0], [arrival, true, { name: 'Ana', tags: [], notes: '' }, 'none', GO.answer, undefined]);
  assert.deepEqual(h.calls.accept[0], { owner: 'OWNER', peer: 'FP-ANA', lensRows: undefined });
  assert.equal(h.calls.lensRows.length, 0, 'no lens chosen = no lens rows');
});

test('S3 a confirmed lens rides the same accept; the defaults road carries the default shown; rows are made again in every attempt', async () => {
  const h = harness();
  const arrival = sheetArrival(CARD, 'Ana', 'CODE', null, NOW);
  const commit = sheetCommit('OWNER', arrival, { bag: BAG, plan: PLAN, defaultShown: 'L1' }, h.deps);
  await commit(GO);
  await commit(GO);
  assert.deepEqual(h.calls.lensRows, [['OWNER', BAG, PLAN, 'L1'], ['OWNER', BAG, PLAN, 'L1']]);
  assert.equal((h.calls.accept[0] as { lensRows: unknown }).lensRows, h.rows);
});

test('S4 a commit that throws is passed up unchanged (nothing was written; acceptSheet decides whether to retry)', async () => {
  const h = harness();
  const err = Object.assign(new Error('x'), { code: 'choice-changed' });
  h.deps.admit = async () => { throw err; };
  await assert.rejects(sheetCommit('OWNER', sheetArrival(CARD, 'Ana', 'CODE', null, NOW), null, h.deps)(GO), (e) => e === err);
});

test('S5 the done screen waits for the send only so long: a send that hangs reads "not-delivered"; one that answers in time is passed through; a send that throws is "not-delivered"', async () => {
  const { answerWithin } = await import('./joiner-sheet-commit');
  let fire: (() => void) | undefined;
  const timer = (fn: () => void) => { fire = fn; };
  const hung = answerWithin(new Promise<'sent'>(() => undefined), 10, timer);
  fire!();
  assert.equal(await hung, 'not-delivered');
  assert.equal(await answerWithin(Promise.resolve('sent' as const), 10, () => undefined), 'sent');
  assert.equal(await answerWithin(Promise.reject(new Error('x')) as Promise<'sent'>, 10, () => undefined), 'not-delivered');
  // A late answer after the deadline does not change what was already said.
  let late: ((v: 'sent') => void) | undefined;
  const p = answerWithin(new Promise<'sent'>((r) => { late = r; }), 10, timer);
  fire!();
  late!('sent');
  assert.equal(await p, 'not-delivered');
});

test('R2-2-RECORD-STEP the meeting answer timer starts only after the waiting-record step ends', async () => {
  const { meetAnswerOutcomeWithin } = await import('./joiner-sheet-commit');
  type R = { state: 'sent' | 'waiting' | 'expired' | 'withheld' | 'failed'; recordKept: boolean };
  let afterRecord!: () => void;
  let timerArms = 0;
  let fire: (() => void) | undefined;
  const outcome = meetAnswerOutcomeWithin<R>((mark) => {
    afterRecord = mark;
    return new Promise<R>(() => undefined);
  }, 10, (fn) => { timerArms += 1; fire = fn; });
  let settled = false;
  void outcome.then(() => { settled = true; });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(settled, false, 'a slow local record step shows nothing final');
  assert.equal(timerArms, 0, 'the relay time limit is not running during the local record step');

  afterRecord();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(timerArms, 1, 'the relay time limit starts once the record exists');
  fire!();
  assert.deepEqual(await outcome, { state: 'waiting', recordKept: true });
});

test('R2-2-RECORD-FAILED a meeting answer that ends before the record exists is final without arming the relay timer', async () => {
  const { meetAnswerOutcomeWithin } = await import('./joiner-sheet-commit');
  let timerArms = 0;
  const result = await meetAnswerOutcomeWithin(
    () => Promise.resolve({ state: 'failed' as const, recordKept: false }),
    10,
    () => { timerArms += 1; },
  );
  assert.deepEqual(result, { state: 'failed', recordKept: false });
  assert.equal(timerArms, 0);
});
