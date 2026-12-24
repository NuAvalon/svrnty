// src/lib/trust/giver-admit.test.ts: M2. The giver's Admit takes the held set once; a failed commit puts it back on the CAPTURED epoch, so a lock in between leaves
// nothing held; an answer already used is never put back. Real carried-pass-hold; the store rows and the admit are stubs.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { clearAllHolds, holdCarried, holdEpoch, takeHeld } from './carried-pass-hold';
import { admitWithGiverSet, type GiverAdmitDeps } from './giver-admit';
import { AnswerAlreadyUsed } from '@/lib/identity/client-store';

const OWNER = 'a'.repeat(64);
const person = { fingerprint: 'b'.repeat(64), inviteNonce: 'nonce-1', publicKeyArmored: 'KEY' };
const set = { pass: 'c'.repeat(64), passId: 'c'.repeat(32), seq: 1, mailboxId: 'mbx2_' + 'c'.repeat(64), pairKey: 'd'.repeat(64) };
let told: string[] = [];
const deps = (rows: GiverAdmitDeps['rows']): GiverAdmitDeps => ({ holdEpoch, takeHeld, holdCarried, rows, evidenceChanged: (o) => { told.push(o); } });
const held = () => { const s = takeHeld(OWNER, person.inviteNonce, person.fingerprint); if (s) holdCarried(OWNER, person.inviteNonce, person.fingerprint, s, holdEpoch()); return s; };

beforeEach(() => { told = []; clearAllHolds(); assert.equal(holdCarried(OWNER, person.inviteNonce, person.fingerprint, set, holdEpoch()), 'held'); });

test('success: the set rides the commit and is no longer held; the road is returned', async () => {
  let seen: unknown = null;
  const road = await admitWithGiverSet(OWNER, person, async (more) => { await more(); }, deps(async (_o, _p, s, decided) => { seen = s; decided('new'); return { expects: [], ops: [] }; }));
  assert.equal(road, 'new');
  assert.deepEqual(seen, set);
  assert.equal(held(), null);
});

test('a failed commit puts the set back (same epoch)', async () => {
  await assert.rejects(admitWithGiverSet(OWNER, person, async () => { throw new Error('commit failed'); }, deps(async () => ({ expects: [], ops: [] }))));
  assert.deepEqual(held(), set);
});

test('a lock between taking the set and the failed commit -> nothing is held again', async () => {
  await assert.rejects(admitWithGiverSet(OWNER, person, async () => { clearAllHolds(); throw new Error('commit failed'); }, deps(async () => ({ expects: [], ops: [] }))));
  assert.equal(held(), null);
});

test('an answer already used is NOT put back', async () => {
  await assert.rejects(admitWithGiverSet(OWNER, person, async (more) => { await more(); }, deps(async () => { throw new AnswerAlreadyUsed(); })), AnswerAlreadyUsed);
  assert.equal(held(), null);
});

test('no set held: the admit still runs, with a null set (road a)', async () => {
  clearAllHolds();
  let seen: unknown = 'unset';
  const road = await admitWithGiverSet(OWNER, person, async (more) => { await more(); }, deps(async (_o, _p, s, decided) => { seen = s; decided('no-set'); return { expects: [], ops: [] }; }));
  assert.equal(seen, null);
  assert.equal(road, 'no-set');
});

test('the trust mirror is told after a commit that wrote passes (new, new-leaving), and only then', async () => {
  for (const [road, tell] of [['new', true], ['new-leaving', true], ['same', false], ['no-set', false]] as const) {
    told = [];
    clearAllHolds(); holdCarried(OWNER, person.inviteNonce, person.fingerprint, set, holdEpoch());
    await admitWithGiverSet(OWNER, person, async (more) => { await more(); }, deps(async (_o, _p, _s, decided) => { decided(road); return { expects: [], ops: [] }; }));
    assert.deepEqual(told, tell ? [OWNER] : [], road);
  }
  told = [];
  await assert.rejects(admitWithGiverSet(OWNER, person, async (more) => { await more(); throw new Error('commit failed'); }, deps(async (_o, _p, _s, decided) => { decided('new'); return { expects: [], ops: [] }; })));
  assert.deepEqual(told, [], 'a failed commit tells nothing');
});
