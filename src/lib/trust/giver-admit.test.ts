// src/lib/trust/giver-admit.test.ts: M2. The giver's Admit hands its rows to the one commit, once per attempt, returns the road of the attempt that landed, and tells the trust mirror
// only after a commit that wrote passes. The rows and the admit are stubs here; the real store is in held-answers-store.test.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { admitWithGiverSet, type GiverAdmitDeps } from './giver-admit';
import type { GiverSetDecision } from '@/lib/identity/client-store';
import { clearAllHolds, takeGateReports, type GateReport } from './carried-pass-hold';

const OWNER = 'a'.repeat(64);
const person = { fingerprint: 'b'.repeat(64), publicKeyArmored: 'KEY' };
function world(roads: GiverSetDecision[]) {
  const told: string[] = [];
  const asked: unknown[] = [];
  const deps: GiverAdmitDeps = {
    rows: async (o, p, decided) => { asked.push([o, p]); decided(roads[Math.min(asked.length, roads.length) - 1]); return { expects: [], ops: [] }; },
    evidenceChanged: (o) => { told.push(o); },
  };
  return { told, asked, deps };
}

test('the rows ride the commit, for this owner and this person; the road is returned', async () => {
  const w = world(['new']);
  assert.equal(await admitWithGiverSet(OWNER, person, async (more) => { assert.deepEqual(await more(), { expects: [], ops: [] }); }, w.deps), 'new');
  assert.deepEqual(w.asked, [[OWNER, person]]);
});

test('an attempt that runs again reads again, and the LAST road counts', async () => {
  const w = world(['new', 'no-set']);
  assert.equal(await admitWithGiverSet(OWNER, person, async (more) => { await more(); await more(); }, w.deps), 'no-set');
  assert.deepEqual([w.asked.length, w.told], [2, []]);
});

test('the trust mirror is told after a commit that wrote passes (new, new-leaving), and only then', async () => {
  for (const [road, tell] of [['new', true], ['new-leaving', true], ['same', false], ['no-set', false]] as const) {
    const w = world([road]);
    await admitWithGiverSet(OWNER, person, async (more) => { await more(); assert.deepEqual(w.told, [], 'not before the commit'); }, w.deps);
    assert.deepEqual(w.told, tell ? [OWNER] : [], road);
  }
  const w = world(['new']);
  await assert.rejects(admitWithGiverSet(OWNER, person, async (more) => { await more(); throw new Error('commit failed'); }, w.deps), /commit failed/);
  assert.deepEqual(w.told, [], 'a failed commit tells nothing');
});

test('admitted without the link the answer offered: reported once, after the commit, person and reason only; not when the commit fails, nor for a session that has ended, nor when there was no answer to use', async () => {
  const run = async (why: 'latched' | undefined, write: (more: () => Promise<unknown>) => Promise<void>) => {
    const said: GateReport[] = [];
    await admitWithGiverSet(OWNER, person, (more) => write(more), { rows: async (_o, _p, decided) => { decided('no-set', why); return { expects: [], ops: [] }; }, evidenceChanged: () => assert.fail('nothing was linked'), report: (r) => { said.push(r); } }).catch(() => undefined);
    return said;
  };
  assert.deepEqual(await run('latched', async (more) => { await more(); await more(); }), [{ person: person.fingerprint, kind: 'no-link-latched' }]);
  assert.deepEqual(await run('latched', async (more) => { await more(); throw new Error('commit failed'); }), []);
  assert.deepEqual(await run('latched', async (more) => { await more(); clearAllHolds(); }), []);
  assert.deepEqual(await run(undefined, async (more) => { await more(); }), []);
  // Without a sink of its own it goes to the Gate's report list.
  takeGateReports();
  await admitWithGiverSet(OWNER, person, async (more) => { await more(); }, { rows: async (_o, _p, decided) => { decided('no-set', 'refused'); return { expects: [], ops: [] }; }, evidenceChanged: () => undefined });
  assert.deepEqual(takeGateReports(), [{ person: person.fingerprint, kind: 'no-link-refused' }]);
});
