// src/lib/trust/joiner-accept.test.ts
// The joiner's Accept decides whether a set is made and which one the answer carries. Nothing leaves before the commit, and a set is carried only
// after it is read back as stored (plan v8 M1j; no v2 root = no set, the contact is still made).
// Pure: every outside call is a fake. Run: npx tsx --test src/lib/trust/joiner-accept.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { acceptJoinerSheet, joinRows, type JoinerAcceptDeps } from './joiner-accept';
import type { ContactWriteExtra, JoinerSetDecision } from '@/lib/identity/client-store';

const OWNER = 'ee'.repeat(32);
const PEER = '11'.repeat(32);
const MBX = 'mbx2_' + 'ab'.repeat(32);
const FRESH = { pass: '5a'.repeat(32), key: '6b'.repeat(32) };
const NEW_SET: JoinerSetDecision = { passId: 'cd'.repeat(16), pass: FRESH.pass, seq: 1800000000, key: FRESH.key, reused: false };
const ROWS: ContactWriteExtra = { expects: [], ops: [{ store: 'settings', value: { key: 'k', value: 'v' } }] };

interface Log { admits: Array<'with-set' | 'no-set'>; committedRows: number; evidence: number; stored: number }
function fakes(over: Partial<JoinerAcceptDeps> = {}, decision: JoinerSetDecision = NEW_SET): { deps: JoinerAcceptDeps; log: Log } {
  const log: Log = { admits: [], committedRows: 0, evidence: 0, stored: 0 };
  const deps: JoinerAcceptDeps = {
    live: () => true,
    mailboxId: async () => MBX,
    fresh: () => ({ ...FRESH }),
    setRows: async (_o, _p, _f, decided) => { decided(decision); return ROWS; },
    // The fake commit runs `more` once, as the real admit does in its committing attempt, and "commits" its rows.
    admit: async (more) => { log.admits.push(more ? 'with-set' : 'no-set'); if (more) { const x = await more(); log.committedRows += x.ops.length; } },
    stored: async () => { log.stored += 1; return true; },
    evidenceChanged: () => { log.evidence += 1; },
    ...over,
  };
  return { deps, log };
}

test('A1 not live (the constant-false gate): the contact is committed with NO set, nothing is carried, no mailbox is read, no pass is made', async () => {
  let asked = 0;
  const { deps, log } = fakes({ live: () => false, mailboxId: async () => { asked += 1; return MBX; }, fresh: () => { throw new Error('no set may be made'); } });
  const r = await acceptJoinerSheet(OWNER, PEER, deps);
  assert.deepEqual(r, { carried: null, why: 'not-live' });
  assert.deepEqual(log.admits, ['no-set']);
  assert.equal(asked, 0);
  assert.equal(log.evidence, 0);
});

test('A2 live, a new set: ONE commit with the set rows, then read back, then the answer carries all five fields; the trust listeners are told once', async () => {
  const { deps, log } = fakes();
  const r = await acceptJoinerSheet(OWNER, PEER, deps);
  assert.equal(r.why, 'new-set');
  assert.deepEqual(r.carried, { pass: FRESH.pass, passId: NEW_SET.passId, seq: NEW_SET.seq, mailboxId: MBX, pairKey: FRESH.key });
  assert.deepEqual(log.admits, ['with-set']);
  assert.equal(log.committedRows, 1);
  assert.equal(log.stored, 1, 'read back before carrying');
  assert.equal(log.evidence, 1);
});

test('A3 a set already waiting: the SAME set is carried, and the listeners are not told (the book did not change)', async () => {
  const waiting: JoinerSetDecision = { passId: 'ef'.repeat(16), pass: '77'.repeat(32), seq: 1700000000, key: '88'.repeat(32), reused: true };
  const { deps, log } = fakes({}, waiting);
  const r = await acceptJoinerSheet(OWNER, PEER, deps);
  assert.equal(r.why, 'same-set');
  assert.deepEqual(r.carried, { pass: waiting.pass, passId: waiting.passId, seq: waiting.seq, mailboxId: MBX, pairKey: waiting.key });
  assert.equal(log.evidence, 0);
});

test('A4 no mailbox root: no set is made, the contact is still committed, nothing is carried', async () => {
  const { deps, log } = fakes({ mailboxId: async () => null, fresh: () => { throw new Error('no set may be made'); } });
  assert.deepEqual(await acceptJoinerSheet(OWNER, PEER, deps), { carried: null, why: 'no-mailbox' });
  assert.deepEqual(log.admits, ['no-set']);
});

test('A5 the commit throws: the call throws, nothing is carried, nothing is read back, the listeners are not told (nothing leaves before the commit)', async () => {
  const { deps, log } = fakes({ admit: async (more) => { if (more) await more(); throw new Error('commit refused'); } });
  await assert.rejects(acceptJoinerSheet(OWNER, PEER, deps), /commit refused/);
  assert.equal(log.stored, 0);
  assert.equal(log.evidence, 0);
});

test('A6 a locked or unreadable mailbox root throws BEFORE the commit: nothing is written', async () => {
  const { deps, log } = fakes({ mailboxId: async () => { throw new Error('locked'); } });
  await assert.rejects(acceptJoinerSheet(OWNER, PEER, deps), /locked/);
  assert.deepEqual(log.admits, []);
});

test('A7 the commit returned but the read-back does not find the set: nothing is carried (the giver never gets a pass the joiner did not store)', async () => {
  const { deps, log } = fakes({ stored: async () => false });
  assert.deepEqual(await acceptJoinerSheet(OWNER, PEER, deps), { carried: null, why: 'not-stored' });
  assert.equal(log.evidence, 0);
});

test('A8 a commit that never ran `more` (a road without the set) carries nothing', async () => {
  const { deps } = fakes({ admit: async () => {} });
  assert.deepEqual(await acceptJoinerSheet(OWNER, PEER, deps), { carried: null, why: 'not-stored' });
});

test('A9 the module never logs, and K or the pass never reaches an error message it makes', () => {
  const src = readFileSync(join(__dirname, 'joiner-accept.ts'), 'utf8').replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(src, /console\./, 'no logging');
  assert.doesNotMatch(src, /new Error\(/, 'it makes no errors of its own (it only lets the commit\'s and the root\'s through)');
});

// The confirmed lens change rides the SAME commit on every road.
const LENS: ContactWriteExtra = { expects: [{ store: 'settings', key: 'lens_book:x', expected: null as never }], ops: [{ store: 'settings', value: { key: 'lens_book:x', value: 'sealed' } }] };
const lensRows = async (): Promise<ContactWriteExtra> => LENS;

test('A10 the lens rows are in the ONE commit on all three roads: not live, no mailbox, live with a set', async () => {
  for (const [label, over, rows] of [
    ['not live', { live: () => false }, 1],
    ['no mailbox', { mailboxId: async () => null }, 1],
    ['live, a set', {}, 2],
  ] as const) {
    const seen: ContactWriteExtra[] = [];
    const { deps } = fakes({ ...over, admit: async (more) => { if (more) seen.push(await more()); } });
    await acceptJoinerSheet(OWNER, PEER, deps, lensRows);
    assert.equal(seen.length, 1, `${label}: one commit`);
    assert.equal(seen[0].ops.length, rows, `${label}: the lens op${rows === 2 ? ' and the set op' : ''} together`);
    assert.ok(seen[0].ops.some((o) => 'value' in o && (o.value as { key: string }).key === 'lens_book:x'), `${label}: the lens op is in it`);
    assert.ok(seen[0].expects.some((e) => e.key === 'lens_book:x'), `${label}: and its pin`);
  }
});

test('A11 no lens rows = the M1j-a commits exactly (not live: no `more` at all)', async () => {
  const { deps, log } = fakes({ live: () => false });
  await acceptJoinerSheet(OWNER, PEER, deps);
  assert.deepEqual(log.admits, ['no-set']);
});

test('A12 joinRows: both = every pin and op of both, in order; one absent = the other; a builder that throws throws the whole (nothing committed)', async () => {
  const j = joinRows(async () => ROWS, lensRows);
  assert.ok(j);
  const x = await j();
  assert.deepEqual(x.ops, [...ROWS.ops, ...LENS.ops]);
  assert.deepEqual(x.expects, [...ROWS.expects, ...LENS.expects]);
  assert.equal(joinRows(undefined, lensRows), lensRows);
  assert.equal(joinRows(undefined, undefined), undefined);
  const bad = joinRows(async () => ROWS, async () => { throw new Error('stale'); });
  await assert.rejects(() => bad!(), /stale/);
});

test('A13 I hold a leaving set for this person (their giver, M2): the contact commits in ONE commit with no set rows, nothing is read back or carried, the listeners are not told', async () => {
  const { deps, log } = fakes({ setRows: async (_o, _p, _f, decided) => { decided('leaving'); return { expects: [{ store: 'settings', key: 'second_sets', expected: undefined as never }], ops: [] }; } });
  const r = await acceptJoinerSheet(OWNER, PEER, deps);
  assert.deepEqual(r, { carried: null, why: 'leaving-set' });
  assert.deepEqual(log.admits, ['with-set'], 'the one commit still pins the rows (a race with the leaving set going away retries)');
  assert.equal(log.committedRows, 0, 'no set row, no pass row');
  assert.equal(log.stored, 0);
  assert.equal(log.evidence, 0);
});
