// The ask-once question for contacts from before the setting existed: who is asked, what a Yes / No writes, when it is asked again, and what the owner is told afterwards. PURE: rows in, patches
// and typed results out. The store write that applies the patches (all or nothing) is tested where it lives.
//
// Run: npx tsx --test src/lib/contacts/ask-once.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { answerAskOnce, askOnceDue, drawAskOnce, judgeAskOnce, NOT_NOW_WAIT_MS, type AskOnceRow } from './ask-once';
import { readKnowChoice, readVisibility } from './contact-visibility';

const hex = (c: string) => c.repeat(64);
const row = (id: string, fp: string, share?: Record<string, unknown>, extra: Record<string, unknown> = {}): AskOnceRow =>
  ({ id, fingerprint: fp, metadata: share === undefined ? {} : { share_settings: share }, ...extra });
const asked = (id: string, fp: string) => row(id, fp); // from before the setting: no know_choice
const apply = (rows: readonly AskOnceRow[], patches: ReadonlyMap<string, unknown>): AskOnceRow[] => rows.map((r) => (patches.has(r.id) ? { ...r, metadata: patches.get(r.id) } : r));

test('D1 who is in the set: no answer on any row, no old private mark, not blocked', () => {
  const rows = [
    asked('a', hex('a')),
    row('b', hex('b'), { know_choice: 'pending' }),              // out: pending is a value, not "never asked"
    row('c', hex('c'), { know_choice: 'shown', per_contact_private: false }),
    row('d', hex('d'), { know_choice: 'private', per_contact_private: true }),
    row('e', hex('e'), { per_contact_private: true }),           // old mark alone: the owner did say so
    row('f', hex('f'), { per_contact_private: 'yes' }),          // unreadable mark: out (fail closed)
    row('g', hex('g'), { know_choice: 'maybe' }),                // unreadable answer: out
    asked('h', hex('h')),
    { ...asked('i', hex('1')), blocked: true },                  // blocked: out
  ];
  assert.deepEqual(drawAskOnce(rows).map((p) => p.rowIds), [['a'], ['h']]);
});

test('D2 a person with two rows is in only if BOTH rows qualify; blocked on either row = out', () => {
  const full = hex('a'); const twin = full.slice(0, 32); // an older prefix-form row of the same person
  assert.deepEqual(drawAskOnce([asked('a', full), asked('t', twin)]).map((p) => p.rowIds), [['a', 't']]);
  assert.deepEqual(drawAskOnce([asked('a', full), row('t', twin, { know_choice: 'shown', per_contact_private: false })]), []);
  assert.deepEqual(drawAskOnce([asked('a', full), row('t', twin, { know_choice: 'pending' })]), []);
  assert.deepEqual(drawAskOnce([asked('a', full), { ...asked('t', twin), metadata: { blocked: true } }]), []);
});

test('D3 a pending contact (hand-added, default not set) and a file contact are never in the set, and Yes leaves them pending', () => {
  const rows = [asked('a', hex('a')), row('p', hex('b'), { know_choice: 'pending' }), row('f', hex('c'), { know_choice: 'pending' }, { metadata: { share_settings: { know_choice: 'pending', know_origin: 'file' } } })];
  const set = drawAskOnce(rows);
  assert.deepEqual(set.map((p) => p.rowIds), [['a']]);
  const after = apply(rows, answerAskOnce(rows, set, 'yes', []).patches);
  assert.equal(readKnowChoice(after[1].metadata), 'pending'); assert.equal(readKnowChoice(after[2].metadata), 'pending');
  assert.equal(readKnowChoice(after[0].metadata), 'shown');
});

test('A1 Yes shows everybody in the set except the exceptions (private); No hides them except the exceptions (shown); answer and old mark in step', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b')), asked('c', hex('c'))];
  const set = drawAskOnce(rows); const except = [set[1].key];
  for (const [answer, want] of [['yes', ['shown', 'private', 'shown']], ['no', ['private', 'shown', 'private']]] as const) {
    const after = apply(rows, answerAskOnce(rows, set, answer, except).patches);
    assert.deepEqual(after.map((r) => readKnowChoice(r.metadata)), want, answer);
    assert.deepEqual(after.map((r) => readVisibility(r.metadata)), want.map((w) => (w === 'shown' ? 'visible' : 'hidden')), answer);
  }
});

test('A2 NO plus exceptions never shows somebody who is not in the exceptions', () => {
  const rows = ['a', 'b', 'c', 'd'].map((c, i) => asked(`r${i}`, hex(c)));
  const set = drawAskOnce(rows); const except = [set[0].key, set[1].key];
  const after = apply(rows, answerAskOnce(rows, set, 'no', except).patches);
  assert.deepEqual(after.map((r) => readVisibility(r.metadata)), ['visible', 'visible', 'hidden', 'hidden']);
});

test('A3 a person with two rows gets the same value on both', () => {
  const full = hex('a'); const twin = full.slice(0, 32);
  const rows = [asked('a', full), asked('t', twin)]; const set = drawAskOnce(rows);
  const after = apply(rows, answerAskOnce(rows, set, 'yes', []).patches);
  assert.deepEqual(after.map((r) => readKnowChoice(r.metadata)), ['shown', 'shown']);
});

test('A4 read fresh at the save: somebody who got an answer after the draw keeps it (counted as already answered); the rest are written', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows);
  const fresh = [row('a', hex('a'), { know_choice: 'private', per_contact_private: true }), rows[1]];
  const out = answerAskOnce(fresh, set, 'yes', []);
  assert.deepEqual([...out.patches.keys()], ['b']);
  assert.deepEqual([out.answeredSince.length, out.blocked.length], [1, 0]);
});

test('A5 BLOCKED after the draw: never written, never "shown", and counted in NEITHER the saved nor the others', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows);
  const fresh = [{ ...rows[0], blocked: true }, rows[1]];
  const out = answerAskOnce(fresh, set, 'yes', []);
  assert.deepEqual([...out.patches.keys()], ['b']);
  assert.deepEqual([out.answeredSince.length, out.blocked.length], [0, 1]);
  const stored = apply(fresh, out.patches);
  assert.deepEqual(judgeAskOnce(stored, set, 'yes', []), { kind: 'SAVED', saved: 1 });
  assert.equal(readKnowChoice(stored[0].metadata), 'unasked', 'the blocked person was not touched');
});

test('A6 a person gone from the book since the draw is skipped', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows);
  assert.deepEqual([...answerAskOnce([rows[1]], set, 'no', []).patches.keys()], ['b']);
});

test('J1 SAVED only when every stored value matches THE ANSWER JUST GIVEN, exceptions included', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows); const except = [set[1].key];
  const stored = apply(rows, answerAskOnce(rows, set, 'yes', except).patches);
  assert.deepEqual(judgeAskOnce(stored, set, 'yes', except), { kind: 'SAVED', saved: 2 });
  assert.deepEqual(judgeAskOnce(stored, set, 'no', except), { kind: 'ASK_PARTIAL', saved: 0, others: 2 }, 'the same rows judged against the OTHER answer');
});

test('J2 YES whose read-back failed, then NO: the second answer is read fresh, finds Yes stored, and is never reported SAVED', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows);
  const afterYes = apply(rows, answerAskOnce(rows, set, 'yes', []).patches);
  const second = answerAskOnce(afterYes, set, 'no', []);
  assert.equal(second.patches.size, 0, 'nobody is rewritten');
  assert.equal(judgeAskOnce(apply(afterYes, second.patches), set, 'no', []).kind, 'ASK_PARTIAL');
  assert.equal(drawAskOnce(afterYes).length, 0, 'the recount from stored values is 0');
});

test('J3 somebody holds another READABLE answer = ASK_PARTIAL with the counts; an unreadable or still-unanswered row = ASK_CHECK_ERROR', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b')), asked('c', hex('c'))]; const set = drawAskOnce(rows);
  const stored = apply(rows, answerAskOnce(rows, set, 'yes', []).patches);
  const other = [stored[0], row('b', hex('b'), { know_choice: 'private', per_contact_private: true }), stored[2]];
  assert.deepEqual(judgeAskOnce(other, set, 'yes', []), { kind: 'ASK_PARTIAL', saved: 2, others: 1 });
  const unreadable = [stored[0], row('b', hex('b'), { know_choice: 'maybe' }), stored[2]];
  assert.equal(judgeAskOnce(unreadable, set, 'yes', []).kind, 'ASK_CHECK_ERROR');
  const unanswered = [stored[0], rows[1], stored[2]];
  assert.equal(judgeAskOnce(unanswered, set, 'yes', []).kind, 'ASK_CHECK_ERROR');
});

test('J4 nobody left to judge (all blocked or gone): not SAVED', () => {
  const rows = [asked('a', hex('a'))]; const set = drawAskOnce(rows);
  assert.equal(judgeAskOnce([{ ...rows[0], blocked: true }], set, 'yes', []).kind, 'NOTHING_LEFT');
  assert.equal(judgeAskOnce([], set, 'yes', []).kind, 'NOTHING_LEFT');
});

test('T1 asked again after 72 hours; never asked, an unreadable time, a time in the FUTURE (clock set back) all mean ask now', () => {
  const now = 1_800_000_000_000;
  assert.equal(NOT_NOW_WAIT_MS, 72 * 3_600_000);
  assert.equal(askOnceDue(null, now), true);
  assert.equal(askOnceDue('unreadable', now), true);
  assert.equal(askOnceDue(Number.NaN, now), true);
  assert.equal(askOnceDue(now + 1, now), true, 'the clock was set back');
  assert.equal(askOnceDue(now, now), false);
  assert.equal(askOnceDue(now - NOT_NOW_WAIT_MS + 1, now), false);
  assert.equal(askOnceDue(now - NOT_NOW_WAIT_MS, now), true);
});

const savedNoFor = (...ids: string[]) => (r: AskOnceRow) => ids.includes(r.id);

test('S1 a person with a "private" saved at the Gate is OUT of the set at the draw (and so out of the exceptions); Yes leaves them as they are', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))];
  const set = drawAskOnce(rows, savedNoFor('b'));
  assert.deepEqual(set.map((p) => p.rowIds), [['a']]);
  const after = apply(rows, answerAskOnce(rows, set, 'yes', [], savedNoFor('b')).patches);
  assert.equal(readKnowChoice(after[1].metadata), 'unasked');
});

test('S2 a No saved AFTER the draw is kept at the save: never written over, counted with the others, and the result is ASK_PARTIAL (their No is a readable choice)', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows);
  const out = answerAskOnce(rows, set, 'yes', [], savedNoFor('b'));
  assert.deepEqual([...out.patches.keys()], ['a']); assert.equal(out.answeredSince.length, 1);
  const stored = apply(rows, out.patches);
  assert.deepEqual(judgeAskOnce(stored, set, 'yes', [], savedNoFor('b')), { kind: 'ASK_PARTIAL', saved: 1, others: 1 });
  assert.equal(readVisibility(stored[1].metadata), 'hidden');
});

test('S3 the exceptions list cannot name a person who is not in the set, and a saved No is never overwritten even when the owner names them', () => {
  const rows = [asked('a', hex('a')), asked('b', hex('b'))]; const set = drawAskOnce(rows);
  const out = answerAskOnce(rows, set, 'no', ['b', 'nobody'], savedNoFor('b')); // naming b does not make the saved No into 'shown'
  assert.deepEqual([...out.patches.keys()], ['a']);
});
