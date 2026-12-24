import { test } from 'node:test';
import assert from 'node:assert/strict';
import { acceptSheet, sheetGo, type SheetAcceptDeps } from './joiner-sheet-accept';
import type { VisibilityStart } from '@/lib/contacts/visibility-start';

const NEW_OFF: VisibilityStart = { visible: false, stored: false, expected: 'none', defaultState: 'off' };
const NEW_ON: VisibilityStart = { visible: true, stored: false, expected: 'none', defaultState: 'on' };
const IN_SHOWN: VisibilityStart = { visible: true, stored: true, expected: 'on' };
const IN_PRIVATE: VisibilityStart = { visible: false, stored: true, expected: 'off', onlyOnCard: 'has-switch', held: 'private' };
const ROW = { enc_version: 1, iv: 'a', ciphertext: 'b' };

test('G1 new person, "Apply defaults": the default drawn is the default now -> unanswered with that default, the tapped record carried', () => {
  assert.deepEqual(sheetGo({ kind: 'defaults' }, 'new', NEW_ON, NEW_ON, ROW), { on: true, expected: 'none', answer: { answered: false, defaultState: 'on', discardSaved: { savedRow: ROW } } });
});

test('G2 new person, the default moved between the drawing and the tap -> redraw (a default that moved is shown first)', () => {
  assert.equal(sheetGo({ kind: 'defaults' }, 'new', NEW_OFF, NEW_ON, ROW), 'redraw');
});

test('G3 new person, the switch as tapped -> answered, whatever the default', () => {
  assert.deepEqual(sheetGo({ kind: 'switch', on: true }, 'new', NEW_OFF, NEW_OFF, null), { on: true, expected: 'none', answer: { answered: true, discardSaved: { savedRow: null } } });
  assert.deepEqual(sheetGo({ kind: 'switch', on: false }, 'new', NEW_ON, NEW_ON, null), { on: false, expected: 'none', answer: { answered: true, discardSaved: { savedRow: null } } });
});

test('G4 drawn as new, a contact by the tap (another tab added them) -> redraw; drawn in the book, gone by the tap -> redraw', () => {
  assert.equal(sheetGo({ kind: 'defaults' }, 'new', NEW_OFF, IN_SHOWN, null), 'redraw');
  assert.equal(sheetGo({ kind: 'switch', on: true }, 'new', NEW_OFF, IN_SHOWN, null), 'redraw');
  assert.equal(sheetGo({ kind: 'keep' }, 'known-mutual', IN_SHOWN, NEW_OFF, null), 'redraw');
});

test('G5 in the book, "Keep as it is" (and "Change" = lens only) -> unanswered, the kind as read, nothing about visibility moves', () => {
  assert.deepEqual(sheetGo({ kind: 'keep' }, 'known-mutual', IN_SHOWN, IN_SHOWN, ROW), { on: true, expected: 'on', answer: { answered: false, discardSaved: { savedRow: ROW } } });
  assert.deepEqual(sheetGo({ kind: 'keep' }, 'known-waiting', IN_PRIVATE, IN_PRIVATE, ROW), { on: false, expected: 'off', answer: { answered: false, kind: 'private', discardSaved: { savedRow: ROW } } });
});

test('G6 a pick that does not belong to the row is refused (no switch for someone in the book, no keep for somebody new, nothing for blocked/unknown)', () => {
  assert.throws(() => sheetGo({ kind: 'switch', on: true }, 'known-mutual', IN_SHOWN, IN_SHOWN, null), /not for this row/);
  assert.throws(() => sheetGo({ kind: 'keep' }, 'new', NEW_OFF, NEW_OFF, null), /not for this row/);
  assert.throws(() => sheetGo({ kind: 'defaults' }, 'blocked', NEW_OFF, NEW_OFF, null), /not for this row/);
  assert.throws(() => sheetGo({ kind: 'defaults' }, 'unknown', NEW_OFF, NEW_OFF, null), /not for this row/);
});

const choiceChanged = Object.assign(new Error('changed'), { code: 'choice-changed' });
function fake(over: Partial<SheetAcceptDeps<string>> & { reads?: VisibilityStart[]; fails?: unknown[] } = {}) {
  const calls: unknown[] = [];
  const reads = [...(over.reads ?? [NEW_ON])];
  const fails = [...(over.fails ?? [])];
  const deps: SheetAcceptDeps<string> = {
    read: over.read ?? (async () => reads.length > 1 ? reads.shift()! : reads[0]),
    savedRow: over.savedRow ?? (async () => ROW),
    still: over.still ?? (async () => true),
    commit: over.commit ?? (async (go) => { calls.push(go); const f = fails.shift(); if (f) throw f; return 'committed'; }),
  };
  return { deps, calls };
}

test('A1 one tap: read, carry the record, commit once', async () => {
  const { deps, calls } = fake();
  assert.deepEqual(await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, deps), { step: 'done', result: 'committed' });
  assert.equal(calls.length, 1);
});

test('A2 the record changed under the commit: read again and commit again (bounded to three rounds), then a save that failed', async () => {
  const once = fake({ fails: [choiceChanged] });
  assert.deepEqual(await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, once.deps), { step: 'done', result: 'committed' });
  assert.equal(once.calls.length, 2);
  const always = fake({ fails: [choiceChanged, choiceChanged, choiceChanged] });
  const end = await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, always.deps);
  assert.equal(end.step, 'unsaved'); assert.equal(always.calls.length, 3);
});

test('A3 the fresh read says something the screen did not: redraw with it, nothing committed', async () => {
  const { deps, calls } = fake({ reads: [IN_SHOWN] });
  assert.deepEqual(await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, deps), { step: 'redraw', start: IN_SHOWN });
  assert.equal(calls.length, 0);
});

test('A4 another identity opened meanwhile: stopped, nothing committed; a read that fails: unread, nothing committed; any other commit error: unsaved', async () => {
  const s = fake({ still: async () => false });
  assert.deepEqual(await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, s.deps), { step: 'stopped' }); assert.equal(s.calls.length, 0);
  const r = fake({ read: async () => { throw new Error('locked'); } });
  assert.equal((await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, r.deps)).step, 'unread'); assert.equal(r.calls.length, 0);
  const boom = new Error('disk');
  const c = fake({ fails: [boom] });
  assert.deepEqual(await acceptSheet({ kind: 'defaults' }, 'new', NEW_ON, c.deps), { step: 'unsaved', error: boom }); assert.equal(c.calls.length, 1);
});
