// The Gate's START RULE, as one decision in confirmVisibility (everything injected, nothing stored): a person the owner has not answered takes the DEFAULT; every other state is an
// answer. Only "nothing stored AND never tapped, then and now, with the same default on the screen and at the tap" takes the default. Every state that is private on the screen for a
// reason (a saved choice, damaged choices, lost choices) stays an answer, also when the default is ON, and also when the reason has expired by the time of the tap.
//
// Run: npx tsx --test src/lib/contacts/visibility-start-default.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  confirmVisibility, settleVisibility, shownFrom, visibilityStart, VISIBILITY_UNKNOWN,
  type ConfirmVisibility, type VisibilityStart, type VisibilityStartDeps, type SettleSteps,
} from './visibility-start';
import type { VisibilityDefaultLabel } from './visibility-default';

const OWNER = 'a'.repeat(64);
const person = { fingerprint: 'b'.repeat(64) };
type Expected = VisibilityStart['expected'];

/** The answer for somebody new as the store gives it. `defaultState` is only on a person nobody has an answer for. */
const fresh = (expected: Expected, defaultState: VisibilityDefaultLabel = 'on'): VisibilityStart => {
  if (expected === 'none') return { visible: defaultState === 'on', stored: false, expected, defaultState };
  if (expected === 'on' || expected === 'off') return { visible: expected === 'on', stored: true, expected };
  return { visible: false, stored: false, expected }; // damaged, off-default
};
const reads = (s: VisibilityStart) => async () => s;
const tap = (from: VisibilityStart) => ({ ...shownFrom(from), on: !from.visible, touched: true });
const DEFAULTS: VisibilityDefaultLabel[] = ['on', 'off', 'not-set', 'unreadable'];

const deps = (contact: unknown, defaultState: VisibilityDefaultLabel | Error = 'on', saved: unknown = 'none'): VisibilityStartDeps => ({
  contact: async () => contact as never,
  saved: async () => saved as 'none',
  defaultState: async () => { if (defaultState instanceof Error) throw defaultState; return defaultState; },
});

test('D1 somebody new with nothing saved: the switch starts from the DEFAULT, never from a constant: on = shown, every other state = off, and the state is named', async () => {
  for (const d of DEFAULTS) assert.deepEqual(await visibilityStart(OWNER, person, deps(null, d)), { visible: d === 'on', stored: false, expected: 'none', defaultState: d }, d);
});

test('D2 a saved choice or an existing contact is NOT the default: no default is read, no defaultState is carried', async () => {
  const noDefault = (contact: unknown, saved: unknown): VisibilityStartDeps => ({ ...deps(contact, 'on', saved), defaultState: async () => { throw new Error('the default must not be read'); } });
  for (const saved of ['on', 'off', 'off-default']) assert.equal('defaultState' in (await visibilityStart(OWNER, person, noDefault(null, saved))), false, saved);
  assert.equal('defaultState' in (await visibilityStart(OWNER, person, noDefault({ metadata: { share_settings: { per_contact_private: false, know_choice: 'shown' } } }, 'none'))), false);
  assert.equal('defaultState' in (await visibilityStart(OWNER, person, { ...noDefault(null, 'none'), saved: async () => { const e = new Error('x') as Error & { code: string }; e.code = 'pending-unreadable'; throw e; } })), false, 'damaged choices');
});

test('D3 a default that cannot be read at all rejects the start (a locked book), and an unreadable record is the state "unreadable"', async () => {
  await assert.rejects(visibilityStart(OWNER, person, deps(null, new Error('locked'))), /locked/);
  assert.equal((await visibilityStart(OWNER, person, deps(null, 'unreadable'))).defaultState, 'unreadable');
});

test('D4 never tapped, nothing stored then or now, same default: the DEFAULT is taken, for every default, and nothing is saved by the joiner', async () => {
  for (const d of DEFAULTS) {
    const s = fresh('none', d);
    assert.deepEqual(await confirmVisibility(shownFrom(s), reads(s)), { step: 'go', on: s.visible, save: false, answered: false, expected: 'none', defaultState: d }, d);
  }
});

test('D5 tapped, nothing stored: the owner\'s own answer, whatever the default: it is saved, and says answered', async () => {
  for (const d of DEFAULTS) {
    const s = fresh('none', d);
    assert.deepEqual(await confirmVisibility(tap(s), reads(s)), { step: 'go', on: !s.visible, save: true, answered: true, expected: 'none' }, d);
  }
});

test('D6 a choice saved earlier, left alone at the Gate, is an ANSWER with the default ON: private stays private, nothing is taken from the default', async () => {
  const saved = fresh('off');
  assert.deepEqual(await confirmVisibility(shownFrom(saved), reads(saved)), { step: 'go', on: false, save: false, answered: true, expected: 'off' });
  const on = fresh('on');
  assert.deepEqual(await confirmVisibility(shownFrom(on), reads(on)), { step: 'go', on: true, save: false, answered: true, expected: 'on' });
});

test('D7 damaged and off-default choices, left alone, are an ANSWER of private with the default ON', async () => {
  for (const expected of ['damaged', 'off-default'] as const) {
    const s = fresh(expected);
    assert.deepEqual(await confirmVisibility(shownFrom(s), reads(s)), { step: 'go', on: false, save: true, answered: true, expected }, expected);
  }
});

test('D8 a private choice that EXPIRES before the tap is still an answer: the screen showed it, so the default is never taken, with the default ON', async () => {
  const showed = fresh('off');
  const atTap = fresh('none', 'on'); // the entry is gone: nothing stored, the default is ON
  assert.deepEqual(await confirmVisibility(shownFrom(showed), reads(atTap)), { step: 'go', on: false, save: true, answered: true, expected: 'none' });
  const lost = fresh('off-default');
  assert.deepEqual(await confirmVisibility(shownFrom(lost), reads(atTap)), { step: 'go', on: false, save: true, answered: true, expected: 'none' }, 'off-default whose 30 days ended');
  const damaged = fresh('damaged');
  assert.deepEqual(await confirmVisibility(shownFrom(damaged), reads(atTap)), { step: 'go', on: false, save: true, answered: true, expected: 'none' }, 'damaged choices that are gone at the tap');
});

test('D9 the default CHANGES between the screen and the tap: it is shown again, never taken, in every direction, also where the switch looks the same', async () => {
  for (const was of DEFAULTS) for (const now of DEFAULTS) {
    if (was === now) continue;
    const out = await confirmVisibility(shownFrom(fresh('none', was)), reads(fresh('none', now)));
    assert.equal(out.step, 'show', `${was} -> ${now}`);
    if (out.step === 'show') assert.deepEqual(out.start, fresh('none', now), `${was} -> ${now}: what it shows is what is stored NOW`);
  }
});

test('D10 a switch that was never on the screen still goes by the old rule: nothing stored asks the owner first, a stored answer goes on as an answer', async () => {
  const s = fresh('none', 'on');
  assert.equal((await confirmVisibility(VISIBILITY_UNKNOWN, reads(s))).step, 'show');
  const off = fresh('off');
  assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, reads(off)), { step: 'go', on: false, save: false, answered: true, expected: 'off' });
});

test('D13 the rule itself asks that NOTHING is stored now: a start that carries a stored answer never takes the default, even with a default state beside it', async () => {
  for (const expected of ['on', 'off'] as const) {
    const now: VisibilityStart = { visible: expected === 'on', stored: true, expected, defaultState: 'on' };
    const out = await confirmVisibility(shownFrom(fresh('none', 'on')), reads(now));
    assert.notDeepEqual(out.step === 'go' ? out.answered : null, false, expected);
  }
});

test('D14 the rule asks that NOTHING was stored when the screen was filled: a screen filled from a stored answer never takes the default, even with a default state beside it (a saved choice that expired by the tap)', async () => {
  for (const expected of ['on', 'off'] as const) {
    const was: VisibilityStart = { visible: expected === 'on', stored: true, expected, defaultState: 'on' };
    const out = await confirmVisibility(shownFrom(was), reads(fresh('none', 'on')));
    assert.notDeepEqual(out.step === 'go' ? out.answered : null, false, expected);
  }
});

test('D11 every "go" says whether it is answered; only D4 says no', async () => {
  const states: [string, ReturnType<typeof shownFrom>, VisibilityStart][] = [
    ['tapped', tap(fresh('none', 'on')), fresh('none', 'on')], ['saved', shownFrom(fresh('on')), fresh('on')], ['damaged', shownFrom(fresh('damaged')), fresh('damaged')],
    ['unknown + stored', VISIBILITY_UNKNOWN, fresh('off')], ['untouched', shownFrom(fresh('none', 'off')), fresh('none', 'off')],
  ];
  const answeredOf = (r: ConfirmVisibility) => (r.step === 'go' ? r.answered : 'show');
  assert.deepEqual(await Promise.all(states.map(async ([, was, now]) => answeredOf(await confirmVisibility(was, reads(now))))), [true, true, true, true, false]);
});

test('D12 settle: the write is told answered and the default the screen showed; an untouched Gate on not-set writes with answered false', async () => {
  const s = fresh('none', 'not-set');
  const writes: unknown[] = [];
  const steps: SettleSteps = { read: reads(s), still: async () => true, write: async (go) => { writes.push(go); } };
  assert.deepEqual(await settleVisibility(shownFrom(s), steps), { step: 'done' });
  assert.deepEqual(writes, [{ step: 'go', on: false, save: false, answered: false, expected: 'none', defaultState: 'not-set' }]);
});
