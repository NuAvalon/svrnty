import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { KeyEpochMoved } from '../identity/client-store';
import { PendingVisibilityUnreadable, VisibilityChoiceChanged } from './pending-visibility';
import {
  canMove, confirmVisibility, isPendingStart, isStaleTab, settleVisibility, shownFrom, standingLine, visibilityStart, VISIBILITY_UNKNOWN,
  type SettledVisibility, type SettleSteps, type VisibilityStart, type VisibilityStartDeps,
} from './visibility-start';

const OWNER = 'a'.repeat(64);
const person = { fingerprint: 'b'.repeat(64) };
const deps = (contact: Awaited<ReturnType<VisibilityStartDeps['contact']>>, saved: unknown = 'none'): VisibilityStartDeps => ({
  contact: async () => contact,
  saved: async () => saved as 'none',
  defaultState: async () => 'on', // the owner's default: ON, so "nothing stored" starts shown as it always did here; visibility-start-default.test.ts has every other default
});
const holds = (per_contact_private: unknown) => ({ metadata: { share_settings: { per_contact_private } } });
/** A contact the owner chose to show. A contact with no know_choice was never asked and reads HIDDEN (only an answered 'shown' is visible). */
const shownContact = { metadata: { share_settings: { per_contact_private: false, know_choice: 'shown' } } };

/** An answer as the store gives it: nothing stored and private is the one after a loss. */
const st = (visible: boolean, stored: boolean): VisibilityStart => ({
  visible, stored, expected: stored ? (visible ? 'on' : 'off') : visible ? 'none' : 'off-default', ...(!stored && visible ? { defaultState: 'on' as const } : {}),
});

test('S1 somebody new: the saved choice counts as stored; with none it follows the default (here ON) and nothing is stored yet', async () => {
  assert.deepEqual(await visibilityStart(OWNER, person, deps(null, 'off')), st(false, true));
  assert.deepEqual(await visibilityStart(OWNER, person, deps(null, 'on')), st(true, true));
  assert.deepEqual(await visibilityStart(OWNER, person, deps(null, 'none')), st(true, false));
});

test('S2 already a contact: what is stored wins over any choice saved earlier; a contact never asked is HIDDEN, not shown', async () => {
  assert.deepEqual(await visibilityStart(OWNER, person, deps(holds(true), 'on')), { ...st(false, true), onlyOnCard: 'no-switch', held: 'private' });
  assert.deepEqual(await visibilityStart(OWNER, person, deps(shownContact, 'off')), st(true, true));
  // Turned round: no know_choice = never asked = hidden. These screens only ever make somebody more private, so the owner is sent to the card, as for any private contact.
  // A saved No is the owner's own choice for this person: the kind stays no-choice (what the contact is), and the start says a No is saved so the line can say "kept private". A saved On changes nothing.
  assert.deepEqual(await visibilityStart(OWNER, person, deps(holds(false), 'off')), { ...st(false, true), onlyOnCard: 'no-switch', held: 'no-choice', savedNo: true });
  assert.deepEqual(await visibilityStart(OWNER, person, deps({}, 'off')), { ...st(false, true), onlyOnCard: 'no-switch', held: 'no-choice', savedNo: true });
  assert.deepEqual(await visibilityStart(OWNER, person, deps(holds(false), 'on')), { ...st(false, true), onlyOnCard: 'no-switch', held: 'no-choice' });
  assert.deepEqual(await visibilityStart(OWNER, person, deps({}, 'on')), { ...st(false, true), onlyOnCard: 'no-switch', held: 'no-choice' });
});

test('S3 a value that cannot be read, or is unknown, rejects: it is never ON', async () => {
  await assert.rejects(visibilityStart(OWNER, person, deps(holds('yes'))));
  await assert.rejects(visibilityStart(OWNER, person, deps(null, 'maybe')));
  await assert.rejects(visibilityStart(OWNER, person, { contact: async () => { throw new Error('locked'); }, saved: async () => 'on', defaultState: async () => 'on' }), /locked/);
  await assert.rejects(visibilityStart(OWNER, person, { contact: async () => null, saved: async () => { throw new Error('locked'); }, defaultState: async () => 'on' }), /locked/);
});

const reads = (visible: boolean, stored: boolean) => async (): Promise<VisibilityStart> => (st(visible, stored));
const shown = (visible: boolean, stored = false) => shownFrom(st(visible, stored));
const tapped = (from: VisibilityStart) => ({ ...shownFrom(from), on: !from.visible, touched: true });

test('C1 nothing stored and nothing shown yet: the value is shown first, and nothing is saved', async () => {
  assert.deepEqual(VISIBILITY_UNKNOWN, { known: false, on: false, touched: false, from: null });
  assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, reads(true, false)), { step: 'show', start: st(true, false), line: 'UNLOCKED_CHECK' });
  // Unknown looks "off" on the screen. That isn't the owner having seen "off".
  assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, reads(false, false)), { step: 'show', start: st(false, false), line: 'UNLOCKED_CHECK' });
});

test('C2 the value on the screen is saved only when the owner answered: an untouched new person takes the default and NOTHING is saved from the screen', async () => {
  assert.deepEqual(await confirmVisibility(shown(true), reads(true, false)), { step: 'go', answered: false, on: true, save: false, expected: 'none', defaultState: 'on' });
  assert.deepEqual(await confirmVisibility(shown(false), reads(false, false)), { step: 'go', answered: true, on: false, save: true, expected: 'off-default' });
});

test('C3 a stored choice the owner did not touch stands: no write', async () => {
  for (const visible of [true, false]) {
    for (const was of [VISIBILITY_UNKNOWN, shown(visible), shown(visible, true)]) {
      assert.deepEqual(await confirmVisibility(was, reads(visible, true)), { step: 'go', answered: true, on: visible, save: false, expected: visible ? 'on' : 'off' });
    }
  }
});

test('C4 the owner moved the switch: their choice is saved, over nothing or over the stored choice it was made against', async () => {
  for (const visible of [true, false]) {
    for (const stored of [true, false]) {
      assert.deepEqual(await confirmVisibility(tapped(st(visible, stored)), reads(visible, stored)), { step: 'go', answered: true, on: !visible, save: true, expected: st(visible, stored).expected });
    }
  }
});

test('C5 a read that fails stops Confirm, also after a tap', async () => {
  for (const was of [VISIBILITY_UNKNOWN, shown(true), tapped(st(true, false))]) {
    await assert.rejects(confirmVisibility(was, async () => { throw new Error('locked'); }), /locked/);
  }
});

test('C6 the screen says shown and private is stored by now: it is shown first, with its own words, and nothing is written over it, tapped or not', async () => {
  const changed = { step: 'show', start: st(false, true), line: 'CHOICE_CHANGED' };
  assert.deepEqual(await confirmVisibility(shown(true), reads(false, true)), changed);
  assert.deepEqual(await confirmVisibility(shown(true, true), reads(false, true)), changed);
  // Filled as "off, nothing stored", moved to on; then "private" is stored from another tab.
  assert.deepEqual(await confirmVisibility(tapped(st(false, false)), reads(false, true)), changed);
  // Filled as "stored on", moved to off and back to on; then "private" is stored from another tab.
  assert.deepEqual(await confirmVisibility({ ...tapped(st(true, true)), on: true }, reads(false, true)), changed);
});

test('C7 a tap that ends on what is stored by now has nothing to write', async () => {
  assert.deepEqual(await confirmVisibility(tapped(st(true, false)), reads(false, true)), { step: 'go', answered: true, on: false, save: false, expected: 'off' });
});

test('C8 after a value was shown, the next tap settles it: shown again only if it changed again', async () => {
  const first = await confirmVisibility(tapped(st(false, false)), reads(false, true));
  assert.equal(first.step, 'show');
  if (first.step === 'show') assert.deepEqual(await confirmVisibility(shownFrom(first.start), reads(false, true)), { step: 'go', answered: true, on: false, save: false, expected: 'off' });
});

test('C9 the screen says private by the owner\'s own choice, set here or stored earlier: private is saved in one tap, whatever is stored by now', async () => {
  const screens = [
    tapped(st(true, false)), tapped(st(true, true)), { ...tapped(st(false, true)), on: false },
    shown(false, true),
  ];
  for (const was of screens) {
    for (const stored of [true, false]) assert.deepEqual(await confirmVisibility(was, reads(true, stored)), { step: 'go', answered: true, on: false, save: true, expected: stored ? 'on' : 'none' });
  }
});

test('C10 off because nothing could be read is not a choice: a stored "shown" is left alone, and with nothing stored the owner is asked', async () => {
  assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, reads(true, true)), { step: 'go', answered: true, on: true, save: false, expected: 'on' });
  assert.equal((await confirmVisibility(VISIBILITY_UNKNOWN, reads(true, false))).step, 'show');
});

test('C11 the words "a different choice was saved" need one that was saved', async () => {
  assert.deepEqual(await confirmVisibility(shown(true), reads(false, false)), { step: 'show', start: st(false, false), line: null });
});

test('C12 where the tap itself lets people see somebody, a stored "shown" that was not on the screen is shown first; a stored "private" goes on', async () => {
  const atOnce = { visibleAtOnce: true };
  assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, reads(true, true), atOnce), { step: 'show', start: st(true, true), line: 'UNLOCKED_CHECK' });
  assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, reads(false, true), atOnce), { step: 'go', answered: true, on: false, save: false, expected: 'off' });
  for (const visible of [true, false]) assert.equal((await confirmVisibility(VISIBILITY_UNKNOWN, reads(visible, false), atOnce)).step, 'show');
  // Once it has been on the screen, the option changes nothing.
  for (const visible of [true, false]) for (const stored of [true, false]) for (const was of [shown(true), shown(false, true), tapped(st(true, false))]) {
    assert.deepEqual(await confirmVisibility(was, reads(visible, stored), atOnce), await confirmVisibility(was, reads(visible, stored)));
  }
});

test('S4 the real reader refuses a locked book instead of answering "not a contact", which would read as ON', async () => {
  await assert.rejects(visibilityStart(OWNER, person), /the book is locked/);
});

test('S5 a private contact is the one case the owner sees and cannot move; going on leaves it as it is', async () => {
  const start = await visibilityStart(OWNER, person, deps(holds(true), 'on'));
  assert.equal(canMove(shownFrom(start)), false);
  for (const opts of [{}, { visibleAtOnce: true }]) assert.deepEqual(await confirmVisibility(shownFrom(start), async () => start, opts), { step: 'go', answered: true, on: false, save: false, expected: 'off', kind: 'private' });
  // Everybody else can: somebody new, with or without a saved choice, and a contact who is shown.
  for (const d of [deps(null, 'off'), deps(null, 'on'), deps(null), deps(shownContact)]) assert.equal(canMove(shownFrom(await visibilityStart(OWNER, person, d))), true);
  assert.equal(canMove(VISIBILITY_UNKNOWN), false);
});

test('S6 a private contact: whether their card has the switch is read off the same row', async () => {
  const row = (over: object) => deps({ ...holds(true), fingerprint: person.fingerprint, public_key: 'PK', ...over });
  assert.equal((await visibilityStart(OWNER, person, row({}))).onlyOnCard, 'has-switch');
  for (const over of [{ public_key: '' }, { public_key: undefined }, { fingerprint: 'abcd' }]) assert.equal((await visibilityStart(OWNER, person, row(over))).onlyOnCard, 'no-switch');
});

const failing = (error: unknown): VisibilityStartDeps => ({ contact: async () => null, saved: async () => { throw error; }, defaultState: async () => 'on' });

test('S7 saved choices that will not open: private, movable and not a stored choice; every other failed read still rejects', async () => {
  const start = await visibilityStart(OWNER, person, failing(new PendingVisibilityUnreadable()));
  assert.deepEqual(start, { visible: false, stored: false, expected: 'damaged' });
  assert.equal(canMove(shownFrom(start)), true);
  const lookAlikes = [new Error('pending-unreadable'), new Error(new PendingVisibilityUnreadable().message), Object.assign(new Error('x'), { code: 'contact-refused', reason: 'binding' }), 'pending-unreadable', undefined];
  for (const error of lookAlikes) await assert.rejects(async () => visibilityStart(OWNER, person, failing(error)), (e) => e === error);
  // For a contact it is the book that counts, so broken saved choices change nothing.
  assert.deepEqual(await visibilityStart(OWNER, person, { ...failing(new PendingVisibilityUnreadable()), contact: async () => shownContact }), st(true, true));
});

const DAMAGED: VisibilityStart = { visible: false, stored: false, expected: 'damaged' };
const PRIVATE_CONTACT: VisibilityStart = { ...st(false, true), onlyOnCard: 'has-switch' };

test('C13 damaged choices that were on the screen: the tap goes on with what it says, and the write is told what the owner was looking at', async () => {
  assert.deepEqual(await confirmVisibility(shownFrom(DAMAGED), async () => DAMAGED), { step: 'go', answered: true, on: false, save: true, expected: 'damaged' });
  assert.deepEqual(await confirmVisibility(tapped(DAMAGED), async () => DAMAGED), { step: 'go', answered: true, on: true, save: true, expected: 'damaged' });
});

test('C14 damaged choices the owner has not been told about: "shown" is stopped, tapped or not, and no second sentence is named; private goes on', async () => {
  const ask = { step: 'show', start: DAMAGED, line: null };
  const onScreens = [VISIBILITY_UNKNOWN, shown(true), shown(true, true), tapped(st(false, false)), tapped(st(false, true))];
  for (const was of onScreens) for (const opts of [{}, { visibleAtOnce: true }]) assert.deepEqual(await confirmVisibility(was, async () => DAMAGED, opts), ask);
  // F6: nobody was told and nobody tapped: an untouched screen that held no answer ("not set", or choices lost earlier) is drawn again with the unreadable line, nothing is saved
  const NOT_SET: VisibilityStart = { visible: false, stored: false, expected: 'none', defaultState: 'not-set' };
  for (const was of [shownFrom(NOT_SET), shown(false, false)]) for (const opts of [{}, { visibleAtOnce: true }]) assert.deepEqual(await confirmVisibility(was, async () => DAMAGED, opts), ask, 'F6');
  assert.deepEqual(await confirmVisibility(tapped(NOT_SET), async () => DAMAGED), ask, 'tapped ON over damaged choices is stopped too');
  for (const was of [shown(false, true), tapped(st(true, false))]) assert.deepEqual(await confirmVisibility(was, async () => DAMAGED), { step: 'go', answered: true, on: false, save: true, expected: 'damaged' });
});

test('C9b off because nothing was ever answered (earlier choices lost), and not tapped: that is not a No. Nothing stored: the owner is asked as before; an answer saved meanwhile is never overwritten, the screen is drawn again', async () => {
  const was = shown(false);
  assert.deepEqual(await confirmVisibility(was, reads(true, false)), { step: 'go', answered: true, on: false, save: true, expected: 'none' });
  const start = await reads(true, true)();
  assert.deepEqual(await confirmVisibility(was, async () => start), { step: 'show', start, line: 'CHOICE_CHANGED' });
});

test('C15 somebody has become a private contact: "shown" never goes on, also when the owner moved it over a stored private, and only the sentence about the contact is named', async () => {
  for (const was of [shown(true), shown(true, true), tapped(st(false, true)), tapped(st(false, false)), tapped(DAMAGED)]) {
    assert.deepEqual(await confirmVisibility(was, async () => PRIVATE_CONTACT), { step: 'show', start: PRIVATE_CONTACT, line: null });
  }
});

test('C16 private only because earlier choices were lost: the tap saves it as a choice, "shown" needs an owner who saw it, and no sentence is named', async () => {
  const start = await visibilityStart(OWNER, person, deps(null, 'off-default'));
  assert.deepEqual(start, { visible: false, stored: false, expected: 'off-default' });
  assert.equal(canMove(shownFrom(start)), true);
  assert.equal(standingLine(shownFrom(start)), null);
  assert.deepEqual(await confirmVisibility(shownFrom(start), async () => start), { step: 'go', answered: true, on: false, save: true, expected: 'off-default' });
  assert.deepEqual(await confirmVisibility(tapped(start), async () => start), { step: 'go', answered: true, on: true, save: true, expected: 'off-default' });
  const others = [shown(true), { ...shown(true), touched: true }, tapped(DAMAGED), tapped(st(false, true))];
  for (const was of others) assert.deepEqual(await confirmVisibility(was, async () => start), { step: 'show', start, line: null });
});

test('C17 a switch that reads "shown" without a tap is not a decision: nothing is written over a private answer, whichever kind it is', async () => {
  for (const start of [st(false, true), st(false, false), DAMAGED]) {
    const was = { ...shownFrom(start), on: true }; // a screen that lost track of the tap
    assert.equal((await confirmVisibility(was, async () => start)).step, 'show');
    assert.equal((await confirmVisibility({ ...was, touched: true }, async () => start)).step, 'go'); // CONTROL: the tap is what makes the difference
  }
});

test('L1 the sentence that belongs to the value on the screen', () => {
  assert.equal(standingLine(shownFrom(PRIVATE_CONTACT)), 'PRIVATE_CONTACT');
  assert.equal(standingLine(shownFrom({ ...PRIVATE_CONTACT, onlyOnCard: 'no-switch' })), 'PRIVATE_CONTACT_SHORT');
  for (const was of [shownFrom(DAMAGED), tapped(DAMAGED)]) assert.equal(standingLine(was), 'CHOICES_UNREADABLE');
  for (const was of [VISIBILITY_UNKNOWN, shown(true), shown(false, true), tapped(st(true, false))]) assert.equal(standingLine(was), null);
});

// ---- one tap, from the read to the write ----

/** Records every step. Each list is used up in order, and its last entry repeats. */
interface Plan { reads: Array<VisibilityStart | Error>; still?: Array<boolean | Error>; writes?: Array<Error | null> }
function tap(plan: Plan) {
  const log: string[] = [];
  const nth = <T,>(list: T[], name: string): T => list[Math.min(log.filter((l) => l.startsWith(name)).length, list.length) - 1];
  const steps: SettleSteps = {
    read: async () => { log.push('read'); const r = nth(plan.reads, 'read'); if (r instanceof Error) throw r; return r; },
    still: async () => { log.push('still'); const r = nth(plan.still ?? [true], 'still'); if (r instanceof Error) throw r; return r; },
    write: async (go) => { log.push(`write ${go.on ? 'on' : 'off'} over ${go.expected}${go.save ? '' : ', nothing to save'}`); const r = nth(plan.writes ?? [null], 'write'); if (r) throw r; },
  };
  return { log, steps };
}
const NEW: VisibilityStart = st(true, false);
const STORED_OFF: VisibilityStart = st(false, true);

test('R1 read, then still the same screen and owner, then one write that names what was stored', async () => {
  const t = tap({ reads: [NEW] });
  assert.deepEqual(await settleVisibility(shown(true), t.steps), { step: 'done' });
  assert.deepEqual(t.log, ['read', 'still', 'write on over none, nothing to save'], 'untouched: the default is taken, and the write is told there is nothing to save');
});

test('R2 the write says the choice changed: it is read again and shown, and nothing is written over it', async () => {
  const t = tap({ reads: [NEW, STORED_OFF], writes: [new VisibilityChoiceChanged()] });
  assert.deepEqual(await settleVisibility(shown(true), t.steps), { step: 'show', start: STORED_OFF, line: 'CHOICE_CHANGED' });
  assert.deepEqual(t.log, ['read', 'still', 'write on over none, nothing to save', 'read', 'still']);
});

test('R3 a choice that changed to what is on the screen: the second write goes through', async () => {
  const t = tap({ reads: [NEW, st(true, true)], writes: [new VisibilityChoiceChanged(), null] });
  assert.deepEqual(await settleVisibility(shown(true), t.steps), { step: 'done' });
  assert.deepEqual(t.log.slice(3), ['read', 'still', 'write on over on, nothing to save']);
});

test('R4 it changes every time: three writes, then it is a save that failed', async () => {
  const error = new VisibilityChoiceChanged();
  const t = tap({ reads: [NEW], writes: [error] });
  assert.deepEqual(await settleVisibility(shown(true), t.steps), { step: 'unsaved', error });
  assert.equal(t.log.filter((l) => l.startsWith('write')).length, 3);
  assert.equal(t.log.length, 9);
});

test('R5 any other failed write stops at once, and only the code counts', async () => {
  for (const error of [new Error('disk'), new Error('choice-changed'), new Error(new VisibilityChoiceChanged().message), new KeyEpochMoved()]) {
    const t = tap({ reads: [NEW], writes: [error] });
    assert.deepEqual(await settleVisibility(shown(true), t.steps), { step: 'unsaved', error });
    assert.equal(t.log.length, 3);
  }
});

test('R6 nothing is written after a failed read, a failed check of the owner, or a "no" to it, in the second round too', async () => {
  const error = new Error('locked');
  const inFirst: Array<[Plan, SettledVisibility]> = [
    [{ reads: [error] }, { step: 'unread', error }],
    [{ reads: [NEW], still: [error] }, { step: 'unread', error }],
    [{ reads: [NEW], still: [false] }, { step: 'stopped' }],
  ];
  for (const [plan, end] of inFirst) {
    const first = tap(plan);
    assert.deepEqual(await settleVisibility(shown(true), first.steps), end);
    assert.equal(first.log.filter((l) => l.startsWith('write')).length, 0);
  }
  const inSecond: Array<[Plan, SettledVisibility]> = [
    [{ reads: [NEW, error] }, { step: 'unread', error }],
    [{ reads: [NEW], still: [true, false] }, { step: 'stopped' }],
  ];
  for (const [plan, end] of inSecond) {
    const second = tap({ ...plan, writes: [new VisibilityChoiceChanged()] });
    assert.deepEqual(await settleVisibility(shown(true), second.steps), end);
    assert.equal(second.log.filter((l) => l.startsWith('write')).length, 1);
  }
});

test('R7 another owner is noticed before a value is shown', async () => {
  assert.deepEqual(await settleVisibility(shown(true), tap({ reads: [STORED_OFF], still: [false] }).steps), { step: 'stopped' });
});

test('R8 the option for a screen whose tap lets people see somebody is passed on', async () => {
  const stored: VisibilityStart = st(true, true);
  assert.equal((await settleVisibility(VISIBILITY_UNKNOWN, tap({ reads: [stored] }).steps)).step, 'done');
  assert.equal((await settleVisibility(VISIBILITY_UNKNOWN, { ...tap({ reads: [stored] }).steps, visibleAtOnce: true })).step, 'show');
});

test('R9 a tab whose keys are out of date is told by the code alone', () => {
  assert.equal(isStaleTab(new KeyEpochMoved()), true);
  for (const e of [new VisibilityChoiceChanged(), new Error('key-epoch-moved'), null, undefined, 'key-epoch-moved']) assert.equal(isStaleTab(e), false);
});

// ---- every tap that ends 'done' wrote exactly once ----
// The joiner asks the device key check inside write() when nothing is saved (a step that saves nothing must fail as the save's commit would). So no road may end 'done'
// without calling write: an early 'done' would skip the check and let the tap go on to its writes and its send under keys another tab replaced.

test('R10 every road that ends "done" called write exactly once, as its last step: saved or not, touched or not, new person, contact, private contact, any default', async () => {
  const starts: VisibilityStart[] = [
    NEW, st(false, false), st(true, true), STORED_OFF, DAMAGED, PRIVATE_CONTACT,
    { ...st(false, true), onlyOnCard: 'no-switch', held: 'no-choice' },
    { visible: false, stored: false, expected: 'none', defaultState: 'off' },
    { visible: false, stored: false, expected: 'none', defaultState: 'not-set' },
    { visible: false, stored: false, expected: 'none', defaultState: 'unreadable' },
  ];
  const seen = { saved: 0, unsaved: 0 };
  for (const start of starts) {
    for (const was of [shownFrom(start), tapped(start), { ...shownFrom(start), touched: true }]) {
      const t = tap({ reads: [start] });
      const end = await settleVisibility(was, t.steps);
      const writes = t.log.filter((l) => l.startsWith('write'));
      if (end.step !== 'done') { assert.equal(writes.length, 0, `nothing written when the tap ends '${end.step}'`); continue; }
      assert.equal(writes.length, 1, `exactly one write before 'done': ${JSON.stringify(start)} ${JSON.stringify(was)}`);
      assert.ok(t.log[t.log.length - 1].startsWith('write'), 'the write is the last step before done');
      seen[writes[0].includes('nothing to save') ? 'unsaved' : 'saved'] += 1;
    }
  }
  assert.ok(seen.saved > 0 && seen.unsaved > 0, `CONTROL: the matrix reaches 'done' both with a save and with nothing to save (${JSON.stringify(seen)})`);
});

test('R11 (source) settleVisibility has ONE "done", and it comes straight after the write', () => {
  const src = readFileSync(join(__dirname, 'visibility-start.ts'), 'utf8');
  const start = src.indexOf('export async function settleVisibility(');
  const body = src.slice(start, src.indexOf('\n}\n', start));
  assert.equal((body.match(/step: 'done'/g) ?? []).length, 1, "one 'done' in settleVisibility");
  assert.match(body, /await steps\.write\(next\);\s*return \{ step: 'done' \};/, "the 'done' follows the write");
});

// ---- the pending start: the switch says so instead of "Private:" ----

test('R12 a person nobody has an answer for, with no default saved (or one that can\'t be read), starts pending until the owner taps; every other start is not pending', async () => {
  const none = (defaultState: 'on' | 'off' | 'not-set' | 'unreadable'): VisibilityStart => ({ visible: defaultState === 'on', stored: false, expected: 'none', defaultState });
  for (const d of ['not-set', 'unreadable'] as const) {
    assert.equal(isPendingStart(shownFrom(none(d))), true, `default ${d}, untouched`);
    assert.equal(isPendingStart(tapped(none(d))), false, `default ${d}, tapped: the owner answered`);
    assert.equal(isPendingStart({ ...shownFrom(none(d)), touched: true }), false, `default ${d}, tapped back: still an answer`);
  }
  for (const start of [none('on'), none('off'), st(false, true), st(true, true), DAMAGED, PRIVATE_CONTACT, { visible: false, stored: false, expected: 'off-default' } as VisibilityStart]) {
    assert.equal(isPendingStart(shownFrom(start)), false, JSON.stringify(start));
  }
  assert.equal(isPendingStart(VISIBILITY_UNKNOWN), false, 'nothing read yet: no state at all, so not pending either');
  // CONTROL: the matrix agrees with what the start rule saves for an untouched add of each default.
  const { knowChoiceFor } = await import('./visibility-default');
  for (const d of ['on', 'off', 'not-set', 'unreadable'] as const) assert.equal(isPendingStart(shownFrom(none(d))), knowChoiceFor(d) === 'pending', d);
});
