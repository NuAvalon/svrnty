// A contact nobody answered for, who also has a "private" saved from the Gate, is somebody the owner DID choose for: the line under the switch says "kept private", not "you haven't
// chosen yet". A saved "on" is no choice on the contact: the line stays "haven't chosen". The kind stays what the contact IS (no-choice); only the line follows the saved No.
//
// Run: npx tsx --test src/lib/contacts/visibility-start-saved-no.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { confirmVisibility, shownFrom, standingLine, visibilityStart, type VisibilityStartDeps } from './visibility-start';
import type { PendingVisibility } from './pending-visibility';

const OWNER = 'a'.repeat(64);
const person = { fingerprint: 'b'.repeat(64) };
const contactWith = (share_settings: unknown, over: object = {}) => ({ metadata: { share_settings }, fingerprint: person.fingerprint, public_key: 'PK', ...over });
const deps = (contact: unknown, saved: PendingVisibility | 'unreadable' = 'none'): VisibilityStartDeps => ({
  contact: async () => contact as never,
  saved: async () => { if (saved === 'unreadable') throw Object.assign(new Error('x'), { code: 'pending-unreadable' }); return saved; },
  defaultState: async () => 'on',
});
const line = async (contact: unknown, saved: PendingVisibility | 'unreadable') => standingLine(shownFrom(await visibilityStart(OWNER, person, deps(contact, saved))));
const PENDING = contactWith({ know_choice: 'pending' });
const NEVER_ASKED = contactWith({});

test('V1 pending + a saved No: the line is the chosen-private one (card and no-card forms), the kind is still no-choice', async () => {
  const start = await visibilityStart(OWNER, person, deps(PENDING, 'off'));
  assert.equal(start.held, 'no-choice');
  assert.equal(start.savedNo, true);
  assert.equal(standingLine(shownFrom(start)), 'PRIVATE_CONTACT');
  const noCard = await visibilityStart(OWNER, person, deps(contactWith({ know_choice: 'pending' }, { public_key: '' }), 'off'));
  assert.equal(noCard.onlyOnCard, 'no-switch');
  assert.equal(standingLine(shownFrom(noCard)), 'PRIVATE_CONTACT_SHORT');
});

test('V2 never asked + a saved No: the same', async () => {
  assert.equal(await line(NEVER_ASKED, 'off'), 'PRIVATE_CONTACT');
});

test('V3 pending + a saved On, nothing saved, off-default, or unreadable saved choices: the line stays "you haven\'t chosen yet", and no flag is carried', async () => {
  for (const saved of ['on', 'none', 'off-default', 'unreadable'] as const) {
    const start = await visibilityStart(OWNER, person, deps(PENDING, saved));
    assert.equal('savedNo' in start, false, saved);
    assert.equal(standingLine(shownFrom(start)), 'NO_CHOICE_CONTACT', saved);
  }
});

test('V4 a contact who already has an answer: the saved choice is not read, the line is what the contact is', async () => {
  let asked = 0;
  const d: VisibilityStartDeps = { ...deps(contactWith({ know_choice: 'private', per_contact_private: true }), 'off'), saved: async () => { asked++; return 'off'; } };
  const start = await visibilityStart(OWNER, person, d);
  assert.equal('savedNo' in start, false);
  assert.equal(standingLine(shownFrom(start)), 'PRIVATE_CONTACT');
  const shown = await visibilityStart(OWNER, person, { ...d, contact: async () => contactWith({ know_choice: 'shown', per_contact_private: false }) as never });
  assert.equal(shown.visible, true);
  assert.equal(asked, 0, 'no saved read for somebody who has an answer');
});

test('V5 a saved read that fails for any other reason (locked, binding) still rejects: nothing is guessed', async () => {
  const d: VisibilityStartDeps = { ...deps(PENDING), saved: async () => { throw new Error('locked'); } };
  await assert.rejects(visibilityStart(OWNER, person, d), /locked/);
});

// The line under the switch must be true at the tap: a saved No that appeared or went since the screen was drawn redraws it (nothing saved, nothing written), whichever way it moved.
test('V6 the screen showed "haven\'t chosen yet" and a No is saved by the tap (or the other way round): drawn again, nothing goes', async () => {
  for (const [was, now] of [['none', 'off'], ['off', 'none'], ['on', 'off'], ['off', 'on']] as const) {
    const sheet = shownFrom(await visibilityStart(OWNER, person, deps(PENDING, was)));
    const fresh = await visibilityStart(OWNER, person, deps(PENDING, now));
    const sameLineBefore = standingLine(sheet), sameLineAfter = standingLine(shownFrom(fresh));
    const got = await confirmVisibility(sheet, async () => fresh, { visibleAtOnce: true });
    if (sameLineBefore === sameLineAfter) { assert.equal(got.step, 'go', `${was}->${now}: the line is the same, so the tap goes on`); continue; }
    assert.deepEqual(got, { step: 'show', start: fresh, line: null }, `${was}->${now}: drawn again with what is true now`);
  }
});
test('V7 the owner TAPPED (an answer of their own): a saved No that moved does not stop it', async () => {
  const sheet = { ...shownFrom(await visibilityStart(OWNER, person, deps(PENDING, 'none'))), touched: true };
  const fresh = await visibilityStart(OWNER, person, deps(PENDING, 'off'));
  assert.equal((await confirmVisibility(sheet, async () => fresh, { visibleAtOnce: true })).step, 'go');
});
