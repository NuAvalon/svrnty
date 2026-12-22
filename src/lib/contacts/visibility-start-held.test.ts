// What the Gate screens say about somebody who already is a contact and is not shown. The start carries WHICH kind of "not shown" it read, so the screen can draw the true line:
//   'private'   = the owner said so (the answer is private, or the old per-contact mark is true): "kept private"
//   'no-choice' = the owner never answered (no answer at all, or pending): "private for now, you haven't chosen yet"
// A mark that cannot be read still REJECTS (no line is drawn over a value nobody could read). These screens cannot move either kind: the owner chooses on the contact's own card.
//
// Run: npx tsx --test src/lib/contacts/visibility-start-held.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canMove, confirmVisibility, shownFrom, standingLine, visibilityStart, VISIBILITY_UNKNOWN, type VisibilityStartDeps } from './visibility-start';
import { VISIBILITY_SWITCH_COPY } from '@/components/contacts/visibility-switch-copy';

const OWNER = 'a'.repeat(64);
const person = { fingerprint: 'b'.repeat(64) };
const contactWith = (share_settings: unknown, over: object = {}) => ({ metadata: { share_settings }, fingerprint: person.fingerprint, public_key: 'PK', ...over });
const deps = (contact: unknown): VisibilityStartDeps => ({ contact: async () => contact as never, saved: async () => 'none', defaultState: async () => 'on' });

const CASES: [string, unknown, 'private' | 'no-choice' | 'shown'][] = [
  ['an explicit private answer', contactWith({ know_choice: 'private', per_contact_private: true }), 'private'],
  ['a private answer without the old mark', contactWith({ know_choice: 'private' }), 'private'],
  ['the old private mark alone', contactWith({ per_contact_private: true }), 'private'],
  ['pending with the old private mark: the owner did mark them', contactWith({ know_choice: 'pending', per_contact_private: true }), 'private'],
  ['pending', contactWith({ know_choice: 'pending' }), 'no-choice'],
  ['pending with the old mark false', contactWith({ know_choice: 'pending', per_contact_private: false }), 'no-choice'],
  ['never asked: only the old mark, false', contactWith({ per_contact_private: false }), 'no-choice'],
  ['never asked: empty settings', contactWith({}), 'no-choice'],
  ['never asked: no settings at all', { metadata: {}, fingerprint: person.fingerprint, public_key: 'PK' }, 'no-choice'],
  ['never asked: no metadata', { fingerprint: person.fingerprint, public_key: 'PK' }, 'no-choice'],
  ['shown', contactWith({ know_choice: 'shown', per_contact_private: false }), 'shown'],
];

for (const [name, contact, want] of CASES) {
  test(`H1 ${name}: the start says ${want}`, async () => {
    const start = await visibilityStart(OWNER, person, deps(contact));
    if (want === 'shown') {
      assert.equal(start.visible, true);
      assert.equal('held' in start, false, 'a shown contact carries no kind');
      assert.equal(canMove(shownFrom(start)), true);
      return;
    }
    assert.deepEqual([start.visible, start.stored, start.expected, start.held], [false, true, 'off', want]);
    assert.equal(start.onlyOnCard, 'has-switch');
    assert.equal(canMove(shownFrom(start)), false, 'card only: these screens may only make somebody more private');
  });
}

test('H2 the line follows the kind and whether the card has the switch; a private contact keeps the line it had', async () => {
  const lines = async (contact: unknown) => standingLine(shownFrom(await visibilityStart(OWNER, person, deps(contact))));
  assert.equal(await lines(contactWith({ know_choice: 'private' })), 'PRIVATE_CONTACT');
  assert.equal(await lines(contactWith({ per_contact_private: true })), 'PRIVATE_CONTACT');
  assert.equal(await lines(contactWith({ know_choice: 'pending' })), 'NO_CHOICE_CONTACT');
  assert.equal(await lines(contactWith({})), 'NO_CHOICE_CONTACT');
  assert.equal(await lines(contactWith({ know_choice: 'private' }, { public_key: '' })), 'PRIVATE_CONTACT_SHORT');
  assert.equal(await lines(contactWith({ know_choice: 'pending' }, { public_key: '' })), 'NO_CHOICE_CONTACT_SHORT');
  assert.equal(await lines(contactWith({}, { fingerprint: 'abcd' })), 'NO_CHOICE_CONTACT_SHORT');
});

test('H3 the two new sentences, byte for byte, and neither says "kept" (nobody chose)', () => {
  assert.equal(VISIBILITY_SWITCH_COPY.NO_CHOICE_CONTACT, "This person is already in your contacts. You haven't chosen yet, so they're private for now. To choose, open them in Contacts.");
  assert.equal(VISIBILITY_SWITCH_COPY.NO_CHOICE_CONTACT_SHORT, "Already in your contacts, private for now: you haven't chosen yet.");
  for (const k of ['NO_CHOICE_CONTACT', 'NO_CHOICE_CONTACT_SHORT'] as const) assert.doesNotMatch(VISIBILITY_SWITCH_COPY[k], /kept/i, k);
  assert.equal(VISIBILITY_SWITCH_COPY.PRIVATE_CONTACT, 'This person is already in your contacts, kept private. To change that, open them in Contacts.', 'unchanged');
});

test('H4 a contact nobody answered for: going on leaves them exactly as they are, nothing is written, and nothing counts as an answer (only a tap does)', async () => {
  for (const c of [contactWith({ know_choice: 'pending' }), contactWith({})]) {
    const start = await visibilityStart(OWNER, person, deps(c));
    for (const opts of [{}, { visibleAtOnce: true }]) {
      assert.deepEqual(await confirmVisibility(shownFrom(start), async () => start, opts), { step: 'go', on: false, save: false, answered: false, expected: 'off', kind: 'no-choice' });
      assert.deepEqual(await confirmVisibility(VISIBILITY_UNKNOWN, async () => start, opts), { step: 'go', on: false, save: false, answered: false, expected: 'off', kind: 'no-choice' }, 'a switch that was never filled');
      // a tap to off IS the answer, saved private; the screen showed ON: drawn again, nothing saved
      assert.deepEqual(await confirmVisibility({ known: true, on: false, touched: true, from: { visible: true, stored: false, expected: 'none', defaultState: 'on' } }, async () => start, opts), { step: 'go', on: false, save: true, answered: true, expected: 'off' });
      assert.deepEqual(await confirmVisibility({ known: true, on: true, touched: false, from: { visible: true, stored: false, expected: 'none', defaultState: 'on' } }, async () => start, opts), { step: 'show', start, line: null });
    }
  }
});

test('H4b the screen was filled from a contact, and by the tap they are not the same kind (gone, shown, the other kind): the screen is drawn again with what is true now, nothing is saved', async () => {
  const sheets = [contactWith({ know_choice: 'pending' }), contactWith({ know_choice: 'private' })];
  const nowOf = [null, contactWith({ know_choice: 'shown' }), contactWith({ know_choice: 'private' }), contactWith({ know_choice: 'pending' })];
  for (const [i, c] of sheets.entries()) {
    const sheet = shownFrom(await visibilityStart(OWNER, person, deps(c)));
    for (const [j, n] of nowOf.entries()) {
      const fresh = await visibilityStart(OWNER, person, deps(n));
      const same = fresh.onlyOnCard && fresh.held === sheet.from?.held;
      for (const opts of [{}, { visibleAtOnce: true }]) {
        const got = await confirmVisibility(sheet, async () => fresh, opts);
        if (same) assert.equal(got.step, 'go', `sheet ${i} now ${j}: the same kind goes on`);
        else assert.deepEqual(got, { step: 'show', start: fresh, line: fresh.onlyOnCard ? null : fresh.expected === 'on' ? 'CHOICE_CHANGED' : 'CONTACT_REMOVED' }, `sheet ${i} now ${j}: drawn again; somebody now shown gets the changed-choice line, somebody gone the removed line, the other kind its standing line`);
      }
    }
  }
});

test('H5 a mark that cannot be read still rejects: no line is drawn over it', async () => {
  for (const bad of [contactWith({ per_contact_private: 'yes' }), contactWith({ know_choice: 'maybe' }), contactWith('x')]) await assert.rejects(visibilityStart(OWNER, person, deps(bad)));
});
