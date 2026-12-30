// src/lib/trust/know-lines-both-ways.test.ts
// The rule: if you choose that Bob can't see your lines, you don't see Bob's either. So no Know line ends at somebody I hide from, whether I chose
// that or never answered; and the screen says so, so that an empty map doesn't look broken. The people here are made by the store's own projection, never by hand.
// Run: npx tsx --test src/lib/trust/know-lines-both-ways.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { VisibilitySwitch } from '@/components/contacts/VisibilitySwitch';
import { MAP_LINES_WAIT, VISIBILITY_SWITCH_COPY as C } from '@/components/contacts/visibility-switch-copy';
import { applyVisibility, awaitsKnowAnswer, withKnowOrigin, withStartChoice } from '@/lib/contacts/contact-visibility';
import { contactRecordToEdge } from './contact-edge';
import { knowTieChords, linesWaitForMyChoice } from './peer-trust-chords';

const BOB = 'b0'.repeat(32);
const CY = 'c1'.repeat(32);
const person = (fingerprint: string, metadata?: Record<string, unknown>) => contactRecordToEdge({ id: fingerprint, fingerprint, name: 'x', email: '', public_key: 'k', metadata });
const shown = applyVisibility({}, true);
const LIVE = { live: true };
/** Every way my answer for Bob can stand, and what follows: is a line drawn, does the map ask for my choice. */
const CASES: [string, Record<string, unknown> | undefined, boolean, boolean][] = [
  ['I show myself', shown, true, false],
  ['I chose private', applyVisibility({}, false), false, false],
  ['the old private mark alone', { share_settings: { per_contact_private: true } }, false, false],
  ['left open at the start', withStartChoice({}, 'pending'), false, true],
  ['never asked, no settings', {}, false, true],
  ['never asked, no metadata', undefined, false, true],
  ['an answer that cannot be read', { share_settings: { know_choice: 7 } }, false, false],
  ['added by hand, not answered', withKnowOrigin({}, 'hand'), false, false],
];

for (const [name, metadata, line, asks] of CASES) {
  test(`KB1 ${name}: ${line ? 'the line' : 'no line'}, whichever end it is; the map ${asks ? 'asks for my choice' : 'asks nothing'}`, () => {
    const bob = person(BOB, metadata);
    const cy = person(CY, shown);
    for (const pair of [[BOB, CY], [CY, BOB]] as const) assert.equal(knowTieChords([pair], [bob, cy]).length, line ? 1 : 0);
    assert.equal(linesWaitForMyChoice([bob, cy], LIVE), asks);
    assert.equal(linesWaitForMyChoice([bob, cy], { live: false }), false, 'nothing is said while Know is off');
    const again = contactRecordToEdge(bob); // an edge that goes through the projection twice says the same
    assert.deepEqual([again.per_contact_private, again.know_unanswered], [bob.per_contact_private, bob.know_unanswered]);
    assert.equal(bob.know_unanswered, awaitsKnowAnswer(metadata));
  });
}

test('KB2 an edge without the bit counts as hidden; somebody blocked or still at the door is no reason to ask', () => {
  const bob = person(BOB, shown);
  assert.equal(knowTieChords([[BOB, CY]], [{ ...bob, per_contact_private: undefined }, person(CY, shown)]).length, 0);
  const open = person(BOB, {});
  assert.equal(linesWaitForMyChoice([open], LIVE), true, 'control');
  assert.equal(linesWaitForMyChoice([{ ...open, blocked: true }], LIVE), false);
  assert.equal(linesWaitForMyChoice([{ ...open, connection_status: 'pending' } as typeof open], LIVE), false);
  assert.equal(linesWaitForMyChoice([], LIVE), false);
});

test('KB2b a stored row that claims "not answered" is not believed, either way: only the stored answer counts', () => {
  const row = (metadata: Record<string, unknown>, claim: boolean) => contactRecordToEdge({ id: BOB, fingerprint: BOB, name: 'x', email: '', public_key: 'k', metadata, know_unanswered: claim });
  assert.equal(row(shown, true).know_unanswered, false);
  assert.equal(row({}, false).know_unanswered, true);
});

const card = (props: Partial<Parameters<typeof VisibilitySwitch>[0]>) =>
  renderToStaticMarkup(createElement(VisibilitySwitch, { name: 'Bob', checked: false, onToggle: () => {}, showOffState: true, ...props })).replace(/&#x27;/g, "'").replace(/&quot;/g, '"');

test('KB3 the card: private says both ways, not chosen says both ways, shown says neither; with Know off the sentences are the old ones', () => {
  const lines = `You keep your lines private from "Bob", so you don't see "Bob"'s lines either.`;
  assert.ok(card({ linesLive: true }).includes(lines));
  assert.ok(card({ linesLive: true }).includes(`Private: "Bob" can't show or introduce you.`));
  assert.ok(card({ linesLive: true, pending: true }).includes(`You haven't chosen yet, so "Bob" can't show or introduce you, and you don't see "Bob"'s lines, until you do.`));
  assert.ok(!card({ linesLive: true, pending: true }).includes('You keep your lines private'));
  assert.ok(!card({ linesLive: true, checked: true }).includes("don't see"));
  assert.ok(!card({ linesLive: true, lockedUntilLinked: true }).includes("don't see"));
  assert.ok(!card({}).includes("don't see"), 'off: the old words');
  assert.ok(card({ pending: true }).includes(`You haven't chosen yet, so "Bob" can't show or introduce you until you do.`));
});

test('KB4 the words, byte for byte', () => {
  assert.equal(MAP_LINES_WAIT, "Choose who may see your lines. Until you do, you don't see your contacts' lines either.");
  assert.equal(C.OFF_LINES, "You keep your lines private from {name}, so you don't see {name}'s lines either.");
  assert.equal(C.PENDING_START_BOTH, "You haven't chosen yet, so {name} can't show or introduce you, and you don't see {name}'s lines, until you do.");
});
