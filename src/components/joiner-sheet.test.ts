// src/components/joiner-sheet.test.ts: the joiner's sheet says only what is true (rows, first button, done lines).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { anewLine, sheetRow, firstChoiceOf, sheetLead, doneLines, JOINER_SHEET_COPY as C, JOINER_SHEET_COPY, doneLinesNew, wideningWarnings, acceptEnabled } from './joiner-sheet';
import { lensWideningWarning } from '../lib/lenses/lens-copy';
import { methodKindLabel } from './identity/owner-card';

const U = (existing: boolean, giver: 'blocked' | 'not-blocked' | 'unknown', passes: 'mutual' | 'waiting-for-their-pass' | 'none') =>
  sheetRow({ unlocked: true, existing, giver, passes });

test('JS1 a locked book is NEITHER row: no first sentence, no first button (it could be either person)', () => {
  const row = sheetRow({ unlocked: false });
  assert.equal(row, 'unknown');
  assert.equal(sheetLead(row, 'Bob', 'x'), null);
  assert.equal(firstChoiceOf(row), null);
});

test('JS2 a new person: the approved row, word for word, and the first button is the defaults', () => {
  for (const g of ['blocked', 'not-blocked', 'unknown'] as const) assert.equal(U(false, g, 'none'), 'new', `giver state ${g} does not matter when they are not in the book`);
  assert.equal(sheetLead('new', 'Bob', 'x'), 'Bob has invited you to join them. Accepting lets Bob in at your side too.');
  assert.equal(firstChoiceOf('new'), 'defaults');
  assert.equal(C.applyDefaults, 'Apply defaults');
  assert.equal(C.change, 'Change what they see');
  assert.equal(C.notNow, 'Not now');
});

test('JS3 already in the book: "Keep as it is", never the defaults (defaults would overwrite their choice), and the line names what the STORE says', () => {
  assert.equal(U(true, 'not-blocked', 'mutual'), 'known-mutual');
  assert.equal(U(true, 'not-blocked', 'waiting-for-their-pass'), 'known-waiting');
  assert.equal(U(true, 'not-blocked', 'none'), 'known-waiting');
  assert.equal(firstChoiceOf('known-mutual'), 'keep');
  assert.equal(firstChoiceOf('known-waiting'), 'keep');
  assert.equal(sheetLead('known-mutual', 'Bob', 'LENS'), 'Bob is already in your contacts. They see: LENS.');
  assert.equal(sheetLead('known-waiting', 'Bob', 'LENS'), "Bob is already in your contacts. They'll see LENS once you're connected both ways.");
  assert.equal(C.keepAsItIs, 'Keep as it is');
});

test('JS4 a blocked giver, or a book that could not be read for the person: the blocked row, no sheet and no first button (nothing is sent)', () => {
  assert.equal(U(true, 'blocked', 'mutual'), 'blocked');
  assert.equal(U(true, 'unknown', 'mutual'), 'blocked');
  assert.equal(sheetLead('blocked', 'Bob', 'x'), null);
  assert.equal(firstChoiceOf('blocked'), null);
});

test('JS5 done lines: "Your answer was sent." only when the send returned ok', () => {
  assert.deepEqual(doneLines('new', 'Bob', 'sent', null), ['Bob is in your contacts. Your answer was sent.']);
  assert.deepEqual(doneLines('known-mutual', 'Bob', 'sent', null), ['Bob was already in your contacts. Your answer was sent.']);
  assert.deepEqual(doneLines('known-waiting', 'Bob', 'sent', 'LENS'), ['Bob was already in your contacts. Your answer was sent.', 'Bob will see: LENS.']);
  for (const o of ['not-delivered', 'no-key', 'skipped'] as const) {
    for (const row of ['new', 'known-mutual', 'known-waiting'] as const) {
      const lines = doneLines(row, 'Bob', o, 'LENS');
      assert.deepEqual(lines, ["Bob is in your contacts, but we couldn't confirm your answer reached them. Open their link again to send it again."], `${row}/${o}`);
      assert.ok(!lines.join(' ').includes('was sent'), `${row}/${o} never says sent`);
    }
  }
});

test('JS6 no line promises a Gate row or a delivery (the joiner cannot see the giver\'s book)', () => {
  const all = [C.newLead('N'), C.knownMutualLead('N', 'L'), C.knownWaitingLead('N', 'L'), C.doneNew('N'), C.doneKnown('N'), C.doneSendFailed('N'), C.willSee('N', 'L')].join(' ');
  assert.doesNotMatch(all, /Gate|waiting at|delivered|arrived/i);
});

// The lens on the sheet.
test('S7 the copy of record, byte for byte: APPLIED, UNREADABLE, CHANGED', () => {
  assert.equal(JOINER_SHEET_COPY.willSee('Ada', 'Close'), 'Ada will see: Close.');
  assert.equal(JOINER_SHEET_COPY.defaultLensUnreadable('Ada'), "Your default for what people see couldn't be read, so nothing was shared with Ada.");
  assert.equal(JOINER_SHEET_COPY.defaultLensChanged, "Meanwhile, your default for what people see changed. Check what they'll see, then tap Accept.");
});

test('S8 the new-person done screen: the lens line first, then the done line; no default = no lens line; a failed send keeps a true lens line', () => {
  assert.deepEqual(doneLinesNew('Ada', 'sent', { kind: 'applied', lens: 'Close' }), ['Ada will see: Close.', 'Ada is in your contacts. Your answer was sent.']);
  assert.deepEqual(doneLinesNew('Ada', 'sent', { kind: 'none' }), ['Ada is in your contacts. Your answer was sent.']);
  assert.deepEqual(doneLinesNew('Ada', 'sent', { kind: 'unreadable' }), ["Your default for what people see couldn't be read, so nothing was shared with Ada.", 'Ada is in your contacts. Your answer was sent.']);
  assert.deepEqual(doneLinesNew('Ada', 'not-delivered', { kind: 'applied', lens: 'Close' }), ['Ada will see: Close.', "Ada is in your contacts, but we couldn't confirm your answer reached them. Open their link again to send it again."]);
});

test('S9 R3: N widening methods = N warnings, each lens-copy\'s contract string with the method\'s own label, in order', () => {
  const added = [{ id: 'm-email', kind: 'email' }, { id: 'm-signal', kind: 'signal' }, { id: 'm-insta', kind: 'instagram' }];
  const w = wideningWarnings(added, 'Ada', lensWideningWarning, (k) => methodKindLabel(k as Parameters<typeof methodKindLabel>[0]));
  assert.equal(w.length, 3);
  assert.deepEqual(w.map((x) => x.id), ['m-email', 'm-signal', 'm-insta']);
  for (const x of w) assert.match(x.text, /^This gives Ada your .+\. Once it's sent, you can't take it back\.$/);
  assert.equal(new Set(w.map((x) => x.text)).size, 3, 'one per method, never merged');
});

test('S10 Accept stays off until EVERY widening method is confirmed on its own; nothing to confirm = on', () => {
  const added = [{ id: 'a' }, { id: 'b' }, { id: 'c' }];
  assert.equal(acceptEnabled(added, new Set()), false);
  assert.equal(acceptEnabled(added, new Set(['a', 'b'])), false);
  assert.equal(acceptEnabled(added, new Set(['a', 'b', 'c'])), true);
  assert.equal(acceptEnabled([], new Set()), true);
});

test('the lead for somebody in the book with no lens names the owner\'s choice, the same line on both rows, and never says what the other side sees', () => {
  for (const row of ['known-mutual', 'known-waiting'] as const) assert.equal(sheetLead(row, 'Ana', null), "Ana is already in your contacts. You haven't chosen any extra methods for them yet.");
  assert.equal(sheetLead('known-mutual', 'Ana', 'Close'), 'Ana is already in your contacts. They see: Close.');
  assert.equal(sheetLead('new', 'Ana', null), 'Ana has invited you to join them. Accepting lets Ana in at your side too.');
  assert.ok(!('noLens' in JOINER_SHEET_COPY), 'the old "no lens yet" words are gone');
});

test('the line about a new link: only for somebody already linked, only while pass exchange is live, in the approved words', () => {
  assert.equal(anewLine('known-mutual', true, 'Ana'), "Accepting makes a new link with Ana. If you had verified or trusted them, you'll need to do that again.");
  for (const row of ['unknown', 'new', 'known-waiting', 'blocked'] as const) assert.equal(anewLine(row, true, 'Ana'), null, row);
  assert.equal(anewLine('known-mutual', false, 'Ana'), null);
  const screen = readFileSync('src/components/JoinerCeremony.tsx', 'utf8');
  assert.match(screen, /realJoinerAcceptDeps\(admit, anewLine\(row, isPassExchangeLive\(\), ''\) !== null, arrival\.inviteNonce\)/, 'the Accept keeps what the screen said, from the same answer');
  assert.match(screen, /data-testid="join-sheet-anew">\{anew\}/);
});
