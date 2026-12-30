// src/components/trust/know-run-notices.test.ts: what Know's run tells the owner on the screens: which sentence, when, and never without a run.
// Run: npx tsx --test src/components/trust/know-run-notices.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import type { KnowReport } from '@/lib/trust/carrier-reports';
import { knowLinkAgain, knowReport, setKnowReportSource, watchKnowReport, type KnowReportSource } from '@/lib/trust/know-report-view';
import { knowPairsNow, knowReadingSince, setKnowPairsSource, watchKnowPairs } from '@/lib/trust/know-pairs-view';
import { KNOW_READING_AFTER_MS, KNOW_RUN_COPY as C, knowCardLines, knowMapLines, knowReadingIn, knowStatusLine } from './know-run-lines';

const BOB = 'b0'.repeat(32);
const QUIET: KnowReport = { bookUnreadable: false, leftOut: 0, unclear: [], stuck: null, noAnswers: false };
const card = { contactFp: BOB, name: 'Bob', choiceUnreadable: false, linkAgain: false };

test('KN1 no run, or a run with nothing to say: no sentence on any screen', () => {
  for (const r of [null, QUIET]) assert.deepEqual([knowMapLines(r), knowStatusLine(r), knowCardLines(r, card)], [[], null, []]);
  assert.deepEqual(knowCardLines(null, { ...card, choiceUnreadable: true, linkAgain: true }), [], 'without a run nobody can say it');
});

test('KN2 the map: the unreadable list first, then how many are left out; one person has its own sentence', () => {
  assert.deepEqual(knowMapLines({ ...QUIET, bookUnreadable: true, leftOut: 3 }), [C.BOOK_UNREADABLE, "3 of your contacts don't show for some of the people who see your lines: there are more than one list can hold."]);
  assert.deepEqual(knowMapLines({ ...QUIET, leftOut: 1 }), [C.LEFT_OUT_ONE]);
});

test('KN3 the card: "counts as private" needs both, the run saying so about THIS person and the card\'s own unreadable choice', () => {
  const said = { ...QUIET, unclear: [BOB] };
  const line = `Your choice for "Bob" can't be read, so "Bob" counts as private.`;
  assert.deepEqual(knowCardLines(said, { ...card, choiceUnreadable: true }), [line]);
  assert.deepEqual(knowCardLines(said, { ...card, contactFp: BOB.toUpperCase(), choiceUnreadable: true }), [line], 'the id in capitals is the same person');
  assert.deepEqual(knowCardLines(said, card), [], 'the choice can be read again');
  assert.deepEqual(knowCardLines(QUIET, { ...card, choiceUnreadable: true }), [], 'the run says nothing about it');
  assert.deepEqual(knowCardLines({ ...QUIET, unclear: ['c1'.repeat(32)] }, { ...card, choiceUnreadable: true }), [], 'somebody else');
  assert.deepEqual(knowCardLines(QUIET, { ...card, linkAgain: true }), [`Lines with "Bob" have stopped and won't come back by themselves.`]);
  assert.equal(knowCardLines(QUIET, { ...card, name: ' ', linkAgain: true })[0], "Lines with this person have stopped and won't come back by themselves.");
});

test('KN4 the status line says several people, no number and no cause; records that can\'t be read are said nowhere', () => {
  assert.equal(knowStatusLine({ ...QUIET, noAnswers: true }), "Updates to several people haven't been confirmed for days.");
  const stuck = { ...QUIET, stuck: 'x' as unknown as KnowReport['stuck'] };
  assert.deepEqual([knowMapLines(stuck), knowStatusLine(stuck), knowCardLines(stuck, card)], [[], null, []]);
});

test('KN5 the words, byte for byte', () => {
  assert.deepEqual({ ...C }, {
    BOOK_UNREADABLE: "Your lines can't be sent right now: this phone can't read your contact list. Until it can, nobody gets updates from you, and anyone you just hid can still see your old lines. The app keeps trying.",
    READING: "Reading your contacts' lines…",
    LEFT_OUT: "{N} of your contacts don't show for some of the people who see your lines: there are more than one list can hold.",
    LEFT_OUT_ONE: "1 of your contacts doesn't show for some of the people who see your lines: there are more than one list can hold.",
    CHOICE_UNREADABLE: "Your choice for {name} can't be read, so {name} counts as private.",
    LINES_STOPPED: "Lines with {name} have stopped and won't come back by themselves.",
    UNCONFIRMED: "Updates to several people haven't been confirmed for days.",
  });
});

test('KN6 a screen that watches before the carrier starts is told; after the end there is nothing to say, and an old carrier is no longer heard', async () => {
  let heard = 0;
  const stop = watchKnowReport(() => { heard++; });
  const stopBad = watchKnowReport(() => { throw new Error('a screen that fails'); });
  let changed: (() => void) | null = null;
  const src: KnowReportSource = { report: () => ({ ...QUIET, leftOut: 2 }), linkAgain: async (p) => p === BOB, onReport: (told) => { changed = told; return () => { changed = null; }; } };
  assert.equal(knowReport(), null);
  assert.equal(await knowLinkAgain(BOB), false, 'nobody to ask');
  setKnowReportSource(src);
  assert.equal(heard, 1);
  assert.equal(knowReport()?.leftOut, 2);
  assert.deepEqual([await knowLinkAgain(BOB), await knowLinkAgain('c1'.repeat(32))], [true, false]);
  changed!();
  assert.equal(heard, 2);
  setKnowReportSource({ ...src, linkAgain: async () => { throw new Error('locked'); } });
  assert.equal(await knowLinkAgain(BOB), false, 'a question that fails is no yes');
  setKnowReportSource({ ...src, linkAgain: async () => null });
  assert.equal(await knowLinkAgain(BOB), false);
  setKnowReportSource(null);
  assert.deepEqual([heard, knowReport(), changed], [5, null, null]);
  stop(); stopBad();
  setKnowReportSource(src);
  assert.equal(heard, 5, 'a screen that is gone is not told');
  setKnowReportSource(null);
});

test('KN7 [static] each notice stands on its screen once, and the page\'s carrier is what they hear', () => {
  const count = (f: string, x: string) => readFileSync(f, 'utf8').split(x).length - 1;
  assert.equal(count('src/components/TrustMap.tsx', '<KnowMapNotices />'), 1);
  assert.equal(count('src/components/ContactManagement.tsx', '<KnowStatusNotice />'), 1);
  assert.equal(count('src/components/contacts/ContactVisibilityControl.tsx', "<KnowCardNotices contactFp={contactFp} name={name} choiceUnreadable={vis.read === 'error'} />"), 1);
  assert.equal(count('src/lib/trust/carrier-app.ts', 'setKnowReportSource(shown);'), 1);
  assert.equal(count('src/lib/trust/know-report-view.ts', "from './carrier-app'"), 0, 'a card must not load the carrier');
});

test('KN8 "Reading your contacts\' lines…": only while it is read, after about a second, and never beside a sentence that says it can\'t be read', () => {
  assert.equal(knowReadingIn(null, 5_000, QUIET, false), null, 'nothing is read now');
  assert.equal(knowReadingIn(5_000, 5_000, QUIET, false), KNOW_READING_AFTER_MS);
  assert.equal(knowReadingIn(5_000, 5_400, null, false), KNOW_READING_AFTER_MS - 400);
  assert.equal(knowReadingIn(5_000, 9_000, QUIET, false), 0, 'the map was opened later');
  assert.equal(knowReadingIn(9_000_000, 5_000, QUIET, false), KNOW_READING_AFTER_MS, 'a clock that went back');
  assert.equal(knowReadingIn(5_000, 9_000, { ...QUIET, bookUnreadable: true }, false), null);
  assert.equal(knowReadingIn(5_000, 9_000, QUIET, true), null, 'the map says already that it draws no lines');
});

test('KN9 the map asks a source that may come later; without one there are no lines and nothing is being read', () => {
  let heard = 0;
  const stop = watchKnowPairs(() => { heard++; });
  assert.deepEqual([knowPairsNow().state, knowReadingSince()], ['unreadable', null]);
  assert.equal(knowPairsNow(), knowPairsNow(), 'one object: the screen is not drawn again');
  let changed: (() => void) | null = null;
  setKnowPairsSource({ pairs: () => ({ state: 'ok', value: [] }), readingSince: () => 3, onPairs: (told) => { changed = told; return () => { changed = null; }; } });
  assert.deepEqual([heard, knowPairsNow().state, knowReadingSince()], [1, 'ok', 3]);
  changed!();
  assert.equal(heard, 2);
  setKnowPairsSource(null);
  assert.deepEqual([heard, knowPairsNow().state, changed], [3, 'unreadable', null]);
  stop();
});

test('KN10 [static] the page hands the lines to its map, the map has the reading line once, and the map does not load the carrier', () => {
  const read = (f: string) => readFileSync(f, 'utf8');
  const page = read('app/page.tsx');
  assert.match(page, /const knowPairs = useKnowPairs\(\);/);
  assert.match(page.slice(page.indexOf('<TrustMap'), page.indexOf('onGrow=', page.indexOf('<TrustMap'))), /knowPairs=\{knowPairs\}/);
  assert.equal(read('src/components/TrustMap.tsx').split('<KnowReadingNotice withheld={linesWithheld === true} />').length - 1, 1);
  assert.equal(read('src/lib/trust/carrier-app.ts').split('setKnowPairsSource(shown);').length - 1, 1);
  assert.ok(!read('src/lib/trust/know-pairs-view.ts').includes("from './carrier-app'"));
});
