// src/components/notes/notes-inbox-joiner-notice-wiring.test.ts
// Static guards: the repo has no DOM harness for NotesInbox, so these pin the wiring of the failed-check notice (the pure lines are in joiner-reply-notice.ts and joiner-notice-flag.test.ts; the real-browser proof is
// e2e/joiner-notice-inbox.spec.ts). Run: npx tsx --test src/components/notes/notes-inbox-joiner-notice-wiring.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const inbox = () => readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
const copy = () => readFileSync(new URL('./notes-copy.ts', import.meta.url), 'utf8');
const block = (src: string): string => {
  const testid = src.indexOf('data-testid="notes-joiner-notice"');
  assert.ok(testid > 0, 'the joiner-notice block exists');
  const a = src.lastIndexOf('<div', testid); // the whole opening tag: role and style are attributes of THIS element, written before and after the test id
  const b = src.indexOf('{cantOpen.length > 0 ? (');
  assert.ok(a > 0 && b > testid, 'and it sits ABOVE the cant-open block (one place for the notices, this one first)');
  return src.slice(a, b);
};

test('J1 the loader reads ONLY through readJoinerNotices with the owner fingerprint, and builds its lines ONLY through the composer', () => {
  const src = inbox();
  assert.match(src, /readJoinerNotices\(ownerFp\)/);
  assert.match(src, /composeJoinerReplyNotices\(got\.pending, got\.expired, formatNoticeDay, Date\.now\(\), got\.expiredSpent\)/);
  assert.doesNotMatch(src, /listPendingJoinerNotices|countExpiredJoinerNotices/, 'the two plain readers are not used: one read gives the lines AND the token for the dismissal');
  assert.match(src, /const ownerFp = identity\?\.identity\?\.fingerprint \?\? ''/, 'the owner is the identity the inbox was given, nothing else');
});

test('J2 the block is a polite status that renders the composed text and nothing else: no fingerprint, no code, no time', () => {
  const b = block(inbox());
  assert.match(b, /role="status"/);
  assert.doesNotMatch(b, /role="alert"/, 'never an alert: it must not interrupt');
  assert.match(b, /\{line\}/);
  assert.doesNotMatch(b, /fingerprint|first_seen|formatFingerprintShort|ownerFp\}|issuedAt/, 'nothing identifying or dated on screen beyond the composed words');
});

test('J3 Dismiss dismisses what the LAST READ showed (the token it returned), clears the line at once, forgets the token, and has its own accessible name', () => {
  const src = inbox();
  const b = block(src);
  assert.match(b, /data-testid="notes-joiner-notice-dismiss"/);
  assert.match(b, /aria-label=\{NOTES_COPY\.dismissJoinerNotice\}/);
  assert.match(copy(), /dismissJoinerNotice: 'Dismiss this notice about your links'/, 'the label is the agreed words: two Dismiss buttons must not sound the same');
  assert.match(src, /const seen = joinerSeenRef\.current;\s*joinerSeenRef\.current = null;\s*setJoinerNotice\(\[\]\);\s*if \(!seen\) return;\s*try \{\s*await dismissJoinerNotices\(ownerFp, seen\)/, 'optimistic clear, then the stored dismissal OF THAT READ; a failed write brings the line back at the next read');
  assert.match(src, /joinerSeenRef\.current = got(?:\.seen| \? got\.seen : null)/, 'the token comes from the read that produced the lines on screen, and is dropped with them');
});

test('J4 the line is re-read on mount, on the existing timer and on note arrivals, beside the dead-letter read', () => {
  const src = inbox();
  assert.match(src, /void loadJoinerNotice\(\);/);
  assert.match(src, /window\.setInterval\(\(\) => \{\s*void loadDeadLetters\(\);\s*void loadJoinerNotice\(\);\s*\}, DEAD_LETTER_REREAD_MS\)/, 'the timer re-reads both');
  assert.match(src, /subscribeNoteArrivals\(\(\) => \{\s*void loadDeadLetters\(\);\s*void loadJoinerNotice\(\);\s*\}\)/, 'and so does a note arrival');
});

test('J5 the inbox names the issued-code row ONLY through readJoinerNotices and dismissJoinerNotices: no other accessor of the row, no raw key', () => {
  const src = inbox();
  for (const word of ['loadIssuedCodeMap', 'IssuedCodeMap', 'IssuedCodeEntry', 'recordJoinerReplays', 'ISSUED_GROW_CODES_KEY', 'issued_grow_codes', 'issued_grow_notices_expired', 'isNoticePending']) {
    assert.equal(src.includes(word), false, `NotesInbox.tsx names ${word}`);
  }
});

test('J6 the screen never opens the token: it is handed from the read to the dismissal as it is', () => {
  const src = inbox();
  assert.doesNotMatch(src, /seen\.(owner|failed|expired)|\.failed\.(get|has|size)|joinerSeenRef\.current\.\w/, 'no member of the token is read');
  assert.equal((src.match(/\.seen\b/g) ?? []).length, 1, 'the one place the token leaves the read result');
});

test('J7 the failed-check notice is read through the owner guard: a read that lands after the identity switched or the store locked is dropped, and shows nothing', () => {
  const src = inbox();
  assert.match(src, /readIfStillOwner\(ownerFp, \(\) => readJoinerNotices\(ownerFp\), notesStoreOwner\)/, 'one read, for this owner, dropped if the store is no longer open for them');
  assert.match(src, /setJoinerNotice\(got \? composeJoinerReplyNotices\(got\.pending, got\.expired, formatNoticeDay, Date\.now\(\), got\.expiredSpent\) : \[\]\)/, 'a dropped read shows nothing');
});

test('J8 the cant-open rows are read through the same guard, and a locked or switched inbox CLEARS them instead of leaving the old rows on screen (a gap in the cant-open loader since it was written)', () => {
  const src = inbox();
  assert.match(src, /readIfStillOwner\(ownerFp, async \(\) => Promise\.all\(\[listDeadLetters\(\), getCantOpenSDismissedAt\(\)\]\), notesStoreOwner\)/, 'the cant-open read is guarded the same way');
  const a = src.indexOf('const loadDeadLetters');
  const b = src.indexOf('const loadJoinerNotice');
  assert.ok(a > 0 && b > a);
  const dead = src.slice(a, b);
  assert.doesNotMatch(dead, /if \(!isNotesStoreUnlocked\(\)\) return;/, 'a locked store no longer returns with the old rows still showing');
  assert.match(dead, /if \(got === null\) \{\s*setDeadRows\(\[\]\);/, 'dropped read: nothing of it, and nothing left from before');
});

test('J9 the identity on screen is tracked: it is reset before paint when it changes, and a read that lands for an identity no longer on screen touches nothing, in BOTH loaders', () => {
  const src = inbox();
  assert.match(src, /useLayoutEffect\(\(\) => \{\s*ownerNowRef\.current = ownerFp;\s*setJoinerNotice\(\[\]\);\s*setDeadRows\(\[\]\);\s*joinerSeenRef\.current = null;\s*\}, \[ownerFp\]\);/, 'both blocks are emptied, and the token dropped, before the next paint');
  const a = src.indexOf('const loadDeadLetters');
  const b = src.indexOf('const loadJoinerNotice');
  const c = src.indexOf('}, [ownerFp]);', b);
  assert.ok(a > 0 && b > a && c > b);
  for (const [name, part] of [['cant-open loader', src.slice(a, b)], ['notice loader', src.slice(b, c)]] as const) {
    assert.match(part, /await readIfStillOwner\([^\n]*\);\s*if \(ownerNowRef\.current !== ownerFp\) return;/, `${name}: the read's result is dropped, straight after it lands, if the identity on screen is no longer the one it was for`);
  }
  assert.match(src.slice(a, b), /catch \{\s*if \(ownerNowRef\.current === ownerFp\) setDeadRows\(\[\]\);/, 'and a failed read clears only the identity that is on screen');
  assert.match(src.slice(b, c), /catch \{\s*if \(ownerNowRef\.current !== ownerFp\) return;\s*joinerSeenRef\.current = null;/, 'a FAILED notice read for an identity no longer on screen empties neither the line nor the token of the one that is (a switch locks the store: the old read is the one that throws)');
});

test('J10 the cant-open Dismiss writes only into this identity\'s notes store, and only while this identity is the one on screen, before anything else it does', () => {
  const src = inbox();
  const a = src.indexOf('const dismissCantOpenS');
  assert.ok(a > 0);
  const part = src.slice(a, src.indexOf('\n  };', a));
  assert.match(part, /^const dismissCantOpenS = async \(\) => \{\s*if \(notesStoreOwner\(\) !== ownerFp \|\| ownerNowRef\.current !== ownerFp\) return;/, 'the guard is the first thing it does');
  assert.ok(part.indexOf('return;') < part.indexOf('setCantOpenSDismissedAt('), 'and it comes before the write');
  assert.ok(part.indexOf('return;') < part.indexOf('setSDismissedAt('), 'and before the optimistic hide');
});

test('J11 the notice lines are keyed by their position, not by their text: they are plain text in a fixed order, and a text key could repeat the day the composer ever produced two equal lines', () => {
  const b = block(inbox());
  assert.match(b, /joinerNotice\.map\(\(line, i\) => \(\s*<p key=\{i\}/, 'keyed by position');
  assert.doesNotMatch(b, /key=\{line\}/, 'never by the text of the line');
});

