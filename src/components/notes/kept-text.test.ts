// Run: npx tsx --test src/components/notes/kept-text.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { allKept, clearKeptTexts, forgetText, keepText, keptEpoch, lineBesideText, subscribeKept, takeForBox } from './kept-text';
import { NOTES_COPY } from './notes-copy';
import { KEY_REFUSAL_LINES } from '@/lib/identity/key-epoch-copy';

const A = 'a'.repeat(64); const B = 'b'.repeat(64); const C = 'c'.repeat(64);
const item = (over: Partial<Parameters<typeof keepText>[1]> = {}) => ({ owner: A, peer: B, text: 'hi', line: NOTES_COPY.sendRefused, relayMayHaveIt: false, ...over });
beforeEach(() => clearKeptTexts());

test('K1 a text is held by owner AND person: nobody else takes it', () => {
  assert.equal(keepText(keptEpoch(), item()), true);
  assert.equal(takeForBox(A, C), null, 'another person');
  assert.equal(takeForBox(C, B), null, 'another identity');
  assert.equal(takeForBox(A, B)?.text, 'hi');
  assert.equal(takeForBox(A, B), null, 'taken once');
});

test('K2 a text the relay has, or may have, never goes back into the box; it stays until it is dismissed', () => {
  keepText(keptEpoch(), item({ relayMayHaveIt: true, line: NOTES_COPY.sentNotSaved }));
  keepText(keptEpoch(), item({ relayMayHaveIt: true, line: NOTES_COPY.sendUnconfirmed }));
  assert.equal(takeForBox(A, B), null);
  assert.equal(allKept().length, 2);
  for (const k of allKept()) forgetText(k.id);
  assert.equal(allKept().length, 0);
});

test('K3 lock or identity switch forgets everything, and a send that began before it keeps nothing afterwards', () => {
  const before = keptEpoch();
  keepText(before, item());
  clearKeptTexts();
  assert.equal(allKept().length, 0);
  assert.equal(keepText(before, item()), false, 'a late end of an older session');
  assert.equal(allKept().length, 0);
  assert.equal(keepText(keptEpoch(), item()), true, 'control: a new send is kept');
});

test('K4 two texts for one person are both kept, the older one first', () => {
  keepText(keptEpoch(), item({ text: 'one' })); keepText(keptEpoch(), item({ text: 'two' }));
  assert.equal(takeForBox(A, B)?.text, 'one');
  assert.equal(takeForBox(A, B)?.text, 'two');
});

test('K5 no owner or no person: nothing is kept', () => {
  assert.equal(keepText(keptEpoch(), item({ owner: '' })), false);
  assert.equal(keepText(keptEpoch(), item({ peer: '' })), false);
});

test('K6 the list is the same array until something changes, and every change is told', () => {
  let told = 0; const stop = subscribeKept(() => { told += 1; });
  const empty = allKept(); assert.equal(allKept(), empty);
  keepText(keptEpoch(), item()); assert.equal(told, 1); assert.notEqual(allKept(), empty);
  forgetText(-1); assert.equal(told, 1, 'nothing changed');
  clearKeptTexts(); assert.equal(told, 2);
  stop(); keepText(keptEpoch(), item()); assert.equal(told, 2);
});

test('K7 a line shown beside a text under the box never says it is in the box, and an unclear end says neither sent nor not sent', () => {
  for (const line of [NOTES_COPY.sendFailed, NOTES_COPY.sendRefused, NOTES_COPY.sendBlocked, NOTES_COPY.sendUnconfirmed, NOTES_COPY.sentNotSaved]) assert.doesNotMatch(lineBesideText(line), /in the box/);
  assert.match(NOTES_COPY.sendFailed, /in the box/, 'control');
  assert.equal(lineBesideText(NOTES_COPY.sendUnconfirmed), "Couldn't confirm it was sent. The relay may already have it, so sending it again could deliver it twice. Your message is below.");
  assert.doesNotMatch(NOTES_COPY.sendUnconfirmedBelow, /not sent|copy it/i);
  for (const line of Object.values(KEY_REFUSAL_LINES.send)) assert.doesNotMatch(lineBesideText(line), /in the box/);
  assert.doesNotMatch(NOTES_COPY.keptOnRow, /sent/i, 'the line on the row stands for every kind of end');
});

test('K8 the lock hook is registered by the screen that fills the store', () => {
  const read = (f: string) => readFileSync(join(__dirname, f), 'utf8');
  assert.match(read('kept-text-lock.ts'), /^onSessionLock\(clearKeptTexts\);$/m);
  assert.match(read('NotesInbox.tsx'), /^import '\.\/kept-text-lock';$/m);
});

test('K9 the end of a send asks whether its own visit is still open before it touches the box, the lines or the open chat', () => {
  const src = readFileSync(join(__dirname, 'NotesInbox.tsx'), 'utf8');
  const end = src.slice(src.indexOf('const result = await sendNoteFromInbox('), src.indexOf('const onComposeKey'));
  const guard = end.indexOf('if (visitRef.current !== visit) {');
  assert.ok(guard > 0);
  for (const touch of ['setStatus(', 'setActiveThreadId(', 'await loadThreads()']) assert.ok(end.indexOf(touch) > guard, `${touch} only after the question`);
  assert.match(end, /if \(opts\.clearDraft && visitRef\.current === visit\) setDraft\(''\);\s*return(?: outcome)?;/);
  assert.match(end, /if \(visitRef\.current === visit\) \{\s*setError\(result\.error\);\s*return(?: outcome)?;/);
  assert.match(end, /if \(visitRef\.current === visit\) await loadNotes\(result\.thread_id\);/);
});

test('K10 only an end that is surely not sent may go back into the box: an unclear one is kept as "the relay may have it"', () => {
  const src = readFileSync(join(__dirname, 'NotesInbox.tsx'), 'utf8');
  assert.equal(src.match(/keepText\(epoch, /g)?.length, 2, 'every place that keeps a text is looked at here');
  assert.match(src, /line: NOTES_COPY\.sentNotSaved, relayMayHaveIt: true \}/);
  assert.match(src, /line: result\.error, relayMayHaveIt: result\.kind === 'unconfirmed' \}/);
});
