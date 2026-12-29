// Static wiring guards for the compose-box byte cap. Run: npx tsx --test src/components/notes/notes-inbox-size-cap-wiring.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOTES_COPY } from './notes-copy';

const inbox = () => readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
const copySource = () => readFileSync(new URL('./notes-copy.ts', import.meta.url), 'utf8');

test('T4 copy names the too-long refusal exactly and size help uses the intended tiers', () => {
  assert.equal(NOTES_COPY.notSentTooLong, "Not sent: too long for the relay. It's still in the box: shorten it, then send.");

  assert.equal(NOTES_COPY.sizeLeft(1_000), 'Getting close to the limit.');
  assert.equal(NOTES_COPY.sizeLeft(999), 'Almost at the limit — about a paragraph left.');
  assert.equal(NOTES_COPY.sizeLeft(200), 'Almost at the limit — about a paragraph left.');
  assert.equal(NOTES_COPY.sizeLeft(199), 'Almost at the limit — a line or two left.');
  assert.equal(NOTES_COPY.sizeLeft(1), 'Almost at the limit — a line or two left.');

  assert.equal(NOTES_COPY.sizeOver(2_000), 'Too long to send: shorten it by at least a few paragraphs.');
  assert.equal(NOTES_COPY.sizeOver(1_999), 'Too long to send: shorten it.');
  assert.equal(NOTES_COPY.sizeOver(1), 'Too long to send: shorten it.');

  assert.doesNotMatch(NOTES_COPY.sizeLeft(1), /\d/, 'no bare byte count');
  assert.doesNotMatch(NOTES_COPY.sizeOver(1), /\d/, 'no bare byte count');
  assert.match(copySource(), /sizeLeft\(remainingBytes: number\): string/);
  assert.match(copySource(), /sizeOver\(overBytes: number\): string/);
});

test('T4 the compose box reads the cap through noteBodyCap and renders the size line only near or past it', () => {
  const src = inbox();
  assert.match(src, /import \{ noteBodyCap, noteBodyBytes, noteFits \} from '@\/lib\/messaging\/note-size'/);
  assert.match(src, /const cap = noteBodyCap\(\);/);
  assert.match(src, /const draftBytes = noteBodyBytes\(draft\);/);
  assert.doesNotMatch(src, /NOTE_BODY_MAX_BYTES|13_500|13500/);
  assert.match(src, /const sendDisabled = [^\n]*!noteFits\(draft\)/);
  assert.match(src, /!noteFits\(draft\) \? NOTES_COPY\.sizeOver\(draftBytes - cap\)/);
  assert.match(src, /draftBytes >= cap \* 0\.8[\s\S]{0,140}NOTES_COPY\.sizeLeft\(cap - draftBytes\)/);
  assert.match(src, /data-testid="notes-size-status"/);
});

test('T4 a 413 refusal uses the too-long line and keeps the draft; other refusals keep the existing line and clear it', () => {
  const src = inbox();
  assert.match(src, /else if \(result\.refusedStatus === 413\) \{\s*setStatus\(\{ taken: result\.deposited, text: NOTES_COPY\.notSentTooLong \}\);\s*\} else \{\s*\/\/[^\n]*\n\s*setStatus\(\{ taken: result\.deposited, text: notSentMessage\(selected\) \}\);\s*if \(opts\.clearDraft\) setDraft\(''\);\s*\}/);
  assert.doesNotMatch(src, /setDraft\(''\);\s*setActiveThreadId\(result\.thread_id\)/, 'draft clearing is refusal-aware, not unconditional');
  const non413 = src.match(/else \{\s*\/\/[^\n]*\n\s*setStatus\(\{ taken: result\.deposited, text: notSentMessage\(selected\) \}\);\s*if \(opts\.clearDraft\) setDraft\(''\);\s*\}/);
  assert.ok(non413, 'the non-413 branch remains explicit');
  assert.ok(!non413[0].includes('notSentTooLong'));
});
