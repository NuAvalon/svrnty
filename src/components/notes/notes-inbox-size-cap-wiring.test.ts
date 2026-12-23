// Static wiring guards for the compose-box byte cap. Run: npx tsx --test src/components/notes/notes-inbox-size-cap-wiring.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOTES_COPY } from './notes-copy';

const inbox = () => readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
const copySource = () => readFileSync(new URL('./notes-copy.ts', import.meta.url), 'utf8');

test('T4 copy names the too-long refusal exactly and size help is expressed in real terms', () => {
  assert.equal(NOTES_COPY.notSentTooLong, "Not sent: too long for the relay. It's still in the box: shorten it, then send.");
  assert.doesNotMatch(NOTES_COPY.sizeLeft(1), /\d/, 'no bare byte count');
  assert.doesNotMatch(NOTES_COPY.sizeOver(1), /\d/, 'no bare byte count');
  assert.match(NOTES_COPY.sizeLeft(1), /paragraph|lines/);
  assert.match(NOTES_COPY.sizeOver(1), /Too long to send/);
  assert.match(copySource(), /sizeLeft\(remainingBytes: number\): string/);
  assert.match(copySource(), /sizeOver\(overBytes: number\): string/);
});

test('T4 the compose box disables Send over the byte cap and renders the size line only near or past it', () => {
  const src = inbox();
  assert.match(src, /import \{ NOTE_BODY_MAX_BYTES, noteBodyBytes, noteFits \} from '@\/lib\/messaging\/note-size'/);
  assert.match(src, /const sendDisabled = [^\n]*!noteFits\(draft\)/);
  assert.match(src, /!noteFits\(draft\) \? NOTES_COPY\.sizeOver\(noteBodyBytes\(draft\) - NOTE_BODY_MAX_BYTES\)/);
  assert.match(src, /noteBodyBytes\(draft\) >= NOTE_BODY_MAX_BYTES \* 0\.8[\s\S]{0,160}NOTES_COPY\.sizeLeft\(NOTE_BODY_MAX_BYTES - noteBodyBytes\(draft\)\)/);
  assert.match(src, /data-testid="notes-size-status"/);
});

test('T4 a 413 refusal uses the too-long line and keeps the draft; other refusals keep the existing line and clear it', () => {
  const src = inbox();
  assert.match(src, /if \(result\.refusedStatus === 413\) \{\s*setStatus\(NOTES_COPY\.notSentTooLong\);\s*\} else \{\s*setStatus\(notSentMessage\(selected\)\);\s*setDraft\(''\);\s*\}/);
  assert.doesNotMatch(src, /setDraft\(''\);\s*setActiveThreadId\(result\.thread_id\)/, 'draft clearing is refusal-aware, not unconditional');
  const non413 = src.match(/else \{\s*setStatus\(notSentMessage\(selected\)\);\s*setDraft\(''\);\s*\}/);
  assert.ok(non413, 'the non-413 branch remains explicit');
  assert.ok(!non413[0].includes('notSentTooLong'));
});
