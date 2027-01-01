// The last two raw-error-text lines outside SignalSender are drained.
//   - Ceremony's handshake catch: a refused key shows its frozen 'share' line by reason,
//     every other failure the screen's existing generic sentence; the log carries errorTag only.
//   - SessionAccountMenu's delete catch: always the existing generic sentence; errorTag only.
//   Neither file reads an error's own text anywhere (the ratchet holds the counts at zero).
// Run: npx tsx --test src/components/error-text-ceremony-menu.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { rawErrorTextLines } from './raw-error-text-ratchet.test';

const ceremony = readFileSync('src/components/Ceremony.tsx', 'utf8');
const menu = readFileSync('src/components/SessionAccountMenu.tsx', 'utf8');

test('neither file reads an error\'s own text on any line', () => {
  assert.deepEqual(rawErrorTextLines(ceremony), [], 'Ceremony.tsx');
  assert.deepEqual(rawErrorTextLines(menu), [], 'SessionAccountMenu.tsx');
});

test('Ceremony: a refused key shows the frozen share line, everything else the existing generic sentence', () => {
  assert.ok(ceremony.includes("keyRefusalLine(err, 'share') ?? 'Could not create the handshake link.'"));
  assert.ok(ceremony.includes('err instanceof ContactInputError'), 'the typed input refusal shows its existing sentence');
  assert.ok(ceremony.includes("throw new ContactInputError('share-no-key')"), 'a locked session is refused typed');
  assert.ok(/console\.error\([^)]*errorTag\(err\)\)/.test(ceremony), 'the log carries the tag only, never the message');
});

test('SessionAccountMenu: delete always shows the existing generic sentence and logs the tag only', () => {
  assert.ok(menu.includes("setError('Could not delete local copy');"));
  assert.ok(/console\.error\([^)]*errorTag\(err\)\)/.test(menu), 'the log carries the tag only, never the message');
});
