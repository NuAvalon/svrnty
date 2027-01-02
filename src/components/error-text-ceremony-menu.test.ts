// SessionAccountMenu's delete catch is drained: always the existing generic sentence; the log carries errorTag only.
// The file reads no error's own text anywhere (the ratchet holds the count at zero).
// Run: npx tsx --test src/components/error-text-ceremony-menu.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { rawErrorTextLines } from './raw-error-text-ratchet.test';

const menu = readFileSync('src/components/SessionAccountMenu.tsx', 'utf8');

test('the menu reads no error\'s own text on any line', () => {
  assert.deepEqual(rawErrorTextLines(menu), [], 'SessionAccountMenu.tsx');
});

test('SessionAccountMenu: delete always shows the existing generic sentence and logs the tag only', () => {
  assert.ok(menu.includes("setError('Could not delete local copy');"));
  assert.ok(/console\.error\([^)]*errorTag\(err\)\)/.test(menu), 'the log carries the tag only, never the message');
});
