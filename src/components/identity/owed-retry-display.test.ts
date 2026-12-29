// Drive the retry display itself. A stored time beyond the longest legitimate backoff counts as due now
// and must not draw a future "in {time}" line.
// Run: node --import tsx --test src/components/identity/owed-retry-display.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { OwedRetryNotice } from './ContactMethodReviseDialog';
import { OWED_MAX_STORED_WAIT_MS, emptyOwedUpdatesRow } from '@/lib/contacts/owed-updates';

test('Y/R4 a stored retry time counted as due now renders no future wait line', () => {
  const now = Date.parse('2026-12-27T12:00:00.000Z');
  const future = { ...emptyOwedUpdatesRow(), queue_next_at: new Date(now + 60_000).toISOString() };
  const control = renderToStaticMarkup(createElement(OwedRetryNotice, { row: future, nowMs: now }));
  assert.match(control, /svrnty tries again in 1 minute\./, 'control: a real future wait is shown');

  const corrected = { ...emptyOwedUpdatesRow(), queue_next_at: new Date(now + OWED_MAX_STORED_WAIT_MS.queue + 1).toISOString() };
  const html = renderToStaticMarkup(createElement(OwedRetryNotice, { row: corrected, nowMs: now }));
  assert.equal(html, '', 'planted fault: a corrected-clock time is drawn as a future "in {time}" wait');
});
