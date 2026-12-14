// Run: npx tsx --test src/components/joiner-unknown-copy.test.ts
// The done screen for a giver who is already in the book, in its three states. 376a is the frozen wording for "the blocked read failed": it says the person is in the contacts, says what is
// unknown, and says nothing was sent. 376b and 376c are today's two lines, each only for a SUCCESSFUL read.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { alreadyKnownCopy } from './joiner-done-copy';

const SUB_376A = 'svrnty couldn’t check whether you’ve blocked them, so nothing was sent to them.';

test('C1 376a with a name: the frozen heading and sub, byte for byte', () => {
  assert.deepEqual(alreadyKnownCopy('Bob', 'unknown'), { heading: 'Bob is already in your contacts', sub: SUB_376A });
});

test('C2 376a with no name (empty, null, undefined): "They’re already in your contacts"', () => {
  for (const n of ['', null, undefined]) assert.deepEqual(alreadyKnownCopy(n, 'unknown'), { heading: 'They’re already in your contacts', sub: SUB_376A });
});

test('C3 376a is never "connected" or "in your network", never the blocked heading, and says it could not check', () => {
  const c = alreadyKnownCopy('Bob', 'unknown');
  assert.doesNotMatch(c.heading + ' ' + c.sub, /connected|network/i);
  assert.ok(!c.heading.includes('blocked this person'));
  assert.ok(c.sub.includes('couldn’t check'));
});

test('C4 byte pin of 376a: only ASCII plus the curly apostrophe (U+2019), exact length and sha256 of heading + LF + sub', () => {
  const c = alreadyKnownCopy('Bob', 'unknown');
  const text = c.heading + '\n' + c.sub;
  assert.deepEqual([...new Set([...text].filter((ch) => ch.charCodeAt(0) > 126))], ['’']);
  assert.equal(Buffer.byteLength(text, 'utf8'), 115);
  assert.equal(createHash('sha256').update(text, 'utf8').digest('hex'), '279cc227b941fa9f26d41b7eaa7e76910128a90fe53b63137a550cd4b2eeb11d');
});

test('C5 376b and 376c are today\'s lines, each pinned to its own successful state', () => {
  assert.deepEqual(alreadyKnownCopy('Bob', 'blocked'), { heading: 'You’ve blocked this person', sub: 'Nothing was sent to them.' });
  assert.deepEqual(alreadyKnownCopy('Bob', 'not-blocked'), { heading: 'You’re already connected', sub: 'Bob are already in your network.' });
  assert.equal(alreadyKnownCopy('', 'not-blocked').sub, 'They are already in your network.');
});

test('C6 the three states give three different screens', () => {
  const k = ['blocked', 'not-blocked', 'unknown'] as const;
  const seen = new Set(k.map((s) => JSON.stringify(alreadyKnownCopy('Bob', s))));
  assert.equal(seen.size, 3);
});

test('C7 FAIL CLOSED: anything that is not exactly "blocked" or "not-blocked" (a legacy boolean, garbage, nothing) shows 376a, never "already connected"', () => {
  for (const v of [true, false, 0, 1, '', 'x', null, undefined, 'unknown']) {
    assert.deepEqual(alreadyKnownCopy('Bob', v as never), alreadyKnownCopy('Bob', 'unknown'), String(v));
  }
});
