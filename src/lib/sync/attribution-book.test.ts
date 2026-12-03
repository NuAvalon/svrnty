// src/lib/sync/attribution-book.test.ts
// 2B-4b-2a: who gets blamed for a throw. An envelope is dropped only after K attributed throws in cycles that PROVE the opener healthy; our own faults never count.
// Eviction only RESETS a count (errs toward a retry, never toward a drop). Run: npx tsx --test src/lib/sync/attribution-book.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createAttributionBook } from './attribution-book';

const ids = (...xs: string[]): ReadonlySet<string> => new Set(xs);
const cycle = (b: ReturnType<typeof createAttributionBook>, noted: Array<[string, string]>, o: { healthy?: boolean; present: string[]; resolved?: string[] }): string[] => {
  for (const [id, cause] of noted) b.note(id, cause);
  return b.settle({ healthy: o.healthy ?? true, present: ids(...o.present), resolved: ids(...(o.resolved ?? [])) });
};

test('A1 K is exactly 3: the third attributed throw in a healthy cycle returns the id; the first two return nothing; the id is then forgotten', () => {
  const b = createAttributionBook();
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), []);
  assert.deepEqual(cycle(b, [['x', 'gate']], { present: ['x'] }), [], 'opener and gate both count');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), ['x']);
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'forgotten after the drop: a fresh count starts at 1');
});

test('A2 an UNHEALTHY cycle (the opener was never shown to work) counts nothing', () => {
  const b = createAttributionBook();
  for (let i = 0; i < 10; i++) assert.deepEqual(cycle(b, [['x', 'opener']], { healthy: false, present: ['x'] }), []);
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'healthy 1');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'healthy 2');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), ['x'], 'healthy 3: ten unhealthy cycles did not count');
});

test('A3 only the causes opener and gate are ever kept: book, dedupe, clock and anything else can never reach K', () => {
  const b = createAttributionBook();
  for (const cause of ['book', 'dedupe', 'clock', 'weird', '']) for (let i = 0; i < 20; i++) assert.deepEqual(cycle(b, [['x', cause]], { present: ['x'] }), [], cause);
});

test('A4 an id seen twice in ONE cycle counts once', () => {
  const b = createAttributionBook();
  assert.deepEqual(cycle(b, [['x', 'opener'], ['x', 'opener'], ['x', 'gate']], { present: ['x'] }), []);
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'count is 2, not 4');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), ['x']);
});

test('A5 cleared when the envelope is resolved (acked/accepted) or no longer in the relay listing: the count starts again', () => {
  const b = createAttributionBook();
  cycle(b, [['x', 'opener']], { present: ['x'] });
  cycle(b, [['x', 'opener']], { present: ['x'] });
  assert.deepEqual(cycle(b, [], { present: ['x'], resolved: ['x'] }), [], 'resolved');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'count 1 again');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'count 2');
  assert.deepEqual(cycle(b, [], { present: [] }), [], 'x vanished from the listing');
  assert.deepEqual(cycle(b, [['x', 'opener']], { present: ['x'] }), [], 'count 1 again: a relay that re-appears an id starts it over');
});

test('A6 the HARD CAP evicts the OLDEST entry and eviction only RESETS a count: nothing is returned by an eviction, an evicted id starts again from 1, an id is returned only on its own third counted throw', () => {
  const b = createAttributionBook({ cap: 2 });
  assert.deepEqual(cycle(b, [['a', 'opener'], ['b', 'opener']], { present: ['a', 'b'] }), [], 'a=1 b=1');
  assert.deepEqual(cycle(b, [['a', 'opener'], ['b', 'opener'], ['c', 'opener']], { present: ['a', 'b', 'c'] }), [], 'a=2 b=2, then c arrives with the book full: the oldest (a) is evicted and RESET, not dropped');
  assert.deepEqual(cycle(b, [['a', 'opener'], ['b', 'opener']], { present: ['a', 'b'] }), ['b'], 'c left the listing (cleared); b reaches its own third; a restarted at 1: had the eviction kept a count of 2, a would be returned here');
  assert.deepEqual(cycle(b, [['a', 'opener']], { present: ['a'] }), [], 'a=2');
  assert.deepEqual(cycle(b, [['a', 'opener']], { present: ['a'] }), ['a'], 'a is returned on ITS third throw since the reset, not before');
});

test('A6b with MORE failing ids than the cap, eviction thrashes and nobody is dropped (the safe direction: more retries, never a drop)', () => {
  const b = createAttributionBook({ cap: 2 });
  for (let i = 0; i < 30; i++) assert.deepEqual(cycle(b, [['x', 'opener'], ['y', 'opener'], ['z', 'opener']], { present: ['x', 'y', 'z'] }), [], `cycle ${i + 1}`);
  const roomy = createAttributionBook({ cap: 3 });
  cycle(roomy, [['x', 'opener'], ['y', 'opener'], ['z', 'opener']], { present: ['x', 'y', 'z'] });
  cycle(roomy, [['x', 'opener'], ['y', 'opener'], ['z', 'opener']], { present: ['x', 'y', 'z'] });
  assert.deepEqual(cycle(roomy, [['x', 'opener'], ['y', 'opener'], ['z', 'opener']], { present: ['x', 'y', 'z'] }).sort(), ['x', 'y', 'z'], 'control: with room for all three they ARE dropped on their third');
});

test('A7 a returned id is removed, and an id the book never noted is never returned', () => {
  const b = createAttributionBook();
  assert.deepEqual(cycle(b, [], { present: ['x', 'y'] }), []);
  for (let i = 0; i < 3; i++) cycle(b, [['x', 'opener']], { present: ['x', 'y'] });
  assert.deepEqual(cycle(b, [], { present: ['x', 'y'] }), [], 'x was returned once, y never noted');
});
