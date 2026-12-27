// #720 T2b: the retry schedule of a held ratchet-desync envelope. Memory only; pure clock arithmetic.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHoldBackoff, RETRY_FIRST_MS, SLOW_EVERY_MS, MAX_TRACKED, type HoldBackoff } from './hold-backoff';

const T0 = Date.parse('2026-10-30T12:00:00.000Z');
const MIN = 60_000;

test('B1 an envelope never seen as a desync hold is always due', () => {
  assert.equal(createHoldBackoff().due('a', T0), true);
});

/** A letter that has failed so often that its wait is the full hour; the last try at `at`. */
const failedOften = (b: HoldBackoff, id: string, fp: string, at: number) => { for (let i = 0; i < 13; i++) b.attempted(id, fp, at); };

test('B2 the wait doubles with every failed try, from one poll up to an hour: a dozen tries in the first hour, and never more than an hour apart', () => {
  const b = createHoldBackoff();
  const at: number[] = [];
  for (let t = T0; t < T0 + 6 * SLOW_EVERY_MS; t += RETRY_FIRST_MS) if (b.due('a', t)) { at.push(t); b.attempted('a', 'fp1', t); }
  assert.deepEqual(at.slice(0, 6).map((t) => (t - T0) / RETRY_FIRST_MS), [0, 1, 3, 7, 15, 31]);
  assert.equal(at.filter((t) => t < T0 + SLOW_EVERY_MS).length, 12);
  assert.ok(at.every((t, i) => i === 0 || t - at[i - 1]! <= SLOW_EVERY_MS));
  assert.equal(at[at.length - 1]! - at[at.length - 2]!, SLOW_EVERY_MS);
});

test('B3 after many failures: NOT due until an hour after the LAST try, then due again (and the clock restarts from that try)', () => {
  const b = createHoldBackoff();
  failedOften(b, 'a', 'fp1', T0);
  assert.equal(b.due('a', T0 + 2 * MIN), false);
  assert.equal(b.due('a', T0 + SLOW_EVERY_MS - 1), false);
  assert.equal(b.due('a', T0 + SLOW_EVERY_MS), true, 'an hour after the last try');
  b.attempted('a', 'fp1', T0 + 61 * MIN);
  assert.equal(b.due('a', T0 + 91 * MIN), false, 'the schedule restarts from the new try');
  assert.equal(b.due('a', T0 + 121 * MIN), true);
});

test('B4 due() is read-only: asking any number of times never moves the schedule (only attempted() does)', () => {
  const b = createHoldBackoff();
  failedOften(b, 'a', 'fp1', T0);
  for (let i = 0; i < 5; i++) assert.equal(b.due('a', T0 + 41 * MIN), false, `ask #${i}: 41 min after the last try`);
  assert.equal(b.due('a', T0 + SLOW_EVERY_MS), true, 'still due exactly an hour after the LAST try, not later');
});

test('B5 the remembered fingerprint survives a later attempt that has none, and is replaced by one that has', () => {
  const b = createHoldBackoff();
  b.attempted('a', 'fp1', T0);
  b.attempted('a', undefined, T0 + MIN);
  assert.equal(b.fpOf('a'), 'fp1');
  b.attempted('a', 'fp2', T0 + 2 * MIN);
  assert.equal(b.fpOf('a'), 'fp2');
});

test('B6 forget() ends one id\'s schedule (it is due like a fresh one); other ids are untouched', () => {
  const b = createHoldBackoff();
  for (const id of ['a', 'b']) failedOften(b, id, 'fp1', T0 + 59 * MIN);
  assert.equal(b.due('a', T0 + 100 * MIN), false); assert.equal(b.due('b', T0 + 100 * MIN), false);
  b.forget('a');
  assert.equal(b.due('a', T0 + 100 * MIN), true, 'forgotten: fresh');
  assert.equal(b.due('b', T0 + 100 * MIN), false, 'the other id keeps its schedule');
  assert.equal(b.size(), 1);
});

test('B7 keepOnly() drops the ids the relay no longer holds and keeps the rest', () => {
  const b = createHoldBackoff();
  for (const id of ['a', 'b', 'c']) b.attempted(id, 'fp', T0);
  b.keepOnly(new Set(['b']));
  assert.equal(b.size(), 1);
  assert.equal(b.fpOf('b'), 'fp'); assert.equal(b.fpOf('a'), undefined);
});

test('B8 clear() forgets everything; the map is bounded: past MAX_TRACKED a new id is not tracked and stays due (status quo)', () => {
  const b = createHoldBackoff();
  for (let i = 0; i < MAX_TRACKED + 25; i++) b.attempted(`id${i}`, 'fp', T0);
  assert.equal(b.size(), MAX_TRACKED);
  assert.equal(b.due(`id${MAX_TRACKED + 5}`, T0 + 90 * MIN), true, 'untracked: retried every poll, never starved');
  b.clear();
  assert.equal(b.size(), 0);
});

test('W1 static wiring: the poll\'s consume deps carry the shared holdBackoff (else the schedule silently never runs), and a session lock clears it', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('./live-book-poll.ts', import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
  const body = src.slice(src.indexOf('export async function buildConsumeDeps('));
  assert.match(body, /deadLetter: buildDeadLetterSink\(owner\),\s*holdBackoff,/, 'buildConsumeDeps must hand consume the module holdBackoff');
  assert.match(src, /onSessionLock\(\(\) => holdBackoff\.clear\(\)\)/);
  assert.match(src, /import \{ holdBackoff \} from '@\/lib\/sync\/hold-backoff'/);
});

test('wake: only this contact\'s letters are due, once, and not those already retried in the round; their age stays', () => {
  const b = createHoldBackoff();
  const late = T0 + 3 * SLOW_EVERY_MS;
  for (const [id, fp] of [['a', 'AA'], ['b', 'bb'], ['c', 'aa']] as const) {
    failedOften(b, id, fp, late);
  }
  b.wake!('aa', new Set(['c']));
  assert.deepEqual(['a', 'b', 'c'].map((id) => b.due(id, late + 1)), [true, false, false]);
  b.attempted('a', 'AA', late + 1);
  assert.equal(b.due('a', late + SLOW_EVERY_MS), false, 'it failed again: hourly, as before');
  assert.equal(b.due('a', late + 1 + SLOW_EVERY_MS), true);
});

test('per person: after a failed long walk none for an hour, for that person only; a letter of theirs that opens ends it; so do an hour and a lock', () => {
  for (const end of ['hour', 'opened', 'wake', 'clear'] as const) {
    const b = createHoldBackoff();
    assert.equal(b.mayWalkLong!('AA', T0), true);
    b.longWalkFailed!('AA', T0);
    assert.deepEqual([b.mayWalkLong!('aa', T0 + SLOW_EVERY_MS - 1), b.mayWalkLong!('bb', T0)], [false, true]);
    if (end === 'opened') b.opened!('aa');
    if (end === 'wake') b.wake!('aa', new Set());
    if (end === 'clear') b.clear();
    assert.equal(b.mayWalkLong!('AA', end === 'hour' ? T0 + SLOW_EVERY_MS : T0 + 1), true, end);
  }
});

test('a letter left untried is not due while the person\'s hour runs, and has no failure of its own; their near letters keep their own schedule', () => {
  const b = createHoldBackoff();
  b.longWalkFailed!('aa', T0);
  b.untried!('far', 'aa', T0);
  b.attempted('near', 'aa', T0);
  assert.deepEqual([b.due('far', T0 + 30 * MIN), b.due('near', T0 + 30 * MIN)], [false, true]);
  assert.equal(b.due('far', T0 + SLOW_EVERY_MS), true);
  b.opened!('aa');
  assert.equal(b.due('far', T0 + 1), true, 'at once');
});

test('the next long walk goes to the far letter tried least', () => {
  const b = createHoldBackoff();
  b.attempted('bad', 'aa', T0);
  b.longWalkFailed!('aa', T0);
  for (const id of ['bad', 'good']) b.untried!(id, 'aa', T0 + MIN);
  assert.deepEqual([b.due('bad', T0 + SLOW_EVERY_MS), b.due('good', T0 + SLOW_EVERY_MS)], [false, true]);
  b.forget('good');
  assert.equal(b.due('bad', T0 + SLOW_EVERY_MS), true);
});

test('a clock that was set back never makes a wait longer', () => {
  const b = createHoldBackoff();
  failedOften(b, 'a', 'aa', T0);
  b.longWalkFailed!('aa', T0);
  assert.equal(b.due('a', T0 - 1), true);
  assert.equal(b.mayWalkLong!('aa', T0 - 1), true);
});
