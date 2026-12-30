// The lines of one run: when they can be read, what is tried again, and when a change is told.
import test from 'node:test';
import assert from 'node:assert/strict';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { createKnowPairs, KNOW_PAIRS_GAP_MS, KNOW_PAIRS_MAX_WAIT_LOOKS, NO_KNOW_PAIRS } from './know-pairs';

const me = 'ab'.repeat(32), A = '12'.repeat(32), B = 'fe'.repeat(32), C = '77'.repeat(32);
const K = new Uint8Array(32).fill(7);
const table = (from: string, ...to: string[]) => {
  const b = new Uint8Array(240 * KNOW_SLOT_BYTES);
  for (let i = 0; i < 240; i++) for (const o of [0, 30]) b.set([from.charCodeAt(0), i], i * KNOW_SLOT_BYTES + o);
  to.forEach((t, i) => b.set(myKnowSlot({ K, myFp: from, peerFp: t, viewerFp: me }), i * KNOW_SLOT_BYTES));
  return b;
};
const yes = () => true;

/** `answer` stands in for the pass: what it returns, after putting the tie A - B in. */
function world(answer: (peers: readonly string[], going: () => boolean) => Promise<string[] | null> = async () => []) {
  const clock = { now: 50_000 };
  const told: string[] = [];
  const timers: Array<{ fn: () => void; ms: number; off: boolean }> = [];
  const asked: string[][] = [];
  const w = createKnowPairs({
    async fillTies(peers, run) {
      asked.push([...peers]);
      const out = await answer(peers, run.going);
      if (out) { w.ties.setTable(A, table(A, B)); w.ties.setTable(B, table(B, A)); }
      return out;
    },
    pause: async () => {},
    now: () => clock.now,
    changed: () => { told.push(w.read().state === 'ok' ? 'ok' : w.readingSince() === null ? 'none' : 'reading'); },
    later: (fn, ms) => { const t = { fn, ms, off: false }; timers.push(t); return () => { t.off = true; }; },
  });
  return { w, clock, told, timers, asked };
}

test('no answer until the first pass has ended, never an empty list; then the lines', async () => {
  let go!: () => void;
  const { w, told } = world(() => new Promise((r) => { go = () => r([]); }));
  assert.equal(w.read(), NO_KNOW_PAIRS);
  const run = w.fill([A, B], yes);
  assert.equal(w.read(), NO_KNOW_PAIRS);
  assert.equal(w.readingSince(), 50_000);
  go(); await run;
  assert.deepEqual(w.read(), { state: 'ok', value: [[A, B]] });
  assert.equal(w.readingSince(), null);
  assert.deepEqual(told, ['reading', 'ok']);
});

test('the same object until the lines are others, also when a table came again unchanged', async () => {
  const { w } = world();
  await w.fill([A, B], yes);
  const first = w.read();
  w.ties.setTable(A, table(A, B));
  assert.equal(w.read(), first);
  w.ties.removeTable(A);
  assert.deepEqual(w.read(), { state: 'ok', value: [] });
});

test('one pass per run: a second walk over the book reads nothing again', async () => {
  const { w, asked } = world();
  await w.fill([A, B], yes);
  await w.fill([A, B], yes);
  w.want();
  assert.equal(w.look(async () => { throw new Error('not asked'); }, yes), null, 'nothing to try: the look goes on at once');
  assert.equal(asked.length, 1);
});

test('skipped people are tried alone at the next look, only while they still get Know, without the reading sign', async () => {
  let turn = 0;
  const { w, asked, told } = world(async () => (turn++ === 0 ? [A, C] : []));
  w.want();
  await w.fill([A, B, C], yes);
  assert.equal(w.read().state, 'ok', 'the others show');
  await w.look(async () => [A, B], yes); // C was latched since
  assert.deepEqual(asked, [[A, B, C], [A]]);
  assert.ok(!told.slice(1).includes('reading'));
  await w.look(async () => { throw new Error('not asked'); }, yes);
  assert.equal(asked.length, 2, 'nobody is missing any more');
});

test('a row that stays unreadable is tried less and less often, and the book is not read in between', async () => {
  const { w } = world(async () => [A]);
  w.want();
  await w.fill([A], yes);
  const at: number[] = [];
  for (let i = 1; i <= 200; i++) await w.look(async () => { at.push(i); return [A]; }, yes);
  assert.deepEqual(at.slice(0, 5), [1, 3, 7, 15, 31]);
  assert.equal(at[at.length - 1] - at[at.length - 2], KNOW_PAIRS_MAX_WAIT_LOOKS);
});

test('the book cannot be read: no reading sign and no lines; once it can, a later look does the first pass', async () => {
  const { w, told, asked } = world();
  assert.equal(w.look(async () => { throw new Error('not asked'); }, yes), null, 'nothing before the repair: no read, no wait');
  w.want();
  await w.look(async () => { throw new Error('book'); }, yes);
  assert.deepEqual([w.readingSince(), w.read(), told.length], [null, NO_KNOW_PAIRS, 0]);
  await w.look(async () => [A, B], yes);
  assert.equal(asked.length, 0, 'waits longer after a try that failed');
  await w.look(async () => [A, B], yes);
  assert.equal(w.read().state, 'ok');
});

test('the end in the middle of the pass: told at once, the pass sees it, and what it read is never shown', async () => {
  let go!: () => void;
  let going: () => boolean = yes;
  const { w, told } = world((_p, g) => { going = g; return new Promise((r) => { go = () => r([]); }); });
  const run = w.fill([A, B], yes);
  w.end();
  assert.deepEqual(told, ['reading', 'none'], 'told in the same step');
  assert.equal(going(), false);
  go(); await run;
  assert.equal(w.read(), NO_KNOW_PAIRS);
  assert.deepEqual(told, ['reading', 'none']);
});

test('another session under the pass stops it too', async () => {
  let same = true;
  let seen: boolean | null = null;
  const { w } = world(async (_p, going) => { same = false; seen = going(); return null; });
  await w.fill([A], () => same);
  assert.equal(seen, false);
  assert.equal(w.read(), NO_KNOW_PAIRS);
});

test('a change is told at once, a burst after it once more; the end drops what waits and is told itself', async () => {
  const { w, clock, told, timers } = world();
  await w.fill([A, B], yes);
  clock.now += 10 * KNOW_PAIRS_GAP_MS;
  told.length = 0;
  for (let i = 0; i < 40; i++) w.ties.setTable(C, table(C, A));
  assert.equal(told.length, 1);
  assert.deepEqual(timers.map((t) => t.ms), [KNOW_PAIRS_GAP_MS]);
  timers[0].fn();
  assert.equal(told.length, 2);
  w.ties.removeTable(C); // waits again
  assert.equal(told.length, 2);
  w.end();
  assert.equal(told.length, 3);
  assert.equal(told[2], 'none');
  assert.equal(timers[1].off, true);
  w.ties.removeTable(A);
  assert.equal(told.length, 3, 'nothing after the end');
});

test('a clock that went back does not hold a change longer than the gap', async () => {
  const { w, clock, timers } = world();
  await w.fill([A, B], yes);
  clock.now -= 9_000_000;
  w.ties.removeTable(A);
  assert.equal(timers[0].ms, KNOW_PAIRS_GAP_MS);
});
