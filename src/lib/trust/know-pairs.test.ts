// The lines of one run: when they can be read, what is tried again, and when a change is told.
import test from 'node:test';
import assert from 'node:assert/strict';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { createKnowPairs, KNOW_PAIRS_MAX_GAP_MS, KNOW_PAIRS_MAX_WAIT_LOOKS, KNOW_PAIRS_STEADY_FACTOR, KNOW_PAIRS_STEADY_MS, NO_KNOW_PAIRS } from './know-pairs';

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
  const draws: Array<() => void> = [];
  /** The screen shows what was told last, `ms` after it was told. */
  const paint = (ms: number) => { clock.now += ms; draws.splice(0).forEach((fn) => fn()); };
  const w = createKnowPairs({
    async fillTies(peers, run) {
      asked.push([...peers]);
      const out = await answer(peers, run.going);
      if (out) { w.ties.setTable(A, table(A, B)); w.ties.setTable(B, table(B, A)); }
      return out;
    },
    pause: async () => {},
    now: () => clock.now,
    changed: () => { const s = w.read().state; told.push(s === 'unreadable' ? 'none' : s); },
    drawn: (fn) => { draws.push(fn); },
    later: (fn, ms) => { const t = { fn, ms, off: false }; timers.push(t); return () => { t.off = true; }; },
  });
  return { w, clock, told, timers, asked, paint };
}

test('before the pass no answer; while it runs the lines found so far, marked as not all; only after it the whole answer', async () => {
  let go!: () => void;
  const { w, told, timers, paint } = world(() => new Promise((r) => { go = () => r([]); }));
  assert.equal(w.read(), NO_KNOW_PAIRS);
  let ended = false;
  const run = w.fill([A, B], yes).then(() => { ended = true; });
  assert.deepEqual(w.read(), { state: 'reading', value: [] }, 'an empty list that claims nothing');
  assert.equal(w.readingSince(), 50_000);
  paint(20);
  w.ties.setTable(A, table(A, B));
  w.ties.setTable(B, table(B, A));
  assert.deepEqual(w.read(), { state: 'reading', value: [[A, B]] }, 'the first line is there before the pass has ended');
  assert.equal(told.length, 1);
  assert.equal(timers.at(-1)!.ms, 20);
  timers.at(-1)!.fn();
  assert.deepEqual(told, ['reading', 'reading'], 'and the map is told of it');
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(ended, false, 'fill() still waits for the whole pass: the repair sends nothing before it');
  go(); await run;
  assert.deepEqual(w.read(), { state: 'ok', value: [[A, B]] });
  assert.equal(w.readingSince(), null);
  assert.equal(told[0], 'reading');
  assert.equal(told.at(-1), 'ok', 'the end is told, also when no line is new');
});

test('a pass that breaks off: no part of it stays on the screen', async () => {
  const w0 = world(async () => { w0.w.ties.setTable(A, table(A, B)); w0.w.ties.setTable(B, table(B, A)); assert.equal(w0.w.read().state, 'reading'); return null; });
  await w0.w.fill([A, B], yes);
  assert.equal(w0.w.read(), NO_KNOW_PAIRS);
  assert.equal(w0.told.at(-1), 'none');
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
  w.ties.setTable(A, table(A, B));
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

test('a change is told at once, a burst while it is drawn once more; the end drops what waits and is told itself', async () => {
  const { w, clock, told, timers, paint } = world();
  await w.fill([A, B], yes);
  paint(30);
  clock.now += 60_000;
  told.length = 0; timers.length = 0;
  for (let i = 0; i < 40; i++) w.ties.setTable(C, table(C, A));
  assert.equal(told.length, 1, 'nothing more while the screen draws');
  paint(200);
  assert.deepEqual(timers.map((t) => t.ms), [200], 'then as long as that redraw took');
  clock.now += 200; timers[0].fn();
  assert.equal(told.length, 2);
  paint(200); clock.now += 5_000;
  w.ties.removeTable(C);
  assert.equal(told.length, 3, 'after a quiet time at once again');
  w.ties.setTable(C, table(C, A)); // waits
  paint(200);
  w.end();
  assert.equal(told.length, 4);
  assert.equal(told[3], 'none');
  assert.equal(timers.at(-1)!.off, true);
  w.ties.removeTable(A);
  paint(10);
  assert.equal(told.length, 4, 'nothing after the end');
});

test('the last change is always told, and never later than the longest gap after the redraw before it', async () => {
  const { w, clock, told, timers, paint } = world();
  await w.fill([A, B], yes);
  paint(7_000); // a screen that took very long
  w.ties.removeTable(A);
  assert.equal(timers.at(-1)!.ms, KNOW_PAIRS_MAX_GAP_MS);
  clock.now -= 9_000_000; // a clock that went back
  clock.now += KNOW_PAIRS_MAX_GAP_MS; timers.at(-1)!.fn();
  assert.deepEqual(w.read(), { state: 'ok', value: [] });
  assert.equal(told.at(-1), 'ok');
  paint(-5_000);
  w.ties.removeTable(B);
  assert.ok(timers.length === 1 || timers.at(-1)!.ms <= KNOW_PAIRS_MAX_GAP_MS);
});

/** A change every `every` ms for `secs`; a redraw takes `cost`. Gives the share of the time that went into redraws in the last half. */
async function share(every: number, secs: number, cost: number): Promise<{ part: number; first: number }> {
  const { w, clock, told, timers, paint } = world();
  await w.fill([A, B], yes); paint(cost); clock.now += 60_000;
  const start = clock.now; let seen = told.length; let paintAt = Infinity; let n = 0; let late = 0; let first = 0;
  const due = new Map<object, number>();
  for (let t = 0; t <= secs * 1000; t += 10) {
    clock.now = start + t;
    if (clock.now >= paintAt) { paintAt = Infinity; paint(0); }
    for (const x of timers) if (!x.off && !due.has(x)) due.set(x, clock.now + x.ms);
    for (const [x, at] of due) if (at <= clock.now && !(x as { off: boolean }).off) { (x as { off: boolean }).off = true; (x as { fn: () => void }).fn(); }
    if (t % every === 0) { if (n++ % 2) w.ties.removeTable(C); else w.ties.setTable(C, table(C, A)); }
    if (told.length > seen) { if (t < 2_000) first += told.length - seen; if (t > secs * 500) late += told.length - seen; seen = told.length; paintAt = clock.now + cost; }
  }
  return { part: (late * cost) / (secs * 500), first };
}
test('changes that do not stop: quick at first, then at most about a fifth of the time goes into redraws', async () => {
  for (const cost of [30, 200]) {
    const { part, first } = await share(50, 60, cost);
    assert.ok(part <= 1 / (1 + KNOW_PAIRS_STEADY_FACTOR) + 0.02, `a redraw of ${cost} ms: ${part}`);
    assert.ok(part > 0.05, 'and it goes on being drawn');
    assert.ok(first >= 2_000 / (2 * cost + 40), `quick at first: ${first}`);
  }
});

test('the first pass is no stream of changes: what comes right after it is quick', async () => {
  let go!: () => void;
  const { w, clock, timers, paint } = world(() => new Promise((r) => { go = () => r([]); }));
  const run = w.fill([A, B], yes);
  w.ties.setTable(C, table(C, A));
  paint(100); clock.now += KNOW_PAIRS_STEADY_MS * 2;
  go(); await run;
  paint(100);
  w.ties.removeTable(C);
  assert.equal(timers.at(-1)!.ms, 100);
});
