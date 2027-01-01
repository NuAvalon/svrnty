// src/lib/trust/know-filler.test.ts
// Gate for the Know filler: which viewers run after which event, what a Block or a Remove must never send, the marks and their
// doubling wait, the unlock repair in slices, and the two guards for a person whose key is unsettled. Every port is a fake here;
// the wiring itself is tested in know-wiring*.test.ts.
// Run: npx tsx --test src/lib/trust/know-filler.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { CarrierIncoming, CarrierKeySets } from '@/lib/carrier/update-carrier';
import {
  createKnowFiller, holdGuardedDeliver, holdGuardedKeySets, KnowFillerLockedError, KnowKeyUnsettledError,
  KNOW_DIGEST_ROUND_GAP_MS, KNOW_FILLER_MAX_WAIT_LOOKS, KNOW_FILLER_REPAIR_SLICE,
} from './know-filler';
import { knowDigestDue } from './know-tables';

const A = '12'.repeat(32), B = 'fe'.repeat(32), C = '77'.repeat(32), V = 'c4'.repeat(32);

function world(people: string[] = [A, B, C]) {
  const calls: string[] = [];
  const s = {
    locked: false,
    viewers: [...people],
    viewersFail: false,
    askFails: false,
    latched: new Map<string, boolean | 'x'>(),
    /** What the next runs of a viewer answer: 'wait' (round limit), 'throw', or nothing = sent, nothing waits. */
    runs: new Map<string, Array<'wait' | 'throw'>>(),
    openAnswers: new Map<string, 'open' | 'latched' | 'x'>(),
    onRun: null as null | ((viewer: string) => void | Promise<void>),
    pauses: 0,
  };
  const filler = createKnowFiller({
    sender: {
      async run(viewer) {
        calls.push(`run ${viewer}`);
        if (s.onRun) await s.onRun(viewer);
        const next = s.runs.get(viewer)?.shift();
        if (next === 'throw') throw new Error('send failed');
        return { waiting: next === 'wait' };
      },
    },
    receiver: {
      async openKnowRow(peer) {
        calls.push(`open ${peer}`);
        const a = s.openAnswers.get(peer) ?? 'open';
        if (a === 'x') throw new Error('latch unreadable');
        return a;
      },
      async forgetKnowPeer(peer) { calls.push(`forgetPeer ${peer}`); },
      async askForEmptyKnowRows(peers) { calls.push(`ask ${peers.join(',')}`); if (s.askFails) throw new Error('the ask could not be sent'); },
    },
    unlocked: () => !s.locked,
    viewers: async () => { calls.push('viewers'); if (s.viewersFail) throw new Error('the book is unreadable'); return [...s.viewers]; },
    latched: async (peer) => {
      calls.push(`latched ${peer}`);
      const l = s.latched.get(peer) ?? false;
      if (l === 'x') throw new Error('latch unreadable');
      return l;
    },
    forgetRow: async (viewer) => { calls.push(`forgetRow ${viewer}`); },
    pause: async () => { s.pauses += 1; calls.push('pause'); },
  });
  const ran = () => calls.filter((c) => c.startsWith('run ')).map((c) => c.slice(4));
  return { s, calls, filler, ran };
}

test('a visibility change runs every viewer who gets letters, one at a time, in the book\'s order', async () => {
  const w = world();
  let inRun = 0, most = 0;
  w.s.onRun = async () => { inRun += 1; most = Math.max(most, inRun); await new Promise((r) => setImmediate(r)); inRun -= 1; };
  await w.filler.nudge({ kind: 'shown' });
  assert.deepEqual(w.ran(), [A, B, C]);
  assert.equal(most, 1, 'never two runs at once');
  assert.deepEqual(w.filler.marked(), []);
});

test('a Block or a Remove sends NOTHING to that person: their row is deleted and never run, and the others go out at once', async () => {
  const w = world([A, B, C]); // the book no longer names V as a viewer, or still does: neither may run V
  w.s.latched.set(V, true);
  for (const viewers of [[A, B, C], [A, V, B, C]]) {
    w.calls.length = 0;
    w.s.viewers = viewers;
    await w.filler.nudge({ kind: 'gone', contact: V });
    assert.ok(!w.ran().includes(V), 'no run for the person who went');
    assert.deepEqual(w.ran(), [A, B, C], 'the others at once');
    const order = w.calls.filter((c) => !c.startsWith('run ') && c !== 'viewers');
    assert.deepEqual(order, [`latched ${V}`, `forgetRow ${V}`, `forgetPeer ${V}`], 'the latch is read first, then both rows go');
    assert.ok(w.calls.indexOf(`forgetRow ${V}`) < w.calls.indexOf(`run ${A}`), 'their waiting letters are gone before anybody runs');
  }
});

test('a person to forget whose latch can not be read, or reads not latched: nothing is forgotten and nobody runs', async () => {
  for (const latch of ['x', false] as const) {
    const w = world();
    w.s.latched.set(V, latch);
    await assert.rejects(w.filler.nudge({ kind: 'gone', contact: V }));
    assert.deepEqual(w.calls, [`latched ${V}`]);
  }
});

test('linked: the row is opened, an ASK goes for the empty row, then everybody runs; a latched contact gets no ASK', async () => {
  const w = world();
  await w.filler.nudge({ kind: 'linked', contact: A });
  assert.deepEqual(w.calls.slice(0, 2), [`open ${A}`, `ask ${A}`]);
  assert.deepEqual(w.ran(), [A, B, C]);
  const l = world([B, C]);
  l.s.openAnswers.set(A, 'latched');
  await l.filler.nudge({ kind: 'linked', contact: A });
  assert.ok(!l.calls.some((c) => c.startsWith('ask ')));
  assert.deepEqual(l.ran(), [B, C]);
});

test('linked, and the ASK can not be sent: the nudge does not fail and everybody still runs', async () => {
  const w = world();
  w.s.askFails = true;
  await w.filler.nudge({ kind: 'linked', contact: A });
  assert.deepEqual(w.calls.slice(0, 2), [`open ${A}`, `ask ${A}`], 'CONTROL: the ask was tried');
  assert.deepEqual(w.ran(), [A, B, C], 'the table with the new contact goes to every viewer');
});

test('locked plans nothing: a nudge and the repair throw before the book is read, and a look returns without a read', async () => {
  const w = world();
  w.s.runs.set(A, ['wait']);
  await w.filler.nudge({ kind: 'shown' });
  assert.deepEqual(w.filler.marked(), [A]);
  w.calls.length = 0;
  w.s.locked = true;
  await assert.rejects(w.filler.nudge({ kind: 'shown' }), KnowFillerLockedError);
  await assert.rejects(w.filler.nudge({ kind: 'gone', contact: V }), KnowFillerLockedError);
  await assert.rejects(w.filler.repair(), KnowFillerLockedError);
  await w.filler.look();
  assert.deepEqual(w.calls, [], 'no port was called while locked');
  assert.deepEqual(w.filler.marked(), [A], 'the mark waits for the unlock');
});

test('the book can not be read: a nudge fails and nobody runs', async () => {
  const w = world();
  w.s.viewersFail = true;
  await assert.rejects(w.filler.nudge({ kind: 'shown' }), /unreadable/);
  assert.deepEqual(w.ran(), []);
});

test('a send fails once and no event follows: the letter leaves at a later look', async () => {
  const w = world();
  w.s.runs.set(B, ['throw']);
  await w.filler.nudge({ kind: 'shown' });
  assert.deepEqual(w.ran(), [A, B, C], 'a failed viewer does not stop the ones after');
  assert.deepEqual(w.filler.marked(), [B]);
  w.calls.length = 0;
  await w.filler.look();
  assert.deepEqual(w.calls, [`run ${B}`], 'only the marked viewer, and no read of the book');
  assert.deepEqual(w.filler.marked(), []);
});

test('nothing marked: a look calls no port at all', async () => {
  const w = world();
  await w.filler.nudge({ kind: 'shown' });
  w.calls.length = 0;
  for (let i = 0; i < 5; i++) await w.filler.look();
  assert.deepEqual(w.calls, []);
});

test('a send that always fails: the tries get fewer, the wait doubles in looks up to the limit, and an event starts it again at one', async () => {
  const w = world([A]);
  w.s.runs.set(A, Array(200).fill('throw'));
  await w.filler.nudge({ kind: 'shown' });
  const triedAt: number[] = [];
  for (let look = 1; look <= 200; look++) {
    const before = w.ran().length;
    await w.filler.look();
    if (w.ran().length > before) triedAt.push(look);
  }
  const gaps = triedAt.map((t, i) => t - (i === 0 ? 0 : triedAt[i - 1]));
  assert.deepEqual(gaps.slice(0, 7), [1, 2, 4, 8, 16, 32, KNOW_FILLER_MAX_WAIT_LOOKS]);
  assert.ok(gaps.slice(6).every((g) => g === KNOW_FILLER_MAX_WAIT_LOOKS), 'never longer than the limit');
  // Twelve looks are a minute: the first minute has more tries than any later one.
  const perMinute = (from: number) => triedAt.filter((t) => t > from && t <= from + 12).length;
  assert.ok(perMinute(0) > perMinute(60) && perMinute(60) <= 1);
  // A real event for that viewer: the next look tries again at once.
  await w.filler.nudge({ kind: 'shown' });
  const before = w.ran().length;
  await w.filler.look();
  assert.equal(w.ran().length, before + 1);
  // Control: the send works again, the mark goes.
  w.s.runs.set(A, []);
  await w.filler.look(); await w.filler.look();
  assert.deepEqual(w.filler.marked(), []);
});

test('a run that stops at its round limit marks the viewer as well', async () => {
  const w = world([A]);
  w.s.runs.set(A, ['wait']);
  await w.filler.nudge({ kind: 'shown' });
  assert.deepEqual(w.filler.marked(), [A]);
});

test('the unlock repair: every contact once, in slices with a pause, a row opened, an ASK for the empty one, then the run', async () => {
  const people = Array.from({ length: 2 * KNOW_FILLER_REPAIR_SLICE + 3 }, (_, i) => (i + 16).toString(16).padStart(2, '0').repeat(32));
  const w = world(people);
  await w.filler.repair();
  assert.deepEqual(w.ran(), people);
  assert.equal(w.s.pauses, 2, 'one pause between two slices');
  assert.deepEqual(w.calls.slice(0, 4), ['viewers', `open ${people[0]}`, `ask ${people[0]}`, `run ${people[0]}`]);
  assert.equal(w.calls.filter((c) => c === 'viewers').length, 1, 'the book is walked once');
  assert.equal(w.calls.indexOf('pause'), 1 + 3 * KNOW_FILLER_REPAIR_SLICE);
});

test('the repair and a latch: a latched contact is not asked and not run; one whose latch can not be read is left for the next unlock, and the rest go on', async () => {
  const w = world([A, B, C]);
  w.s.openAnswers.set(A, 'latched');
  w.s.openAnswers.set(B, 'x');
  await w.filler.repair();
  assert.deepEqual(w.ran(), [C]);
  assert.deepEqual(w.calls.filter((c) => c.startsWith('ask ')), [`ask ${C}`]);
  assert.ok(!w.calls.some((c) => c.startsWith('forget')), 'the repair forgets nothing itself');
});

test('a message is handled while the repair is in the middle: the repair holds nothing across its awaits', async () => {
  const w = world([A, B, C]);
  const seen: string[] = [];
  let handled = false, started = false;
  w.s.onRun = async (viewer) => {
    if (viewer !== A || started) return;
    started = true;
    // While A's run is awaited, something else uses the same wiring: a nudge for a Block of V.
    w.s.latched.set(V, true);
    await w.filler.nudge({ kind: 'gone', contact: V });
    handled = true;
    seen.push(...w.ran());
  };
  await w.filler.repair();
  assert.ok(handled, 'the other call finished inside the repair');
  assert.ok(seen.includes(B) && seen.includes(C), 'and it ran the others without waiting for the repair');
  assert.ok(w.calls.includes(`forgetRow ${V}`));
});

test('the session locks in the middle of the repair: it stops before the next contact', async () => {
  const w = world([A, B, C]);
  w.s.onRun = (viewer) => { if (viewer === A) w.s.locked = true; };
  await w.filler.repair();
  assert.deepEqual(w.ran(), [A]);
  assert.ok(!w.calls.includes(`open ${B}`));
});

const SETS: CarrierKeySets = { current: { key: new Uint8Array(32).fill(7), passId: 'p' }, others: [] } as unknown as CarrierKeySets;

test('key unsettled, on the way out: no key sets for that person; settled, the inner answer; a hold that can not be read counts as unsettled', async () => {
  const state = new Map<string, boolean | 'x'>([[A, true], [B, false], [C, 'x']]);
  let innerCalls = 0;
  const guarded = holdGuardedKeySets(async () => { innerCalls += 1; return SETS; }, async (peer) => {
    const v = state.get(peer);
    if (v === 'x') throw new Error('locked');
    return v as boolean;
  });
  assert.equal(await guarded(A), null);
  assert.equal(await guarded(C), null);
  assert.equal(innerCalls, 0, 'the key list is not even read for them');
  assert.equal(await guarded(B), SETS);
  // After the compare the same person has their keys again.
  state.set(A, false);
  assert.equal(await guarded(A), SETS);
  assert.throws(() => holdGuardedKeySets(async () => SETS, undefined as never), TypeError);
});

test('key unsettled, on the way in: the handler is not called and the delivery fails, so nothing is written and the letter comes again', async () => {
  const state = new Map<string, boolean | 'x'>([[A, true], [B, false], [C, 'x']]);
  const taken: string[] = [];
  const guarded = holdGuardedDeliver(async (msg) => { taken.push(msg.peer); }, async (peer) => {
    const v = state.get(peer);
    if (v === 'x') throw new Error('locked');
    return v as boolean;
  });
  const msg = (peer: string) => ({ peer, era: 0, seq: BigInt(1), g: 0, cut: false, feature: 'know', body: new Uint8Array(4) }) as CarrierIncoming;
  await assert.rejects(guarded(msg(A)), KnowKeyUnsettledError);
  await assert.rejects(guarded(msg(C)), KnowKeyUnsettledError);
  await guarded(msg(B));
  assert.deepEqual(taken, [B]);
  state.set(A, false);
  await guarded(msg(A));
  assert.deepEqual(taken, [B, A]);
  assert.throws(() => holdGuardedDeliver(async () => {}, undefined as never), TypeError);
});

/** A filler with the shared-read port, every call noted in order. */
function sharing(people: string[] = [A, B]) {
  const calls: string[] = [];
  let open = 0;
  const filler = createKnowFiller({
    sender: { async run(viewer) { calls.push(`run ${viewer} ${open > 0 ? 'in' : 'out'}`); return { waiting: false }; } },
    receiver: {
      async openKnowRow(peer) { calls.push(`open ${peer}`); return 'open'; },
      async forgetKnowPeer(peer) { calls.push(`forgetPeer ${peer}`); },
      async askForEmptyKnowRows(peers) { calls.push(`ask ${peers.join(',')}`); },
    },
    unlocked: () => true,
    viewers: async () => { calls.push(`viewers ${open > 0 ? 'in' : 'out'}`); return [...people]; },
    latched: async (peer) => { calls.push(`latched ${peer}`); return true; },
    forgetRow: async (viewer) => { calls.push(`forgetRow ${viewer}`); },
    pause: async () => {},
    shared: {
      async event(run) { calls.push('event>'); open += 1; try { return await run(); } finally { open -= 1; calls.push('<event'); } },
      drop() { calls.push('drop'); },
    },
  });
  return { calls, filler };
}

test('every nudge drops the shared read FIRST and then runs as one event; without the walk\'s ports, a look and the repair are no events', async () => {
  for (const event of [{ kind: 'shown' }, { kind: 'linked', contact: A }, { kind: 'gone', contact: C }, { kind: 'held', contact: B }] as const) {
    const w = sharing();
    await w.filler.nudge(event);
    assert.equal(w.calls[0], 'drop', `${event.kind}: the drop comes before any read`);
    assert.equal(w.calls[1], 'event>', `${event.kind}: then the event opens`);
    assert.equal(w.calls[w.calls.length - 1], '<event', `${event.kind}: and everything it does is inside`);
    assert.equal(w.calls.filter((c) => c === 'drop').length, 1);
    assert.ok(w.calls.includes('viewers in'), `${event.kind}: the viewers are listed inside the event`);
    assert.deepEqual(w.calls.filter((c) => c.startsWith('run ')), [`run ${A} in`, `run ${B} in`], `${event.kind}: every viewer runs inside it`);
  }
  const w = sharing();
  await w.filler.repair();
  await w.filler.look();
  assert.deepEqual(w.calls.filter((c) => c === 'drop' || c === 'event>'), [], 'the repair and a look neither drop nor open an event');
  assert.deepEqual(w.calls.filter((c) => c.startsWith('run ')), [`run ${A} out`, `run ${B} out`], 'the repair runs each viewer outside any event');
});

test('the hold\'s event plans every viewer again, the held contact too: who gets nothing is decided by the key reader, not here', async () => {
  const w = world();
  await w.filler.nudge({ kind: 'held', contact: B });
  assert.deepEqual(w.ran(), [A, B, C]);
  assert.equal(w.calls.some((c) => c.startsWith('forget') || c.startsWith('open') || c.startsWith('latched')), false, 'nothing is forgotten, opened or asked of the latch');
});

test('a nudge that fails still closes its event', async () => {
  const calls: string[] = [];
  const filler = createKnowFiller({
    sender: { async run() { return { waiting: false }; } },
    receiver: { async openKnowRow() { return 'open'; }, async forgetKnowPeer() {}, async askForEmptyKnowRows() {} },
    unlocked: () => true,
    viewers: async () => { throw new Error('the book is unreadable'); },
    latched: async () => true,
    forgetRow: async () => {},
    pause: async () => {},
    shared: { async event(run) { calls.push('event>'); try { return await run(); } finally { calls.push('<event'); } }, drop() { calls.push('drop'); } },
  });
  await assert.rejects(filler.nudge({ kind: 'shown' }), /unreadable/);
  assert.deepEqual(calls, ['drop', 'event>', '<event']);
});

// The periodic check's rounds. A world of its own: the clock row, the time, and which viewers are due in which window.
function digestWorld(people: string[] = [A, B, C]) {
  const s = {
    locked: false,
    now: 1_000_000_000,
    session: 1,
    stored: null as number | null,
    clockFails: false,
    /** Due when the viewer is in this set; the window each was asked with is kept. */
    due: new Set<string>(),
    lockAfterRuns: -1,
    /** How many clock writes still fail; the viewers whose next digestDue, or next run with a digest, throws once. */
    writeFails: 0,
    dueThrows: new Set<string>(),
    runThrows: new Set<string>(),
    /** When set, each viewer's own instants decide (offset in ms); a viewer in `alwaysThrows` never answers. */
    offsets: null as Map<string, number> | null,
    alwaysThrows: new Set<string>(),
  };
  const asked: Array<{ viewer: string; since: number; now: number }> = [];
  const runs: Array<{ viewer: string; digest: { since: number; now: number } | null }> = [];
  const writes: number[] = [];
  let reads = 0;
  const filler = createKnowFiller({
    sender: {
      async run(viewer, opts) {
        runs.push({ viewer, digest: opts?.digest ?? null });
        if (runs.length === s.lockAfterRuns) s.locked = true;
        if (opts?.digest && s.runThrows.delete(viewer)) throw new Error('the run failed');
        return { waiting: false };
      },
      async digestDue(viewer, window) {
        asked.push({ viewer, ...window });
        if (s.dueThrows.delete(viewer) || s.alwaysThrows.has(viewer)) throw new Error('the key set is unreadable');
        if (s.offsets) return knowDigestDue(s.offsets.get(viewer)!, window.since, window.now);
        return s.due.has(viewer);
      },
    },
    receiver: { async openKnowRow() { return 'open' as const; }, async forgetKnowPeer() {}, async askForEmptyKnowRows() {} },
    unlocked: () => !s.locked,
    viewers: async () => [...people],
    latched: async () => false,
    forgetRow: async () => {},
    pause: async () => {},
    digest: {
      now: () => s.now,
      session: () => s.session,
      clock: {
      async read() { reads += 1; if (s.clockFails) throw new Error('the clock row is unreadable'); return s.stored; },
      async write(at) {
        if (s.writeFails > 0) { s.writeFails -= 1; throw new Error('the clock row could not be written'); }
        writes.push(at);
        s.stored = at;
      },
    },
    },
  });
  return { s, asked, runs, writes, filler, reads: () => reads };
}

test('FD1 periodic check, first run: no stored time means store now and send nothing; a stored time LATER than now counts the same', async () => {
  const w = digestWorld();
  w.s.due = new Set([A, B, C]);
  await w.filler.look();
  assert.deepEqual(w.writes, [w.s.now]);
  assert.equal(w.runs.length, 0);
  assert.equal(w.asked.length, 0);
  // A clock that was wrong, then put right: the stored time lies ahead. Without this one day of a wrong clock silences the check.
  const v = digestWorld();
  v.s.stored = v.s.now + 5 * 24 * 3600_000;
  v.s.due = new Set([A]);
  await v.filler.look();
  assert.deepEqual(v.writes, [v.s.now]);
  assert.equal(v.runs.length, 0);
});

test('FD2 a round stores the time it BEGAN, asks every viewer for that one window, and plans only the due ones, with a digest', async () => {
  const w = digestWorld();
  const begin = w.s.now;
  w.s.stored = begin - KNOW_DIGEST_ROUND_GAP_MS;
  w.s.due = new Set([B]);
  // The clock moves while the round runs: the stored time must be the begin, or whoever fell due meanwhile is skipped.
  const run = w.filler.look();
  w.s.now += 60_000;
  await run;
  assert.deepEqual(w.asked.map((a) => a.viewer), [A, B, C]);
  assert.ok(w.asked.every((a) => a.since === begin - KNOW_DIGEST_ROUND_GAP_MS && a.now === begin));
  assert.deepEqual(w.runs, [{ viewer: B, digest: { since: begin - KNOW_DIGEST_ROUND_GAP_MS, now: begin } }]);
  assert.deepEqual(w.writes, [begin]);
});

test('FD3 a look before the gap has passed reads the clock once, then nothing until the gap is over', async () => {
  const w = digestWorld();
  w.s.stored = w.s.now - 1000;
  w.s.due = new Set([A]);
  await w.filler.look();
  await w.filler.look();
  await w.filler.look();
  assert.equal(w.reads(), 1);
  assert.equal(w.runs.length, 0);
  w.s.now = w.s.stored + KNOW_DIGEST_ROUND_GAP_MS;
  await w.filler.look();
  assert.equal(w.reads(), 2);
  assert.deepEqual(w.runs.map((r) => r.viewer), [A]);
});

test('FD4 however many periods passed since the stored time, one window per round, so one digest per viewer at that look', async () => {
  const w = digestWorld();
  w.s.stored = w.s.now - 200 * 24 * 3600_000;
  w.s.due = new Set([A, C]);
  await w.filler.look();
  assert.deepEqual(w.runs.map((r) => r.viewer), [A, C]);
  assert.equal(w.asked.filter((a) => a.viewer === A).length, 1);
});

test('FD5 a round cut short by a lock stores nothing, so the next round goes again; a clock that can not be read stops nothing else', async () => {
  const w = digestWorld();
  w.s.stored = w.s.now - KNOW_DIGEST_ROUND_GAP_MS;
  w.s.due = new Set([A, B, C]);
  w.s.lockAfterRuns = 1;
  await w.filler.look();
  assert.deepEqual(w.runs.map((r) => r.viewer), [A]);
  assert.deepEqual(w.writes, []);
  // Unlocked again, the very next look goes again with the same window: a lock does not wait out the gap.
  w.s.locked = false;
  await w.filler.look();
  assert.deepEqual(w.runs.slice(1).map((r) => r.viewer), [A, B, C]);
  assert.deepEqual(w.writes, [w.s.now]);
  const v = digestWorld();
  v.s.clockFails = true;
  await v.filler.look();
  assert.equal(v.runs.length, 0);
  assert.deepEqual(v.writes, []);
});

test('FD6 the unlock repair ends with a round; without a clock there is no round and a look with nothing marked reads nothing', async () => {
  const w = digestWorld();
  w.s.stored = w.s.now - KNOW_DIGEST_ROUND_GAP_MS;
  w.s.due = new Set([C]);
  await w.filler.repair();
  assert.deepEqual(w.runs.filter((r) => r.digest !== null).map((r) => r.viewer), [C]);
  assert.deepEqual(w.writes, [w.s.now]);
  const plain = world();
  await plain.filler.look();
  assert.deepEqual(plain.calls, []);
});

test('FD7 a clock write that fails after a round does not send the digests again at the next look: the round waits out the gap, then goes once', async () => {
  const w = digestWorld();
  const stored = w.s.now - KNOW_DIGEST_ROUND_GAP_MS;
  w.s.stored = stored;
  w.s.due = new Set([A]);
  w.s.writeFails = 1;
  await w.filler.look();
  assert.deepEqual(w.runs.map((r) => r.viewer), [A], 'CONTROL: the round ran');
  assert.deepEqual(w.writes, [], 'and its write failed');
  const begin = w.s.now;
  for (let i = 1; i <= 3; i++) {
    w.s.now = begin + i * 5000;
    await w.filler.look();
  }
  assert.equal(w.runs.length, 1, 'no digest again inside the gap');
  assert.equal(w.reads(), 1, 'nor a clock read');
  w.s.now = begin + KNOW_DIGEST_ROUND_GAP_MS;
  await w.filler.look();
  assert.equal(w.reads(), 2, 'after the gap, one round');
  assert.deepEqual(w.runs.slice(1).map((r) => r.viewer), [A], 'the stored time is still the old one, so A is due once more (the bound)');
  assert.deepEqual(w.writes, [w.s.now]);
});

test('FD8 a viewer whose digestDue throws is asked again at the next round, from the window it missed; the others go on and the time is stored', async () => {
  const w = digestWorld();
  const stored = w.s.now - KNOW_DIGEST_ROUND_GAP_MS;
  w.s.stored = stored;
  w.s.due = new Set([A, B, C]);
  w.s.dueThrows = new Set([B]);
  const begin = w.s.now;
  await w.filler.look();
  assert.deepEqual(w.runs.map((r) => r.viewer), [A, C], 'B could not be asked');
  assert.deepEqual(w.writes, [begin], 'the others are done: the time is stored');
  w.s.due = new Set([B]);
  w.s.now = begin + KNOW_DIGEST_ROUND_GAP_MS;
  await w.filler.look();
  const second = w.asked.slice(3);
  assert.deepEqual(second.map((a) => [a.viewer, a.since]), [[A, begin], [B, stored], [C, begin]], 'B is asked from the window it missed');
  assert.deepEqual(w.runs.slice(2), [{ viewer: B, digest: { since: stored, now: w.s.now } }]);
});

test('FD9 a viewer whose digest run throws is planned again at the next round, from the window it missed', async () => {
  const w = digestWorld();
  const stored = w.s.now - KNOW_DIGEST_ROUND_GAP_MS;
  w.s.stored = stored;
  w.s.due = new Set([A, B]);
  w.s.runThrows = new Set([B]);
  const begin = w.s.now;
  await w.filler.look();
  // The same look then tries the marked B again WITHOUT a digest (the mark's retry): that run can't carry it.
  assert.deepEqual(w.runs.filter((r) => r.digest !== null).map((r) => r.viewer), [A, B], 'CONTROL: B was planned with a digest, and that run threw');
  assert.deepEqual(w.writes, [begin]);
  const firstLook = w.runs.length;
  w.s.due = new Set([B]);
  w.s.now = begin + KNOW_DIGEST_ROUND_GAP_MS;
  await w.filler.look();
  const digests = w.runs.slice(firstLook).filter((r) => r.digest !== null);
  assert.deepEqual(digests, [{ viewer: B, digest: { since: stored, now: w.s.now } }]);
});

test('FD10 a clock that was a year ahead, then put right, does not silence the check while the app stays open: a time in memory further than one gap away counts as unknown', async () => {
  const w = digestWorld();
  const right = w.s.now;
  w.s.now = right + 365 * 24 * 3600_000;
  await w.filler.look();
  assert.deepEqual(w.writes, [w.s.now], 'CONTROL: the wrong clock is stored as a first run');
  w.s.now = right;
  w.s.due = new Set([A]);
  await w.filler.look();
  assert.deepEqual(w.writes.slice(1), [right], 'put right: the stored time is read again and, lying ahead, counts as a first run');
  assert.equal(w.runs.length, 0);
  for (let day = 1; day <= 3; day++) {
    w.s.now = right + day * KNOW_DIGEST_ROUND_GAP_MS;
    await w.filler.look();
  }
  assert.deepEqual(w.runs.filter((r) => r.digest !== null).map((r) => r.viewer), [A, A, A], 'a round on each day after');
});

test('FD11 one viewer who always fails does not hold the clock still: in 14 daily looks each other viewer gets exactly one digest', async () => {
  const day = KNOW_DIGEST_ROUND_GAP_MS;
  const w = digestWorld();
  const start = 100 * 14 * day;
  w.s.now = start;
  w.s.stored = start - day;
  w.s.offsets = new Map([[A, 2 * day + 5], [B, 6 * day], [C, 9 * day + 7]]);
  w.s.alwaysThrows = new Set([B]);
  for (let i = 0; i < 14; i++) {
    w.s.now = start + i * day;
    await w.filler.look();
  }
  const digests = w.runs.filter((r) => r.digest !== null).map((r) => r.viewer);
  assert.deepEqual(digests.filter((v) => v === A).length, 1, 'A once');
  assert.deepEqual(digests.filter((v) => v === C).length, 1, 'C once');
  assert.equal(digests.includes(B), false);
  assert.equal(w.writes.length, 14, 'the time is stored at every round');
  assert.ok(w.asked.filter((a) => a.viewer === B).every((a) => a.since === start - day), 'B is always asked from the window it first missed');
});
