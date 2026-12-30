// src/lib/trust/know-walk.test.ts
// Gate for the walk of the stored "everybody is owed a run" mark: one road for the look, the nudge and the unlock; sorted order; a
// throw doesn't stop the walk and keeps the lap open; the place survives a restart; the mark is cleared only with the value this
// walk opened, only after a whole lap. Fake owed ports with the same compare-and-write answers as createKnowOwedPorts.
//  - W: the walk itself. P: a read or a write that fails keeps the walk owed, and a nudge whose cause wrote no mark still runs everybody.
//  - L, N, K: over the stricter store below, whose ports belong to one session as the real ones do: a lock and an unlock under a running
//    walk, a nudge during a lap in which somebody failed, and a lap that was asked for stays asked for until it is STORED.
// Run: npx tsx --test src/lib/trust/know-walk.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createKnowFiller } from './know-filler';
import type { KnowLap } from './know-owed';

const V = ['11', '22', '33', '44', '55'].map((h) => h.repeat(32));
const [V1, V2, V3, V4, V5] = V;

function store() {
  let n = 0;
  const st = {
    mark: null as string | null,
    lap: { raw: null as string | null, lap: null as KnowLap | null },
    clears: [] as string[],
    renews: 0,
    owe() { st.mark = `o${++n}`; return st.mark; },
    done() { st.mark = `c${++n}`; return st.mark; },
  };
  const ports = () => ({
    async peek() { return st.mark; },
    async open(raw: string | null) { return raw === null || raw === 'bad' ? null : { owed: raw[0] === 'o', mark: raw }; },
    async renew(raw: string | null) { if (st.mark !== raw) return null; st.renews++; st.mark = `o${++n}`; return st.mark; },
    async clear(raw: string) { st.clears.push(raw); if (st.mark !== raw) return false; st.mark = `c${++n}`; return true; },
    async readLap() { return { raw: st.lap.raw, lap: st.lap.lap && { ...st.lap.lap } }; },
    async writeLap(raw: string | null, lap: KnowLap) { if (st.lap.raw !== raw) return null; st.lap = { raw: `l${++n}`, lap: { ...lap } }; return st.lap.raw; },
  });
  return { st, ports };
}

function filler(o: ReturnType<typeof store>, people: string[] = [V3, V1, V5, V2, V4]) {
  const calls: string[] = [];
  const s = {
    locked: false,
    viewers: [...people],
    viewerReads: 0,
    runs: new Map<string, Array<'wait' | 'throw'>>(),
    onRun: null as null | ((viewer: string) => void),
    onRunAsync: null as null | ((viewer: string) => Promise<void>),
    /** Every row opened and every ASK, in order. */
    rows: [] as string[],
    now: 1_000_000,
    waiting: [] as string[],
    /** The next reads of the book that fail. */
    failBook: 0,
    failWaiting: false,
  };
  const f = createKnowFiller({
    sender: {
      async run(viewer) {
        calls.push(viewer);
        s.onRun?.(viewer);
        if (s.onRunAsync) await s.onRunAsync(viewer);
        const next = s.runs.get(viewer)?.shift();
        if (next === 'throw') throw new Error('send failed');
        return { waiting: next === 'wait' };
      },
    },
    receiver: {
      async openKnowRow(peer: string) { s.rows.push(`open ${peer}`); return 'open' as const; },
      async forgetKnowPeer() {},
      async askForEmptyKnowRows(peers: string[]) { for (const p of peers) s.rows.push(`ask ${p}`); },
    },
    unlocked: () => !s.locked,
    async viewers() {
      s.viewerReads++;
      if (s.failBook > 0) { s.failBook--; throw new Error('the book can not be read'); }
      return [...s.viewers];
    },
    async latched() { return true; },
    async forgetRow() {},
    async pause() {},
    owed: o.ports,
    now: () => s.now,
    async waiting() { if (s.failWaiting) throw new Error('no rows'); return [...s.waiting]; },
  } as Parameters<typeof createKnowFiller>[0]);
  return { f, s, calls };
}

test('W1 a look with a mark that says nothing is owed runs nobody and reads no book', async () => {
  const o = store(); o.st.done();
  const { f, s, calls } = filler(o);
  await f.look();
  assert.deepEqual(calls, []);
  assert.equal(s.viewerReads, 0, 'no book read for nothing new');
});

test('W2 owed: every viewer runs once in sorted order, then the mark is cleared with the value the walk opened', async () => {
  const o = store(); const opened = o.st.owe();
  const { f, calls } = filler(o);
  await f.look();
  assert.deepEqual(calls, [V1, V2, V3, V4, V5], 'sorted by fingerprint, not by the book');
  assert.deepEqual(o.st.clears, [opened]);
  assert.equal(o.st.mark?.[0], 'c', 'nothing owed now');
});

test('W3 a stop after two runs: the next look goes on from the third and the lap ends there (short visits add up)', async () => {
  const o = store(); o.st.owe();
  const { f, s, calls } = filler(o);
  s.onRun = (v) => { if (v === V2) s.locked = true; };
  await f.look();
  assert.deepEqual(calls, [V1, V2]);
  assert.equal(o.st.mark?.[0], 'o', 'still owed');
  s.locked = false; s.onRun = null; calls.length = 0;
  await f.look();
  assert.deepEqual(calls, [V3, V4, V5], 'goes on from the place, not from the start');
  assert.equal(o.st.mark?.[0], 'c');
});

test('W4 a viewer whose run throws: the others still run, the mark stays, the lap begins again at that viewer', async () => {
  const o = store(); o.st.owe();
  const { f, s, calls } = filler(o);
  s.runs.set(V2, ['throw']);
  await f.look();
  assert.deepEqual(calls, [V1, V2, V3, V4, V5], 'a throw does not stop the walk');
  assert.equal(o.st.mark?.[0], 'o', 'not cleared');
  assert.deepEqual(o.st.clears, []);
  assert.equal(o.st.lap.lap?.start, V2, 'the lap must come round past viewer 2 again');
  assert.equal(o.st.lap.lap?.last, V5, 'the viewers after the throw moved the place on');
});

test('W5 a new mark during a lap: the clear loses, one more lap runs, then the newer mark is cleared', async () => {
  const o = store(); const first = o.st.owe();
  const { f, s, calls } = filler(o);
  let newer = '';
  s.onRun = (v) => { if (v === V3 && !newer) newer = o.st.owe(); };
  await f.look();
  assert.equal(o.st.clears[0], first, 'the first clear used the opened value and lost');
  assert.equal(o.st.clears.at(-1), newer, 'the newer mark is cleared by its own lap');
  assert.equal(o.st.mark?.[0], 'c');
  for (const v of V) assert.ok(calls.lastIndexOf(v) > calls.indexOf(V3), `${v} ran after the new mark`);
});

test('W6 a missing mark row: a fresh owed value is written first, then the walk runs and clears it', async () => {
  const o = store();
  const { f, calls } = filler(o);
  await f.repair();
  assert.equal(o.st.renews, 1);
  assert.deepEqual(calls, [V1, V2, V3, V4, V5]);
  assert.equal(o.st.mark?.[0], 'c');
});

test('W9 clear is called only with the value this walk opened, never with one it peeked later', async () => {
  const o = store(); const first = o.st.owe();
  const { f, s } = filler(o);
  let seen = 0;
  s.onRun = () => { if (seen++ === 1) o.st.owe(); };
  await f.look();
  assert.equal(o.st.clears[0], first);
});

test('W11 viewer 2 throws, the app restarts (a new filler on the same rows), viewer 2 works: it runs before the mark clears', async () => {
  const o = store(); o.st.owe();
  const a = filler(o);
  a.s.runs.set(V2, ['throw']);
  await a.f.look();
  assert.equal(o.st.mark?.[0], 'o');
  const b = filler(o);
  await b.f.repair();
  assert.ok(b.calls.includes(V2), 'viewer 2 runs again after the restart');
  assert.equal(o.st.mark?.[0], 'c', 'cleared only after viewer 2 was done');
});

test('W12 a lap done up to viewer 3, then a new mark: viewer 3 runs again before the clear', async () => {
  const o = store(); const old = o.st.owe();
  o.st.lap = { raw: 'l0', lap: { mark: old, start: V1, last: V3 } };
  const fresh = o.st.owe();
  const { f, calls } = filler(o);
  await f.look();
  assert.deepEqual(calls, [V4, V5, V1, V2, V3], 'from after the place, round to the start, and the start itself runs');
  assert.deepEqual(o.st.clears, [fresh]);
});

test('W13 one viewer, a second mark: that viewer runs again', async () => {
  const o = store(); const old = o.st.owe();
  o.st.lap = { raw: 'l0', lap: { mark: old, start: V1, last: V1 } };
  o.st.owe();
  const { f, calls } = filler(o, [V1]);
  await f.look();
  assert.deepEqual(calls, [V1]);
  assert.equal(o.st.mark?.[0], 'c');
});

test('W14 the start viewer left the book mid-lap: the lap still ends', async () => {
  const o = store(); const m = o.st.owe();
  o.st.lap = { raw: 'l0', lap: { mark: m, start: V3, last: V3 } };
  const { f, calls } = filler(o, [V1, V2, V4, V5]);
  await f.look();
  assert.deepEqual(calls, [V4, V5, V1, V2]);
  assert.deepEqual(o.st.clears, [m]);
});

test('W15 a run that ends at its round limit with letters waiting counts as a throw: the mark stays, the lap begins again there', async () => {
  const o = store(); o.st.owe();
  const { f, s } = filler(o);
  s.runs.set(V2, ['wait']);
  await f.look();
  assert.equal(o.st.mark?.[0], 'o');
  assert.deepEqual(o.st.clears, []);
  assert.equal(o.st.lap.lap?.start, V2);
});

test('W16 a lap half done and a change that wrote no mark for viewer 1: the unlock renews, so viewer 1 runs before the clear', async () => {
  const o = store(); const m = o.st.owe();
  o.st.lap = { raw: 'l0', lap: { mark: m, start: '', last: V3 } };
  const { f, calls } = filler(o);
  await f.repair();
  assert.ok(calls.includes(V1), 'viewer 1 is run at this unlock, not at the next');
  assert.equal(o.st.renews, 1, 'renewed although the mark was owed');
  assert.equal(o.st.mark?.[0], 'c');
});

test('W17 an unlock walk stopped after viewer 2, a look carries it on: viewers 3 to 5 get their row opened and their ASK too', async () => {
  const o = store();
  const { f, s } = filler(o);
  s.onRun = (v) => { if (v === V2) s.locked = true; };
  await f.repair();
  s.locked = false; s.onRun = null; s.rows.length = 0;
  await f.look();
  for (const v of [V3, V4, V5]) {
    assert.ok(s.rows.includes(`open ${v}`), `row of ${v.slice(0, 4)} opened`);
    assert.ok(s.rows.includes(`ask ${v}`), `ASK for ${v.slice(0, 4)}`);
  }
  assert.ok(!s.rows.includes(`open ${V1}`), 'viewer 1 had it at the unlock: not again');
});

test('W18 one lap clears a mark the unlock renewed, and the next look runs nobody', async () => {
  const o = store(); o.st.owe();
  const { f, s, calls } = filler(o);
  await f.repair();
  assert.equal(o.st.mark?.[0], 'c', 'cleared with the value renew returned');
  calls.length = 0; const reads = s.viewerReads;
  await f.look();
  assert.deepEqual(calls, []);
  assert.equal(s.viewerReads, reads);
});

test('W19 a lap with a viewer not done waits a minute before the next look walks; a new mark ends the wait', async () => {
  const o = store(); o.st.owe();
  const { f, s, calls } = filler(o);
  s.runs.set(V2, ['throw', 'throw', 'throw']);
  await f.look();
  calls.length = 0;
  s.now += 30_000;
  await f.look();
  assert.deepEqual(calls.filter((v) => v !== V2), [], 'within the minute: no walk (viewer 2 may have its own retry)');
  s.now += 31_000;
  await f.look();
  assert.ok(calls.includes(V1), 'after the minute the lap comes round again');
  calls.length = 0;
  s.now += 60_000;
  await f.look();
  assert.deepEqual(calls.filter((v) => v !== V2), [], 'the wait doubled to two minutes');
  o.st.owe();
  await f.look();
  assert.ok(calls.includes(V1), 'a new mark ends the wait at once');
});

test('W7 two looks and a nudge at once: one walk, no viewer runs twice at the same time, and the lap still ends', async () => {
  // The lap row already stands for this mark, so no walk is stopped by losing its first write: only the one-walk rule keeps them apart.
  const o = store(); const m = o.st.owe();
  o.st.lap = { raw: 'l0', lap: { mark: m, start: '', last: '' } };
  const { f, s, calls } = filler(o);
  const busy = new Set<string>();
  let twice = 0;
  s.onRunAsync = async (v) => {
    if (busy.has(v)) twice++;
    busy.add(v);
    await new Promise((r) => setImmediate(r));
    busy.delete(v);
  };
  await Promise.all([f.look(), f.look(), f.nudge({ kind: 'shown' })]);
  assert.equal(twice, 0, 'no viewer ran twice at once');
  for (const v of V) assert.ok(calls.includes(v), `${v.slice(0, 4)} ran`);
  assert.equal(o.st.mark?.[0], 'c', 'the lap ended and cleared');
});

test('W8 at an unlock a viewer with a waiting letter runs first, by a normal run, before any row is opened or any other viewer runs', async () => {
  const o = store(); o.st.owe();
  const { f, s, calls } = filler(o);
  s.waiting = [V4];
  let openedBefore = -1;
  s.onRun = (v) => { if (v === V4 && openedBefore < 0) openedBefore = s.rows.length; };
  await f.repair();
  assert.equal(calls[0], V4, 'the waiting letter goes first');
  assert.equal(openedBefore, 0, 'no row was opened and nobody asked before it');
  assert.equal(o.st.mark?.[0], 'c', 'the walk still ran and cleared');
  assert.deepEqual(calls.slice(1).sort(), [...V].sort(), 'then everybody, viewer 4 included, in the walk');
});

test('W6b a look that finds no mark row writes a fresh owed value, then walks and clears it', async () => {
  const o = store();
  const { f, calls } = filler(o);
  await f.look();
  assert.equal(o.st.renews, 1);
  assert.deepEqual(calls, [V1, V2, V3, V4, V5]);
  assert.equal(o.st.mark?.[0], 'c');
});

test('W4b after the wait, the lap comes round past the viewer that threw: it runs again before the mark clears', async () => {
  const o = store(); o.st.owe();
  const { f, s, calls } = filler(o);
  s.runs.set(V2, ['throw']);
  await f.look();
  calls.length = 0;
  s.now += 61_000;
  // Viewer 2's own retry (the marks, before the walk) throws again; only the walk's run of viewer 2 works.
  s.runs.set(V2, ['throw']);
  await f.look();
  assert.equal(calls.filter((v) => v === V2).length, 2, 'the retry, then the walk itself runs viewer 2 again');
  assert.equal(o.st.mark?.[0], 'c', 'cleared after that');
});

// ── a read or a write that fails ──
test('P1 the book cannot be read once, at an owed look: the next look walks (the mark has not changed)', async () => {
  const o = store(); o.st.owe(); const { f, s, calls } = filler(o); s.failBook = 1;
  await f.look().catch(() => {});
  assert.deepEqual(calls, [], 'control: nobody ran');
  s.now += 3_600_000; await f.look();
  assert.deepEqual(calls, [V1, V2, V3, V4, V5]); assert.equal(o.st.mark?.[0], 'c');
});

test('P2 another tab wrote the place between this walk\'s read and its first write: the next look walks', async () => {
  const o = store(); o.st.owe(); let once = true; const real = o.ports;
  o.ports = () => { const p = real(); return { ...p, async readLap() { const r = await p.readLap(); if (once) { once = false; o.st.lap = { raw: 'other', lap: null }; } return r; } }; };
  const { f, s, calls } = filler(o);
  await f.look(); assert.deepEqual(calls, [], 'control: lost');
  s.now += 3_600_000; await f.look();
  assert.deepEqual(calls, [V1, V2, V3, V4, V5]);
});

test('P3 a nudge whose cause wrote no mark still runs everybody, as today', async () => {
  const o = store(); o.st.done(); const { f, calls } = filler(o);
  await f.nudge({ kind: 'shown' }); assert.deepEqual(calls, [V1, V2, V3, V4, V5]);
  calls.length = 0; await f.nudge({ kind: 'shown' }); assert.deepEqual(calls.slice().sort(), V, 'and the next one too');
});

test('P4 such a nudge while a walk is running: one more lap after it', async () => {
  const o = store(); o.st.owe(); const { f, s, calls } = filler(o); let second: Promise<void> | null = null;
  s.onRun = (v) => { if (v === V3 && !second) second = f.nudge({ kind: 'shown' }); };
  await f.look(); await second;
  for (const v of V) assert.ok(calls.lastIndexOf(v) > calls.indexOf(V3), `${v} ran after the nudge`);
});

test('P5 the waiting rows cannot be read at an unlock: everybody is walked all the same', async () => {
  const o = store(); o.st.done(); const { f, s, calls } = filler(o); s.failWaiting = true;
  await f.repair(); assert.deepEqual(calls, [V1, V2, V3, V4, V5]);
});

test('P6 CONTROL a look with nothing owed after all this reads nothing', async () => {
  const o = store(); o.st.done(); const { f, s, calls } = filler(o);
  await f.nudge({ kind: 'shown' }); calls.length = 0; const n = s.viewerReads;
  await f.look(); await f.look(); assert.deepEqual(calls, []); assert.equal(s.viewerReads, n);
});

test('P7 a book that stays unreadable: the looks wait between two tries, and an unlock tries at once', async () => {
  const o = store(); o.st.owe(); const { f, s, calls } = filler(o); s.failBook = 99;
  for (let i = 0; i < 5; i++) { await f.look().catch(() => {}); s.now += 5_000; }
  assert.equal(s.viewerReads, 1, 'one try in 25 seconds');
  s.failBook = 0; await f.repair(); assert.deepEqual(calls, [V1, V2, V3, V4, V5]);
});

// ── the stricter store: its ports belong to the session they were made in ──
function rig() {
  let n = 0;
  const w = { mark: `o${++n}` as string | null, lapRaw: null as string | null, lap: null as KnowLap | null, renews: 0, session: 1, locked: false, calls: [] as string[], onRun: null as null | ((v: string) => Promise<void>), fail: new Set<string>(), at: 1_000_000, breakRenew: 0, breakLap: 0, lapReads: 0 };
  const ports = () => {
    const mine = w.session; // pinned, as createKnowOwedPorts pins its snapshot
    const live = () => { if (w.locked || w.session !== mine) throw new Error('session ended'); };
    return {
      async peek() { live(); return w.mark; },
      async open(raw: string | null) { live(); return raw === null ? null : { owed: raw[0] === 'o', mark: raw }; },
      async renew(raw: string | null) { live(); if (w.breakRenew-- > 0) throw new Error('store failed'); if (w.mark !== raw) return null; w.renews++; w.mark = `o${++n}`; return w.mark; },
      async clear(raw: string) { live(); if (w.mark !== raw) return false; w.mark = `c${++n}`; return true; },
      async readLap() { live(); w.lapReads++; if (w.breakLap-- > 0) throw new Error('store failed'); return { raw: w.lapRaw, lap: w.lap && { ...w.lap } }; },
      async writeLap(raw: string | null, lap: KnowLap) { live(); if (w.lapRaw !== raw) return null; w.lap = { ...lap }; w.lapRaw = `l${++n}`; return w.lapRaw; },
    };
  };
  const f = createKnowFiller({
    sender: { async run(v: string) { w.calls.push(v); await w.onRun?.(v); if (w.fail.has(v)) throw new Error('send failed'); return { waiting: false }; } },
    receiver: { async openKnowRow() { return 'open' as const; }, async forgetKnowPeer() {}, async askForEmptyKnowRows() {} },
    unlocked: () => !w.locked, async viewers() { return [...V]; }, async latched() { return true; }, async forgetRow() {}, async pause() {},
    digest: { clock: { async read() { return null; }, async write() {} }, now: () => 1_000_000, session: () => w.session },
    owed: ports, now: () => w.at,
  } as unknown as Parameters<typeof createKnowFiller>[0]);
  return { w, f };
}
const tick = async (k = 20) => { for (let i = 0; i < k; i++) await Promise.resolve(); };

test('L0 CONTROL: an unlock with no walk running renews once and runs everybody', async () => {
  const { w, f } = rig();
  await f.repair();
  assert.equal(w.renews, 1);
  assert.deepEqual(w.calls, V);
  assert.equal(w.mark?.[0], 'c');
});

test('L1 a lock and an unlock while a look walks: the unlock still renews and runs everybody', async () => {
  const { w, f } = rig();
  let unlock: Promise<void> | null = null;
  w.onRun = async (v) => {
    if (v !== V2 || unlock) return;
    w.session += 1; // locked and unlocked again under the walk
    unlock = f.repair();
    await tick(); // the unlock joins the walk
  };
  await f.look();
  assert.ok(unlock);
  await unlock;
  await tick(200);
  assert.equal(w.renews, 1, 'the unlock renewed the mark');
  assert.deepEqual([...new Set(w.calls.slice(2))].sort(), V, 'everybody ran after the unlock');
});

test('L2 what the next look does after L1: everybody has run since the unlock when the mark clears', async () => {
  const { w, f } = rig();
  let unlock: Promise<void> | null = null;
  w.onRun = async (v) => { if (v === V2 && !unlock) { w.session += 1; unlock = f.repair(); await tick(); } };
  await f.look(); await unlock; await f.look();
  assert.equal(w.mark?.[0], 'c', 'CONTROL: the mark is cleared by now');
  assert.deepEqual([...new Set(w.calls.slice(2))].sort(), V, 'everybody ran after the unlock before it cleared');
});

test('N1 a nudge that wrote no mark, during a lap in which somebody failed: everybody runs after it', async () => {
  const { w, f } = rig();
  let nudge: Promise<void> | null = null; let from = 0;
  w.fail.add(V2);
  w.onRun = async (v) => {
    if (v === V2) return;
    if (v === V4 && !nudge) { from = w.calls.length; w.fail.clear(); nudge = f.nudge({ kind: 'shown' }); await tick(); }
  };
  await f.look(); await nudge;
  assert.deepEqual([...new Set(w.calls.slice(from))].sort(), V, 'everybody ran after the nudge');
});

/** Leaves an old lap behind: V2 failed, everybody else ran; the rest of that lap is V1 and V2 only. */
async function oldLap() {
  const r = rig();
  r.w.fail.add(V2);
  await r.f.look();
  assert.deepEqual([r.w.lap?.start, r.w.lap?.last], [V2, V5], 'CONTROL: the old lap ends at V2');
  r.w.fail.clear();
  r.w.at += 2 * 60 * 60 * 1000;
  r.w.calls.length = 0;
  return r;
}
const ran = (w: { calls: string[] }) => [...new Set(w.calls)].sort();

test('K0 CONTROL: a nudge after the old lap runs everybody', async () => {
  const { w, f } = await oldLap();
  await f.nudge({ kind: 'shown' });
  assert.deepEqual(ran(w), V);
});

test('K1 a nudge whose walk fails before its lap is stored: everybody runs before the mark clears', async () => {
  const { w, f } = await oldLap();
  w.breakLap = 1;
  await f.nudge({ kind: 'shown' }).catch(() => {});
  assert.deepEqual(w.calls, [], 'CONTROL: it failed before anybody ran');
  w.at += 2 * 60 * 60 * 1000;
  await f.look();
  assert.equal(w.mark?.[0], 'c', 'CONTROL: the mark is cleared');
  assert.deepEqual(ran(w), V);
});

test('K2 an unlock whose renew fails once: the next look still renews and runs everybody', async () => {
  const { w, f } = await oldLap();
  w.breakRenew = 1;
  await f.repair().catch(() => {});
  assert.equal(w.renews, 0, 'CONTROL: nothing was renewed');
  w.calls.length = 0;
  w.at += 2 * 60 * 60 * 1000;
  await f.look();
  assert.equal(w.mark?.[0], 'c', 'CONTROL: the mark is cleared');
  assert.deepEqual(ran(w), V);
  assert.equal(w.renews, 1);
});

test('K3 what stays asked for does not beat the wait: looks right after the failure do not try again', async () => {
  const { w, f } = await oldLap();
  w.breakLap = 9;
  await f.nudge({ kind: 'shown' }).catch(() => {});
  const n = w.lapReads;
  await f.look(); await f.look();
  assert.equal(w.lapReads, n);
});
