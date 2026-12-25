// Run: npx tsx --test src/lib/trust/know-engine.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { dhPsiX25519 } from './know-scheme';
import { decodeKnowCell, encodeKnowCell, KNOW_POINTS_PER_CELL } from './know-batch';
import { BUCKET_MAX, bucketFor, createKnowEngine, knowCandidates, DAY_MS, DELTA_BURST, DELTA_POINT_CAP, emptyRow, HOUR_MS, MAX_DEFERRED, memoryKnowRunStore, NUDGE_BURST, POINT_WINDOW_MS, RUN_EXPIRY_MS, type KnowEngineDeps, type OverlapKind } from './know-engine';

const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fp = (i: number) => i.toString(16).padStart(64, '0');
const A = fp(0xa), B = fp(0xb);
/** A test token for a person: 32 fixed bytes derived from the id, so two test phones hold the same one unless a test says otherwise. */
const tok = (id: string) => new Uint8Array(createHash('sha256').update(`test token of ${id}`).digest());

type Side = ReturnType<typeof side>;
function side(owner: string, book: string[], o: Partial<KnowEngineDeps> = {}) {
  const store = memoryKnowRunStore();
  const sent: { peer: string; payloads: Uint8Array[] }[] = [];
  const overlaps: { peer: string; overlap: string[]; kind: OverlapKind }[] = [];
  const clock = { t: 10 * DAY_MS };
  const calls: string[] = [];
  const deps: KnowEngineDeps = {
    owner, scheme: dhPsiX25519, rng, now: () => clock.t,
    isLatched: async () => { calls.push('latch'); return false; },
    isLinked: async () => { calls.push('linked'); return true; },
    inRevealSet: async () => { calls.push('reveal'); return true; },
    knowInputFor: async () => ({ kind: 'real', contacts: book }),
    tokenFor: async (person) => tok(person),
    bookSize: async () => book.length,
    send: async (peer, payloads) => { sent.push({ peer, payloads }); },
    store, orderKey: rng(32), firstWavePairsPerDay: Infinity, fullRefreshMs: 30 * DAY_MS,
    ...o,
  };
  const engine = createKnowEngine(deps);
  engine.onOverlap(async (peer, overlap, kind) => { overlaps.push({ peer, overlap, kind }); });
  return { engine, store, sent, overlaps, clock, calls, deps };
}

/** Deliver everything `from` sent to `to` (as `peer`), until both are quiet. */
async function pump(x: Side, xId: string, y: Side, yId: string) {
  for (let round = 0; round < 6; round++) {
    const a = x.sent.splice(0), b = y.sent.splice(0);
    if (!a.length && !b.length) return;
    for (const s of a) for (const p of s.payloads) await y.engine.receive(xId, p);
    for (const s of b) for (const p of s.payloads) await x.engine.receive(yId, p);
  }
}

const shared = [fp(1), fp(2), fp(3)];
// Both books hold both ends of the pair (a contact book can list its own owner, e.g. an imported card): neither end may ever be a candidate.
const bookA = [...shared, fp(10), fp(11), A, B];
const bookB = [...shared, fp(20), A, B];
// Over 64 entries, so a whole-book run is a FULL run (a run of 64 points or fewer is judged a delta by size).
const pad = Array.from({ length: 100 }, (_, i) => fp(0x5000 + i));
const fullA = [...bookA, ...pad], fullB = [...bookB, ...pad];
const sharedFull = [...shared, ...pad].sort();

test('E7 a run each way: each side learns the shared contacts from its OWN run only; the peers themselves are never candidates', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: shared, kind: 'full' }]);
  assert.deepEqual(b.overlaps, [], 'the responder learns nothing');
  assert.equal(await b.engine.start(A, 'full'), 'started');
  await pump(a, A, b, B);
  assert.deepEqual(b.overlaps, [{ peer: A, overlap: shared, kind: 'full' }]);
  assert.equal(await a.engine.runState(B, false), 'done');
});

test('E1 eligibility order: the latch is read first; unknown latch, not linked, not in the reveal set or a throwing port = no run and no cells', async () => {
  const a = side(A, bookA);
  await a.engine.start(B, 'full');
  assert.deepEqual(a.calls.slice(0, 3), ['latch', 'linked', 'reveal']);
  for (const o of [
    { isLatched: async () => null }, { isLatched: async () => true }, { isLinked: async () => false },
    { inRevealSet: async () => false }, { isLinked: async () => { throw new Error('x'); } },
  ] as Partial<KnowEngineDeps>[]) {
    const s = side(A, bookA, o);
    assert.equal(await s.engine.start(B, 'full'), 'not-eligible');
    assert.equal(s.sent.length, 0);
  }
  const unlatchedFirst = side(A, bookA, { isLatched: async () => null, isLinked: async () => { throw new Error('must not be read'); } });
  assert.equal(await unlatchedFirst.engine.start(B, 'full'), 'not-eligible');
});

test('E1b the responder checks eligibility too: an unlinked responder sends nothing back', async () => {
  const a = side(A, bookA), b = side(B, bookB, { isLinked: async () => false });
  await a.engine.start(B, 'full');
  await pump(a, A, b, B);
  assert.deepEqual(a.overlaps, []);
  assert.equal(await a.engine.runState(B, false), 'running');
});

test('E3 bucket: a full, reduced or filler set sends the same number of points (the WHOLE book\'s power-of-two bucket); a filler run finds nothing', async () => {
  const big = Array.from({ length: 300 }, (_, i) => fp(1000 + i));
  const count = async (o: Partial<KnowEngineDeps>) => {
    const s = side(A, big, o);
    await s.engine.start(B, 'full');
    return s.sent.flatMap((x) => x.payloads).reduce((n, p) => { const c = decodeKnowCell(p); return n + (c.kind === 'cell' ? c.points.length : 0); }, 0);
  };
  assert.equal(bucketFor(300), 512);
  assert.equal(await count({}), 512);
  assert.equal(await count({ knowInputFor: async () => ({ kind: 'real', contacts: big.slice(0, 5) }) }), 512);
  assert.equal(await count({ knowInputFor: async () => ({ kind: 'filler' }) }), 512);
  assert.deepEqual([bucketFor(1), bucketFor(64), bucketFor(65), bucketFor(1000), bucketFor(1500), bucketFor(2048), bucketFor(2049)], [64, 64, 128, 1024, 2048, 2048, null]);
  const filler = side(A, bookA, { knowInputFor: async () => ({ kind: 'filler' }) }), b = side(B, bookB);
  await filler.engine.start(B, 'full');
  await pump(filler, A, b, B);
  assert.deepEqual(filler.overlaps, [{ peer: B, overlap: [], kind: 'full' }]);
});

test('E4 the initiate stream is sorted by value (wire order says nothing about book order)', async () => {
  const a = side(A, Array.from({ length: 100 }, (_, i) => fp(500 + i)));
  await a.engine.start(B, 'full');
  const hexes = a.sent.flatMap((x) => x.payloads).flatMap((p) => { const c = decodeKnowCell(p); return c.kind === 'cell' ? c.points.map((q) => Buffer.from(q).toString('hex')) : []; });
  assert.deepEqual(hexes, [...hexes].sort());
});

test('E5 a run completes only when every cell is in: a missing answer cell leaves it running; E16 expiry counts from the last PHONE ack', async () => {
  const big = Array.from({ length: 600 }, (_, i) => fp(2000 + i));
  const a = side(A, [...big, fp(1)]), b = side(B, [...big.slice(0, 300), fp(1)]);
  await a.engine.start(B, 'full');
  for (const s of a.sent.splice(0)) for (const p of s.payloads) await b.engine.receive(A, p);
  const back = b.sent.splice(0).flatMap((s) => s.payloads);
  assert.ok(back.length > 2);
  for (const p of back.slice(0, -1)) await a.engine.receive(B, p);
  assert.equal(await a.engine.runState(B, false), 'running');
  a.clock.t += RUN_EXPIRY_MS - DAY_MS;
  await a.engine.phoneAcked(B);
  a.clock.t += RUN_EXPIRY_MS - DAY_MS; // 26 days after start, 13 after the last phone ack: still open
  assert.equal(await a.engine.expire(B), false);
  await a.engine.receive(B, back[back.length - 1]);
  assert.equal(a.overlaps.length, 1);
  assert.equal(a.overlaps[0].overlap.length, 301);
  const c = side(A, bookA);
  await c.engine.start(B, 'full');
  c.clock.t += RUN_EXPIRY_MS + 1;
  assert.equal(await c.engine.expire(B), true);
  assert.equal(await c.engine.runState(B, false), 'none');
});

test('E6 a refused point in a received cell drops it: the decoder refuses, nothing is answered', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'full');
  const p = a.sent.splice(0)[0].payloads[0].slice();
  p.fill(0, 28, 60); // the first point becomes the identity
  assert.equal(await b.engine.receive(A, p), 'ignored');
  assert.equal(b.sent.length, 0);
});

test('E12 responder caps (C1-i): a second full run within 14 days gets no cells; a run of 64 points or fewer counts as a delta; the counters are in the row', async () => {
  const many = Array.from({ length: 100 }, (_, i) => fp(3000 + i)); // over 64 points: the responder judges kind by SIZE, never by a declared kind
  const a = side(A, [...bookA, ...many]), b = side(B, [...bookB, ...many]);
  await a.engine.start(B, 'full');
  await pump(a, A, b, B);
  assert.equal(a.overlaps.length, 1);
  await a.engine.start(B, 'full');
  for (const s of a.sent.splice(0)) for (const p of s.payloads) assert.notEqual(await b.engine.receive(A, p), 'answered');
  assert.equal(b.sent.length, 0, 'full run inside 14 days: nothing');
  const row = await b.store.get(A);
  assert.ok(row && row.caps.lastFullAt !== null && row.caps.deltas.length === 0);
  assert.deepEqual(row.caps.points, [], 'a full run never charges the delta point window (else two big full runs would make every add wait)');
  const small = side(A, bookA), bsmall = side(B, bookB);
  await small.engine.start(B, 'full');
  await pump(small, A, bsmall, B);
  assert.ok((await bsmall.store.get(A))!.caps.deltas.length === 1, 'a run of 64 points or fewer counts as a delta (size rule)');
});

test('E17 a re-delivered session gets the STORED answer and is not charged; E17b the same id with one point changed gets nothing', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'full');
  const initiate = a.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of initiate) await b.engine.receive(A, p);
  const first = b.sent.splice(0).flatMap((s) => s.payloads).map((p) => Buffer.from(p).toString('hex'));
  const caps = JSON.stringify((await b.store.get(A))!.caps);
  for (const p of initiate) await b.engine.receive(A, p);
  const again = b.sent.splice(0).flatMap((s) => s.payloads).map((p) => Buffer.from(p).toString('hex'));
  assert.deepEqual(again, first);
  assert.equal(JSON.stringify((await b.store.get(A))!.caps), caps, 'not charged twice');
  const d = decodeKnowCell(initiate[0]);
  assert.equal(d.kind, 'cell');
  if (d.kind !== 'cell') return;
  const swapped = encodeKnowCell({ ...d, points: [dhPsiX25519.filler(rng), ...d.points.slice(1)] });
  for (const p of [swapped, ...initiate.slice(1)]) await b.engine.receive(A, p);
  assert.equal(b.sent.length, 0);
  assert.equal(JSON.stringify((await b.store.get(A))!.caps), caps);
});

test('E18 instant deltas: a pair with additions is due at once, again later the same day; the first wave honours the pairs-per-day budget', async () => {
  const peers = Array.from({ length: 10 }, (_, i) => fp(0x100 + i));
  const wave = side(A, bookA, { firstWavePairsPerDay: 3 });
  assert.equal((await wave.engine.due(peers, new Map(), 0)).length, 3);
  assert.equal((await wave.engine.due(peers, new Map(), 3)).length, 0);
  const fast = side(A, bookA, { firstWavePairsPerDay: Infinity });
  assert.equal((await fast.engine.due(peers, new Map(), 0)).length, 10);
  const inst = side(A, bookA), b = side(B, bookB);
  assert.deepEqual(await inst.engine.due([B], new Map([[B, [fp(1)]]]), 0), [{ peer: B, kind: 'full' }], 'no delta before the first full run');
  await inst.engine.start(B, 'full');
  await pump(inst, A, b, B);
  assert.deepEqual(await inst.engine.due([B], new Map([[B, [fp(1)]]]), 0), [{ peer: B, kind: 'delta' }]);
  await inst.engine.start(B, 'delta', [fp(1)]);
  assert.deepEqual(await inst.engine.due([B], new Map([[B, [fp(2)]]]), 0), [], 'not while a run is open');
  await pump(inst, A, b, B);
  assert.deepEqual(await inst.engine.due([B], new Map([[B, [fp(2)]]]), 0), [{ peer: B, kind: 'delta' }], 'the next add the same day goes at once');
});

test('E19 BURST CAP (C1-ii): 10 delta runs in one hour: 6 answered at once, 4 deferred and answered after the hour, none dropped', async () => {
  // B's book is large (bucket 512), so 10 x 64 points stay inside the 30-day probing budget (2 x bucket): only the burst cap acts here.
  const a = side(A, bookA), b = side(B, [...bookB, ...Array.from({ length: 300 }, (_, i) => fp(4000 + i))]);
  const answered = () => b.sent.splice(0).length;
  const results: string[] = [];
  for (let i = 0; i < 10; i++) {
    await a.engine.start(B, 'delta', [fp(1)]);
    for (const s of a.sent.splice(0)) for (const p of s.payloads) results.push(await b.engine.receive(A, p));
    for (const s of b.sent.splice(0)) for (const p of s.payloads) await a.engine.receive(B, p);
    if ((await a.store.get(B))?.out) { a.clock.t += RUN_EXPIRY_MS + 1; await a.engine.expire(B); a.clock.t -= RUN_EXPIRY_MS + 1; } // a deferred run stays open on A: close it to start the next
    a.clock.t += 60_000; b.clock.t += 60_000;
  }
  assert.equal(results.filter((r) => r === 'answered').length, 6);
  assert.equal(results.filter((r) => r === 'deferred').length, 4);
  assert.equal((await b.store.get(A))!.deferred.length, 4);
  assert.equal(await b.engine.drainDeferred(A), 0, 'still inside the hour');
  assert.equal(answered(), 0);
  b.clock.t += 3_600_000;
  assert.equal(await b.engine.drainDeferred(A), 4, 'after the hour, all four, in order');
  assert.equal(answered(), 4);
  assert.equal((await b.store.get(A))!.deferred.length, 0);
});

test('E12b DELTA CAP (C1-i): deltas have their own 30-day point cap; one past it waits (deferred, counter unmoved) and is answered when the window frees', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  const step = () => { a.clock.t += HOUR_MS; b.clock.t += HOUR_MS; }; // one an hour: only the 30-day cap acts here, never the burst cap
  for (let i = 0; i < DELTA_POINT_CAP / 64; i++) {
    step();
    await a.engine.start(B, 'delta', [fp(1)]);
    await pump(a, A, b, B);
  }
  assert.equal(a.overlaps.length, DELTA_POINT_CAP / 64);
  step();
  const caps = JSON.stringify((await b.store.get(A))!.caps);
  await a.engine.start(B, 'delta', [fp(1)]);
  const got: string[] = [];
  for (const s2 of a.sent.splice(0)) for (const p of s2.payloads) got.push(await b.engine.receive(A, p));
  assert.equal(got.at(-1), 'deferred');
  assert.equal(b.sent.length, 0);
  assert.equal(JSON.stringify((await b.store.get(A))!.caps), caps, 'nothing charged while it waits');
  b.clock.t += POINT_WINDOW_MS;
  assert.equal(await b.engine.drainDeferred(A), 1, 'answered once the window frees, never lost');
});

test('K-ASYM a big-book initiator (bucket 512) and a small-book responder (bucket 64) complete Know: full runs are counted by runs, not by my bucket', async () => {
  const big = [...shared, ...Array.from({ length: 400 }, (_, i) => fp(0x1000 + i))];
  const a = side(A, big), b = side(B, bookB);
  assert.equal(bucketFor(big.length), 512);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: shared, kind: 'full' }]);
  await b.engine.start(A, 'full');
  await pump(b, B, a, A);
  assert.deepEqual(b.overlaps, [{ peer: A, overlap: shared, kind: 'full' }], 'and the other way');
});

test('K-NUDGE2 every nudge I send lets one re-run through, however many in 30 days; a full run past BUCKET_MAX points is refused', async () => {
  const a = side(A, fullA), b = side(B, fullB);
  await a.engine.start(B, 'full'); await pump(a, A, b, B);
  for (let k = 1; k <= 3; k++) {
    b.clock.t += DAY_MS; a.clock.t += DAY_MS;
    assert.equal(await b.engine.nudge(A), 'sent'); await pump(a, A, b, B);
    assert.equal(await a.engine.start(B, 'full'), 'started'); await pump(a, A, b, B);
  }
  assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 4);
  const sid = rng(16), big = Array.from({ length: BUCKET_MAX + 1 }, () => dhPsiX25519.filler(rng));
  const fresh = side(B, bookB);
  const total = Math.ceil(big.length / KNOW_POINTS_PER_CELL);
  const cells = Array.from({ length: total }, (_, i) =>
    encodeKnowCell({ version: dhPsiX25519.version, stream: 'initiate', sessionId: sid, index: i, total, points: big.slice(i * KNOW_POINTS_PER_CELL, (i + 1) * KNOW_POINTS_PER_CELL) }));
  for (const c of cells) await fresh.engine.receive(A, c);
  assert.equal(fresh.sent.length, 0, 'over BUCKET_MAX points: nothing');
});

test('K-RACE the caps are checked again inside the write: two full runs that both pass the early read, only one is answered', async () => {
  const a = side(A, fullA), a2 = side(A, fullA);
  const store = memoryKnowRunStore();
  let hold = false, waiting = 0;
  let open: () => void = () => {};
  const gate = new Promise<void>((r) => { open = r; });
  // Once armed, the first read of each of the two answers waits until both have read: both see the row before either writes.
  const racing: typeof store = { ...store, get: async (peer) => { const r = await store.get(peer); if (hold && waiting < 2) { if (++waiting === 2) open(); await gate; } return r; } };
  const b = side(B, fullB, { store: racing });
  await a.engine.start(B, 'full'); await a2.engine.start(B, 'full');
  const one = a.sent.splice(0).flatMap((s2) => s2.payloads), two = a2.sent.splice(0).flatMap((s2) => s2.payloads);
  for (const p of one.slice(0, -1)) await b.engine.receive(A, p);
  for (const p of two.slice(0, -1)) await b.engine.receive(A, p);
  hold = true;
  const got = await Promise.all([b.engine.receive(A, one.at(-1)!), b.engine.receive(A, two.at(-1)!)]);
  assert.equal(waiting, 2, 'both answers read the row before either wrote');
  assert.deepEqual(got.sort(), ['answered', 'ignored']);
  assert.equal(b.sent.length, 1, 'one full run answered, never two inside 14 days');
});

test('K-OWNER the owner choice (first-wave pace) is required with no default; runState is local and never in a cell', async () => {
  const base = side(A, bookA).deps;
  assert.throws(() => createKnowEngine({ ...base, firstWavePairsPerDay: undefined as unknown as number }), /firstWavePairsPerDay is required/);
  assert.throws(() => createKnowEngine({ ...base, firstWavePairsPerDay: 0 }), /firstWavePairsPerDay is required/);
  const src = readFileSync(join(__dirname, 'know-engine.ts'), 'utf8');
  assert.doesNotMatch(src, /firstWavePairsPerDay\s*[:=]\s*(Infinity|\d)/, 'no default value in the engine');
  const s = side(A, bookA);
  assert.equal(await s.engine.runState(B, true), 'queued');
  assert.equal(await s.engine.runState(B, false), 'none');
  assert.equal(KNOW_POINTS_PER_CELL, 255);
});

test('E11 only know-scheme.ts imports the curve among the Know engine files', () => {
  for (const f of ['know-engine.ts', 'know-batch.ts']) {
    assert.doesNotMatch(readFileSync(join(__dirname, f), 'utf8'), /@noble\/curves/, f);
  }
});

test('E6b a responder whose reblinded stream is longer or shorter than what was sent gets the run dropped: no overlap, never an undefined entry', async () => {
  for (const change of ['drop', 'add'] as const) {
    const a = side(A, bookA), b = side(B, bookB);
    await a.engine.start(B, 'full');
    for (const s of a.sent.splice(0)) for (const p of s.payloads) await b.engine.receive(A, p);
    const back = b.sent.splice(0).flatMap((s) => s.payloads).map((p) => decodeKnowCell(p));
    for (const c of back) {
      if (c.kind !== 'cell') throw new Error('bad cell');
      const points = c.stream !== 'reblinded' ? c.points : change === 'drop' ? c.points.slice(1) : [...c.points, dhPsiX25519.filler(rng)];
      await a.engine.receive(B, encodeKnowCell({ ...c, points }));
    }
    assert.deepEqual(a.overlaps, [], change);
    assert.equal(await a.engine.runState(B, false), 'none', 'the run is closed, the pair is due again');
  }
});

test('E10 a delta run carries ONLY the additions (one 64-point batch): shared contacts that were not added are not compared again', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'delta', [fp(2), fp(99)]);
  const sent = a.sent.flatMap((s) => s.payloads).reduce((n, p) => { const c = decodeKnowCell(p); return n + (c.kind === 'cell' ? c.points.length : 0); }, 0);
  assert.equal(sent, 64);
  await pump(a, A, b, B);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: [fp(2)], kind: 'delta' }], 'fp(1) and fp(3) are shared but were not added');
});

test('N1 ONE nudge shape for every change (F1): narrow, add and widen each send an identical-shape cell with no reason; the receiver drops what it learned at once', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await b.engine.start(A, 'full');
  await pump(a, A, b, B);
  assert.deepEqual(b.overlaps.map((o) => o.kind), ['full']);
  const cells: { stream: string; len: number; points: number }[] = [];
  for (let i = 0; i < 3; i++) { // narrow X, add Y, widen Z: the engine is never told which
    assert.equal(await a.engine.nudge(B), 'sent');
    for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) {
      const c = decodeKnowCell(p);
      if (c.kind !== 'cell') throw new Error('bad');
      cells.push({ stream: c.stream, len: p.length, points: c.points.length });
      assert.equal(await b.engine.receive(A, p), 'nudged');
    }
  }
  assert.deepEqual(cells, Array(3).fill({ stream: 'nudge', len: cells[0].len, points: 1 }));
  assert.deepEqual(b.overlaps.slice(1), [{ peer: A, overlap: [], kind: 'withdrawn' }, { peer: A, overlap: [], kind: 'withdrawn' }, { peer: A, overlap: [], kind: 'withdrawn' }]);
  assert.equal(await b.engine.runState(A, false), 'none', 'due again');
  assert.deepEqual(await b.engine.due([A], new Map(), 0), [{ peer: A, kind: 'full' }]);
});

test('N2 the nudged rerun passes the 14-day cap ONCE (F3): it carries my nudge id; a second full run, or a run with an id I never sent, is refused', async () => {
  const a = side(A, fullA), b = side(B, fullB);
  await b.engine.start(A, 'full');
  await pump(a, A, b, B);
  await a.engine.nudge(B);
  for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) await b.engine.receive(A, p);
  assert.equal(await b.engine.start(A, 'full'), 'started');
  await pump(a, A, b, B);
  assert.deepEqual(b.overlaps.at(-1), { peer: A, overlap: sharedFull, kind: 'full' }, 'the rerun inside 14 days was answered');
  assert.equal((await a.store.get(B))!.nudgesOut.length, 0, 'single use');
  await b.engine.start(A, 'full');
  for (const s of b.sent.splice(0)) for (const p of s.payloads) await a.engine.receive(B, p);
  assert.equal(a.sent.length, 0, 'no nudge, inside 14 days: nothing');
  const forged = side(B, fullB);
  await forged.store.swap(A, null, { ...emptyRow(), pendingNudge: 'ab'.repeat(16) });
  await forged.engine.start(A, 'full');
  for (const s of forged.sent.splice(0)) for (const p of s.payloads) await a.engine.receive(B, p);
  assert.equal(a.sent.length, 0, 'an id I never sent opens nothing');
});

test('N3 nudges received past the burst coalesce: one waiting rerun, no extra withdraw notices; rerun maps to the seam\'s strings', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  for (let i = 0; i < NUDGE_BURST + 3; i++) {
    await a.engine.nudge(B);
    for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) await b.engine.receive(A, p);
  }
  assert.equal(b.overlaps.length, NUDGE_BURST, 'over the burst, no further notices');
  const row = (await b.store.get(A))!;
  assert.equal(row.nudgesIn.length, NUDGE_BURST);
  assert.ok(row.pendingNudge !== null);
  assert.equal(await b.engine.rerun(A), 'started');
  assert.equal(await b.engine.rerun(A), 'budget-spent', 'a run already open');
  const unlinked = side(B, bookB, { isLinked: async () => false });
  assert.equal(await unlinked.engine.rerun(A), 'not-mutual');
  assert.equal(await unlinked.engine.nudge(A), 'not-eligible');
  assert.equal(unlinked.sent.length, 0);
});

test('N4 BACKSTOP: a pair done longer ago than fullRefreshMs is due a full run again; fullRefreshMs is required, never under the 14-day spacing', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'full');
  await pump(a, A, b, B);
  assert.deepEqual(await a.engine.due([B], new Map(), 0), []);
  a.clock.t += 30 * DAY_MS + 1;
  assert.deepEqual(await a.engine.due([B], new Map(), 0), [{ peer: B, kind: 'full' }]);
  const base = side(A, bookA).deps;
  assert.throws(() => createKnowEngine({ ...base, fullRefreshMs: undefined as unknown as number }), /fullRefreshMs is required/);
  assert.throws(() => createKnowEngine({ ...base, fullRefreshMs: 13 * DAY_MS }), /fullRefreshMs is required/);
  const src = readFileSync(join(__dirname, 'know-engine.ts'), 'utf8');
  assert.doesNotMatch(src, /fullRefreshMs\s*[:=]\s*\d/, 'no default value in the engine');
});

test('K-RESTORE an honest restore on day 3 after a full run gets one answered run; two fake restores inside 14 days still get one; a new grant after 14 days', async () => {
  const a = side(A, fullA), b = side(B, fullB);
  await a.engine.start(B, 'full'); await pump(a, A, b, B);
  const tick = (ms: number) => { a.clock.t += ms; b.clock.t += ms; };
  tick(3 * DAY_MS);
  const restored = side(A, fullA); restored.clock.t = a.clock.t; // A's rows are gone after its restore
  assert.equal(await b.engine.peerRestored(A), 'granted');
  assert.equal(await restored.engine.start(B, 'full'), 'started'); await pump(restored, A, b, B);
  assert.deepEqual(restored.overlaps, [{ peer: B, overlap: sharedFull, kind: 'full' }], 'the restored phone gets its answer inside 14 days');
  tick(DAY_MS);
  assert.equal(await b.engine.peerRestored(A), 'coalesced', 'a second restore inside 14 days opens nothing new');
  const fake = side(A, fullA); fake.clock.t = a.clock.t;
  await fake.engine.start(B, 'full'); await pump(fake, A, b, B);
  assert.equal(fake.overlaps.length, 0, 'two fake restores inside 14 days: one extra run, not two');
  tick(13 * DAY_MS); // the grant opened on day 3; this is day 17
  assert.equal(await b.engine.peerRestored(A), 'granted', 'a restore 14 days after the last grant opens a new one');
});

test('K-DEFER-CAP a peer cannot grow my stored row for it: past MAX_DEFERRED waiting deltas the next is ignored and the row holds MAX_DEFERRED', async () => {
  const b = side(B, bookB);
  const results: string[] = [];
  for (let i = 0; i < DELTA_BURST + MAX_DEFERRED + 1; i++) {
    const ai = side(A, bookA); // a fresh run each time, all from A, inside one hour
    ai.clock.t = b.clock.t;
    await ai.engine.start(B, 'delta', [fp(1)]);
    for (const s2 of ai.sent.splice(0)) for (const p of s2.payloads) results.push(await b.engine.receive(A, p));
  }
  const last = results.filter((r) => r !== 'held');
  assert.equal(last.filter((r) => r === 'answered').length, DELTA_BURST);
  assert.equal(last.filter((r) => r === 'deferred').length, MAX_DEFERRED);
  assert.equal(last.at(-1), 'ignored', 'the one past the cap is ignored');
  assert.equal((await b.store.get(A))!.deferred.length, MAX_DEFERRED);
});

test('K-SELF a run never compares either end of the pair: my own card and the peer card are dropped from what I send, whatever the book holds', () => {
  const x = fp(0x77);
  assert.deepEqual(knowCandidates([A, x, B, x, 'not-a-fingerprint'], A, B), [x], 'owner, peer, duplicates and non-canonical entries all dropped');
  assert.deepEqual(knowCandidates([A], A, B), [], 'a book holding only my own card compares nothing');
  assert.deepEqual(knowCandidates([B], A, B), [], 'nor one holding only the peer');
});
