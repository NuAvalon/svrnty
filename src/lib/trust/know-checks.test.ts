// src/lib/trust/know-checks.test.ts
// CHECK POINTS: every run I start hides checks among its sent points. An honest answerer passes them and nothing changes; an answerer
// that moves points is caught, the run is withdrawn, no run of mine starts toward it until a relink, and I still answer its runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dhPsiX25519 } from './know-scheme';
import { decodeKnowCell, encodeKnowCell, type KnowCell } from './know-batch';
import { BUCKET_MAX, CHECK_POINTS, MAX_ANSWER_SENDS, MAX_CHECK_DRAWS, MAX_NUDGES_USED, bucketFor, createKnowEngine, DAY_MS, memoryKnowRunStore, type KnowEngineDeps, type OverlapKind } from './know-engine';

const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fp = (i: number) => i.toString(16).padStart(64, '0');
const A = fp(0xa), B = fp(0xb);
const tok = (id: string) => new Uint8Array(createHash('sha256').update(`test token of ${id}`).digest());

type Side = ReturnType<typeof side>;
function side(owner: string, book: string[], o: Partial<KnowEngineDeps> = {}) {
  const store = memoryKnowRunStore();
  const sent: { peer: string; payloads: Uint8Array[] }[] = [];
  const overlaps: { peer: string; overlap: string[]; kind: OverlapKind }[] = [];
  const clock = { t: 10 * DAY_MS };
  const deps: KnowEngineDeps = {
    owner, scheme: dhPsiX25519, rng, now: () => clock.t,
    isLatched: async () => false,
    isLinked: async () => true,
    inRevealSet: async () => true,
    knowInputFor: async () => ({ kind: 'real', contacts: book }),
    tokenFor: async (person) => tok(person),
    bookSize: async () => book.length,
    send: async (peer, payloads) => { sent.push({ peer, payloads }); },
    store, orderKey: rng(32), firstWavePairsPerDay: Infinity, fullRefreshMs: 30 * DAY_MS,
    ...o,
  };
  const engine = createKnowEngine(deps);
  engine.onOverlap(async (peer, overlap, kind) => { overlaps.push({ peer, overlap, kind }); });
  return { engine, store, sent, overlaps, clock };
}

/** Deliver everything each side sent to the other until both are quiet; `tamper` may rewrite what y sends to x. */
async function pump(x: Side, xId: string, y: Side, yId: string, tamper: (p: Uint8Array[]) => Uint8Array[] = (p) => p) {
  for (let round = 0; round < 6; round++) {
    const a = x.sent.splice(0), b = y.sent.splice(0);
    if (!a.length && !b.length) return;
    for (const s of a) for (const p of s.payloads) await y.engine.receive(xId, p);
    for (const s of b) for (const p of tamper(s.payloads)) await x.engine.receive(yId, p);
  }
}

/** An answerer that moves points: its whole 'reblinded' stream comes back reversed (every point at another place). */
function cellOf(p: Uint8Array): KnowCell {
  const d = decodeKnowCell(p);
  if (d.kind !== 'cell') throw new Error(`not a cell: ${d.reason}`);
  return { version: d.version, stream: d.stream, sessionId: d.sessionId, index: d.index, total: d.total, points: d.points };
}
function reversed(payloads: Uint8Array[]): Uint8Array[] {
  const cells = payloads.map(cellOf);
  const re = cells.filter((c) => c.stream === 'reblinded').sort((a, b) => a.index - b.index);
  if (re.length === 0) return payloads;
  const points = re.flatMap((c) => c.points).reverse();
  let i = 0;
  const swapped = re.map((c) => encodeKnowCell({ ...c, points: c.points.map(() => points[i++]) }));
  return [...cells.filter((c) => c.stream !== 'reblinded').map((c) => encodeKnowCell(c)), ...swapped];
}

const shared = [fp(1), fp(2), fp(3)];
const bookA = [...shared, fp(10), fp(11)];
const bookB = [...shared, fp(20)];

test('C1 an honest answer passes every check: the overlap is the shared contacts, the checks are inside the bucket, nothing is stopped', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  const out = (await a.store.get(B))!.out!;
  assert.equal(out.checks?.length, CHECK_POINTS);
  assert.equal(out.sentPoints, bucketFor(bookA.length + CHECK_POINTS), 'the checks travel inside the bucket');
  await pump(a, A, b, B);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: shared, kind: 'full' }]);
  assert.equal((await a.store.get(B))!.stopped, undefined);
});

test('C2 an answer that moves points is caught: the run is withdrawn, no run of mine starts toward that peer, and I still answer its runs', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B, reversed);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: [], kind: 'withdrawn' }], 'nothing is reported as shared, and the run is withdrawn');
  assert.equal((await a.store.get(B))!.stopped, true);
  assert.equal((await a.store.get(B))!.out, null, 'the secret went with the run');
  a.clock.t += 40 * DAY_MS;
  assert.equal(await a.engine.start(B, 'full'), 'not-eligible', 'stopped: nothing starts toward them');
  assert.equal(await b.engine.start(A, 'full'), 'started');
  await pump(b, B, a, A);
  assert.deepEqual(b.overlaps, [{ peer: A, overlap: shared, kind: 'full' }], 'their run toward me is still answered, as any other');
});

test('C3 a relink starts the row fresh: the stop goes with it', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'full');
  await pump(a, A, b, B, reversed);
  assert.equal((await a.store.get(B))!.stopped, true);
  await a.engine.relinked(B);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B);
  assert.deepEqual(a.overlaps.at(-1), { peer: B, overlap: shared, kind: 'full' });
});

test('C4 a cell of another codec version is dropped before any check: it never counts as caught', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'full');
  for (const s of a.sent.splice(0)) for (const p of s.payloads) await b.engine.receive(A, p);
  const answer = b.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of answer) {
    const c = cellOf(p);
    const wrong = encodeKnowCell({ ...c, points: [...c.points].reverse() });
    wrong[0] = (wrong[0] + 1) & 0xff; // another codec version (byte 0), with the points moved
    assert.equal(await a.engine.receive(B, wrong), 'ignored');
  }
  assert.equal((await a.store.get(B))!.stopped, undefined, 'not stopped');
  for (const p of answer) await a.engine.receive(B, p);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: shared, kind: 'full' }]);
});

test('C5 a caught run is reported withdrawn ONCE: the same last cell arriving twice at the same moment does not report it twice', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  let last: Uint8Array | null = null;
  await pump(a, A, b, B, (p) => {
    const t = reversed(p);
    if (t === p || t.length === 0) return t;
    last = t[t.length - 1];
    return t.slice(0, -1);
  });
  assert.ok(last, 'the answer came back');
  await Promise.all([a.engine.receive(B, last!), a.engine.receive(B, last!)]);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: [], kind: 'withdrawn' }]);
  assert.equal((await a.store.get(B))!.stopped, true);
});

test('C6 a random source that keeps repeating cannot hold start() in a loop: after MAX_CHECK_DRAWS draws the start is refused and nothing is written', { timeout: 20_000 }, async () => {
  const book = Array.from({ length: 10 }, (_, i) => fp(0x100 + i));
  // Only the check draws use 4-byte reads, and every check is reblinded under a new secret: fix both, and every draw names the same point.
  let checkDraws = 0;
  const repeating = (n: number) => (n === 4 ? (checkDraws++, new Uint8Array(4)) : rng(n));
  const fixed = new Uint8Array(32).fill(0x42);
  const a = side(A, book, { rng: repeating, scheme: { ...dhPsiX25519, newSecret: () => fixed.slice() } });
  assert.equal(await a.engine.start(B, 'full'), 'not-eligible');
  assert.equal(checkDraws, MAX_CHECK_DRAWS, 'it stopped at the bound, not before');
  assert.equal(a.sent.length, 0, 'nothing left');
  assert.equal(await a.store.get(B), null, 'no run row was written');
  assert.notEqual(await a.engine.runState(B, false), 'running');
});

test('G-b a stopped peer takes no place in due(): with one place a day, a stopped peer and a good one, the good one is due; a stopped peer gets no delta either', async () => {
  const P = fp(0x51), Q = fp(0x52);
  const a = side(A, [P, Q, fp(0x53)], { firstWavePairsPerDay: 1 });
  const [first] = await a.engine.due([P, Q], new Map(), 0);
  const other = first.peer === P ? Q : P;
  // Stop the peer due() ranks first, as a caught check would, with a completed full run so a delta would otherwise be due.
  assert.equal(await a.engine.start(first.peer, 'full'), 'started');
  const row = (await a.store.get(first.peer))!;
  assert.ok(await a.store.swap(first.peer, row, { ...row, out: null, stopped: true, doneFullAt: a.clock.t - 31 * DAY_MS }));
  assert.deepEqual(await a.engine.due([P, Q], new Map(), 0), [{ peer: other, kind: 'full' }]);
  assert.deepEqual(await a.engine.due([P, Q], new Map([[first.peer, [fp(0x60)]]]), 0), [{ peer: other, kind: 'full' }]);
});

/** A handler after the recording one that throws the first `n` times it is called. */
function throwsFirst(s: Side, n: number) {
  let left = n;
  s.engine.onOverlap(async () => { if (left > 0) { left--; throw new Error('the consumer failed (test)'); } });
}

test('K1 a result whose handler throws stays owed in the run row and is handed over on the next call, once; the row holds nothing owed after', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  throwsFirst(a, 1);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B).catch(() => {}); // the completing receive throws with the consumer
  assert.deepEqual((await a.store.get(B))!.reportsOwed?.map((r) => [r.kind, r.overlap]), [['full', shared]], 'owed in the closing write');
  assert.equal(await a.engine.runState(B, false), 'done');
  assert.equal(await a.engine.drainReports(B), 1);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: shared, kind: 'full' }, { peer: B, overlap: shared, kind: 'full' }], 'the throw, then the owed report');
  assert.equal((await a.store.get(B))!.reportsOwed?.length ?? 0, 0);
  assert.equal(await a.engine.drainReports(B), 0, 'once: nothing is handed over a third time');
});

test('K1 the owed report goes first on the next receive() or start(), even when that call itself has nothing to do', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  throwsFirst(a, 1);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B).catch(() => {});
  assert.equal(await a.engine.receive(B, new Uint8Array([0])), 'ignored');
  assert.equal(a.overlaps.length, 2);
  assert.equal((await a.store.get(B))!.reportsOwed?.length ?? 0, 0);
});

test('F-c a caught stop writes its withdrawn report in the same write: a handler that throws leaves it owed, the next call reports it once, and the stop stands', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  throwsFirst(a, 1);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  await pump(a, A, b, B, reversed).catch(() => {});
  const row = (await a.store.get(B))!;
  assert.equal(row.stopped, true);
  assert.deepEqual(row.reportsOwed?.map((r) => r.kind), ['withdrawn']);
  assert.equal(await a.engine.drainReports(B), 1);
  assert.deepEqual(a.overlaps.map((o) => o.kind), ['withdrawn', 'withdrawn']);
  assert.equal((await a.store.get(B))!.stopped, true);
  assert.equal(await a.engine.drainReports(B), 0);
});

test('G-c a normal completion reports only when THIS call closed the run: the same last cell arriving twice at the same moment reports the overlap once', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  let last: Uint8Array | null = null;
  await pump(a, A, b, B, (p) => {
    const re = p.filter((x) => cellOf(x).stream !== 'initiate');
    if (re.length === 0) return p;
    last = p[p.length - 1];
    return p.slice(0, -1);
  });
  assert.ok(last, 'the answer came back');
  const got = await Promise.all([a.engine.receive(B, last!), a.engine.receive(B, last!)]);
  assert.deepEqual(got.sort(), ['completed', 'ignored']);
  assert.deepEqual(a.overlaps, [{ peer: B, overlap: shared, kind: 'full' }]);
});

/** A responder whose send throws the first `n` times (the carrier refused the cells), then works. */
const bigA = [...shared, ...Array.from({ length: 150 }, (_, i) => fp(0x1000 + i))];
function failingSend(n: number) {
  const box = { left: n, sent: [] as { peer: string; payloads: Uint8Array[] }[] };
  return { box, send: async (peer: string, payloads: Uint8Array[]) => { if (box.left-- > 0) throw new Error('refused'); box.sent.push({ peer, payloads }); } };
}

test('K2 an answer whose send failed is stored unsent; the last initiate cell handed over again sends the same cells once, and the run completes', async () => {
  const f = failingSend(1);
  const a = side(A, bigA), b = side(B, bookB, { send: f.send });
  await a.engine.start(B, 'full');
  const initiate = a.sent.splice(0).flatMap((s) => s.payloads);
  assert.ok(initiate.length >= 2, 'a run of more than one initiate cell');
  for (const p of initiate) await b.engine.receive(A, p).catch(() => 'threw');
  assert.equal(f.box.sent.length, 0, 'nothing left');
  assert.ok((await b.store.get(A))!.answered[0].unsent?.length, 'stored, marked unsent');
  const caps = JSON.stringify((await b.store.get(A))!.caps);
  assert.equal(await b.engine.receive(A, initiate[initiate.length - 1]), 'answered', 'only the last cell comes again');
  assert.equal(f.box.sent.length, 1, 'the stored answer went out once');
  assert.equal((await b.store.get(A))!.answered[0].unsent, undefined, 'marked recorded');
  assert.equal(JSON.stringify((await b.store.get(A))!.caps), caps, 'not charged again');
  assert.equal(await b.engine.receive(A, initiate[initiate.length - 1]), 'held', 'once sent, one cell alone does not send it again');
  assert.equal(f.box.sent.length, 1);
  for (const s of f.box.sent) for (const p of s.payloads) await a.engine.receive(B, p);
  assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 1, 'the run completed');
  assert.deepEqual(a.overlaps[0].overlap.slice().sort(), shared.slice().sort());
});

test('K2 drainReports() also sends an answer whose send failed', async () => {
  const f = failingSend(1);
  const a = side(A, bigA), b = side(B, bookB, { send: f.send });
  await a.engine.start(B, 'full');
  for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) await b.engine.receive(A, p).catch(() => 'threw');
  assert.equal(f.box.sent.length, 0);
  await b.engine.drainReports(A);
  assert.equal(f.box.sent.length, 1, 'sent by the drain');
  assert.equal((await b.store.get(A))!.answered[0].unsent, undefined);
  await b.engine.drainReports(A);
  assert.equal(f.box.sent.length, 1, 'and only once');
});

test('K5 a nudge handed over again after its rerun started is ignored: no second withdraw, nothing pending, the rerun completes', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.nudge(B), 'sent');
  const nudge = a.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of nudge) assert.equal(await b.engine.receive(A, p), 'nudged');
  assert.equal(await b.engine.start(A, 'full'), 'started', 'the rerun goes under the nudge id');
  for (const p of nudge) assert.equal(await b.engine.receive(A, p), 'ignored', 'the same nudge again: a copy');
  assert.equal(b.overlaps.filter((o) => o.kind === 'withdrawn').length, 1, 'withdrawn once');
  assert.equal((await b.store.get(A))!.pendingNudge, null, 'nothing pending');
  await pump(b, B, a, A);
  assert.equal(b.overlaps.filter((o) => o.kind === 'full').length, 1, 'the rerun completed');
  assert.equal(b.overlaps.filter((o) => o.kind === 'withdrawn').length, 1);
});

test('K4 restored(): an open run of mine is withdrawn in one write (reported once), the next start is a new session; a peer with no open run is untouched', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  const first = (await a.store.get(B))!.out!.session;
  a.sent.splice(0); // the initiate cells are lost with the carrier's rows
  assert.equal(await a.engine.restored([B, fp(0x77)]), 1);
  assert.equal((await a.store.get(B))!.out, null);
  assert.equal((await a.store.get(fp(0x77))), null, 'no row made for a peer with no run');
  assert.equal(a.overlaps.filter((o) => o.kind === 'withdrawn').length, 1);
  assert.equal(await a.engine.restored([B]), 0, 'nothing open: nothing again');
  assert.equal(await a.engine.start(B, 'full'), 'started');
  assert.notEqual((await a.store.get(B))!.stopped, true, 'a restore is not a caught cheat: nothing is stopped');
  assert.notEqual((await a.store.get(B))!.out!.session, first, 'a new session');
  await pump(a, A, b, B);
  assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 1, 'the new run completes');
});

/** An answerer that copies the first point of its 'answer' stream into the second cell of that stream (a repeat across cells). */
function copiedAcross(payloads: Uint8Array[]): Uint8Array[] {
  const cells = payloads.map(cellOf);
  const ans = cells.filter((c) => c.stream === 'answer').sort((a, b) => a.index - b.index);
  if (ans.length < 2) return payloads;
  ans[1] = { ...ans[1], points: [ans[0].points[0], ...ans[1].points.slice(1)] };
  return [...cells.filter((c) => c.stream !== 'answer'), ...ans].map((c) => encodeKnowCell(c));
}

test('F-a an answer that repeats a point in another cell is refused: nothing reported, the peer not stopped', async () => {
  const bigB = [...shared, ...Array.from({ length: 150 }, (_, i) => fp(0x2000 + i))];
  const a = side(A, bigA), b = side(B, bigB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  let tampered = 0;
  await pump(a, A, b, B, (p) => { const t = copiedAcross(p); if (t !== p) tampered++; return t; });
  assert.ok(tampered > 0, 'the answer had more than one cell, and one was tampered');
  assert.deepEqual(a.overlaps, [], 'nothing reported');
  const row = (await a.store.get(B))!;
  assert.equal(row.out, null, 'the run is closed');
  assert.ok(!row.stopped, 'refused, not caught');
});

test('F-b a contact whose token is withdrawn while the run is open is left out of the overlap; one whose token changed too', async () => {
  const gone = new Set<string>();
  const changed = new Set<string>();
  const a = side(A, bookA, { tokenFor: async (person) => (gone.has(person) ? null : changed.has(person) ? tok(`${person}-new`) : tok(person)) });
  const b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  gone.add(shared[0]); // withdrawn while the run is open
  changed.add(shared[1]); // a new token since the run started
  await pump(a, A, b, B);
  const full = a.overlaps.filter((o) => o.kind === 'full');
  assert.equal(full.length, 1, 'the run completed');
  assert.deepEqual(full[0].overlap, [shared[2]], 'only the contact whose token still stands');
});

test('F-d a relink clears the stop and my open run only: the caps and the answers I hold for that peer stay', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await b.engine.start(A, 'full'), 'started'); // B runs toward A first: A answers, A's row holds the answer and the cap
  await pump(b, B, a, A);
  const before = (await a.store.get(B))!;
  assert.equal(before.answered.length, 1);
  assert.ok(before.caps.lastFullAt !== null || before.caps.deltas.length > 0, 'a cap was charged for that answer');
  await a.engine.start(B, 'full');
  await pump(a, A, b, B, reversed);
  assert.equal((await a.store.get(B))!.stopped, true);
  await a.engine.relinked(B);
  const after = (await a.store.get(B))!;
  assert.ok(!after.stopped, 'the stop goes');
  assert.equal(after.out, null);
  assert.deepEqual(after.answered, before.answered, 'the answers stay (replay memory)');
  assert.deepEqual(after.caps, before.caps, 'the caps stay');
  assert.equal(await a.engine.start(B, 'full'), 'started');
});

/** How many points `who` sent in one stream (all its cells of that stream, from what it handed to send). */
function pointsIn(who: Side, stream: 'initiate' | 'answer'): number {
  return who.sent.flatMap((s) => s.payloads).map(cellOf).filter((c) => c.stream === stream).reduce((n, c) => n + c.points.length, 0);
}
const bookOf = (n: number) => Array.from({ length: n }, (_, i) => fp(0x1000 + i));

test('G-a one phone\'s start and answer streams have the same size for every book that can start, also just below a bucket\'s edge; a book too large to start answers in the largest bucket', async () => {
  for (const n of [56, 57, 64, 65, 120, 121, 128, 129]) {
    // the phone starts: its initiate stream
    const asStarter = side(A, bookOf(n));
    assert.equal(await asStarter.engine.start(B, 'full'), 'started', `book ${n}`);
    const started = pointsIn(asStarter, 'initiate');
    // the same phone answers: its answer stream
    const asAnswerer = side(A, bookOf(n)), peer = side(B, shared);
    assert.equal(await peer.engine.start(A, 'full'), 'started');
    for (const s of peer.sent.splice(0)) for (const p of s.payloads) await asAnswerer.engine.receive(B, p);
    assert.equal(pointsIn(asAnswerer, 'answer'), started, `book ${n}: the answer is the start's size`);
    assert.equal(started, bucketFor(n + CHECK_POINTS), `book ${n}`);
  }
  // past the last start: 2,041 contacts can no longer start, and the answer is the largest bucket
  const big = side(A, bookOf(BUCKET_MAX - CHECK_POINTS + 1));
  assert.equal(await big.engine.start(B, 'full'), 'too-large');
  const peer = side(B, shared);
  await peer.engine.start(A, 'full');
  for (const s of peer.sent.splice(0)) for (const p of s.payloads) await big.engine.receive(B, p);
  assert.equal(pointsIn(big, 'answer'), BUCKET_MAX);
});

/** An answerer that swaps the points at two places of its 'reblinded' stream (send order) and moves nothing else. */
function swapAt(i: number, j: number) {
  return (payloads: Uint8Array[]): Uint8Array[] => {
    const cells = payloads.map(cellOf);
    const re = cells.filter((c) => c.stream === 'reblinded').sort((a, b) => a.index - b.index);
    if (re.length === 0) return payloads;
    const points = re.flatMap((c) => c.points);
    [points[i], points[j]] = [points[j], points[i]];
    let k = 0;
    const swapped = re.map((c) => encodeKnowCell({ ...c, points: c.points.map(() => points[k++]) }));
    return [...cells.filter((c) => c.stream !== 'reblinded').map((c) => encodeKnowCell(c)), ...swapped];
  };
}
/** The places my stored checks read (each check's base and its own place), and the first places they do not touch. */
async function checkPlaces(a: Side) {
  const out = (await a.store.get(B))!.out!;
  const touched = new Set(out.checks!.flatMap((c) => [c.base, c.at]));
  const free = Array.from({ length: out.sentPoints }, (_, i) => i).filter((i) => !touched.has(i));
  return { checks: out.checks!, free };
}

test('C2\' (i) moving ONE check point is caught, every time: one swap of a check\'s place with an ordinary place withdraws the run', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  const { checks, free } = await checkPlaces(a);
  assert.equal(checks.length, CHECK_POINTS);
  await pump(a, A, b, B, swapAt(checks[0].at, free[0]));
  assert.deepEqual(a.overlaps.map((o) => o.kind), ['withdrawn']);
  assert.equal((await a.store.get(B))!.stopped, true);
});

test('C2\' (ii) the named bound: two ordinary points swapped where no check reads are NOT caught (a few moved points can slip through, with the chance in L21)', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started');
  const { free } = await checkPlaces(a);
  await pump(a, A, b, B, swapAt(free[0], free[1]));
  assert.deepEqual(a.overlaps.map((o) => o.kind), ['full'], 'the run completes: this move is below what the checks can see');
  assert.notEqual((await a.store.get(B))!.stopped, true);
});

test('SEC4 a row remembers at most MAX_NUDGES_USED nudge ids it started under, the newest kept', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  assert.equal(await a.engine.nudge(B), 'sent');
  for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) assert.equal(await b.engine.receive(A, p), 'nudged');
  const row = (await b.store.get(A))!;
  const old = Array.from({ length: MAX_NUDGES_USED + 4 }, (_, i) => ({ id: (i + 1).toString(16).padStart(32, '0'), at: b.clock.t - 1000 + i }));
  assert.equal(await b.store.swap(A, row, { ...row, nudgesUsed: old }), true);
  assert.equal(await b.engine.start(A, 'full'), 'started');
  const used = (await b.store.get(A))!.nudgesUsed!;
  assert.equal(used.length, MAX_NUDGES_USED);
  assert.equal(used[used.length - 1].id, row.pendingNudge, 'the run just started is remembered');
  assert.deepEqual(used.slice(0, -1).map((n) => n.id), old.slice(-(MAX_NUDGES_USED - 1)).map((n) => n.id), 'the oldest went first');
});

// ── the held items of the code read (each with a planted fault that turns only its test red) ──

/** A send that hands `payloads` on to `into`, records per `say` (or all), and rejects on the calls listed in `reject`. */
function scriptedSend(into: { peer: string; payloads: Uint8Array[] }[], o: { reject?: number[]; say?: (call: number, n: number) => boolean[] | null } = {}) {
  let call = 0;
  return async (peer: string, payloads: Uint8Array[], onRecorded?: (r: boolean[]) => void) => {
    call++;
    const said = o.say?.(call, payloads.length) ?? payloads.map(() => true);
    const kept = payloads.filter((_, i) => said[i]);
    if (kept.length) into.push({ peer, payloads: kept });
    onRecorded?.(said);
    if (o.reject?.includes(call)) throw new Error('the upload failed after the record (test)');
  };
}

test('H1a an answer built REAL while the peer was in, then the peer moved outside the reveal set: nothing is sent', async () => {
  const st = { reveal: true };
  const f = failingSend(1);
  const a = side(A, bigA), b = side(B, bookB, { send: f.send, inRevealSet: async () => st.reveal });
  await a.engine.start(B, 'full');
  for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) await b.engine.receive(A, p).catch(() => 'threw');
  assert.equal((await b.store.get(A))!.answered[0].built, 'real');
  st.reveal = false;
  await b.engine.drainReports(A);
  assert.equal(f.box.sent.length, 0, 'a real answer never goes to someone taken out');
});

test('H1b an answer built as FILLER while the peer was outside, still outside: sent once', async () => {
  const f = failingSend(1);
  const a = side(A, bigA), b = side(B, bookB, { send: f.send, inRevealSet: async () => false });
  await a.engine.start(B, 'full');
  for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) await b.engine.receive(A, p).catch(() => 'threw');
  assert.equal((await b.store.get(A))!.answered[0].built, 'filler');
  await b.engine.drainReports(A);
  await b.engine.drainReports(A);
  assert.equal(f.box.sent.length, 1, 'outside looks like excluded: the filler answer goes, once');
});

test('H1c any answer to a latched peer: nothing is sent', async () => {
  const st = { latched: false };
  const f = failingSend(1);
  const a = side(A, bigA), b = side(B, bookB, { send: f.send, isLatched: async () => st.latched });
  await a.engine.start(B, 'full');
  for (const p of a.sent.splice(0).flatMap((s) => s.payloads)) await b.engine.receive(A, p).catch(() => 'threw');
  st.latched = true;
  await b.engine.drainReports(A);
  assert.equal(f.box.sent.length, 0);
});

test('H2a a start whose send fails before the record keeps the run; the next start sends the SAME cells, the run completes once, nobody is stopped', async () => {
  const f = failingSend(1);
  const a = side(A, bookA, { send: f.send }), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'not-eligible');
  const kept = (await a.store.get(B))!.out!;
  assert.equal(kept.unsent?.length, kept.cells?.length, 'kept, every cell unsent');
  assert.equal(await a.engine.start(B, 'full'), 'started', 'the retry');
  const sentOut = (await a.store.get(B))!.out!;
  assert.equal(sentOut.secret, kept.secret, 'the same secret');
  assert.deepEqual(f.box.sent.flatMap((s) => s.payloads).map((p) => Buffer.from(p).toString('hex')), kept.cells, 'the same bytes');
  a.sent.push(...f.box.sent.splice(0));
  await pump(a, A, b, B);
  assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 1, 'completed once');
  assert.deepEqual(a.overlaps[0].overlap.slice().sort(), shared.slice().sort());
  assert.equal((await a.store.get(B))!.stopped, undefined, 'nobody is stopped as a cheat');
  assert.equal((await b.store.get(A))?.stopped, undefined);
});

test('H2b a start whose send records and then rejects: the next drain sends nothing again (exactly one copy recorded)', async () => {
  const into: { peer: string; payloads: Uint8Array[] }[] = [];
  const a = side(A, bookA, { send: scriptedSend(into, { reject: [1] }) }), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'started', 'recorded: the carrier delivers it from here');
  await a.engine.drainReports(B);
  await a.engine.start(B, 'full');
  assert.equal(into.length, 1, 'one copy');
  a.sent.push(...into.splice(0));
  await pump(a, A, b, B);
  assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 1);
});

test('H2c one cell of the run skipped by the carrier: the drain sends only that cell, and the run completes once', async () => {
  const into: { peer: string; payloads: Uint8Array[] }[] = [];
  const a = side(A, bigA, { send: scriptedSend(into, { say: (call, n) => (call === 1 ? Array.from({ length: n }, (_, i) => i !== 1) : null) }) }), b = side(B, bookB);
  assert.equal(await a.engine.start(B, 'full'), 'not-eligible', 'not all of it recorded');
  const cells = (await a.store.get(B))!.out!.cells!;
  assert.ok(cells.length >= 2);
  await a.engine.drainReports(B);
  assert.equal(into.length, 2);
  assert.deepEqual(into[1].payloads.map((p) => Buffer.from(p).toString('hex')), [cells[1]], 'only the skipped cell');
  a.sent.push(...into.splice(0));
  await pump(a, A, b, B);
  assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 1);
});

test('H3 a token read that throws at completion THROWS (the carrier hands the cell over again) and leaves the run open; that cell again completes it once', async () => {
  const st = { fail: false };
  const a = side(A, bookA, { tokenFor: async (person) => { if (st.fail) throw new Error('unreadable (test)'); return tok(person); } }), b = side(B, bookB);
  await a.engine.start(B, 'full');
  for (const s of a.sent.splice(0)) for (const p of s.payloads) await b.engine.receive(A, p);
  const back = b.sent.splice(0).flatMap((s) => s.payloads);
  st.fail = true;
  for (const p of back.slice(0, -1)) await a.engine.receive(B, p);
  await assert.rejects(a.engine.receive(B, back[back.length - 1]), /hand the cell over again/, 'a failed read throws, so the carrier hands it over again');
  assert.equal(a.overlaps.length, 0, 'no empty overlap reported');
  assert.ok((await a.store.get(B))!.out, 'the run stays open');
  st.fail = false;
  assert.equal(await a.engine.receive(B, back[back.length - 1]), 'completed');
  assert.deepEqual(a.overlaps[0].overlap.slice().sort(), shared.slice().sort());
  assert.equal(a.overlaps.length, 1, 'reported once');
});

test('H4 an owed overlap whose handler keeps failing, then a nudge: the overlap leaves in the nudge write and the withdrawal is owed and handed over', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  a.engine.onOverlap(async (_p, _o, kind) => { if (kind === 'full') throw new Error('handler failed (test)'); });
  await a.engine.start(B, 'full');
  for (const s of a.sent.splice(0)) for (const p of s.payloads) await b.engine.receive(A, p);
  for (const s of b.sent.splice(0)) for (const p of s.payloads) await a.engine.receive(B, p).catch(() => 'threw');
  assert.equal((await a.store.get(B))!.reportsOwed?.length, 1, 'owed after the first failure');
  await a.engine.drainReports(B).catch(() => 0);
  assert.equal(await b.engine.nudge(A), 'sent');
  for (const s of b.sent.splice(0)) for (const p of s.payloads) assert.equal(await a.engine.receive(B, p), 'nudged');
  assert.deepEqual((await a.store.get(B))!.reportsOwed ?? [], [], 'nothing owed: the overlap no longer stands');
  assert.equal(a.overlaps.filter((o) => o.kind === 'withdrawn').length, 1, 'the withdrawal handed over');
});

test('H5 a handler that starts a run inside the drain does not drain again (one call per report)', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  let calls = 0;
  a.engine.onOverlap(async (peer, _o, kind) => { if (kind === 'full' && ++calls <= 3) await a.engine.start(peer, 'full'); });
  await a.engine.start(B, 'full');
  for (const s of a.sent.splice(0)) for (const p of s.payloads) await b.engine.receive(A, p);
  for (const s of b.sent.splice(0)) for (const p of s.payloads) await a.engine.receive(B, p);
  assert.equal(calls, 1, 'the handler ran once for the report');
});

test('H6 the same session handed over whole five times: the stored answer goes out three times, then nothing', async () => {
  const a = side(A, bookA), b = side(B, bookB);
  await a.engine.start(B, 'full');
  const initiate = a.sent.splice(0).flatMap((s) => s.payloads);
  for (let k = 0; k < 5; k++) for (const p of initiate) await b.engine.receive(A, p);
  assert.equal(b.sent.length, 3);
});

test('H7 a filler source that keeps repeating refuses the start within the bound (no endless draws)', async () => {
  let calls = 0;
  const same = (n: number) => { if (++calls > 10_000) throw new Error('too many draws (test)'); return new Uint8Array(n).fill(7); };
  const a = side(A, bookA, { rng: same });
  assert.equal(await a.engine.start(B, 'full'), 'not-eligible');
  assert.ok(calls < 10_000, `drew ${calls} times`);
});

// ── the second code read: refusals cost no attempt, a slow upload makes one copy ──
const LA = [...shared, ...Array.from({ length: 97 }, (_, n) => fp(0x5000 + n))];
const LB = [...shared, ...Array.from({ length: 97 }, (_, n) => fp(0x6000 + n))];
/** A carrier that refuses the first `fail` sends outright (nothing recorded), then takes everything. */
function refusing(fail: number) {
  const st = { fail, calls: 0, out: [] as { peer: string; payloads: Uint8Array[] }[] };
  const send: KnowEngineDeps['send'] = async (peer, payloads) => {
    st.calls++;
    if (st.fail > 0) { st.fail--; throw new Error('refused, nothing recorded (test)'); }
    st.out.push({ peer, payloads });
  };
  return { st, send };
}

test('R1 my start refused 1 to 4 times (nothing recorded) then works: each refusal costs nothing, the next start sends the run and it completes once', async () => {
  for (const n of [1, 2, 3, 4]) {
    const c = refusing(n);
    const a = side(A, LA, { send: c.send }), b = side(B, LB);
    const said: string[] = [];
    for (let k = 0; k <= n; k++) said.push(await a.engine.start(B, 'full'));
    assert.deepEqual(said, [...Array(n).fill('not-eligible'), 'started'], `refused ${n} times`);
    assert.equal(c.st.out.length, 1, 'the run went out once');
    assert.equal(c.st.calls, n + 1, 'one send per start: nothing loops');
    a.sent.push(...c.st.out.splice(0));
    await pump(a, A, b, B);
    assert.equal(a.overlaps.filter((o) => o.kind === 'full').length, 1, 'completes once');
  }
});

test('R2 my answer refused 4 times (nothing recorded) then works: each hand-over of the last cell is one attempt, and the answer goes out once', async () => {
  const c = refusing(4);
  const a = side(A, LA), b = side(B, LB, { send: c.send });
  await a.engine.start(B, 'full');
  const init = a.sent.splice(0).flatMap((s) => s.payloads);
  const said: string[] = [];
  for (const p of init) said.push(await b.engine.receive(A, p).catch(() => 'threw'));
  for (let k = 0; k < 4; k++) said.push(await b.engine.receive(A, init[init.length - 1]).catch(() => 'threw'));
  assert.deepEqual(said.slice(-5), ['threw', 'threw', 'threw', 'threw', 'answered']);
  assert.equal(c.st.out.length, 1, 'the answer went out once');
  assert.equal(c.st.calls, 5, 'one send per hand-over');
});

test('R2b refused 50 times then works: the answer goes out exactly once and send() is called once per outside trigger', async () => {
  const c = refusing(50);
  const a = side(A, LA), b = side(B, LB, { send: c.send });
  await a.engine.start(B, 'full');
  const init = a.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of init) await b.engine.receive(A, p).catch(() => 'threw');
  let triggers = 1;
  for (let k = 0; k < 60 && c.st.out.length === 0; k++) {
    triggers++;
    if (k % 2) await b.engine.drainReports(A).catch(() => 0);
    else await b.engine.receive(A, init[init.length - 1]).catch(() => 'threw');
  }
  assert.equal(c.st.out.length, 1, 'out exactly once');
  assert.equal(c.st.calls, triggers, 'send() calls == outside triggers');
  for (let k = 0; k < 6; k++) { await b.engine.drainReports(A); await b.engine.receive(A, init[init.length - 1]).catch(() => 'threw'); }
  assert.ok(c.st.out.length <= MAX_ANSWER_SENDS, 'later hand-overs stay inside the per-session cap');
});

test('R2c a send that recorded ONE cell keeps its count; a later send that recorded nothing gives its counts back', async () => {
  let calls = 0;
  const a = side(A, LA), b = side(B, LB, { send: async (_p, payloads, onRecorded) => {
    calls++;
    if (calls > 1) throw new Error('refused, nothing recorded (test)');
    onRecorded?.(payloads.map((_, i) => i === 0));
  } });
  await a.engine.start(B, 'full');
  const init = a.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of init) await b.engine.receive(A, p).catch(() => 'threw');
  let row = (await b.store.get(A))!.answered[0];
  assert.ok(row.cells.length > 1 && row.unsent?.length === row.cells.length - 1, 'one cell recorded');
  assert.equal(row.sends, 1, 'a partial record keeps its count');
  await b.engine.receive(A, init[init.length - 1]).catch(() => 'threw');
  row = (await b.store.get(A))!.answered[0];
  assert.equal(row.sends, 1, 'the refused re-send gave its send back');
  assert.equal(row.resends ?? 0, 0, 'and its re-send');
});

test('R3 a slow upload: cells recorded at once, one more cell of the peer arrives before send returns, and my run goes out ONCE', async () => {
  let release: () => void = () => {};
  const gate = new Promise<void>((r) => { release = r; });
  const mine: string[] = [];
  const a = side(A, LA, { send: async (_p, c, onRecorded) => { mine.push(c.map((x) => Buffer.from(x).toString('hex')).join()); onRecorded?.(c.map(() => true)); await gate; } });
  const b = side(B, LB);
  await b.engine.start(A, 'full');
  const theirs = b.sent.splice(0).flatMap((s) => s.payloads);
  const starting = a.engine.start(B, 'full');
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await a.store.get(B))!.out?.unsent?.length ?? 0, 0, 'recorded cells are marked at the record, not when send returns');
  const other = a.engine.receive(B, theirs[0]).catch(() => 'threw');
  await new Promise((r) => setTimeout(r, 50));
  release();
  assert.equal(await starting, 'started');
  await other;
  const first = mine[0];
  assert.equal(mine.filter((m) => m === first).length, 1, 'one copy of my run');
  assert.equal((await a.store.get(B))!.out?.cells, undefined, 'nothing unsent: the cells left the row');
});

test('R3b the record is reported late (after the upload): a cell of the peer arriving meanwhile does not send my run again', async () => {
  let release: () => void = () => {};
  const gate = new Promise<void>((r) => { release = r; });
  const mine: string[] = [];
  const a = side(A, LA, { send: async (_p, c, onRecorded) => { mine.push(c.map((x) => Buffer.from(x).toString('hex')).join()); await gate; onRecorded?.(c.map(() => true)); } });
  const b = side(B, LB);
  await b.engine.start(A, 'full');
  const theirs = b.sent.splice(0).flatMap((s) => s.payloads);
  const starting = a.engine.start(B, 'full');
  await new Promise((r) => setTimeout(r, 50));
  const other = a.engine.receive(B, theirs[0]).catch(() => 'threw');
  await new Promise((r) => setTimeout(r, 50));
  release();
  assert.equal(await starting, 'started');
  await other;
  assert.equal(mine.filter((m) => m === mine[0]).length, 1, 'one copy: cells being handed over are skipped');
});

test('R4 a drain whose handler throws still sends the unsent cells of my run', async () => {
  const c = refusing(1);
  const a = side(A, LA, { send: c.send }), b = side(B, LB);
  assert.equal(await a.engine.start(B, 'full'), 'not-eligible');
  await a.store.swap(B, (await a.store.get(B))!, { ...(await a.store.get(B))!, reportsOwed: [{ session: 'old', overlap: [], kind: 'full' }] });
  a.engine.onOverlap(async () => { throw new Error('handler failed (test)'); });
  await assert.rejects(a.engine.drainReports(B));
  assert.equal(c.st.out.length, 1, 'the run went out though the handler threw');
});

// ── one copy while in flight, measured windows (the key is claimed before the first await) ──
const late = (ms: number) => new Promise((r) => setTimeout(r, ms));

test('S1 an answer: a drain that comes while the first send still reads its ports sends no second copy', async () => {
  let copies = 0;
  const a = side(A, LA);
  const b = side(B, LB, { isLinked: async () => { await late(15); return true; }, send: async (_p, c, rec) => { copies++; rec?.(c.map(() => true)); await late(30); } });
  await a.engine.start(B, 'full');
  const init = a.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of init.slice(0, -1)) await b.engine.receive(A, p);
  const main = b.engine.receive(A, init[init.length - 1]).catch(() => 'threw');
  for (let k = 0; k < 40; k++) { await late(2); if ((await b.store.get(A))?.answered.length) break; }
  await b.engine.drainReports(A).catch(() => -1);
  assert.equal(await main, 'answered');
  assert.equal(copies, 1, 'one copy of the answer');
});

test('S1b an answer whose record is reported late, and a drain while the first send still reads its ports: one copy', async () => {
  let copies = 0;
  const a = side(A, LA);
  const b = side(B, LB, { isLinked: async () => { await late(15); return true; }, send: async (_p, c, rec) => { copies++; await late(40); rec?.(c.map(() => true)); } });
  await a.engine.start(B, 'full');
  const init = a.sent.splice(0).flatMap((s) => s.payloads);
  for (const p of init.slice(0, -1)) await b.engine.receive(A, p);
  const main = b.engine.receive(A, init[init.length - 1]).catch(() => 'threw');
  for (let k = 0; k < 60; k++) { await late(1); if ((await b.store.get(A))?.answered.length) break; }
  await b.engine.drainReports(A).catch(() => -1);
  assert.equal(await main, 'answered');
  assert.equal(copies, 1, 'one copy of the answer');
});

test('S2 my start: the row is written but the store settles late, and a drain comes in between: one copy of my run', async () => {
  let copies = 0;
  const base = memoryKnowRunStore();
  const store = { ...base, swap: async (p: string, e: Parameters<typeof base.swap>[1], n: Parameters<typeof base.swap>[2]) => { const ok = await base.swap(p, e, n); await late(15); return ok; } };
  const a = side(A, LA, { store, send: async (_p, c, rec) => { copies++; rec?.(c.map(() => true)); await late(30); } });
  const starting = a.engine.start(B, 'full');
  for (let k = 0; k < 200; k++) { await late(1); if ((await base.get(B))?.out) break; }
  await a.engine.drainReports(B).catch(() => -1);
  assert.equal(await starting, 'started');
  assert.equal(copies, 1, 'one copy of the run');
});

test('S3 the row write fails while a slow upload is still going: no unhandled rejection, and the start reports the failure', async () => {
  const seen: unknown[] = [];
  const h = (e: unknown) => { seen.push(e); };
  process.on('unhandledRejection', h);
  try {
    const base = memoryKnowRunStore();
    let fail = false;
    const store = { ...base, swap: async (p: string, e: Parameters<typeof base.swap>[1], n: Parameters<typeof base.swap>[2]) => { if (fail) throw new Error('disk full (test)'); return base.swap(p, e, n); } };
    const a = side(A, LA, { store, send: async (_p, c, rec) => { fail = true; rec?.(c.map(() => true)); await late(40); fail = false; } });
    await assert.rejects(a.engine.start(B, 'full'), /disk full/, 'the failed write reaches the caller');
    await late(20);
  } finally {
    process.off('unhandledRejection', h);
  }
  assert.equal(seen.length, 0, 'no unhandled rejection meanwhile');
});

for (const second of [false, true]) test(`S5 a rerun under a nudge, ${second ? 'two starts at once' : 'one start (control)'}: a drain during the slow upload never sends the run a second time`, async () => {
  let slow = false; let copies = 0; const sent: { peer: string; payloads: Uint8Array[] }[] = [];
  const a = side(A, LA, { sent: undefined, send: async (peer: string, payloads: Uint8Array[], rec?: (r: boolean[]) => void) => { if (slow) { copies++; await late(60); } sent.push({ peer, payloads }); rec?.(payloads.map(() => true)); } } as Partial<KnowEngineDeps>);
  const b = side(B, LB);
  a.sent.splice(0);
  const pumpA = async () => { for (let k = 0; k < 6; k++) { const x = sent.splice(0), y = b.sent.splice(0); if (!x.length && !y.length) return; for (const q of x) for (const p of q.payloads) await b.engine.receive(A, p); for (const q of y) for (const p of q.payloads) await a.engine.receive(B, p); } };
  await a.engine.start(B, 'full'); await pumpA();
  assert.equal((await a.store.get(B))?.out ?? null, null, 'the first run closed');
  await b.engine.nudge(A);
  for (const q of b.sent.splice(0)) for (const p of q.payloads) await a.engine.receive(B, p).catch(() => 0);
  assert.ok((await a.store.get(B))?.pendingNudge, 'a nudge is pending');
  slow = true;
  const one = a.engine.start(B, 'full'); const two = second ? a.engine.start(B, 'full') : Promise.resolve('busy');
  for (let k = 0; k < 300 && copies === 0; k++) await late(1);
  await late(10);
  await a.engine.drainReports(B).catch(() => -1);
  const said = [await one, await two];
  assert.equal(copies, 1, 'the run went to the carrier once');
  assert.ok(said.includes('started'), 'one start began the run');
  if (second) assert.ok(said.includes('busy'), 'the other start said busy');
});
