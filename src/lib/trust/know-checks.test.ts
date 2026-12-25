// src/lib/trust/know-checks.test.ts
// CHECK POINTS: every run I start hides checks among its sent points. An honest answerer passes them and nothing changes; an answerer
// that moves points is caught, the run is withdrawn, no run of mine starts toward it until a relink, and I still answer its runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dhPsiX25519 } from './know-scheme';
import { decodeKnowCell, encodeKnowCell, type KnowCell } from './know-batch';
import { CHECK_POINTS, bucketFor, createKnowEngine, DAY_MS, memoryKnowRunStore, type KnowEngineDeps, type OverlapKind } from './know-engine';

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
