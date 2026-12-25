// Run: npx --no-install tsx --test src/lib/trust/know-reflect.test.ts
// What is pinned: only an honest overlap reaches onOverlap, and a peer cannot tell "held back" from "excluded".
//  - ROLES and ONE DIRECTION PER ID: an initiate that carries the id of my own open run is never collected or answered (on arrival and inside
//    the answering write), I never start a run under an id the peer already used toward me, and every point is blinded for its side's ROLE in
//    the run (initiator first, responder second), so points of a run I started are not elements of a run I answer.
//  - REVEAL-SET SHAPE: a linked peer outside my reveal set is answered on the excluded peer's filler road, never with silence.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dhPsiX25519, type KnowScheme } from './know-scheme';
import { decodeKnowCell, encodeKnowCell } from './know-batch';
import { createKnowEngine, emptyRow, memoryKnowRunStore, DAY_MS, DELTA_BURST, DELTA_POINTS, type KnowEngineDeps, type KnowRunStore, type OverlapKind } from './know-engine';

const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fp = (i: number) => i.toString(16).padStart(64, '0');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const V = fp(0xa), P = fp(0xb);
/** A test token for a person: 32 fixed bytes derived from the id, so two test phones hold the same one unless a test says otherwise. */
const tok = (id: string) => new Uint8Array(createHash('sha256').update(`test token of ${id}`).digest());
const BOOK = Array.from({ length: 100 }, (_, i) => fp(0x7000 + i)); // the peer knows none of these fingerprints

function phone(book: string[], o: Partial<KnowEngineDeps> = {}) {
  const store: KnowRunStore = o.store ?? memoryKnowRunStore();
  const sent: Uint8Array[] = [];
  const overlaps: { peer: string; overlap: string[]; kind: OverlapKind }[] = [];
  const deps: KnowEngineDeps = {
    owner: V, scheme: dhPsiX25519, rng, now: () => 10 * DAY_MS,
    isLatched: async () => false, isLinked: async () => true, inRevealSet: async () => true,
    knowInputFor: async () => ({ kind: 'real', contacts: book }),
    tokenFor: async (person) => tok(person),
    bookSize: async () => book.length,
    send: async (_peer, payloads) => { sent.push(...payloads); },
    orderKey: rng(32), firstWavePairsPerDay: Infinity, fullRefreshMs: 30 * DAY_MS,
    ...o, store,
  };
  const engine = createKnowEngine(deps);
  engine.onOverlap(async (peer, overlap, kind) => { overlaps.push({ peer, overlap, kind }); });
  return { engine, sent, overlaps, store };
}

/** An honest peer P with its own book. */
function honestPeer(book: string[], o: Partial<KnowEngineDeps> = {}) {
  const sent: Uint8Array[] = [];
  const overlaps: { peer: string; overlap: string[]; kind: OverlapKind }[] = [];
  const engine = createKnowEngine({
    owner: P, scheme: dhPsiX25519, rng, now: () => 10 * DAY_MS, isLatched: async () => false, isLinked: async () => true, inRevealSet: async () => true,
    knowInputFor: async () => ({ kind: 'real', contacts: book }), tokenFor: async (person) => tok(person), bookSize: async () => book.length,
    send: async (_peer, payloads) => { sent.push(...payloads); }, store: memoryKnowRunStore(), orderKey: rng(32), firstWavePairsPerDay: Infinity, fullRefreshMs: 30 * DAY_MS,
    ...o,
  });
  engine.onOverlap(async (from, overlap, kind) => { overlaps.push({ peer: from, overlap, kind }); });
  return { engine, sent, overlaps };
}

/** An initiate stream the peer makes up: `n` points it chose, in one cell, under `sessionId`. */
const madeUpInitiate = (n: number, sessionId = rng(16)): Uint8Array =>
  encodeKnowCell({ version: dhPsiX25519.version, stream: 'initiate', sessionId, index: 0, total: 1, points: Array.from({ length: n }, () => dhPsiX25519.filler(rng)) });
const nudgeCell = (sessionId: Uint8Array): Uint8Array =>
  encodeKnowCell({ version: dhPsiX25519.version, stream: 'nudge', sessionId, index: 0, total: 1, points: [dhPsiX25519.filler(rng)] });
const sessionOf = (cell: Uint8Array): Uint8Array => { const d = decodeKnowCell(cell); if (d.kind !== 'cell') throw new Error('bad cell'); return d.sessionId; };
const shape = (cells: Uint8Array[]) => cells.map((c) => { const d = decodeKnowCell(c); if (d.kind !== 'cell') throw new Error('bad cell'); return { stream: d.stream, index: d.index, total: d.total, points: d.points.length, bytes: c.length }; });

for (const size of [100, 20]) {
  test(`REFLECTION (${size > 64 ? 'full run' : 'small book, bucket 64'}): my own initiate cells sent back under my open run's id are not collected and not answered; nothing is reported`, async () => {
    const book = BOOK.slice(0, size);
    const v = phone(book);
    assert.equal(await v.engine.start(P, 'full'), 'started');
    const myInitiate = v.sent.splice(0);
    assert.ok(myInitiate.every((c) => { const d = decodeKnowCell(c); return d.kind === 'cell' && d.stream === 'initiate'; }));
    const before = JSON.stringify(await v.store.get(P));

    // The peer sends my initiate cells back as ITS initiate (same session id).
    const results: string[] = [];
    for (const cell of myInitiate) results.push(await v.engine.receive(P, cell));
    assert.deepEqual(results, myInitiate.map(() => 'ignored'), 'every reflected cell is refused');
    assert.equal(v.sent.length, 0, 'my responder sends nothing for the id of my own open run');
    const row = (await v.store.get(P))!;
    assert.equal(row.inbound, null, 'the reflected cells are not even collected');
    assert.deepEqual(row.answered, []);
    assert.equal(JSON.stringify(row), before, 'the row is untouched: no cap is charged');
    assert.deepEqual(v.overlaps, []);
    assert.equal(await v.engine.runState(P, false), 'running', 'my run stays open for an honest answer');
  });
}

test('REFLECTION, honest answer still lands: after the reflected cells are refused, the real peer answers my run and I learn exactly the shared contacts', async () => {
  const shared = [BOOK[3], BOOK[41]];
  const v = phone(BOOK), p = honestPeer([...shared, ...Array.from({ length: 98 }, (_, i) => fp(0x9000 + i))]);
  await v.engine.start(P, 'full');
  const myInitiate = v.sent.splice(0);
  for (const cell of myInitiate) assert.equal(await v.engine.receive(P, cell), 'ignored');
  for (const cell of myInitiate) await p.engine.receive(V, cell);
  for (const cell of p.sent.splice(0)) await v.engine.receive(P, cell);
  assert.deepEqual(v.overlaps, [{ peer: P, overlap: [...shared].sort(), kind: 'full' }]);
});

test('REFLECTION control: the same replay under ANOTHER session id is answered as any run of the peer\'s would be, and finds nothing', async () => {
  const v = phone(BOOK);
  await v.engine.start(P, 'full');
  const myInitiate = v.sent.splice(0);
  const other = rng(16);
  for (const cell of myInitiate) {
    const d = decodeKnowCell(cell);
    assert.equal(d.kind, 'cell');
    if (d.kind === 'cell') await v.engine.receive(P, encodeKnowCell({ ...d, sessionId: other }));
  }
  const myAnswer = v.sent.splice(0);
  assert.ok(myAnswer.length > 0, 'answered under the other id');
  for (const cell of myAnswer) await v.engine.receive(P, cell); // session mismatch: ignored
  // ...and relabelled with my run's id they complete my run, but no point meets: the element holds the session id and the role.
  for (const cell of myAnswer) {
    const d = decodeKnowCell(cell);
    if (d.kind === 'cell') await v.engine.receive(P, encodeKnowCell({ ...d, sessionId: sessionOf(myInitiate[0]) }));
  }
  assert.deepEqual(v.overlaps, [{ peer: P, overlap: [], kind: 'full' }]);
});

test('ROLES: a second device of mine (same identity, its own rows, no open run) does answer my reflected cells, and that answer still matches nothing in my run', async () => {
  // One backup on two phones: the other phone cannot know this id is my open run's, so here the role inside each element is what decides.
  const first = phone(BOOK), second = phone(BOOK);
  assert.equal(await first.engine.start(P, 'full'), 'started');
  const myInitiate = first.sent.splice(0);
  const results: string[] = [];
  for (const cell of myInitiate) results.push(await second.engine.receive(P, cell));
  assert.equal(results.at(-1), 'answered');
  const back: string[] = [];
  for (const cell of second.sent.splice(0)) back.push(await first.engine.receive(P, cell));
  assert.equal(back.at(-1), 'completed');
  assert.deepEqual(first.overlaps, [{ peer: P, overlap: [], kind: 'full' }], 'not one of my contacts is reported as known by the peer');
});

test('ROLES, the engine\'s side: every blind call names the run\'s initiator first and its responder second: (me, peer) for a run I start, (peer, me) for a run I answer', async () => {
  const calls: { initiator: string; responder: string; candidates: number }[] = [];
  const recording: KnowScheme = {
    ...dhPsiX25519,
    blind: (secret, initiator, responder, sessionId, candidates) => {
      calls.push({ initiator, responder, candidates: candidates.length });
      return dhPsiX25519.blind(secret, initiator, responder, sessionId, candidates);
    },
  };
  const v = phone(BOOK, { scheme: recording });
  assert.equal(await v.engine.start(P, 'full'), 'started');
  assert.deepEqual(calls.splice(0), [{ initiator: V, responder: P, candidates: BOOK.length }]);
  assert.equal(await v.engine.receive(P, madeUpInitiate(100)), 'answered');
  assert.deepEqual(calls.splice(0), [{ initiator: P, responder: V, candidates: BOOK.length }]);
});

test('ONE DIRECTION PER ID, inside the write: a waiting run of the peer\'s that carries my open run\'s id is dropped when its turn comes, never answered', async () => {
  // The arrival check cannot see this one (the cells were read before my run opened), so the row is set up directly.
  const v = phone(BOOK);
  assert.equal(await v.engine.start(P, 'delta', [BOOK[0]]), 'started');
  const mine = v.sent.splice(0);
  const d = decodeKnowCell(mine[0]);
  if (d.kind !== 'cell') throw new Error('bad cell');
  const row = (await v.store.get(P))!;
  const waiting = { ...row, deferred: [{ session: hex(d.sessionId), points: d.points.map(hex) }] };
  assert.equal(await v.store.swap(P, row, waiting), true);
  assert.equal(await v.engine.drainDeferred(P), 0);
  assert.equal(v.sent.length, 0, 'nothing answered');
  const after = (await v.store.get(P))!;
  assert.deepEqual(after.answered, []);
  assert.deepEqual(after.deferred, [], 'and it does not wait for ever');
  assert.deepEqual(after.caps, emptyRow().caps, 'not charged');
  // The same waiting run under any other id is answered: the id is what refused it.
  const other = phone(BOOK);
  await other.store.swap(P, null, { ...emptyRow(), deferred: [{ session: hex(rng(16)), points: d.points.map(hex) }] });
  assert.equal(await other.engine.drainDeferred(P), 1);
});

for (const how of ['answered', 'waiting', 'arriving'] as const) {
  test(`ONE DIRECTION PER ID, my start: a nudge that names an id the peer already used toward me (${how}) starts no run; the nudge is dropped and the next start draws a fresh id`, async () => {
    const v = phone(BOOK);
    const id = rng(16);
    if (how === 'answered') {
      assert.equal(await v.engine.receive(P, madeUpInitiate(100, id)), 'answered');
      v.sent.splice(0);
    } else if (how === 'waiting') {
      await v.store.swap(P, null, { ...emptyRow(), deferred: [{ session: hex(id), points: [hex(dhPsiX25519.filler(rng))] }] });
    } else {
      const points = Array.from({ length: 100 }, () => dhPsiX25519.filler(rng));
      assert.equal(await v.engine.receive(P, encodeKnowCell({ version: dhPsiX25519.version, stream: 'initiate', sessionId: id, index: 0, total: 2, points })), 'held');
    }
    assert.equal(await v.engine.receive(P, nudgeCell(id)), 'nudged');
    assert.equal((await v.store.get(P))!.pendingNudge, hex(id));

    assert.equal(await v.engine.start(P, 'full'), 'busy');
    assert.equal(v.sent.length, 0, 'no cell under that id');
    const row = (await v.store.get(P))!;
    assert.equal(row.out, null, 'no run is open');
    assert.equal(row.pendingNudge, null, 'the nudge is dropped');
    assert.equal(await v.engine.runState(P, false), 'none');

    assert.equal(await v.engine.start(P, 'full'), 'started');
    assert.notDeepEqual(sessionOf(v.sent[0]), id, 'a fresh id');
  });
}

test('ONE DIRECTION PER ID, my start: an id I draw myself that the peer already used starts no run either, and an honest nudge still names my next run', async () => {
  const id = rng(16);
  const fixed = phone(BOOK, { rng: (n) => (n === 16 ? id.slice() : rng(n)) }); // every id this engine draws is `id`
  assert.equal(await fixed.engine.receive(P, madeUpInitiate(100, id)), 'answered');
  fixed.sent.splice(0);
  const before = JSON.stringify(await fixed.store.get(P));
  assert.equal(await fixed.engine.start(P, 'full'), 'busy');
  assert.equal(fixed.sent.length, 0);
  assert.equal(JSON.stringify(await fixed.store.get(P)), before, 'nothing written');

  const v = phone(BOOK), nudge = rng(16);
  assert.equal(await v.engine.receive(P, madeUpInitiate(100)), 'answered'); // the peer ran toward me under some other id
  v.sent.splice(0);
  await v.engine.receive(P, nudgeCell(nudge));
  assert.equal(await v.engine.start(P, 'full'), 'started');
  assert.deepEqual(sessionOf(v.sent[0]), nudge, 'the nudge id is my run\'s id, as before');
});

test('ONE DIRECTION PER ID, my start: when an id I draw for a delta run is refused, a waiting nudge that names ANOTHER id is kept and still names my next full run', async () => {
  const id = rng(16), nudge = rng(16);
  const v = phone(BOOK, { rng: (n) => (n === 16 ? id.slice() : rng(n)) }); // every id this engine draws is `id`
  assert.equal(await v.engine.receive(P, madeUpInitiate(100, id)), 'answered');
  v.sent.splice(0);
  assert.equal(await v.engine.receive(P, nudgeCell(nudge)), 'nudged');

  assert.equal(await v.engine.start(P, 'delta', [BOOK[0]]), 'busy', 'the drawn id is one the peer used');
  assert.equal(v.sent.length, 0);
  const row = (await v.store.get(P))!;
  assert.equal(row.out, null);
  assert.equal(row.pendingNudge, hex(nudge), 'only a nudge that names the refused id is dropped');

  assert.equal(await v.engine.start(P, 'full'), 'started');
  assert.deepEqual(sessionOf(v.sent[0]), nudge);
});

test('REVEAL-SET SHAPE: a linked peer outside my reveal set gets the same answer as an excluded peer (streams, cell count, sizes), never silence', async () => {
  let asked = 0;
  const held = phone(BOOK, { inRevealSet: async () => false, knowInputFor: async () => { asked++; return { kind: 'real', contacts: BOOK }; } });
  const excluded = phone(BOOK, { knowInputFor: async () => ({ kind: 'filler' }) });
  const open = phone(BOOK);
  const out: Record<string, { result: string; cells: ReturnType<typeof shape> }> = {};
  for (const [name, s] of [['held', held], ['excluded', excluded], ['open', open]] as const) {
    out[name] = { result: await s.engine.receive(P, madeUpInitiate(100)), cells: shape(s.sent) };
  }
  assert.equal(out.held.result, 'answered');
  assert.deepEqual(out.held, out.excluded, 'held back and excluded: the same result and the same cells, stream by stream');
  assert.deepEqual(out.held, out.open, 'and both look like an open peer\'s answer');
  assert.deepEqual(out.held.cells.map((c) => c.stream), ['reblinded', 'answer']);
  assert.equal(asked, 0, 'what an open peer may compare is never read for a held-back one');
  assert.deepEqual((await held.store.get(P))!.caps, (await excluded.store.get(P))!.caps, 'charged alike');
});

test('REVEAL-SET SHAPE: the answer to a held-back peer finds nothing, even for contacts we truly share, and it is charged like any answer (a second full run in 14 days gets nothing)', async () => {
  const shared = BOOK.slice(0, 30);
  const p = honestPeer([...shared, ...Array.from({ length: 70 }, (_, i) => fp(0x9000 + i))]);
  const held = phone(BOOK, { inRevealSet: async () => false });
  assert.equal(await p.engine.start(V, 'full'), 'started');
  for (const cell of p.sent.splice(0)) await held.engine.receive(P, cell);
  for (const cell of held.sent.splice(0)) await p.engine.receive(V, cell);
  assert.deepEqual(p.overlaps, [{ peer: V, overlap: [], kind: 'full' }], 'the run completes and shows no overlap');

  for (const o of [{ inRevealSet: async () => false }, { knowInputFor: async () => ({ kind: 'filler' as const }) }] as Partial<KnowEngineDeps>[]) {
    const s = phone(BOOK, o);
    assert.equal(await s.engine.receive(P, madeUpInitiate(100)), 'answered');
    assert.equal(s.sent.splice(0).length, 2);
    assert.equal(await s.engine.receive(P, madeUpInitiate(100)), 'ignored', 'the 14-day cap holds on the filler road');
    assert.equal(s.sent.length, 0);
  }
});

test('REVEAL-SET SHAPE: delta runs of a held-back peer are charged against the same hourly and 30-day delta caps as an excluded peer\'s: the same result run by run, the same cells, the same caps', async () => {
  const held = phone(BOOK, { inRevealSet: async () => false });
  const excluded = phone(BOOK, { knowInputFor: async () => ({ kind: 'filler' }) });
  const results: Record<string, string[]> = { held: [], excluded: [] };
  for (const [name, s] of [['held', held], ['excluded', excluded]] as const) {
    for (let i = 0; i < DELTA_BURST + 1; i++) results[name].push(await s.engine.receive(P, madeUpInitiate(DELTA_POINTS)));
  }
  assert.deepEqual(results.held, [...Array.from({ length: DELTA_BURST }, () => 'answered'), 'deferred'], 'the hour\'s burst, then the next one waits');
  assert.deepEqual(results.held, results.excluded);
  assert.deepEqual(shape(held.sent), shape(excluded.sent));
  const h = (await held.store.get(P))!, x = (await excluded.store.get(P))!;
  assert.equal(h.caps.deltas.length, DELTA_BURST, 'every answered delta counts toward the hour');
  assert.deepEqual(h.caps.points.map((p) => p.n), Array.from({ length: DELTA_BURST }, () => DELTA_POINTS), 'and its points toward the 30-day window');
  assert.deepEqual(h.caps, x.caps);
  assert.equal(h.deferred.length, 1);
  assert.equal(x.deferred.length, 1);
});

test('REVEAL-SET SHAPE: only the reveal set moved; a latched peer, an unknown latch, an unlinked peer or a port that throws still gets nothing, and I start no run toward a held-back peer', async () => {
  for (const o of [
    { isLatched: async () => true }, { isLatched: async () => null }, { isLinked: async () => false },
    { isLatched: async () => true, inRevealSet: async () => false }, { isLinked: async () => false, inRevealSet: async () => false },
    { inRevealSet: async () => { throw new Error('x'); } },
  ] as Partial<KnowEngineDeps>[]) {
    const s = phone(BOOK, o);
    assert.equal(await s.engine.receive(P, madeUpInitiate(100)), 'ignored');
    assert.equal(s.sent.length, 0);
  }
  const held = phone(BOOK, { inRevealSet: async () => false });
  assert.equal(await held.engine.start(P, 'full'), 'not-eligible');
  assert.equal(await held.engine.nudge(P), 'not-eligible');
  assert.equal(held.sent.length, 0);
});
