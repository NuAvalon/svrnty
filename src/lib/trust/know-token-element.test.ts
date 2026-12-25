// Run: npx --no-install tsx --test src/lib/trust/know-token-element.test.ts
// What is pinned: a person is compared only WITH the token the comparing phone holds from that person.
//  - THE ELEMENT: the token is the sixth and last field of the element's input; another token gives another element; there is no element
//    without a token (a missing one, 32 zero bytes, 31 or 33 bytes are refused).
//  - THE ENGINE: each entry goes to the scheme with the token its port answered for THAT person; a person whose answer is null is left out of
//    what the phone compares, toward every peer and in both roles, and the streams keep their sizes; an unreadable or unusable token starts
//    nothing and answers nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dhPsiX25519 as S, knowElementV3Input, KNOW_TOKEN_BYTES, type KnowCandidate, type KnowScheme } from './know-scheme';
import { decodeKnowCell, encodeKnowCell } from './know-batch';
import { bucketFor, createKnowEngine, emptyRow, memoryKnowRunStore, DAY_MS, DELTA_POINTS, type KnowEngineDeps, type OverlapKind } from './know-engine';

const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fp = (i: number) => i.toString(16).padStart(64, '0');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
/** A test token for a person: 32 fixed bytes derived from the id (and a generation, for a person who drew a new one). */
const tok = (id: string, generation = 1) => new Uint8Array(createHash('sha256').update(`test token ${generation} of ${id}`).digest());
const A = fp(0xa), B = fp(0xb), C = fp(0xc), D = fp(0xd);
const sid = () => rng(16);

/** One whole run of the scheme, initiator A with xs, responder B with ys; returns the ids the initiator learns are shared. */
function run(xs: KnowCandidate[], ys: KnowCandidate[]) {
  const a = S.newSecret(rng), b = S.newSecret(rng), session = sid();
  const reblinded = S.reblind(b, S.blind(a, A, B, session, xs));
  return S.matches(a, reblinded, S.blind(b, A, B, session, ys)).map((i) => xs[i].id);
}

test('TOKEN, the scheme: two sides that hold the SAME token from a person find that person; an OLD token against the new one finds nothing, in either direction', () => {
  const now = { id: C, token: tok(C, 2) }, old = { id: C, token: tok(C, 1) }, d = { id: D, token: tok(D) };
  assert.deepEqual(run([now, d], [now, d]).sort(), [C, D], 'the same token on both sides: found');
  assert.deepEqual(run([old, d], [now, d]), [D], 'the initiator holds the old token: the person is not found, the other shared person is');
  assert.deepEqual(run([now, d], [old, d]), [D], 'the responder holds the old token: the same');
  const oneBit = tok(C, 2);
  oneBit[31] ^= 1;
  assert.deepEqual(run([now], [{ id: C, token: oneBit }]), [], 'one bit of the token is enough to miss');
  assert.deepEqual(run([{ id: C, token: tok(C) }], [{ id: D, token: tok(C) }]), [], 'the same token under another id is another element');
});

test('TOKEN, the scheme: the token is the sixth and LAST field of the element input, length-prefixed, and nothing before it moves when it changes', () => {
  const session = new Uint8Array(16).fill(7);
  const lp = (b: Uint8Array) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
  const utf8 = (s: string) => Buffer.from(s, 'utf8');
  const t1 = tok(C, 1), t2 = tok(C, 2);
  const one = Buffer.from(knowElementV3Input(A, B, session, C, t1)), two = Buffer.from(knowElementV3Input(A, B, session, C, t2));
  const firstFive = Buffer.concat([lp(utf8('svrnty:know-element:v3')), lp(utf8(A)), lp(utf8(B)), lp(session), lp(utf8(C))]);
  assert.equal(KNOW_TOKEN_BYTES, 32);
  assert.equal(firstFive.length, 250);
  assert.deepEqual(one, Buffer.concat([firstFive, lp(t1)]), 'the five earlier fields, then LP(token)');
  assert.equal(one.length, 250 + 4 + 32);
  assert.deepEqual(one.subarray(0, 250), two.subarray(0, 250), 'another token changes nothing before the sixth field');
  assert.deepEqual(two.subarray(250), lp(t2));
  assert.notDeepEqual(one, two);
});

test('TOKEN, the scheme: there is no element without a token: a missing token, 32 zero bytes, 31 or 33 bytes are refused by blind and by the input function', () => {
  const a = S.newSecret(rng), session = sid();
  const good = { id: C, token: tok(C) };
  const refused: unknown[] = [
    new Uint8Array(32), new Uint8Array(31).fill(1), new Uint8Array(33).fill(1), new Uint8Array(0), undefined, null,
    hex(tok(C)), Array.from(tok(C)),
  ];
  for (const token of refused) {
    const bad = { id: C, token } as KnowCandidate;
    assert.throws(() => S.blind(a, A, B, session, [bad]), /usable token/, String(token));
    assert.throws(() => S.blind(a, A, B, session, [good, bad]), /usable token/, 'one candidate without a token refuses the whole call');
    assert.throws(() => knowElementV3Input(A, B, session, C, token as Uint8Array), /usable token/);
  }
  assert.throws(() => S.blind(a, A, B, session, [C] as unknown as KnowCandidate[]), /canonical|usable token/, 'a bare id is not a candidate');
  // Only ALL zero bytes is refused: one non-zero byte anywhere makes a token.
  for (const at of [0, 15, 31]) {
    const t = new Uint8Array(32);
    t[at] = 1;
    assert.equal(S.blind(a, A, B, session, [{ id: C, token: t }]).length, 1, `a single non-zero byte at ${at}`);
  }
  const leadingZero = tok(C);
  leadingZero[0] = 0;
  assert.equal(S.blind(a, A, B, session, [{ id: C, token: leadingZero }]).length, 1, 'zero bytes inside a token are fine');
});

// ---- the engine ----

type Tokens = (person: string) => Uint8Array | null;
type Side = ReturnType<typeof side>;
/** A phone: its book, and the token it holds from each person (null = it holds none, or its own switch for that person is off). */
function side(owner: string, book: string[], tokens: Tokens = (p) => tok(p), o: Partial<KnowEngineDeps> = {}) {
  const store = memoryKnowRunStore();
  const sent: Uint8Array[] = [];
  const overlaps: { peer: string; overlap: string[]; kind: OverlapKind }[] = [];
  const blinds: { initiator: string; responder: string; candidates: KnowCandidate[] }[] = [];
  const asked: string[] = [];
  const recording: KnowScheme = {
    ...S,
    blind: (secret, initiator, responder, sessionId, candidates) => {
      blinds.push({ initiator, responder, candidates: [...candidates] });
      return S.blind(secret, initiator, responder, sessionId, candidates);
    },
  };
  const deps: KnowEngineDeps = {
    owner, scheme: recording, rng, now: () => 10 * DAY_MS,
    isLatched: async () => false, isLinked: async () => true, inRevealSet: async () => true,
    knowInputFor: async () => ({ kind: 'real', contacts: book }),
    tokenFor: async (person) => { asked.push(person); return tokens(person); },
    bookSize: async () => book.length,
    send: async (_peer, payloads) => { sent.push(...payloads); },
    store, orderKey: rng(32), firstWavePairsPerDay: Infinity, fullRefreshMs: 30 * DAY_MS,
    ...o,
  };
  const engine = createKnowEngine(deps);
  engine.onOverlap(async (peer, overlap, kind) => { overlaps.push({ peer, overlap, kind }); });
  return { engine, store, sent, overlaps, blinds, asked };
}

/** Deliver everything each side sent to the other, until both are quiet. */
async function pump(x: Side, xId: string, y: Side, yId: string) {
  for (let round = 0; round < 6; round++) {
    const a = x.sent.splice(0), b = y.sent.splice(0);
    if (!a.length && !b.length) return;
    for (const p of a) await y.engine.receive(xId, p);
    for (const p of b) await x.engine.receive(yId, p);
  }
}

/** A run each way between two phones; returns what each one's OWN run found. */
async function bothWays(a: Side, b: Side, kind: 'full' | 'delta' = 'full', additions?: string[]) {
  assert.equal(await a.engine.start(B, kind, additions), 'started');
  await pump(a, A, b, B);
  assert.equal(await b.engine.start(A, kind, additions), 'started');
  await pump(a, A, b, B);
  assert.equal(a.overlaps.length, 1);
  assert.equal(b.overlaps.length, 1);
  return { a: a.overlaps[0].overlap, b: b.overlaps[0].overlap };
}

const shape = (cells: Uint8Array[]) => cells.map((c) => { const d = decodeKnowCell(c); if (d.kind !== 'cell') throw new Error('bad cell'); return { stream: d.stream, index: d.index, total: d.total, points: d.points.length, bytes: c.length }; });
const points = (cells: Uint8Array[]) => shape(cells).reduce((n, c) => n + c.points, 0);
/** An initiate stream a peer makes up: `n` points it chose, in one cell. */
const madeUpInitiate = (n: number): Uint8Array =>
  encodeKnowCell({ version: S.version, stream: 'initiate', sessionId: rng(16), index: 0, total: 1, points: Array.from({ length: n }, () => S.filler(rng)) });

// Both phones know C and D. Each book holds 65 people: one over a bucket edge, so a stream sized by the entries that carry a token (64 when C
// has none) would be half as long as one sized by the whole book (bucket 128); and over 64 entries a whole-book run is a full run.
const rest = (base: number) => Array.from({ length: 63 }, (_, i) => fp(base + i));
const bookA = [C, D, ...rest(0x1000)], bookB = [C, D, ...rest(0x2000)];
const without = (...none: string[]): Tokens => (p) => (none.includes(p) ? null : tok(p));

test('TOKEN, two phones: both hold the SAME token from C: each one\'s own run finds C', async () => {
  const found = await bothWays(side(A, bookA), side(B, bookB));
  assert.deepEqual(found, { a: [C, D], b: [C, D] });
});

test('TOKEN, two phones: one holds C\'s token and the other an OLD one (other 32 bytes): neither run finds C; the other shared person is still found', async () => {
  const old: Tokens = (p) => (p === C ? tok(C, 0) : tok(p));
  const found = await bothWays(side(A, bookA), side(B, bookB, old));
  assert.deepEqual(found, { a: [D], b: [D] });
  const delta = await bothWays(side(A, bookA), side(B, bookB, old), 'delta', [C, D]);
  assert.deepEqual(delta, { a: [D], b: [D] }, 'nor does a delta run that asks for C');
});

test('TOKEN, two phones: one holds NO token for C (the port answers null): C is not in its input at all, as starter and as answerer, and the other finds nothing on C', async () => {
  const a = side(A, bookA), b = side(B, bookB, without(C));
  // The open run's row lists who stands behind each sent point: C is there for the phone that holds the token, not for the other.
  assert.equal(await a.engine.start(B, 'full'), 'started');
  assert.ok((await a.store.get(B))!.out!.order.includes(C));
  await pump(a, A, b, B);
  assert.equal(await b.engine.start(A, 'full'), 'started');
  const order = (await b.store.get(A))!.out!.order;
  assert.ok(!order.includes(C), 'C stands behind none of the points this phone sends');
  assert.deepEqual(order.filter((c) => c !== null).sort(), bookB.filter((p) => p !== C).sort(), 'everybody else does');
  assert.equal(order.length, bucketFor(bookB.length), 'and the stream is as long as ever');
  await pump(a, A, b, B);
  assert.deepEqual([a.overlaps, b.overlaps], [[{ peer: B, overlap: [D], kind: 'full' }], [{ peer: A, overlap: [D], kind: 'full' }]]);
  assert.equal(b.blinds.length, 2, 'one call as answerer, one as starter');
  for (const call of b.blinds) {
    assert.ok(!call.candidates.some((c) => c.id === C), 'C is never handed to the scheme');
    assert.deepEqual(call.candidates.map((c) => c.id), bookB.filter((p) => p !== C), 'everybody else is, once each');
  }
  assert.ok(a.blinds.every((call) => call.candidates.some((c) => c.id === C)), 'the phone that holds the token does compare C');
});

test('TOKEN, two phones: neither holds a token for C: nothing on C, and no stream changes size: every cell is what it is when both hold one', async () => {
  for (const kind of ['full', 'delta'] as const) {
    const cells: Record<string, { a: ReturnType<typeof shape>; b: ReturnType<typeof shape> }> = {};
    for (const [name, ta, tb] of [['both', without(), without()], ['one', without(), without(C)], ['neither', without(C), without(C)], ['no token at all', () => null, () => null]] as [string, Tokens, Tokens][]) {
      const a = side(A, bookA, ta), b = side(B, bookB, tb);
      assert.equal(await a.engine.start(B, kind, [C]), 'started');
      const initiate = a.sent.splice(0);
      for (const p of initiate) await b.engine.receive(A, p);
      const answer = b.sent.splice(0);
      for (const p of answer) await a.engine.receive(B, p);
      cells[name] = { a: shape(initiate), b: shape(answer) };
      const expected = name === 'both' ? (kind === 'full' ? [C, D] : [C]) : kind === 'full' && name !== 'no token at all' ? [D] : [];
      assert.deepEqual(a.overlaps, [{ peer: B, overlap: expected, kind }], `${kind}, ${name}`);
      // The sizes come from the WHOLE book (C counted), never from how many tokens are held.
      assert.deepEqual([bucketFor(bookA.length), bucketFor(bookA.length - 1)], [128, 64]);
      assert.equal(points(initiate), kind === 'full' ? bucketFor(bookA.length) : DELTA_POINTS);
      assert.equal(points(answer), (kind === 'full' ? bucketFor(bookA.length)! : DELTA_POINTS) + bucketFor(bookB.length)!);
    }
    for (const name of ['one', 'neither', 'no token at all']) assert.deepEqual(cells[name], cells.both, `${kind}: ${name} looks like both`);
  }
});

test('TOKEN, symmetry: a person whose port answer is null is never handed to the scheme, toward any peer, in a full run, in a delta run that names that person, or in an answer; every other entry goes with ITS OWN token', async () => {
  const peers = [B, fp(0xb2), fp(0xb3)];
  const s = side(A, [...bookA, ...peers], without(C));
  for (const peer of peers) {
    assert.equal(await s.engine.start(peer, 'delta', [C, D]), 'started');
    assert.deepEqual(s.blinds.at(-1)!.candidates.map((c) => c.id), [D], 'a delta that names C compares only D');
    assert.equal(points(s.sent.splice(0)), DELTA_POINTS, 'and is still one whole batch');
  }
  const t = side(A, [...bookA, ...peers], without(C));
  for (const peer of peers) {
    assert.equal(await t.engine.start(peer, 'full'), 'started');
    t.sent.splice(0);
  }
  const u = side(A, [...bookA, ...peers], without(C));
  for (const peer of peers) assert.equal(await u.engine.receive(peer, madeUpInitiate(100)), 'answered');
  for (const [phone, calls] of [[s, 3], [t, 3], [u, 3]] as const) {
    assert.equal(phone.blinds.length, calls);
    for (const call of phone.blinds) {
      assert.ok(!call.candidates.some((c) => c.id === C), 'C is never handed to the scheme');
      for (const c of call.candidates) assert.deepEqual(c.token, tok(c.id), 'each entry carries the token held from that same person');
    }
  }
  assert.ok(t.blinds.every((call) => call.candidates.length === bookA.length + peers.length - 2), 'a full run compares everybody but C and the peer itself');
  assert.ok(s.asked.includes(C) && t.asked.includes(C) && u.asked.includes(C), 'the port was asked about C each time: null was its answer');
});

test('TOKEN, an unreadable token (the port throws, for one person or for all): no run is started and nothing is answered; nothing is sent, written or charged', async () => {
  for (const tokens of [(() => { throw new Error('unreadable'); }) as Tokens, ((p) => { if (p === C) throw new Error('unreadable'); return tok(p); }) as Tokens]) {
    const s = side(A, bookA, tokens);
    assert.equal(await s.engine.start(B, 'full'), 'not-eligible');
    assert.equal(await s.engine.start(B, 'delta', [D]), 'not-eligible');
    assert.equal(await s.engine.rerun(B), 'not-mutual');
    assert.equal(s.store.rows.size, 0, 'no row is written');
    assert.equal(await s.engine.receive(B, madeUpInitiate(100)), 'ignored');
    assert.equal(await s.engine.receive(B, madeUpInitiate(DELTA_POINTS)), 'ignored');
    assert.equal(s.sent.length, 0);
    assert.equal(s.blinds.length, 0, 'the scheme is not asked for anything');
    const row = (await s.store.get(B))!;
    assert.deepEqual(row.answered, []);
    assert.deepEqual(row.caps, emptyRow().caps, 'not charged');
  }
});

test('TOKEN, a port answer that is not a token (32 zero bytes, 31 bytes, 33 bytes) is never compared and never read as "none": no run is started and nothing is answered', async () => {
  for (const bad of [new Uint8Array(32), new Uint8Array(31).fill(1), new Uint8Array(33).fill(1)]) {
    const s = side(A, bookA, (p) => (p === C ? bad : tok(p)));
    assert.equal(await s.engine.start(B, 'full'), 'not-eligible');
    assert.equal(s.store.rows.size, 0, 'no row is written');
    assert.equal(await s.engine.receive(B, madeUpInitiate(100)), 'ignored');
    assert.equal(s.sent.length, 0);
    const row = (await s.store.get(B))!;
    assert.deepEqual(row.answered, []);
    assert.deepEqual(row.caps, emptyRow().caps, 'not charged');
  }
});

test('TOKEN, the port is read only where real entries are compared: never for an excluded peer, a held-back peer, a latched or unlinked peer; those roads are as they were', async () => {
  const never: Tokens = () => { throw new Error('must not be read'); };
  const excluded = side(A, bookA, never, { knowInputFor: async () => ({ kind: 'filler' }) });
  assert.equal(await excluded.engine.start(B, 'full'), 'started');
  assert.equal(points(excluded.sent.splice(0)), bucketFor(bookA.length));
  assert.equal(await excluded.engine.receive(fp(0xb2), madeUpInitiate(100)), 'answered');
  const held = side(A, bookA, never, { inRevealSet: async () => false });
  assert.equal(await held.engine.receive(B, madeUpInitiate(100)), 'answered');
  assert.deepEqual(shape(held.sent), shape(excluded.sent), 'held back and excluded still answer alike');
  for (const o of [{ isLatched: async () => true }, { isLatched: async () => null }, { isLinked: async () => false }] as Partial<KnowEngineDeps>[]) {
    const s = side(A, bookA, never, o);
    assert.equal(await s.engine.start(B, 'full'), 'not-eligible');
    assert.equal(await s.engine.receive(B, madeUpInitiate(100)), 'ignored');
    assert.equal(s.asked.length, 0);
  }
  assert.equal(excluded.asked.length + held.asked.length, 0);
  assert.ok([...excluded.blinds, ...held.blinds].every((call) => call.candidates.length === 0), 'a filler road hands the scheme no entry');
});
