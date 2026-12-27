// src/lib/trust/know-producer.test.ts
// The Know PRODUCER (S1b): one Know region per (contact, roll), built from the pass book, the reveal set and the session port, on psi-section's encoders.
// What is pinned: one fixed size for every outcome; the no-states share ONE cover path; a latched (or latch-unknown) contact gets NO region; mutual needs
// BOTH my issued pass and their outbound row, read at build time; the reveal set comes only from inKnowRevealSet; TR3 points (pair + roll + candidate,
// length-prefixed); a fresh exponent per roll, the SAME bytes within a roll (through the session port); an unanswered initiate is re-issued each roll
// until EXPIRY_MAX_AHEAD_ROLLS; the exponent never leaves in the region.
// Run: npx --no-install tsx --test src/lib/trust/know-producer.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { randomBytes } from '@noble/hashes/utils.js';
import { decodeKnowRegion, isAcceptablePoint, KNOW_REGION_BYTES, EXPIRY_MAX_AHEAD_ROLLS, PSI_N, dummyPoint } from './psi-section';
import { hashFingerprintToPoint } from './mutual-trust-sync';
import {
  buildKnowRegion,
  knowElement,
  knowElementInput,
  knowProducerRng,
  KNOW_ELEMENT_TAG,
  type BuiltRegion,
  type KnowBuildInput,
  type KnowProducerPorts,
  type KnowSessionView,
  type PendingInitiate,
} from './know-producer';

const SRC = readFileSync(join(__dirname, 'know-producer.ts'), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CODE = noComments(SRC);

const OWNER = 'aa'.repeat(32);
const PEER = 'bb'.repeat(32);
const fp = (i: number): string => i.toString(16).padStart(4, '0').repeat(16);
const CANDIDATES = [fp(1), fp(2), fp(3)];
const ROLL = 1000;

interface World {
  ports: KnowProducerPorts;
  store: Map<string, BuiltRegion>;
  calls: string[];
  setView(v: KnowSessionView): void;
  setPending(p: PendingInitiate | null): void;
  setIssued(v: boolean | null): void;
}

function world(over: { latched?: boolean | null | 'throw'; issued?: boolean | null; outbound?: boolean | null; store?: Map<string, BuiltRegion>; getThrows?: boolean; putThrows?: boolean } = {}): World {
  const store = over.store ?? new Map<string, BuiltRegion>();
  let view: KnowSessionView = { kind: 'none' };
  let pending: PendingInitiate | null = null;
  let issued: boolean | null = over.issued === undefined ? true : over.issued;
  const calls: string[] = [];
  const ports: KnowProducerPorts = {
    isLatched: async () => {
      calls.push('latch');
      if (over.latched === 'throw') throw new Error('latch unreadable');
      return over.latched === undefined ? false : over.latched;
    },
    hasIssuedPass: async () => { calls.push('issued'); return issued; },
    hasOutboundRow: async () => { calls.push('outbound'); return over.outbound === undefined ? true : over.outbound; },
    session: {
      view: async () => { calls.push('view'); return view; },
      pendingInitiate: async () => { calls.push('pending'); return pending; },
      getBuilt: async (peer, roll) => {
        calls.push('get');
        if (over.getThrows) throw new Error('store unreadable');
        return store.get(`${peer}|${roll}`)?.region ?? null;
      },
      putBuilt: async (peer, rec) => {
        calls.push('put');
        if (over.putThrows) throw new Error('store write failed');
        store.set(`${peer}|${rec.roll}`, rec);
      },
    },
    rng: randomBytes,
  };
  return { ports, store, calls, setView: (v) => { view = v; }, setPending: (p) => { pending = p; }, setIssued: (v) => { issued = v; } };
}

const input = (over: Partial<KnowBuildInput> = {}): KnowBuildInput => ({
  owner: OWNER,
  peer: PEER,
  roll: ROLL,
  peerEdge: { open_visibility: true },
  candidates: CANDIDATES,
  due: true,
  ...over,
});

async function region(w: World, over: Partial<KnowBuildInput> = {}): Promise<Uint8Array> {
  const r = await buildKnowRegion(input(over), w.ports);
  assert.equal(r.kind, 'region', 'expected a region');
  return (r as { kind: 'region'; region: Uint8Array }).region;
}
const kindOf = (bytes: Uint8Array, roll = ROLL) => decodeKnowRegion(bytes, roll).kind;

/** A pending initiate from the peer, as S1c would hand it over: built in an earlier roll, 64 acceptable points. */
function pendingFrom(roll: number, expiryRoll = roll + EXPIRY_MAX_AHEAD_ROLLS): PendingInitiate {
  return { sessionId: randomBytes(16), roll, expiryRoll, points: Array.from({ length: PSI_N }, () => dummyPoint()) };
}

function contains(hay: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

// ---- B1 size ----

test('B1 every outcome is exactly KNOW_REGION_BYTES: an initiate, a respond and a cover', async () => {
  const a = world();
  const init = await region(a);
  assert.equal(init.length, KNOW_REGION_BYTES);
  assert.equal(kindOf(init), 'initiate');

  const b = world();
  b.setPending(pendingFrom(ROLL - 1));
  const resp = await region(b);
  assert.equal(resp.length, KNOW_REGION_BYTES);
  assert.equal(kindOf(resp), 'respond');

  const c = world();
  const cov = await region(c, { due: false });
  assert.equal(cov.length, KNOW_REGION_BYTES);
  assert.equal(kindOf(cov), 'cover');
});

// ---- B2 the no-states: one cover path ----

test('B2 the five no-states (stranger, one-sided, not in the reveal set, cooling down, set over N) all give a cover region of the same length', async () => {
  const outs: Uint8Array[] = [];
  outs.push(await region(world({ issued: false, outbound: false }))); // stranger
  outs.push(await region(world({ issued: true, outbound: false }))); // one-sided
  outs.push(await region(world(), { peerEdge: { open_visibility: false } })); // not in my reveal set
  const cooling = world();
  cooling.setView({ kind: 'cooling' });
  outs.push(await region(cooling)); // cooling down
  outs.push(await region(world(), { candidates: Array.from({ length: PSI_N + 1 }, (_, i) => fp(i + 10)) })); // set over N
  for (const o of outs) {
    assert.equal(o.length, KNOW_REGION_BYTES);
    assert.equal(kindOf(o), 'cover');
  }
});

test('B2 static: exactly ONE call site of encodeCover (one cover path, never one per no-state)', () => {
  assert.equal((CODE.match(/encodeCover\(/g) ?? []).length, 1);
});

// ---- B3 latched = no region ----

test('B3 a latched contact gets NO region, and nothing else is asked first; latch unknown (null or a throw) is also NO region', async () => {
  const w = world({ latched: true });
  assert.deepEqual(await buildKnowRegion(input(), w.ports), { kind: 'none', reason: 'latched' });
  assert.deepEqual(w.calls, ['latch'], 'the latch is the first and only port asked');
  assert.deepEqual(await buildKnowRegion(input(), world({ latched: null }).ports), { kind: 'none', reason: 'latch-unknown' });
  assert.deepEqual(await buildKnowRegion(input(), world({ latched: 'throw' }).ports), { kind: 'none', reason: 'latch-unknown' });
});

// ---- B4 mutual needs both ----

test('B4 mutual needs BOTH my issued pass AND their outbound row: each alone (or unreadable) is cover, both is an initiate', async () => {
  assert.equal(kindOf(await region(world({ issued: true, outbound: false }))), 'cover');
  assert.equal(kindOf(await region(world({ issued: false, outbound: true }))), 'cover');
  assert.equal(kindOf(await region(world({ issued: null, outbound: true }))), 'cover');
  assert.equal(kindOf(await region(world({ issued: true, outbound: null }))), 'cover');
  assert.equal(kindOf(await region(world({ issued: true, outbound: true }))), 'initiate');
});

// ---- B5 / B6 sources ----

test('B5 static: the producer never reads the pass-exchange display state (it is display only, never an authorisation)', () => {
  assert.doesNotMatch(SRC, /pass-exchange-state|passExchangeState/);
});

test('B6 the reveal set comes only from inKnowRevealSet: imported from know-reveal-set, and a malformed or excluding edge is cover', async () => {
  assert.match(CODE, /import \{[^}]*\binKnowRevealSet\b[^}]*\} from '\.\/know-reveal-set'/);
  assert.match(CODE, /inKnowRevealSet\(/);
  assert.doesNotMatch(CODE, /open_visibility|per_contact_private/, 'no second copy of the rule');
  assert.equal(kindOf(await region(world(), { peerEdge: { open_visibility: true, per_contact_private: 'yes' as unknown as boolean } })), 'cover');
  assert.equal(kindOf(await region(world(), { peerEdge: { open_visibility: true, blocked: true } })), 'cover');
  assert.equal(kindOf(await region(world(), { peerEdge: {} })), 'cover');
});

// ---- B7 KN1 ----

test('B7 KN1: cover and real regions are built from the same kind of points: every point acceptable (canonical, top bit clear, not small order)', async () => {
  for (let i = 0; i < 25; i++) {
    for (const bytes of [await region(world()), await region(world(), { due: false })]) {
      for (let off = KNOW_REGION_BYTES - 2 * PSI_N * 32; off < KNOW_REGION_BYTES; off += 32) {
        const p = bytes.slice(off, off + 32);
        assert.ok(isAcceptablePoint(p), 'every point acceptable');
        assert.equal(p[31] & 0x80, 0, 'top bit clear');
      }
    }
  }
});

// ---- B8 TR3 exponents ----

test('B8 TR3: a fresh exponent per pair per roll (same pair, two rolls: different; two pairs, same roll: different)', async () => {
  const w = world();
  await region(w, { roll: ROLL });
  w.setView({ kind: 'none' });
  await region(w, { roll: ROLL + 1 });
  const other = 'cc'.repeat(32);
  await region(w, { roll: ROLL, peer: other });
  const s1 = w.store.get(`${PEER}|${ROLL}`)!.scalar;
  const s2 = w.store.get(`${PEER}|${ROLL + 1}`)!.scalar;
  const s3 = w.store.get(`${other}|${ROLL}`)!.scalar;
  assert.notDeepEqual(s1, s2);
  assert.notDeepEqual(s1, s3);
});

// ---- B9 respond ----

test('B9 respond only to an initiate accepted in an EARLIER roll and not expired; one from this roll or past its expiry is not answered', async () => {
  const ok = world();
  ok.setPending(pendingFrom(ROLL - 1));
  assert.equal(kindOf(await region(ok, { due: false })), 'respond');

  const sameRoll = world();
  sameRoll.setPending(pendingFrom(ROLL));
  assert.equal(kindOf(await region(sameRoll, { due: false })), 'cover');

  const expired = world();
  expired.setPending(pendingFrom(ROLL - 3, ROLL - 1));
  assert.equal(kindOf(await region(expired, { due: false })), 'cover');
});

test('B9 a respond answers with THEIR session id and re-blinds exactly their 64 points', async () => {
  const w = world();
  const p = pendingFrom(ROLL - 1);
  w.setPending(p);
  const d = decodeKnowRegion(await region(w, { due: false }), ROLL);
  assert.equal(d.kind, 'respond');
  if (d.kind !== 'respond') return;
  assert.deepEqual(d.sessionId, p.sessionId);
  assert.equal(d.reblinded.length, PSI_N);
  const theirs = new Set(p.points.map((x) => Buffer.from(x).toString('hex')));
  assert.ok(d.reblinded.every((x) => !theirs.has(Buffer.from(x).toString('hex'))), 'their points are re-blinded, never echoed');
});

// ---- B10 book read at build time ----

test('B10 a peer removed after their initiate was stored gets cover at build time (the pass book is read at BUILD time)', async () => {
  const w = world({ issued: false });
  w.setPending(pendingFrom(ROLL - 1));
  assert.equal(kindOf(await region(w)), 'cover');
});

// ---- B11 same bytes within a roll, through the port ----

test('B11 a second build in the same roll returns the SAME bytes, also from a new instance sharing the store', async () => {
  const w = world();
  const first = await region(w);
  w.setView({ kind: 'open', sessionId: w.store.get(`${PEER}|${ROLL}`)!.sessionId, openedRoll: ROLL });
  const second = await region(w);
  assert.deepEqual(second, first);
  const restarted = world({ store: w.store });
  restarted.setView({ kind: 'open', sessionId: w.store.get(`${PEER}|${ROLL}`)!.sessionId, openedRoll: ROLL });
  assert.deepEqual(await region(restarted), first);
});

test('B11 an unreadable store, or a store write that fails, gives COVER for that roll, never a fresh exponent', async () => {
  assert.equal(kindOf(await region(world({ getThrows: true }))), 'cover');
  const w = world({ putThrows: true });
  assert.equal(kindOf(await region(w)), 'cover');
});

test('B11 the build is stored BEFORE it is returned', async () => {
  const w = world();
  await region(w);
  assert.ok(w.calls.includes('put'));
  assert.ok(w.store.has(`${PEER}|${ROLL}`));
});

// ---- B12 the TR3 element ----

test('B12 the Know element: not the old hashFingerprintToPoint; same for both orders of the pair; changes with the roll and with X; length-prefixed and tagged', () => {
  const x = fp(7);
  const e = knowElement(OWNER, PEER, ROLL, x);
  assert.equal(e.length, 32);
  assert.notDeepEqual(e, hashFingerprintToPoint(x), 'no sharing with the old /trust/psi road');
  assert.deepEqual(knowElement(PEER, OWNER, ROLL, x), e, 'sorted pair');
  assert.notDeepEqual(knowElement(OWNER, PEER, ROLL + 1, x), e, 'roll-bound');
  assert.notDeepEqual(knowElement(OWNER, PEER, ROLL, fp(8)), e, 'candidate-bound');
  assert.notDeepEqual(knowElement(OWNER, 'cc'.repeat(32), ROLL, x), e, 'pair-bound');
  const inp = knowElementInput(OWNER, PEER, ROLL, x);
  const tag = new TextEncoder().encode(KNOW_ELEMENT_TAG);
  assert.equal(new DataView(inp.buffer, inp.byteOffset).getUint32(0), tag.length, 'starts with LP(tag)');
  assert.equal(inp.length, 4 + tag.length + (4 + 64) * 2 + 8 + (4 + 64), 'LP(tag) LP(lo) LP(hi) u64 roll LP(X)');
});

test('B12 the both sides compute the same point for a shared candidate: x25519 blinding commutes on the Know element', async () => {
  const { x25519 } = await import('@noble/curves/ed25519.js');
  const shared = fp(9);
  const a = randomBytes(32), b = randomBytes(32);
  const eA = knowElement(OWNER, PEER, ROLL, shared), eB = knowElement(PEER, OWNER, ROLL, shared);
  assert.deepEqual(x25519.getSharedSecret(b, x25519.getSharedSecret(a, eA)), x25519.getSharedSecret(a, x25519.getSharedSecret(b, eB)));
});

// ---- B13 rng ----

test('B13 the production rng is the platform CSPRNG; nothing here uses Math.random', () => {
  assert.doesNotMatch(CODE, /Math\.random/);
  assert.match(CODE, /export const knowProducerRng[^\n]*crypto\.getRandomValues/);
  assert.equal(knowProducerRng(32).length, 32);
  assert.notDeepEqual(knowProducerRng(32), knowProducerRng(32));
});

// ---- B14 the exponent never leaves ----

test('B14 the exponent never appears in the region, and the encoders are handed points, never the scalar', async () => {
  const w = world();
  const r = await region(w);
  const rec = w.store.get(`${PEER}|${ROLL}`)!;
  assert.equal(rec.scalar.length, 32);
  assert.ok(!contains(r, rec.scalar));
  for (const call of CODE.match(/encode(Initiate|Respond)\(\{[^}]*\}/g) ?? []) assert.doesNotMatch(call, /scalar/);
});

// ---- B15 liveness: re-issue an unanswered initiate each roll ----

test('B15 a peer offline for 3 rolls gets 3 initiates, each with a different exponent and the same session; then the session has aged out and the region is cover', async () => {
  const w = world();
  const r0 = ROLL;
  assert.equal(kindOf(await region(w, { roll: r0 }), r0), 'initiate');
  const sid = w.store.get(`${PEER}|${r0}`)!.sessionId;
  w.setView({ kind: 'open', sessionId: sid, openedRoll: r0 });
  for (let k = 1; k <= EXPIRY_MAX_AHEAD_ROLLS; k++) {
    const b = await region(w, { roll: r0 + k, due: false });
    assert.equal(kindOf(b, r0 + k), 'initiate', `roll +${k} re-issues`);
    assert.deepEqual(w.store.get(`${PEER}|${r0 + k}`)!.sessionId, sid, 'same session');
  }
  const scalars = Array.from({ length: EXPIRY_MAX_AHEAD_ROLLS + 1 }, (_, k) => Buffer.from(w.store.get(`${PEER}|${r0 + k}`)!.scalar).toString('hex'));
  assert.equal(new Set(scalars).size, scalars.length, 'a different exponent each roll');
  assert.equal(kindOf(await region(w, { roll: r0 + EXPIRY_MAX_AHEAD_ROLLS + 1, due: false }), r0 + EXPIRY_MAX_AHEAD_ROLLS + 1), 'cover', 'aged out');
});

test('B15 once answered (S1c reports no open session) and not due, no further initiate is built', async () => {
  const w = world();
  await region(w);
  w.setView({ kind: 'none' });
  assert.equal(kindOf(await region(w, { roll: ROLL + 1, due: false }), ROLL + 1), 'cover');
});

// ---- caller bugs throw ----

test('caller bugs THROW (never a quiet cover): a non-canonical owner or peer, a roll that is not a u32, candidates that are not canonical ids', async () => {
  const w = world();
  await assert.rejects(buildKnowRegion(input({ owner: 'AA'.repeat(32) }), w.ports));
  await assert.rejects(buildKnowRegion(input({ peer: 'bb' }), w.ports));
  await assert.rejects(buildKnowRegion(input({ roll: -1 }), w.ports));
  await assert.rejects(buildKnowRegion(input({ roll: 2 ** 32 }), w.ports));
  await assert.rejects(buildKnowRegion(input({ candidates: ['nope'] }), w.ports));
});

// ---- B16 the two sides meet: A initiates, B responds, A completes ----

test('B16 cross-side: A initiates, B answers in a later roll, and A finds exactly the shared candidates (respond blinds with the INITIATE roll)', async () => {
  const { x25519 } = await import('@noble/curves/ed25519.js');
  const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
  const shared = [fp(1), fp(2)];
  const A = world();
  const init = await region(A, { candidates: [...shared, fp(3)] });
  const dI = decodeKnowRegion(init, ROLL);
  assert.equal(dI.kind, 'initiate');
  if (dI.kind !== 'initiate') return;
  const aScalar = A.store.get(`${PEER}|${ROLL}`)!.scalar;

  const B = world();
  B.setPending({ sessionId: dI.sessionId, roll: ROLL, expiryRoll: dI.expiryRoll, points: dI.own });
  const r = await buildKnowRegion(input({ owner: PEER, peer: OWNER, roll: ROLL + 1, candidates: [...shared, fp(4), fp(5)], due: false }), B.ports);
  assert.equal(r.kind, 'region');
  const dR = decodeKnowRegion((r as { kind: 'region'; region: Uint8Array }).region, ROLL + 1);
  assert.equal(dR.kind, 'respond');
  if (dR.kind !== 'respond') return;

  const mine = new Set(dR.reblinded.map(hex)); // A's points, re-blinded by B
  const matches = dR.own.map((p) => hex(x25519.getSharedSecret(aScalar, p))).filter((h) => mine.has(h));
  assert.equal(matches.length, shared.length, 'exactly the shared candidates match');
});

// ---- follow-up: respond age bound, revocation mid-roll, candidates stored ----

test('B9b the age bound is S1b\'s own: an initiate 50 rolls old is NOT answered even if the port says it expires later', async () => {
  const w = world();
  w.setPending(pendingFrom(ROLL - 50, ROLL + 5));
  assert.equal(kindOf(await region(w, { due: false })), 'cover');
  const edge = world();
  edge.setPending(pendingFrom(ROLL - EXPIRY_MAX_AHEAD_ROLLS, ROLL + 5));
  assert.equal(kindOf(await region(edge, { due: false })), 'respond', 'exactly EXPIRY_MAX_AHEAD_ROLLS old is still answered');
  const over = world();
  over.setPending(pendingFrom(ROLL - EXPIRY_MAX_AHEAD_ROLLS - 1, ROLL + 5));
  assert.equal(kindOf(await region(over, { due: false })), 'cover', 'one roll older is not');
});

test('B10b revocation in the SAME roll: an initiate was built, then my issued pass is gone: the next build in that roll is cover, never the cached bytes', async () => {
  const w = world();
  const first = await region(w);
  assert.equal(kindOf(first), 'initiate');
  w.setView({ kind: 'open', sessionId: w.store.get(`${PEER}|${ROLL}`)!.sessionId, openedRoll: ROLL });
  w.setIssued(false);
  const after = await region(w);
  assert.equal(kindOf(after), 'cover');
  assert.notDeepEqual(after, first);
});

test('B17 the build stores the deduped candidate list it blinded (initiate and respond), so completion never reads the current reveal set', async () => {
  const w = world();
  await region(w, { candidates: [fp(1), fp(2), fp(1), fp(3)] });
  assert.deepEqual(w.store.get(`${PEER}|${ROLL}`)!.candidates, [fp(1), fp(2), fp(3)]);
  const r = world();
  r.setPending(pendingFrom(ROLL - 1));
  await region(r, { due: false, candidates: [fp(4), fp(4), fp(5)] });
  const rec = r.store.get(`${PEER}|${ROLL}`)!;
  assert.equal(rec.kind, 'respond');
  assert.deepEqual(rec.candidates, [fp(4), fp(5)]);
});

test('RETIRED this producer is the roll-era one and nothing shipped may reach it: no caller of the builder or of the session ports, one importer', () => {
  // The same walk as for-tests-helpers-pin.test.ts: every non-test source file under src/, app/ and the repo root.
  const REPO = join(__dirname, '..', '..', '..');
  const SOURCE_EXT = /\.(ts|tsx|mjs|js)$/;
  const TEST_NAME = /\.(test|selftest)\.(ts|tsx|mjs|js)$/;
  const walk = (dir: string, out: string[] = []): string[] => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name.startsWith('.')) continue;
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (SOURCE_EXT.test(name) && !TEST_NAME.test(name)) out.push(relative(REPO, p));
    }
    return out;
  };
  const rootFiles = readdirSync(REPO).filter((n) => !n.startsWith('.') && !statSync(join(REPO, n)).isDirectory() && SOURCE_EXT.test(n) && !TEST_NAME.test(n));
  const files = [...walk(join(REPO, 'src')), ...walk(join(REPO, 'app')), ...rootFiles];
  const code = (f: string): string => noComments(readFileSync(join(REPO, f), 'utf8'));
  const importsModule = (name: string) => new RegExp(`(?:\\bfrom\\s*|\\bimport\\s*\\(\\s*|\\bimport\\s+|\\brequire\\s*\\(\\s*)['"\`][^'"\`]*\\b${name}['"\`]`);
  const importers = (name: string) => files.filter((f) => importsModule(name).test(code(f))).sort();
  const uses = (name: string) => files.filter((f) => new RegExp(`\\b${name}\\b`).test(code(f))).sort();

  assert.deepEqual(importers('know-producer'), ['src/lib/trust/know-session-store.ts'], 'only its own session store imports the producer');
  assert.deepEqual(uses('buildKnowRegion'), ['src/lib/trust/know-producer.ts'], 'the builder is named nowhere but in its own file');
  const typeOnly = ['src/lib/trust/know-held-store.ts', 'src/lib/trust/know-run-store.ts', 'src/lib/trust/know-table-store.ts', 'src/lib/trust/know-token.ts', 'src/lib/trust/know-viewer-store.ts'];
  assert.deepEqual(importers('know-session-store'), ['src/lib/identity/client-store.ts', ...typeOnly], 'the session store is imported by the client store and (two interface types) by the run store, the token module, the held store, the table store and the viewer store');
  for (const f of typeOnly) {
    assert.match(code(f), /import type \{ KnowKV, KnowSealer \} from '\.\/know-session-store';/, `${f} takes types only`);
    assert.doesNotMatch(code(f).replace(/import type [^;]*;/g, ''), /know-session-store/);
  }
  assert.deepEqual(uses('createKnowSessionPorts'), ['src/lib/identity/client-store.ts'], 'the session ports are named nowhere but where they are defined');
  const store = code('src/lib/identity/client-store.ts');
  assert.equal(store.match(/\bcreateKnowSessionPorts\b/g)?.length, 1, 'defined, never called');
  assert.equal(store.match(/\bcreateKnowSessionStore\b/g)?.length, 2, 'the store constructor: imported, and called once (inside the ports nobody calls)');
  const ports = store.indexOf('export function createKnowSessionPorts(');
  assert.match(store.slice(ports, store.indexOf('\n}\n', ports)), /\breturn createKnowSessionStore\(/, 'that one call is in the ports');
  // The pin is not empty: the walk sees the files it reasons about and no test file.
  for (const f of ['src/lib/trust/know-producer.ts', 'src/lib/trust/know-session-store.ts', 'src/lib/identity/client-store.ts', 'src/lib/trust/know-engine.ts']) assert.ok(files.includes(f), `${f} is scanned`);
  assert.ok(!files.some((f) => TEST_NAME.test(f) || f.includes('node_modules')), 'no test file and no installed package is scanned');
});
