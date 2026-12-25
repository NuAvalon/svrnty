// src/lib/trust/know-session-store.test.ts
// The Know SESSION store (S1c, part A): per-peer sealed rows behind the session port the Know producer calls. Driven through the REAL producer
// (buildKnowRegion) and a REAL sealer (encryptContactRecord over an AES-GCM key), over an in-memory KV with the BeaconKV contract.
// What is pinned: a round trip of the producer's bytes within a roll; at most K+1 roll entries, the region kept for the newest roll only; a respond's
// store and the pending clear are ONE swap; the wire order is derived and checked at put time (a region that does not map back is refused); a row moved
// to another peer's key, another owner's prefix or another family's key does not open, and an unreadable row is reset by a swap on the exact row, only
// while unlocked; the keys never name the peer; the recorded events carry counts and opaque ids only; K is psi-section's one export.
// Run: npx --no-install tsx --test src/lib/trust/know-session-store.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { decodeKnowRegion, EXPIRY_MAX_AHEAD_ROLLS, PSI_N, SESSION_ID_BYTES } from './psi-section';
import { buildKnowRegion, knowElement, type BuiltRegion, type KnowProducerPorts, type PendingInitiate } from './know-producer';
import { beaconRowAad } from './beacon-ports';
import { encryptContactRecord, decryptContactRecord } from '../identity/contact-crypto';
import {
  createKnowSessionStore,
  knowSessionAad,
  knowSessionPrefix,
  type KnowKV,
  type KnowSealer,
  type KnowSessionStore,
  type KnowRecord,
} from './know-session-store';

const SRC = readFileSync(join(__dirname, 'know-session-store.ts'), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CODE = noComments(SRC);

const OWNER = 'aa'.repeat(32);
const OWNER2 = 'cc'.repeat(32);
const PEER = 'bb'.repeat(32);
const PEER2 = 'dd'.repeat(32);
const fp = (i: number): string => i.toString(16).padStart(4, '0').repeat(16);
const CANDIDATES = [fp(1), fp(2), fp(3)];
const ROLL = 1000;
const K = EXPIRY_MAX_AHEAD_ROLLS;
const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64');

// ── the world: one KV, one AES key, per-owner HMAC keys ──────────────────────────────────────────────────────────────────────────────────────────────
interface Kv extends KnowKV {
  map: Map<string, string>;
  swaps: string[];
  /** Runs inside swap, after the caller read and before the compare (another tab's write lands here). */
  beforeSwap: { key: string; run: () => Promise<void> } | null;
  /** Runs once right after a get OF THAT KEY returns: another tab's write lands between the caller's read and anything it does next. */
  afterGet: { key: string; run: () => Promise<void> } | null;
}
function memKV(map = new Map<string, string>()): Kv {
  const kv: Kv = {
    map,
    swaps: [],
    beforeSwap: null,
    afterGet: null,
    async get(key) {
      const v = map.get(key);
      if (kv.afterGet?.key === key) { const f = kv.afterGet.run; kv.afterGet = null; await f(); }
      return v;
    },
    async swap(key, expected, next) {
      if (kv.beforeSwap?.key === key) { const f = kv.beforeSwap.run; kv.beforeSwap = null; await f(); }
      kv.swaps.push(key);
      if (map.get(key) !== expected) return false;
      if (next === undefined) map.delete(key); else map.set(key, next);
      return true;
    },
    async keys(prefix) { return [...map.keys()].filter((k) => k.startsWith(prefix)).sort(); },
  };
  return kv;
}

const aesKey = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
/** The same sealer shape client-store builds for the beacon rows: encryptContactRecord under (aad, owner), a JSON blob. */
function sealerFor(owner: string, locked = { v: false }): KnowSealer {
  return {
    async seal(aad, value) {
      if (locked.v) throw new Error('locked');
      return JSON.stringify(await encryptContactRecord(await aesKey, aad, owner, value));
    },
    async open(aad, blob) {
      if (locked.v) throw new Error('locked');
      const p = JSON.parse(blob) as { iv: string; ciphertext: string; enc_version?: number };
      return decryptContactRecord<unknown>(await aesKey, aad, owner, p);
    },
  };
}
const hmacKeys = new Map<string, Promise<CryptoKey>>();
function rowIdOfFor(owner: string): (peer: string) => Promise<string> {
  if (!hmacKeys.has(owner)) hmacKeys.set(owner, crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']));
  return async (peer) => bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKeys.get(owner)!, new TextEncoder().encode(peer))));
}

interface Side { store: KnowSessionStore; kv: Kv; records: KnowRecord[]; locked: { v: boolean } }
function side(owner = OWNER, kv = memKV()): Side {
  const records: KnowRecord[] = [];
  const locked = { v: false };
  const store = createKnowSessionStore({ kv, sealer: sealerFor(owner, locked), owner, rowIdOf: rowIdOfFor(owner), unlocked: () => !locked.v, record: (r) => records.push(r) });
  return { store, kv, records, locked };
}

// ── real producer builds, captured before they reach a store ─────────────────────────────────────────────────────────────────────────────────────────
const EDGE = { open_visibility: true }; // in the reveal set (inKnowRevealSet), as the producer's own tests use
async function capture(owner: string, peer: string, roll: number, opts: { pending?: PendingInitiate | null; sessionId?: Uint8Array; candidates?: string[] } = {}): Promise<BuiltRegion> {
  let got: BuiltRegion | null = null;
  const ports: KnowProducerPorts = {
    isLatched: async () => false,
    hasIssuedPass: async () => true,
    hasOutboundRow: async () => true,
    session: {
      view: async () => (opts.sessionId ? { kind: 'open', sessionId: opts.sessionId, openedRoll: roll } : { kind: 'none' }),
      pendingInitiate: async () => opts.pending ?? null,
      getBuilt: async () => null,
      putBuilt: async (_p, rec) => { got = rec; },
    },
    rng: randomBytes,
  };
  await buildKnowRegion({ owner, peer, roll, peerEdge: EDGE, candidates: opts.candidates ?? CANDIDATES, due: true }, ports);
  assert.ok(got, 'the producer built a real region (reveal-set fixture is in the set)');
  return got!;
}
/** The peer's initiate as my receive side would hand it over: its own points, its roll and expiry. */
async function theirInitiate(roll: number): Promise<PendingInitiate> {
  const rec = await capture(PEER, OWNER, roll);
  const d = decodeKnowRegion(rec.region, roll);
  assert.equal(d.kind, 'initiate');
  if (d.kind !== 'initiate') throw new Error('unreachable');
  return { sessionId: d.sessionId, roll, expiryRoll: d.expiryRoll, points: d.own };
}
async function rowOf(s: Side, peer = PEER): Promise<Record<string, unknown>> {
  const r = await s.store._readRowForTests(peer);
  assert.equal(r.state, 'ok', 'the row opens');
  return (r as { state: 'ok'; value: Record<string, unknown> }).value;
}

// ── A1 round trip ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('A1 a stored initiate comes back as the SAME bytes for (peer, roll), the view is open from that roll, and another roll or peer reads nothing', async () => {
  const s = side();
  const rec = await capture(OWNER, PEER, ROLL);
  await s.store.putBuilt(PEER, rec);
  assert.deepEqual(await s.store.getBuilt(PEER, ROLL), rec.region);
  assert.equal(await s.store.getBuilt(PEER, ROLL + 1), null);
  assert.equal(await s.store.getBuilt(PEER2, ROLL), null);
  const v = await s.store.view(PEER);
  assert.equal(v.kind, 'open');
  if (v.kind === 'open') { assert.deepEqual(v.sessionId, rec.sessionId); assert.equal(v.openedRoll, ROLL); }
  assert.deepEqual(await s.store.view(PEER2), { kind: 'none' });
});

test('A1b the producer runs on the real store: within a roll a second build returns the stored bytes, the next roll re-issues the SAME session', async () => {
  const s = side();
  const ports: KnowProducerPorts = { isLatched: async () => false, hasIssuedPass: async () => true, hasOutboundRow: async () => true, session: s.store, rng: randomBytes };
  const input = { owner: OWNER, peer: PEER, roll: ROLL, peerEdge: EDGE, candidates: CANDIDATES, due: true };
  const a = await buildKnowRegion(input, ports);
  const b = await buildKnowRegion(input, ports);
  assert.equal(a.kind, 'region'); assert.equal(b.kind, 'region');
  if (a.kind !== 'region' || b.kind !== 'region') return;
  assert.deepEqual(a.region, b.region, 'one exponent per roll');
  const c = await buildKnowRegion({ ...input, roll: ROLL + 1, due: false }, ports);
  if (c.kind !== 'region') return assert.fail('a region');
  const da = decodeKnowRegion(a.region, ROLL), dc = decodeKnowRegion(c.region, ROLL + 1);
  assert.equal(da.kind, 'initiate'); assert.equal(dc.kind, 'initiate');
  if (da.kind === 'initiate' && dc.kind === 'initiate') assert.deepEqual(dc.sessionId, da.sessionId, 're-issue keeps the session id');
});

// ── A3 nothing readable at rest ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('A3 the raw KV holds no scalar, candidate, peer or point bytes in any encoding', async () => {
  const s = side();
  const rec = await capture(OWNER, PEER, ROLL);
  await s.store.putBuilt(PEER, rec);
  await s.store.intakeInitiate(PEER, await theirInitiate(ROLL - 1));
  const raw = [...s.kv.map.entries()].flat().join('\n');
  const d = decodeKnowRegion(rec.region, ROLL);
  if (d.kind !== 'initiate') return assert.fail('initiate');
  const needles = [bytesToHex(rec.scalar), b64(rec.scalar), ...CANDIDATES, PEER, ...d.own.slice(0, 8).flatMap((p) => [bytesToHex(p), b64(p)])];
  for (const n of needles) assert.equal(raw.includes(n), false, `plaintext at rest: ${n.slice(0, 16)}...`);
});

// ── A4 + A8 retention: K+1 entries, region on the newest roll only, K from psi-section ────────────────────────────────────────────────────────────────
test('A4 at most K+1 roll entries: storing roll r+K+1 drops roll r in the same write, and only the newest roll keeps its region', async () => {
  const s = side();
  const first = await capture(OWNER, PEER, ROLL);
  await s.store.putBuilt(PEER, first);
  for (let i = 1; i <= K + 1; i++) await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL + i, { sessionId: first.sessionId }));
  const row = await rowOf(s);
  const rolls = Object.keys(row.byRoll as object).map(Number).sort((x, y) => x - y);
  assert.deepEqual(rolls, Array.from({ length: K + 1 }, (_, i) => ROLL + 1 + i), `K+1 = ${K + 1} entries, the oldest gone`);
  for (const r of rolls) assert.equal('region' in (row.byRoll as Record<string, object>)[r]!, r === ROLL + K + 1, `region only on the newest roll (roll ${r})`);
  assert.equal(await s.store.getBuilt(PEER, ROLL + 1), null, 'an older roll gives no bytes back');
});

test('A8 K is psi-section\'s EXPIRY_MAX_AHEAD_ROLLS, imported, never redefined (the producer\'s answer-age bound reads the same binding)', () => {
  assert.match(CODE, /import \{[^}]*\bEXPIRY_MAX_AHEAD_ROLLS\b[^}]*\} from '\.\/psi-section'/);
  assert.doesNotMatch(CODE, /\b(?:const|let|var)\s+(?:K|EXPIRY_MAX_AHEAD_ROLLS)\b\s*=/);
  const producer = noComments(readFileSync(join(__dirname, 'know-producer.ts'), 'utf8'));
  assert.match(producer, /import \{[^}]*\bEXPIRY_MAX_AHEAD_ROLLS\b[^}]*\} from '\.\/psi-section'/);
});

// ── A5 respond: one write ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('A5 putBuilt(respond) stores the answer AND clears the pending initiate in ONE swap; my own open session is kept', async () => {
  const s = side();
  const mine = await capture(OWNER, PEER, ROLL - 1);
  await s.store.putBuilt(PEER, mine);
  const pending = await theirInitiate(ROLL - 1);
  await s.store.intakeInitiate(PEER, pending);
  assert.ok(await s.store.pendingInitiate(PEER));
  const resp = await capture(OWNER, PEER, ROLL, { pending });
  assert.equal(resp.kind, 'respond');
  s.kv.swaps.length = 0;
  await s.store.putBuilt(PEER, resp);
  assert.equal(s.kv.swaps.length, 1, 'one compare-and-swap');
  assert.equal(await s.store.pendingInitiate(PEER), null);
  assert.deepEqual(await s.store.getBuilt(PEER, ROLL), resp.region);
  const v = await s.store.view(PEER);
  assert.equal(v.kind, 'open', 'answering theirs does not close mine');
});

test('A5b a respond entry keeps NO exponent and NO candidate list at rest (the responder never completes)', async () => {
  const s = side();
  const pending = await theirInitiate(ROLL - 1);
  await s.store.intakeInitiate(PEER, pending);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL, { pending }));
  const e = (await rowOf(s)).byRoll as Record<string, Record<string, unknown>>;
  assert.deepEqual(Object.keys(e[ROLL]!).sort(), ['kind', 'region']);
});

// ── A9 order integrity at put time ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('A9 the stored wire order maps every real slot back to blind(scalar, element(X)) and every other slot is a dummy', async () => {
  const s = side();
  const rec = await capture(OWNER, PEER, ROLL);
  await s.store.putBuilt(PEER, rec);
  const e = ((await rowOf(s)).byRoll as Record<string, { order: number[]; candidates: string[] }>)[ROLL]!;
  const d = decodeKnowRegion(rec.region, ROLL);
  if (d.kind !== 'initiate') return assert.fail('initiate');
  assert.equal(e.order.length, PSI_N);
  assert.deepEqual(e.order.filter((i) => i >= 0).sort(), CANDIDATES.map((_, i) => i), 'each candidate exactly once');
  e.order.forEach((i, j) => {
    if (i >= 0) assert.deepEqual(x25519.getSharedSecret(rec.scalar, knowElement(OWNER, PEER, ROLL, e.candidates[i]!)), d.own[j]);
  });
});

test('A9b a build whose region does not map back (wrong candidates, wrong scalar, wrong roll, kind or session) is REFUSED and nothing is written', async () => {
  const rec = await capture(OWNER, PEER, ROLL);
  const bad: BuiltRegion[] = [
    { ...rec, candidates: [fp(9), ...CANDIDATES.slice(1)] },
    { ...rec, scalar: randomBytes(32) },
    { ...rec, roll: ROLL + 1 },
    { ...rec, kind: 'respond' },
    { ...rec, sessionId: randomBytes(16) },
  ];
  for (const b of bad) {
    const s = side();
    await assert.rejects(s.store.putBuilt(PEER, b));
    assert.equal(s.kv.map.size, 0, 'no row');
  }
});

// ── A6 unreadable rows: moved rows don't open; reset is one swap on the exact row, only while unlocked ─────────────────────────────────────────────────
test('A6 a row moved under another PEER\'s key, or another OWNER\'s prefix, does not open: reads throw, nothing reads it as absent', async () => {
  const kv = memKV();
  const a = side(OWNER, kv);
  await a.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL));
  const [key] = await kv.keys(knowSessionPrefix(OWNER));
  const blob = kv.map.get(key!)!;
  const peer2Key = knowSessionPrefix(OWNER) + (await rowIdOfFor(OWNER)(PEER2));
  kv.map.set(peer2Key, blob);
  await assert.rejects(a.store.view(PEER2));
  await assert.rejects(a.store.getBuilt(PEER2, ROLL));
  await assert.rejects(a.store.putBuilt(PEER2, await capture(OWNER, PEER2, ROLL)), 'a write is never decided on an unreadable row');
  const b = side(OWNER2, kv);
  kv.map.set(knowSessionPrefix(OWNER2) + (await rowIdOfFor(OWNER2)(PEER)), blob);
  await assert.rejects(b.store.view(PEER), 'another owner\'s prefix: the AAD names the owner');
});

test('A6b CROSS-FAMILY: a beacon row copied into a know key does not open, and a know row does not open under a beacon row\'s AAD', async () => {
  const kv = memKV();
  const s = side(OWNER, kv);
  const seal = sealerFor(OWNER);
  const beaconKey = `beacon_pair:${OWNER}:pair1`;
  const beaconAad = beaconRowAad(OWNER, beaconKey)!;
  assert.ok(beaconAad);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL));
  const [knowKey] = await kv.keys(knowSessionPrefix(OWNER));
  assert.notEqual(knowSessionAad(OWNER, knowKey!)!.split(':')[0], beaconAad.split(':')[0], 'the AAD prefixes differ');
  await assert.rejects(seal.open(beaconAad, kv.map.get(knowKey!)!), 'a know blob in a beacon slot');
  kv.map.set(knowKey!, await seal.seal(beaconAad, { pairId: 'pair1', observedMatch: false, spentEpochs: [], refusedEpochs: [], rows: [], pendingWithdraws: [] }));
  await assert.rejects(s.store.view(PEER), 'a beacon blob in a know slot');
});

test('A6c resetUnreadable deletes EXACTLY the unreadable rows by one swap each; a good row is kept; a row rewritten in between is not clobbered', async () => {
  const kv = memKV();
  const s = side(OWNER, kv);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL));
  const [goodKey] = await kv.keys(knowSessionPrefix(OWNER));
  const badKey = knowSessionPrefix(OWNER) + (await rowIdOfFor(OWNER)(PEER2));
  kv.map.set(badKey, 'not a sealed blob');
  const r1 = await s.store.resetUnreadable();
  assert.deepEqual(r1, { reset: 1, raced: 0 });
  assert.equal(kv.map.has(badKey), false);
  assert.ok(kv.map.has(goodKey!), 'a readable row is never reset');
  for (const window of ['afterGet', 'beforeSwap'] as const) {
    kv.map.set(badKey, 'garbage again');
    kv[window] = { key: badKey, run: async () => { kv.map.set(badKey, 'another tab wrote'); } };
    const r2 = await s.store.resetUnreadable();
    assert.deepEqual(r2, { reset: 0, raced: 1 }, `a write landing ${window} wins`);
    assert.equal(kv.map.get(badKey), 'another tab wrote', `the swap compares the exact bytes that failed to open (${window})`);
  }
  assert.ok(s.records.some((r) => r.what === 'reset'), 'a reset is recorded');
});

test('A6d LOCKED: every row reads unreadable, so resetUnreadable refuses and deletes nothing', async () => {
  const kv = memKV();
  const s = side(OWNER, kv);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL));
  s.locked.v = true;
  assert.equal(await s.store.resetUnreadable(), 'locked');
  assert.equal(kv.map.size, 1);
});

test('A6e a lock landing MID-reset (after the first row was read) stops the reset: \'locked\', and no row is deleted', async () => {
  const kv = memKV();
  const s = side(OWNER, kv);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL));
  await s.store.putBuilt(PEER2, await capture(OWNER, PEER2, ROLL));
  const get = kv.get.bind(kv);
  let reads = 0;
  kv.get = async (k) => { const v = await get(k); if (++reads === 1) s.locked.v = true; return v; };
  assert.equal(await s.store.resetUnreadable(), 'locked');
  assert.equal(kv.map.size, 2, 'every open session kept');
});

test('A4c a late build for an OLDER roll than the newest stored is refused (cover) and the newer entry, exponent included, is kept', async () => {
  const s = side();
  const sid = randomBytes(SESSION_ID_BYTES);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL + 1, { sessionId: sid }));
  await assert.rejects(s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL, { sessionId: sid })));
  await assert.rejects(s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL)), 'another session, older roll: refused too');
  const r = await s.store._readRowForTests(PEER);
  if (r.state !== 'ok') return assert.fail('ok');
  assert.deepEqual(Object.keys(r.value.byRoll), [String(ROLL + 1)]);
  assert.ok(r.value.byRoll[String(ROLL + 1)]!.region, 'the newest entry keeps its region');
});

// ── A10 keys never name the peer ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('A10 no KV key holds the peer fingerprint (whole or any 16-hex window); the row id is stable for a peer and differs across owners', async () => {
  const kv = memKV();
  const a = side(OWNER, kv), b = side(OWNER2, kv);
  await a.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL));
  await b.store.putBuilt(PEER, await capture(OWNER2, PEER, ROLL));
  const keys = [...kv.map.keys()];
  for (let i = 0; i + 16 <= PEER.length; i++) for (const k of keys) assert.equal(k.includes(PEER.slice(i, i + 16)), false);
  const ka = keys.find((k) => k.startsWith(knowSessionPrefix(OWNER)))!.slice(knowSessionPrefix(OWNER).length);
  const kb = keys.find((k) => k.startsWith(knowSessionPrefix(OWNER2)))!.slice(knowSessionPrefix(OWNER2).length);
  assert.notEqual(ka, kb, 'unrelated across owners');
  assert.equal(ka, await rowIdOfFor(OWNER)(PEER), 'stable for a peer');
  assert.match(ka, /^[0-9a-f]{64}$/);
});

// ── A7 recorded = counts + opaque ids ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('A7 a recorded event carries only what + an opaque id (rowId or session id hex): never a fingerprint, point, scalar or candidate', async () => {
  const kv = memKV();
  const s = side(OWNER, kv);
  kv.map.set(knowSessionPrefix(OWNER) + (await rowIdOfFor(OWNER)(PEER)), 'garbage');
  await s.store.resetUnreadable();
  assert.ok(s.records.length >= 1);
  for (const r of s.records) {
    assert.deepEqual(Object.keys(r).filter((k) => !['what', 'rowId', 'sessionId'].includes(k)), []);
    const text = JSON.stringify(r);
    assert.equal(text.includes(PEER), false);
    for (const c of CANDIDATES) assert.equal(text.includes(c), false);
  }
  for (const m of CODE.matchAll(/record\(\{([^}]*)\}\)/g)) assert.doesNotMatch(m[1]!, /\b(peer|scalar|candidates|points|region|order)\b/, `a record call names state: ${m[1]}`);
});

// ── module comment: the k-change line ───────────────────────────────────────────────────────────────────────────────────────────────
test('A11 the module states what happens to rows when the row-id key changes (restore, rotation): they fail to open and are reset', () => {
  assert.match(SRC, /row-id key changes[^.]*fail to open[^.]*reset/i);
});

// ── session replacement, intake order, a stale answer ───────────────────────────────────────────────────────────────────────────────────────────────
test('A4b a NEW session of mine drops the old session\'s initiate entries (their answers can never match this id) and keeps a respond entry', async () => {
  const s = side();
  const old = await capture(OWNER, PEER, ROLL);
  await s.store.putBuilt(PEER, old);
  const pending = await theirInitiate(ROLL);
  await s.store.intakeInitiate(PEER, pending);
  await s.store.putBuilt(PEER, await capture(OWNER, PEER, ROLL + 1, { pending }));
  const fresh = await capture(OWNER, PEER, ROLL + 2);
  await s.store.putBuilt(PEER, fresh);
  const row = await rowOf(s);
  const kinds = Object.fromEntries(Object.entries(row.byRoll as Record<string, { kind: string }>).map(([r, e]) => [r, e.kind]));
  assert.deepEqual(kinds, { [ROLL + 1]: 'respond', [ROLL + 2]: 'initiate' });
  const v = await s.store.view(PEER);
  if (v.kind !== 'open') return assert.fail('open');
  assert.deepEqual(v.sessionId, fresh.sessionId);
  assert.equal(v.openedRoll, ROLL + 2);
});

test('A12 intake keeps the NEWEST initiate of theirs: an older one arriving later is ignored', async () => {
  const s = side();
  const newer = await theirInitiate(ROLL);
  const older = await theirInitiate(ROLL - 1);
  await s.store.intakeInitiate(PEER, newer);
  await s.store.intakeInitiate(PEER, older);
  const p = await s.store.pendingInitiate(PEER);
  assert.equal(p?.roll, ROLL);
  assert.deepEqual(p?.sessionId, newer.sessionId);
});

test('A5c an answer to an initiate that is no longer the pending one is REFUSED (the producer gives cover) and the newer pending is kept', async () => {
  const s = side();
  const first = await theirInitiate(ROLL - 1);
  await s.store.intakeInitiate(PEER, first);
  const answer = await capture(OWNER, PEER, ROLL, { pending: first });
  const second = await theirInitiate(ROLL);
  await s.store.intakeInitiate(PEER, second);
  await assert.rejects(s.store.putBuilt(PEER, answer));
  assert.deepEqual((await s.store.pendingInitiate(PEER))?.sessionId, second.sessionId);
  assert.equal(await s.store.getBuilt(PEER, ROLL), null);
});
