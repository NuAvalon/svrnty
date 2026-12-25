// Run: npx tsx --test src/lib/trust/know-run-store.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { createSealedKnowRunStore } from './know-run-store';
import { createKnowEngine, emptyRow, type KnowEngineDeps } from './know-engine';
import { dhPsiX25519 } from './know-scheme';
import { encodeKnowCell } from './know-batch';
import type { KnowKV, KnowSealer } from './know-session-store';

const fp = (i: number) => i.toString(16).padStart(64, '0');
const OWNER = fp(0xa), PEER = fp(0xb);
const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** A test token for a person: 32 fixed bytes derived from the id, so two test phones hold the same one. */
const tok = (id: string) => new Uint8Array(createHash('sha256').update(`test token of ${id}`).digest());

function memKV(): KnowKV & { m: Map<string, string> } {
  const m = new Map<string, string>();
  return {
    m,
    async get(k) { return m.get(k); },
    async swap(k, expected, next) {
      if (m.get(k) !== expected) return false;
      if (next === undefined) m.delete(k); else m.set(k, next);
      return true;
    },
    async keys(p) { return [...m.keys()].filter((k) => k.startsWith(p)); },
  };
}

/** AES-GCM under one key, the AAD bound; `locked` makes open throw. */
async function aesSealer() {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const state = { locked: false };
  const enc = new TextEncoder(), dec = new TextDecoder();
  const sealer: KnowSealer = {
    async seal(aad, value) {
      const iv = rng(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(JSON.stringify(value))));
      return Buffer.from([...iv, ...ct]).toString('base64');
    },
    async open(aad, blob) {
      if (state.locked) throw new Error('locked');
      const b = Buffer.from(blob, 'base64');
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: enc.encode(aad) }, key, b.subarray(12));
      return JSON.parse(dec.decode(pt));
    },
  };
  return { sealer, state };
}

const rowIdOf = async (peer: string) => createHmac('sha256', 'row-id-key').update(peer).digest('hex');

test('R1 round trip; the key and the AAD never name the peer; the run secret is never in the stored blob', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  const s = createSealedKnowRunStore({ kv, sealer, owner: OWNER, rowIdOf });
  assert.equal(await s.get(PEER), null);
  const row = emptyRow();
  row.out = { session: 'aa'.repeat(16), kind: 'full', secret: 'cd'.repeat(32), order: [fp(1), null], sentPoints: 2, lastPhoneAckAt: 1, got: {} };
  assert.equal(await s.swap(PEER, null, row), true);
  assert.deepEqual(await s.get(PEER), row);
  const [key] = [...kv.m.keys()];
  assert.equal(key, `know_run:${OWNER}:${await rowIdOf(PEER)}`);
  assert.ok(!key.includes(PEER));
  const blob = kv.m.get(key)!;
  assert.ok(!blob.includes('cd'.repeat(32)) && !Buffer.from(blob, 'base64').toString('latin1').includes('cd'.repeat(32)));
});

test('R2 FAIL-CLOSED: locked, a row moved to another peer\'s key, or a non-v1 row makes get and swap throw; never read as absent', async () => {
  const kv = memKV(), { sealer, state } = await aesSealer();
  const s = createSealedKnowRunStore({ kv, sealer, owner: OWNER, rowIdOf });
  await s.swap(PEER, null, emptyRow());
  state.locked = true;
  await assert.rejects(s.get(PEER), /locked/);
  await assert.rejects(s.swap(PEER, null, emptyRow()), /locked/);
  state.locked = false;
  const other = fp(0xc);
  kv.m.set(`know_run:${OWNER}:${await rowIdOf(other)}`, kv.m.get(`know_run:${OWNER}:${await rowIdOf(PEER)}`)!);
  await assert.rejects(s.get(other));
  const k = `know_run:${OWNER}:${await rowIdOf(fp(0xd))}`;
  kv.m.set(k, await sealer.seal(`know-run:${OWNER}:${await rowIdOf(fp(0xd))}`, { ...emptyRow(), v: 2 })); // every other field well-formed: only the version is wrong
  await assert.rejects(s.get(fp(0xd)), /not a v1 row/);
});

test('R3 one swap against the exact row read: a stale expected writes nothing; a malformed next is refused', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  const s = createSealedKnowRunStore({ kv, sealer, owner: OWNER, rowIdOf });
  const first = emptyRow();
  await s.swap(PEER, null, first);
  const changed = emptyRow(); changed.doneFullAt = 5;
  await s.swap(PEER, first, changed);
  const before = new Map(kv.m);
  assert.equal(await s.swap(PEER, first, emptyRow()), false);
  assert.deepEqual(kv.m, before);
  await assert.rejects(s.swap(PEER, changed, { v: 1 } as never), /malformed/);
  await assert.rejects(s.get('not-canonical'), /canonical/);
});

test('R4 the engine runs end to end over two sealed stores', async () => {
  const mk = async (owner: string, book: string[]) => {
    const { sealer } = await aesSealer();
    const sent: Uint8Array[] = [];
    const overlaps: string[][] = [];
    const deps: KnowEngineDeps = {
      owner, scheme: dhPsiX25519, rng, now: () => 1e12,
      isLatched: async () => false, isLinked: async () => true, inRevealSet: async () => true,
      knowInputFor: async () => ({ kind: 'real', contacts: book }), tokenFor: async (person) => tok(person), bookSize: async () => book.length,
      send: async (_p, ps) => { sent.push(...ps); },
      store: createSealedKnowRunStore({ kv: memKV(), sealer, owner, rowIdOf }),
      orderKey: rng(32), firstWavePairsPerDay: 10, fullRefreshMs: 30 * 86_400_000,
    };
    const e = createKnowEngine(deps);
    e.onOverlap(async (_p, o) => { overlaps.push(o); });
    return { e, sent, overlaps };
  };
  const a = await mk(OWNER, [fp(1), fp(2), fp(3)]), b = await mk(PEER, [fp(2), fp(3), fp(4)]);
  await a.e.start(PEER, 'full');
  for (const p of a.sent.splice(0)) await b.e.receive(OWNER, p);
  for (const p of b.sent.splice(0)) await a.e.receive(PEER, p);
  assert.deepEqual(a.overlaps, [[fp(2), fp(3)]]);
});

test('R5 the row carries what keeps an id to one direction, so it holds across a restart: my open run\'s id is not answered, and an id I answered is not started', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  const book = Array.from({ length: 100 }, (_, i) => fp(0x7000 + i));
  // Each call is the app starting again: a new store object and a new engine over the same sealed rows.
  const boot = () => {
    const sent: Uint8Array[] = [];
    const overlaps: string[][] = [];
    const store = createSealedKnowRunStore({ kv, sealer, owner: OWNER, rowIdOf });
    const e = createKnowEngine({
      owner: OWNER, scheme: dhPsiX25519, rng, now: () => 1e12,
      isLatched: async () => false, isLinked: async () => true, inRevealSet: async () => true,
      knowInputFor: async () => ({ kind: 'real', contacts: book }), tokenFor: async (person) => tok(person), bookSize: async () => book.length,
      send: async (_p, ps) => { sent.push(...ps); },
      store, orderKey: rng(32), firstWavePairsPerDay: 10, fullRefreshMs: 30 * 86_400_000,
    });
    e.onOverlap(async (_p, o) => { overlaps.push(o); });
    return { e, sent, overlaps, store };
  };
  const one = boot();
  assert.equal(await one.e.start(PEER, 'full'), 'started');
  const mine = one.sent.splice(0);
  const two = boot();
  for (const cell of mine) assert.equal(await two.e.receive(PEER, cell), 'ignored', 'my own cells sent back after the restart');
  assert.equal(two.sent.length, 0);
  assert.equal((await two.store.get(PEER))!.inbound, null);

  const other = fp(0xc), id = rng(16);
  const points = Array.from({ length: 100 }, () => dhPsiX25519.filler(rng));
  assert.equal(await two.e.receive(other, encodeKnowCell({ version: dhPsiX25519.version, stream: 'initiate', sessionId: id, index: 0, total: 1, points })), 'answered');
  const three = boot();
  assert.equal(await three.e.receive(other, encodeKnowCell({ version: dhPsiX25519.version, stream: 'nudge', sessionId: id, index: 0, total: 1, points: [dhPsiX25519.filler(rng)] })), 'nudged');
  assert.equal(await three.e.start(other, 'full'), 'busy');
  assert.equal(three.sent.length, 0);
  assert.equal((await three.store.get(other))!.out, null);
});

test('R-SEC2 a result still owed names who we share, so it is stored only inside the sealed row: the key and the blob hold no contact id in clear', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  const s = createSealedKnowRunStore({ kv, sealer, owner: OWNER, rowIdOf });
  const shared = [fp(0x51), fp(0x52)];
  const row = emptyRow();
  row.reportsOwed = [{ session: 'ee'.repeat(16), overlap: shared, kind: 'full' }];
  assert.equal(await s.swap(PEER, null, row), true);
  assert.deepEqual((await s.get(PEER))?.reportsOwed, row.reportsOwed);
  assert.equal(kv.m.size, 1); // one row: the owed result is in it, never under a key of its own
  const [[key, blob]] = [...kv.m.entries()];
  for (const id of [...shared, PEER]) {
    assert.ok(!key.includes(id), 'the key names no contact');
    assert.ok(!blob.includes(id), 'the blob holds no contact id');
    const raw = Buffer.from(blob, 'base64');
    assert.ok(!raw.toString('latin1').includes(id) && !raw.toString('hex').includes(id), 'not in the decoded bytes either');
  }
});
