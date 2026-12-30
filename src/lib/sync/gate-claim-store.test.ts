// src/lib/sync/gate-claim-store.test.ts
// The PERSISTED replay store, slice RS-1: the pure state machine over injected ports.
// The ports are modelled where it matters: every port call yields once (a real interleave point) and then does its check-and-write in ONE synchronous step, which is what one IndexedDB
// transaction gives; so two claimers genuinely race. The sealed value is real AES-GCM. The IndexedDB adapter and the browser two-tab proof are slice RS-2.
//   npx tsx --test src/lib/sync/gate-claim-store.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { webcrypto } from 'node:crypto';
import {
  CLAIM_CAP,
  CLAIM_LEASE_MS,
  CLAIM_MAX_ATTEMPTS,
  CLAIM_PRESSURE,
  CLAIM_PRUNE_BUDGET,
  CLAIM_SHARE,
  CLAIM_TIDY_PIECE,
  ClaimSaltCorrupt,
  ClaimSaltStale,
  claimKeyHex,
  claimOwnerPrefix,
  claimPassTagHex,
  claimPrefix,
  claimTagHex,
  createGateClaimStore,
  withDetachedSalt,
  type ClaimAnswer,
  type ClaimRecord,
  type ClaimRows,
  type ClaimSalt,
  type GateClaimStore,
  type SaltDerived,
} from './gate-claim-store';

const REPO = process.cwd();
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const bytes = (from: number, n: number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => (from + i) & 0xff);
const tick = (): Promise<void> => new Promise((r) => setImmediate(r));
const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

// Reference values computed OUTSIDE the module (python hmac), so the test cannot agree with a mistake in the module's own hash code.
const OWNER_A = 'ab'.repeat(32); // a canonical fingerprint: 64 lower-case hex
const OWNER_B = 'cd'.repeat(32);
const SALT_A = bytes(1, 32);
const SALT_B = bytes(33, 32);
const PASS = bytes(0x40, 16);
const NONCE = bytes(0x80, 16);
const K_A = 'd49ca5f0b710d101837d8e50d97e9c393200e994642085b0ed9f1f54112168de';
const K_B = '53ca27359ef6e66b3f8969f349f2198d42fca2036ba910cacc6fb34ea570d21e';
const K_NO_LABEL = 'aad0db2fa440441a63503bcd95647f87d9188355a4a423233d97db1c70ec6953';
const TAG_A = 'e35bb79902792d15';
const BY_A = 'fe83b4379a13cefc';
const BY_NO_LABEL = 'dee060bb05d70ed8';

interface Sealer {
  seal(v: ClaimRecord, rowKey: string): Promise<unknown>;
  open(raw: unknown, rowKey: string): Promise<unknown | null>;
}
/** A real AES-GCM sealer with its OWN key: another owner's rows fail to open under it. open() answers null for a row that does not AUTHENTICATE or does not parse (corrupt), and THROWS for anything else. */
function makeSealer(): Sealer {
  let keyP: Promise<CryptoKey> | null = null;
  const key = (): Promise<CryptoKey> => (keyP ??= webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']) as Promise<CryptoKey>);
  return {
    async seal(v, rowKey) {
      const iv = webcrypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(rowKey) }, await key(), new TextEncoder().encode(JSON.stringify(v))));
      return { iv: hex(iv), ct: hex(ct) };
    },
    async open(raw, rowKey) {
      const r = raw as { iv?: unknown; ct?: unknown } | null;
      if (!r || typeof r.iv !== 'string' || typeof r.ct !== 'string') return null;
      try {
        const plain = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(r.iv, 'hex'), additionalData: new TextEncoder().encode(rowKey) }, await key(), Buffer.from(r.ct, 'hex'));
        return JSON.parse(new TextDecoder().decode(plain));
      } catch (e) {
        if ((e as { name?: string })?.name === 'OperationError' || e instanceof SyntaxError) return null;
        throw e;
      }
    },
  };
}
const SEALER = makeSealer();
const seal = SEALER.seal;
const open = SEALER.open;
/** Every key the module handed to seal() and open(), so a test can check it passed the row key it was working on. */
const keysSeen = { seal: [] as string[], open: [] as string[] };

interface World {
  owner: string;
  saltCorrupt: { on: boolean };
  sealer: Sealer;
  rows: Map<string, unknown>;
  saltRaw: { v: Uint8Array | null; ver?: number };
  t: { ms: number };
  fail: Record<string, boolean>;
  hook: { afterPrune?: () => void };
  ports: { rows: ClaimRows; salt: ClaimSalt };
}

function world(
  preset: Uint8Array | null = SALT_A,
  rows: Map<string, unknown> = new Map(),
  saltRaw: { v: Uint8Array | null; ver?: number } = { v: preset ? preset.slice() : null },
  sealer: Sealer = SEALER,
  owner: string = OWNER_A,
): World {
  const w: World = { owner, saltCorrupt: { on: false }, sealer: null as never, rows, saltRaw, t: { ms: 1_000_000 }, fail: {}, hook: {}, ports: null as never };
  w.sealer = {
    seal: async (v, rowKey) => {
      keysSeen.seal.push(rowKey);
      return sealer.seal(v, rowKey);
    },
    open: async (raw, rowKey) => {
      keysSeen.open.push(rowKey);
      if (w.fail.open) throw new Error('crypto engine unavailable');
      return sealer.open(raw, rowKey);
    },
  };
  const cmp = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
  const boom = (op: string): void => {
    if (w.fail[op]) throw new Error(`idb ${op} failed`);
  };
  w.ports = {
    rows: {
      async add(key, sealed, token) {
        await tick();
        boom('add');
        if (token !== undefined && token !== (saltRaw.ver ?? 0)) return 'stale'; // the salt row is not the one this claim loaded (one transaction in the real port)
        if (rows.has(key)) return 'exists';
        rows.set(key, sealed);
        return 'added';
      },
      async get(key) {
        await tick();
        boom('get');
        return rows.has(key) ? rows.get(key)! : null;
      },
      async cas(key, expected, next, token) {
        await tick();
        boom('cas');
        if (token !== undefined && token !== (saltRaw.ver ?? 0)) return 'stale';
        if (!rows.has(key) || !cmp(rows.get(key), expected)) return 'lost';
        rows.set(key, next);
        return 'ok';
      },
      async remove(key, expected) {
        await tick();
        boom('remove');
        if (!rows.has(key) || !cmp(rows.get(key), expected)) return false;
        rows.delete(key);
        return true;
      },
      async count(prefix) {
        await tick();
        boom('count');
        return [...rows.keys()].filter((k) => k.startsWith(prefix)).length;
      },
      async keys(prefix, limit) {
        await tick();
        boom('keys');
        return [...rows.keys()].filter((k) => k.startsWith(prefix)).sort().slice(0, limit);
      },
      async keysOutside(range, keep, limit) {
        await tick();
        boom('keysOutside');
        return [...rows.keys()].filter((k) => k.startsWith(range) && !k.startsWith(keep)).sort().slice(0, limit); // the budget is spent on candidates only
      },
      async removeAllIfSalt(keys, token) {
        await tick();
        boom('removeAllIfSalt');
        if (token !== (saltRaw.ver ?? 0)) return 'stale'; // the salt row is not the one the sweep read (one transaction in the real port)
        for (const k of keys) rows.delete(k);
        return 'ok';
      },
    },
    salt: {
      async load() {
        await tick();
        if (w.fail.saltLoad) throw new Error('crypto engine unavailable');
        if (w.saltCorrupt.on) throw new ClaimSaltCorrupt();
        return saltRaw.v ? { salt: saltRaw.v.slice(), token: saltRaw.ver ?? 0 } : null;
      },
      async replaceCorrupt(fresh) {
        await tick();
        if (!w.saltCorrupt.on) return false;
        saltRaw.v = fresh.slice();
        saltRaw.ver = (saltRaw.ver ?? 0) + 1;
        w.saltCorrupt.on = false;
        return true;
      },
      async create(s) {
        await tick();
        if (saltRaw.v) return false;
        saltRaw.v = s.slice();
        saltRaw.ver = (saltRaw.ver ?? 0) + 1;
        return true;
      },
      async rotateIfEmpty(prefix, expected, next) {
        await tick();
        if (!saltRaw.v || !same(saltRaw.v, expected)) return false;
        if ([...rows.keys()].some((k) => k.startsWith(prefix))) return false;
        saltRaw.v = next.slice();
        saltRaw.ver = (saltRaw.ver ?? 0) + 1;
        return true;
      },
      async purge(prefix) {
        await tick();
        for (const k of [...rows.keys()]) if (k.startsWith(prefix)) rows.delete(k);
        saltRaw.v = null;
        saltRaw.ver = (saltRaw.ver ?? 0) + 1;
      },
    },
  };
  return w;
}

let seed = 7;
const random = (n: number): Uint8Array => bytes((seed += 11), n);

function storeOf(w: World, over: { cap?: number; leaseMs?: number } = {}): GateClaimStore {
  return createGateClaimStore({ owner: w.owner, rows: w.ports.rows, salt: w.ports.salt, seal: w.sealer.seal, open: w.sealer.open, now: () => w.t.ms, random, ...over });
}

const NOW = 100;
const claimArgs = (env: string, over: Partial<{ passId: Uint8Array; nonce: Uint8Array; nowEpoch: number; keepUntilEpoch: number }> = {}) => ({
  passId: PASS,
  nonce: NONCE,
  env,
  nowEpoch: NOW,
  keepUntilEpoch: NOW + 10,
  ...over,
});

const rowKeyA = `${claimPrefix(OWNER_A, SALT_A)}${K_A}`;
const recordOf = async (w: World, key = rowKeyA): Promise<ClaimRecord> => (await open(w.rows.get(key), key)) as ClaimRecord;

// ---- the key ------------------------------------------------------------------------------------------------------------------------------------

test('K1 the key, the tag and the row prefix match values computed outside the module', () => {
  assert.equal(claimKeyHex(SALT_A, PASS, NONCE), K_A);
  assert.equal(claimTagHex(SALT_A), TAG_A);
  assert.equal(claimPrefix(OWNER_A, SALT_A), `gc:${OWNER_A}:${TAG_A}:`);
  assert.equal(claimKeyHex(SALT_A, PASS, NONCE).length, 64);
});

test('K2 the label and the salt are part of the key; every input has ONE width and anything else throws', () => {
  assert.notEqual(claimKeyHex(SALT_A, PASS, NONCE), K_NO_LABEL, 'the same inputs without the domain label give another key: the label is in the hash');
  assert.equal(claimKeyHex(SALT_B, PASS, NONCE), K_B);
  assert.notEqual(K_A, K_B, 'two salts: two keys for one (pass id, nonce)');
  assert.notEqual(claimKeyHex(SALT_A, PASS, bytes(0x81, 16)), K_A);
  assert.throws(() => claimKeyHex(bytes(1, 31), PASS, NONCE), /salt must be exactly 32/);
  assert.throws(() => claimKeyHex(SALT_A, bytes(0, 15), NONCE), /pass id must be exactly 16/);
  assert.throws(() => claimKeyHex(SALT_A, PASS, bytes(0, 17)), /nonce must be exactly 16/);
  assert.throws(() => claimKeyHex(SALT_A, [...PASS] as unknown as Uint8Array, NONCE), /pass id must be exactly 16/);
});

// ---- the claim ----------------------------------------------------------------------------------------------------------------------------------

test('C1 won, then busy while the lease is live, then duplicate once settled', async () => {
  const w = world();
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1')), 'won');
  assert.deepEqual(await recordOf(w), { st: 'pending', until: NOW + 10, leaseUntil: w.t.ms + CLAIM_LEASE_MS, env: 'env-1', by: BY_A });
  assert.equal(await s.claim(claimArgs('env-1')), 'busy', 'the same envelope, lease live: another tab mid-apply');
  await s.settle({ passId: PASS, nonce: NONCE, env: 'env-1', nowEpoch: NOW });
  assert.equal((await recordOf(w)).st, 'done');
  assert.equal(await s.claim(claimArgs('env-1')), 'duplicate');
  assert.equal(await s.claim(claimArgs('env-2')), 'duplicate', 'a done row refuses ANY envelope');
});

test('C2 a pending row: another envelope is busy while the lease is live and a REPLAY once it expired; the same envelope takes it over', async () => {
  const w = world();
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1')), 'won');
  assert.equal(await s.claim(claimArgs('env-2')), 'busy', 'lease live, other envelope: not a duplicate yet, not acked, retried');
  w.t.ms += CLAIM_LEASE_MS; // exactly at the lease edge: leaseUntil > now is false
  assert.equal(await s.claim(claimArgs('env-2')), 'duplicate', 'lease expired and a DIFFERENT envelope carries the same claim key: that is a replay');
  assert.equal((await recordOf(w)).env, 'env-1', 'a refused replay leaves the row alone');
  assert.equal(await s.claim(claimArgs('env-1')), 'won', 'lease expired and the SAME envelope retries: a worker that died before the save is taken over');
  assert.equal((await recordOf(w)).leaseUntil, w.t.ms + CLAIM_LEASE_MS, 'the takeover renews the lease');
  assert.equal(await s.claim(claimArgs('env-1')), 'busy', 'and the renewed lease is live');
});

test('C3 expiry has its edge on the keep-until epoch: expired is free again, one epoch earlier it is not', async () => {
  const w = world();
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1', { keepUntilEpoch: NOW + 5 })), 'won');
  await s.settle({ passId: PASS, nonce: NONCE, env: 'env-1', nowEpoch: NOW });
  assert.equal(await s.claim(claimArgs('env-2', { nowEpoch: NOW + 4, keepUntilEpoch: NOW + 20 })), 'duplicate', 'one epoch before until: live');
  assert.equal(await s.claim(claimArgs('env-2', { nowEpoch: NOW + 5, keepUntilEpoch: NOW + 20 })), 'won', 'AT until: expired, it never blocks (the in-memory rule held > now)');
  assert.equal((await recordOf(w)).until, NOW + 20, 'the taken-over row carries the new keep-until');
  assert.equal((await recordOf(w)).st, 'pending');
  assert.equal(await s.claim(claimArgs('env-3', { nowEpoch: NOW + 6, keepUntilEpoch: NOW + 20 })), 'busy');
});

test('C4 every fault THROWS: a failed add, get, cas or count, an unreadable row, a full store; none is ever answered as a duplicate', async () => {
  for (const op of ['add', 'count']) {
    const w = world();
    w.fail[op] = true;
    await assert.rejects(storeOf(w).claim(claimArgs('e')), new RegExp(`idb ${op} failed`), op);
  }
  {
    const w = world();
    const s = storeOf(w);
    await s.claim(claimArgs('e'));
    w.fail.get = true;
    await assert.rejects(s.claim(claimArgs('e')), /idb get failed/);
  }
  {
    const w = world();
    const s = storeOf(w);
    await s.claim(claimArgs('e'));
    w.rows.set(rowKeyA, { iv: '00', ct: '00' }); // does not open
    await assert.rejects(s.claim(claimArgs('e')), /unreadable/);
    w.rows.set(rowKeyA, await seal({ st: 'pending', until: NOW + 10, leaseUntil: 1, env: 'e', by: BY_A, extra: 1 } as unknown as ClaimRecord, rowKeyA)); // opens, wrong shape
    await assert.rejects(s.claim(claimArgs('e')), /unreadable/);
    w.rows.set(rowKeyA, await seal({ st: 'maybe', until: NOW + 10, leaseUntil: 1, env: 'e', by: BY_A } as unknown as ClaimRecord, rowKeyA));
    await assert.rejects(s.claim(claimArgs('e')), /unreadable/);
  }
  {
    const w = world();
    const s = storeOf(w, { cap: 2 });
    assert.equal(await s.claim(claimArgs('e', { nonce: bytes(1, 16) })), 'won');
    assert.equal(await s.claim(claimArgs('e', { nonce: bytes(2, 16) })), 'won');
    await assert.rejects(s.claim(claimArgs('e', { nonce: bytes(3, 16) })), /full of live records/, 'a store full of LIVE records throws; evicting one would reopen its replay');
    assert.equal(w.rows.size, 2);
    assert.equal(await s.claim(claimArgs('e', { nonce: bytes(4, 16), nowEpoch: NOW + 10, keepUntilEpoch: NOW + 20 })), 'won', 'once the others EXPIRED the prune makes room');
  }
  {
    const w = world();
    const s = storeOf(w);
    await s.claim(claimArgs('e'));
    w.t.ms += CLAIM_LEASE_MS;
    w.ports.rows.cas = async () => 'lost'; // the row always changes under it
    await assert.rejects(s.claim(claimArgs('e')), /kept changing/);
  }
});

test('C5 two claimers of one key at once: exactly ONE wins, the other is busy; of twenty, one and nineteen', async () => {
  for (const n of [2, 20]) {
    const w = world();
    const s = storeOf(w);
    const answers: ClaimAnswer[] = await Promise.all(Array.from({ length: n }, (_, i) => s.claim(claimArgs(`env-${i}`))));
    assert.equal(answers.filter((a) => a === 'won').length, 1, `n=${n}`);
    assert.equal(answers.filter((a) => a === 'busy').length, n - 1, `n=${n}`);
    assert.equal([...w.rows.keys()].filter((k) => k.startsWith(claimPrefix(OWNER_A, SALT_A))).length, 1, 'one row');
  }
});

test('C6 the slow path races too: two claimers of one EXPIRED row, exactly one takes it over', async () => {
  const w = world();
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1', { keepUntilEpoch: NOW + 2 })), 'won');
  const later = { nowEpoch: NOW + 2, keepUntilEpoch: NOW + 30 };
  const answers = await Promise.all([s.claim(claimArgs('env-2', later)), s.claim(claimArgs('env-3', later))]);
  assert.deepEqual(answers.slice().sort(), ['busy', 'won']);
});

test('C7 bad arguments throw before any port call', async () => {
  const w = world();
  const s = storeOf(w);
  await assert.rejects(s.claim(claimArgs('')), /identity of its envelope/);
  await assert.rejects(s.claim(claimArgs('e', { nowEpoch: -1 })), /whole number/);
  await assert.rejects(s.claim(claimArgs('e', { nowEpoch: 1.5 })), /whole number/);
  await assert.rejects(s.claim(claimArgs('e', { keepUntilEpoch: NOW })), /after the current epoch/, 'a claim born expired is a caller bug');
  await assert.rejects(s.claim(claimArgs('e', { passId: bytes(0, 15) })), /pass id must be exactly 16/);
  assert.equal(w.rows.size, 0);
  assert.throws(() => createGateClaimStore({ rows: w.ports.rows } as never), /needs its rows/);
  assert.throws(() => storeOf(w, { cap: 0 }), /positive whole capacity/);
  assert.throws(() => storeOf(w, { leaseMs: 0 }), /positive whole number of milliseconds/);
});

// ---- settle -------------------------------------------------------------------------------------------------------------------------------------

test('S1 settle flips pending to done for the envelope that holds the row, and only that; it never creates a row', async () => {
  const w = world();
  const s = storeOf(w);
  const a = { passId: PASS, nonce: NONCE, nowEpoch: NOW };
  await s.settle({ ...a, env: 'env-1' });
  assert.equal(w.rows.size, 0, 'settle with no row creates none');
  await s.claim(claimArgs('env-1'));
  await s.settle({ ...a, env: 'env-OTHER' });
  assert.equal((await recordOf(w)).st, 'pending', 'another envelope cannot settle a row it does not hold');
  await s.settle({ ...a, env: 'env-1' });
  assert.equal((await recordOf(w)).st, 'done');
  await s.settle({ ...a, env: 'env-1' });
  assert.equal((await recordOf(w)).st, 'done', 'settling twice is a no-op');
});

test('S2 settle THROWS on a fault, so the caller does not ack', async () => {
  const w = world();
  const s = storeOf(w);
  await s.claim(claimArgs('e'));
  w.fail.get = true;
  await assert.rejects(s.settle({ passId: PASS, nonce: NONCE, env: 'e', nowEpoch: NOW }), /idb get failed/);
  w.fail.get = false;
  w.rows.set(rowKeyA, { iv: '00', ct: '00' });
  await assert.rejects(s.settle({ passId: PASS, nonce: NONCE, env: 'e', nowEpoch: NOW }), /unreadable/);
  w.rows.set(rowKeyA, await seal({ st: 'pending', until: NOW + 10, leaseUntil: 1, env: 'e', by: BY_A }, rowKeyA));
  w.ports.rows.cas = async () => 'lost';
  await assert.rejects(s.settle({ passId: PASS, nonce: NONCE, env: 'e', nowEpoch: NOW }), /kept changing/);
});

test('S3 the crash path: claimed, saved, died before settle; the same envelope retries after the lease and the OTHER envelope (a replay) is refused', async () => {
  const w = world();
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1')), 'won'); // ... then the tab dies: no settle
  w.t.ms += CLAIM_LEASE_MS + 1;
  assert.equal(await s.claim(claimArgs('env-2')), 'duplicate', 'a replay is refused even though the lease expired');
  assert.equal(await s.claim(claimArgs('env-1')), 'won', 'the retry of the SAME envelope applies');
});

// ---- lock, salt, rotation, purge ----------------------------------------------------------------------------------------------------------------

test('L1 lock UNLOADS: a locked store claims nothing, and a NEW store over the same rows still refuses a replay accepted before the lock', async () => {
  const w = world();
  const first = storeOf(w);
  assert.equal(await first.claim(claimArgs('env-done')), 'won');
  await first.settle({ passId: PASS, nonce: NONCE, env: 'env-done', nowEpoch: NOW });
  assert.equal(await first.claim(claimArgs('env-live', { nonce: bytes(9, 16) })), 'won'); // pending, never settled
  first.unload();
  await assert.rejects(first.claim(claimArgs('env-done')), /locked/);
  await assert.rejects(first.settle({ passId: PASS, nonce: NONCE, env: 'env-done', nowEpoch: NOW }), /locked/);
  assert.ok(w.rows.size === 2, 'unload deletes nothing: the rows stay on disk');
  const again = storeOf(w); // the next unlock
  assert.equal(await again.claim(claimArgs('env-replay')), 'duplicate', 'accepted before the lock, still refused after it');
  assert.equal(await again.claim(claimArgs('env-replay', { nonce: bytes(9, 16) })), 'busy', 'and a pending one is still held');
});

test('L2 unload zeroes the salt it held (the copy the port handed out: the store reads its salt back through load() to hold the token of the row)', async () => {
  const w = world(null);
  let held: Uint8Array | null = null;
  const salt: ClaimSalt = { ...w.ports.salt, load: async () => { const r = await w.ports.salt.load(); if (r) held = r.salt; return r; } };
  let given: Uint8Array | null = null;
  const s = createGateClaimStore({ owner: OWNER_A, rows: w.ports.rows, salt, seal, open, now: () => w.t.ms, random: (n) => (given = bytes(77, n)) });
  await s.claim(claimArgs('e'));
  assert.ok(held && !(held as Uint8Array).every((x) => x === 0), 'the store holds a live salt');
  assert.ok((given as unknown as Uint8Array).every((x) => x === 0), 'and the generated buffer was zeroed as soon as the port had stored it');
  s.unload();
  assert.ok((held as unknown as Uint8Array).every((x) => x === 0), 'unload zeroed the copy it held');
});

test('L4 unload sets locked FIRST: a fill that throws still leaves a store that refuses everything, and the failure is not swallowed', async () => {
  const w = world(null);
  const salt: ClaimSalt = { ...w.ports.salt, load: async () => { const r = await w.ports.salt.load(); if (r) r.salt.fill = () => { throw new Error('fill failed'); }; return r; } };
  const s = createGateClaimStore({ owner: OWNER_A, rows: w.ports.rows, salt, seal, open, now: () => w.t.ms, random });
  await s.claim(claimArgs('e'));
  assert.throws(() => s.unload(), /fill failed/, 'the failure reaches the caller');
  await assert.rejects(s.claim(claimArgs('e2', { nonce: bytes(9, 16) })), /locked/, 'but the store is LOCKED: it refuses, whatever the fill did');
  await assert.rejects(s.settle({ passId: PASS, nonce: NONCE, env: 'e', nowEpoch: NOW }), /locked/);
});

test('L3 the first claim creates the salt once; two stores starting together end up with ONE salt and the same keys', async () => {
  const w = world(null);
  const a = storeOf(w);
  const b = storeOf(w);
  const answers = await Promise.all([a.claim(claimArgs('e1')), b.claim(claimArgs('e2'))]);
  assert.deepEqual(answers.slice().sort(), ['busy', 'won'], 'one salt, so ONE row and one winner');
  assert.equal(w.rows.size, 1);
  assert.ok(w.saltRaw.v && w.saltRaw.v.length === 32);
});

test('R1 the salt rotates ONLY with an empty store; a live row refuses it; the keys change across an empty-store rotation', async () => {
  const w = world();
  const s = storeOf(w);
  await s.claim(claimArgs('e'));
  await assert.rejects(s.rotateSalt(NOW), /still holds records/);
  assert.ok(same(w.saltRaw.v!, SALT_A), 'refused: the salt is unchanged');
  assert.equal(w.rows.size, 1);
  assert.equal(await s.claim(claimArgs('e')), 'busy', 'and the store still holds its claim');
  await s.rotateSalt(NOW + 10); // the row is EXPIRED at this epoch: the prune empties the store, the rotation goes through
  assert.equal(w.rows.size, 0, 'rows under the old tag are gone');
  assert.ok(!same(w.saltRaw.v!, SALT_A), 'a new salt');
  assert.notEqual(`${claimPrefix(OWNER_A, w.saltRaw.v!)}${claimKeyHex(w.saltRaw.v!, PASS, NONCE)}`, rowKeyA, 'one (pass id, nonce), another key under the new salt');
  assert.equal(await s.claim(claimArgs('e', { nowEpoch: NOW + 10, keepUntilEpoch: NOW + 20 })), 'won', 'the store works under the new salt');
});

test('R2 a row that slips in between the prune and the swap refuses the rotation: the emptiness is checked IN the swap', async () => {
  const w = world();
  const s = storeOf(w);
  const inner = w.ports.salt.rotateIfEmpty;
  w.ports.salt.rotateIfEmpty = async (prefix, expected, next) => {
    w.rows.set(`${prefix}${'f'.repeat(64)}`, { iv: '00', ct: '00' }); // another tab claimed right now
    return inner(prefix, expected, next);
  };
  await assert.rejects(s.rotateSalt(NOW), /still holds records/);
  assert.ok(same(w.saltRaw.v!, SALT_A));
});

test('R3 purge deletes this owner\'s rows and the salt, nobody else\'s, and then locks', async () => {
  const shared = new Map<string, unknown>();
  const a = world(SALT_A, shared);
  const b = world(SALT_B, shared, { v: SALT_B.slice() }, makeSealer(), OWNER_B);
  const sa = storeOf(a);
  const sb = storeOf(b);
  await sa.claim(claimArgs('e'));
  await sb.claim(claimArgs('e'));
  assert.equal(shared.size, 2);
  await sa.purge();
  assert.equal(shared.size, 1, 'only the other owner\'s row is left');
  assert.equal(a.saltRaw.v, null, 'the salt went with the rows');
  await assert.rejects(sa.claim(claimArgs('e')), /locked/);
  assert.equal(await sb.claim(claimArgs('e')), 'busy', 'the other owner is untouched');
});

// ---- prune --------------------------------------------------------------------------------------------------------------------------------------

test('P1 prune deletes expired rows only, within its budget, and counts them', async () => {
  const w = world();
  const s = storeOf(w);
  await s.claim(claimArgs('e', { nonce: bytes(1, 16), keepUntilEpoch: NOW + 1 }));
  await s.claim(claimArgs('e', { nonce: bytes(2, 16), keepUntilEpoch: NOW + 2 }));
  await s.claim(claimArgs('e', { nonce: bytes(3, 16), keepUntilEpoch: NOW + 9 }));
  assert.equal(await s.prune(NOW + 2), 2, 'until <= now: two expired');
  assert.equal(w.rows.size, 1);
  assert.equal(await s.prune(NOW + 2), 0);
  const big = world();
  const pre = claimPrefix(OWNER_A, SALT_A);
  for (let i = 0; i < CLAIM_PRUNE_BUDGET + 5; i++) {
    const k = `${pre}${String(i).padStart(64, '0')}`;
    big.rows.set(k, await seal({ st: 'done', until: 1, leaseUntil: 1, env: 'e', by: BY_A }, k));
  }
  const removed = await storeOf(big).prune(NOW);
  assert.ok(removed <= CLAIM_PRUNE_BUDGET && removed > 0, `one prune opens at most ${CLAIM_PRUNE_BUDGET} rows (removed ${removed})`);
});

test('P2 a prune that meets a CORRUPT row (it does not authenticate, or it is not a record) DELETES it and counts it; it never throws on one', async () => {
  const w = world();
  const s = storeOf(w);
  await s.claim(claimArgs('e'));
  w.rows.set(`${claimPrefix(OWNER_A, SALT_A)}${'a'.repeat(64)}`, { iv: '00', ct: '00' }); // does not authenticate
  const notARecord = `${claimPrefix(OWNER_A, SALT_A)}${'b'.repeat(64)}`;
  w.rows.set(notARecord, await seal({ st: 'pending', until: NOW + 10, leaseUntil: 1, env: 'e', by: BY_A, extra: 1 } as unknown as ClaimRecord, notARecord)); // opens, not a record
  assert.equal(await s.prune(NOW), 2, 'the two corrupt rows go; the live one stays');
  assert.equal(w.rows.size, 1);
  assert.ok(w.rows.has(rowKeyA));
  assert.deepEqual(s.takeCounts(), { 'pruned-corrupt': 2 });
  assert.deepEqual(s.takeCounts(), {}, 'the counts are cleared once taken');
});

test('P3 a THROW from open() during a prune is a transient FAULT: nothing is deleted, the prune throws, and so does the claim that needed it', async () => {
  const w = world();
  const s = storeOf(w, { cap: 1 });
  await s.claim(claimArgs('e'));
  w.rows.set(`${claimPrefix(OWNER_A, SALT_A)}${'c'.repeat(64)}`, { iv: '00', ct: '00' }); // a corrupt row, which a healthy prune WOULD delete
  w.fail.open = true; // the crypto engine / a locked key
  await assert.rejects(s.prune(NOW), /crypto engine unavailable/);
  await assert.rejects(s.claim(claimArgs('e', { nonce: bytes(9, 16) })), /crypto engine unavailable/, 'the claim at the cap faults: no ack, retried');
  assert.equal(w.rows.size, 2, 'nothing was deleted on a fault');
  assert.deepEqual(s.takeCounts(), {});
  w.fail.open = false;
  assert.equal(await s.prune(NOW), 1, 'once the engine is back the corrupt row goes');
});

test('P4 prune walks ONLY the current owner\'s range: another identity\'s rows are sealed under another key and would all look corrupt, and are left alone', async () => {
  const shared = new Map<string, unknown>();
  const a = world(SALT_A, shared);
  const b = world(SALT_B, shared, { v: SALT_B.slice() }, makeSealer(), OWNER_B);
  const sa = storeOf(a);
  for (let i = 0; i < 3; i++) await sa.claim(claimArgs('e', { nonce: bytes(i + 1, 16) }));
  const sb = storeOf(b, { cap: 2 });
  await sb.claim(claimArgs('e', { nonce: bytes(1, 16) }));
  await sb.claim(claimArgs('e', { nonce: bytes(2, 16) }));
  assert.equal(shared.size, 5);
  await assert.rejects(sb.claim(claimArgs('e', { nonce: bytes(3, 16) })), /full of live records/, 'B is full of ITS OWN live rows');
  assert.equal(await sb.prune(NOW), 0);
  assert.equal(shared.size, 5, 'B\'s prune opened none of A\'s rows and deleted none');
  assert.equal(await sa.claim(claimArgs('e', { nonce: bytes(1, 16) })), 'busy', 'A still holds its claims');
  assert.deepEqual(sb.takeCounts(), {});
});

test('P5 a store AT ITS CAP with one corrupt row does not stall: the next claim prunes it, wins, and the count says 1', async () => {
  const w = world();
  const s = storeOf(w, { cap: 2 });
  assert.equal(await s.claim(claimArgs('e', { nonce: bytes(1, 16) })), 'won');
  w.rows.set(`${claimPrefix(OWNER_A, SALT_A)}${'d'.repeat(64)}`, { iv: '00', ct: '00' });
  assert.equal(w.rows.size, 2, 'at the cap');
  assert.equal(await s.claim(claimArgs('e', { nonce: bytes(2, 16) })), 'won');
  assert.equal(w.rows.has(`${claimPrefix(OWNER_A, SALT_A)}${'d'.repeat(64)}`), false, 'the corrupt row is gone');
  assert.deepEqual(s.takeCounts(), { 'pruned-corrupt': 1 });
  await s.claim(claimArgs('e', { nonce: bytes(3, 16) })).then(
    () => assert.fail('a store full of LIVE rows still throws'),
    (e: Error) => assert.match(e.message, /full of live records/),
  );
});

// ---- the owner-scoped key format ----------------------------------------------------------------------------

const SALT_OLD = bytes(100, 32);

test('K3 the row key is gc:<owner>:<tag>:<K>, fixed width; one owner\'s prefix never matches another owner\'s keys; a non-canonical owner is refused', async () => {
  assert.equal(rowKeyA, `gc:${OWNER_A}:${TAG_A}:${K_A}`);
  assert.equal(rowKeyA.length, 3 + 64 + 1 + 16 + 1 + 64);
  assert.ok(!rowKeyA.startsWith(claimPrefix(OWNER_B, SALT_A)), 'another owner\'s prefix does not match, even under the SAME salt');
  assert.ok(!`${claimPrefix(OWNER_A, SALT_OLD)}${K_A}`.startsWith(claimPrefix(OWNER_A, SALT_A)), 'the same owner under another tag is a different range');
  assert.ok(`${claimPrefix(OWNER_A, SALT_OLD)}${K_A}`.startsWith(`gc:${OWNER_A}:`), 'but it is still computable as THIS owner\'s, with no old salt: that is what lets an orphan sweep exist');
  for (const bad of ['', 'AB'.repeat(32), 'ab'.repeat(31), 'ab'.repeat(33), 'zz'.repeat(32), ` ${OWNER_A.slice(1)}`, 42 as unknown as string]) {
    assert.throws(() => claimPrefix(bad, SALT_A), /canonical 64-character/, String(bad));
    assert.throws(() => createGateClaimStore({ owner: bad, rows: world().ports.rows, salt: world().ports.salt, seal, open, now: () => 0, random }), /canonical 64-character/, `create ${String(bad)}`);
  }
});

test('C8 the cap counts ONLY the current range: orphans of an old tag (a reset) never count and are left alone', async () => {
  const w = world();
  const orphans = Array.from({ length: 5 }, (_, i) => `${claimPrefix(OWNER_A, SALT_OLD)}${String(i).padStart(64, '0')}`);
  for (const k of orphans) w.rows.set(k, { iv: '00', ct: '00' }); // unreadable, as after a lost salt
  const s = storeOf(w, { cap: 2 });
  assert.equal(await s.claim(claimArgs('e', { nonce: bytes(1, 16) })), 'won');
  assert.equal(await s.claim(claimArgs('e', { nonce: bytes(2, 16) })), 'won', 'five orphans under the old tag do not make a cap-2 store full');
  await assert.rejects(s.claim(claimArgs('e', { nonce: bytes(3, 16) })), /full of live records/, 'the third is full on the NEW range alone');
  assert.ok(orphans.every((k) => w.rows.has(k)), 'the orphans are untouched: a prune walks only the current tag, the sweep is a later, named job');
  assert.deepEqual(s.takeCounts(), {}, 'and they were never read as corrupt');
});

test('C9 another owner\'s rows never count toward this owner\'s cap and are never touched', async () => {
  const shared = new Map<string, unknown>();
  const a = world(SALT_A, shared);
  const b = world(SALT_B, shared, { v: SALT_B.slice() }, makeSealer(), OWNER_B);
  const sb = storeOf(b);
  for (let i = 0; i < 3; i++) await sb.claim(claimArgs('e', { nonce: bytes(i + 1, 16) }));
  assert.equal(shared.size, 3);
  const sa = storeOf(a, { cap: 2 });
  assert.equal(await sa.claim(claimArgs('e', { nonce: bytes(1, 16) })), 'won');
  assert.equal(await sa.claim(claimArgs('e', { nonce: bytes(2, 16) })), 'won', 'B holds 3 rows on the table and A\'s cap of 2 still admits two');
  await assert.rejects(sa.claim(claimArgs('e', { nonce: bytes(3, 16) })), /full of live records/);
  assert.equal([...shared.keys()].filter((k) => k.startsWith(claimPrefix(OWNER_B, SALT_B))).length, 3, 'B\'s rows are all still there');
  assert.equal(await sb.claim(claimArgs('e', { nonce: bytes(1, 16) })), 'busy', 'and still answer B');
});

// ---- RS-2a-1: the row key is bound into every seal, and an auth-failed salt is replaced and counted --------------------------------------------

test('A1 a sealed row MOVED to another key does not open: the claim there throws unreadable and a prune counts it corrupt', async () => {
  const w = world();
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1')), 'won');
  await s.settle({ passId: PASS, nonce: NONCE, env: 'env-1', nowEpoch: NOW }); // a `done` row at rowKeyA
  const other = `${claimPrefix(OWNER_A, SALT_A)}${'e'.repeat(64)}`;
  w.rows.set(other, w.rows.get(rowKeyA)!); // a local writer copies the done row onto another claim's slot
  assert.equal(await recordOf(w).then((r) => r.st), 'done', 'it opens at its own key');
  assert.equal(await SEALER.open(w.rows.get(other), other), null, 'but not at the other key');
  const otherNonce = bytes(0x91, 16);
  const otherKey = `${claimPrefix(OWNER_A, SALT_A)}${claimKeyHex(SALT_A, PASS, otherNonce)}`;
  w.rows.set(otherKey, w.rows.get(rowKeyA)!); // the copy sits exactly where a REAL message would look
  await assert.rejects(s.claim(claimArgs('env-2', { nonce: otherNonce })), /unreadable/, 'the copied row cannot make a legitimate message answer duplicate');
  w.rows.delete(otherKey);
  assert.equal(await s.prune(NOW), 1, 'the stray copy at the made-up key is corrupt and goes');
  assert.deepEqual(s.takeCounts(), { 'pruned-corrupt': 1 });
  // A moved row must never block the legitimate claim at its ORIGINAL key.
  assert.equal((await recordOf(w)).st, 'done', 'the original key\'s own row still opens after the prune');
  assert.equal(await s.claim(claimArgs('env-3')), 'duplicate', 'and the legitimate claim there is answered from it');
  assert.equal(w.rows.has(rowKeyA), true);
});

test('A2 the module hands seal() and open() the row key it is working on, in claim, settle and prune', async () => {
  const w = world();
  const s = storeOf(w);
  keysSeen.seal.length = 0;
  keysSeen.open.length = 0;
  await s.claim(claimArgs('env-1'));
  assert.deepEqual(keysSeen.seal, [rowKeyA], 'claim seals for its row');
  await s.settle({ passId: PASS, nonce: NONCE, env: 'env-1', nowEpoch: NOW });
  assert.deepEqual(keysSeen.open, [rowKeyA], 'settle opens at its row');
  assert.deepEqual(keysSeen.seal, [rowKeyA, rowKeyA], 'and seals the done value for the same row');
  keysSeen.open.length = 0;
  await s.prune(NOW);
  assert.deepEqual(keysSeen.open, [rowKeyA], 'prune opens each row at its own key');
});

test('B1 a salt row that FAILS AUTHENTICATION is replaced by one new salt, counted as store-reset, and claims resume under it', async () => {
  const w = world();
  w.saltCorrupt.on = true;
  const s = storeOf(w);
  assert.equal(await s.claim(claimArgs('env-1')), 'won');
  assert.deepEqual(s.takeCounts(), { 'store-reset': 1 }, 'never silent');
  assert.ok(w.saltRaw.v && !same(w.saltRaw.v, SALT_A), 'a new salt is stored');
  const fresh = w.saltRaw.v!;
  assert.ok(w.rows.has(`${claimPrefix(OWNER_A, fresh)}${claimKeyHex(fresh, PASS, NONCE)}`), 'the claim sits under the new salt');
  assert.equal(await s.claim(claimArgs('env-1')), 'busy', 'and the store works');
  assert.deepEqual(s.takeCounts(), {}, 'counted once');
});

test('B2 an ENGINE fault or a locked key while loading the salt is a FAULT: the claim throws and nothing is reset', async () => {
  const w = world();
  w.fail.saltLoad = true;
  let replaceCalls = 0;
  w.ports.salt.replaceCorrupt = async (f) => {
    replaceCalls++;
    w.saltRaw.v = f.slice();
    return true; // a PERMISSIVE port: if the module ever asked, the salt WOULD be replaced
  };
  const s = storeOf(w);
  await assert.rejects(s.claim(claimArgs('env-1')), /crypto engine unavailable/);
  assert.equal(replaceCalls, 0, 'the module never asks to replace a salt on a plain fault');
  assert.ok(same(w.saltRaw.v!, SALT_A), 'the salt is untouched');
  assert.deepEqual(s.takeCounts(), {}, 'no reset was counted');
  w.fail.saltLoad = false;
  assert.equal(await s.claim(claimArgs('env-1')), 'won', 'once the engine is back the ORIGINAL salt is read and used');
  assert.ok(w.rows.has(rowKeyA));
});

test('B3 two tabs meet one corrupt salt: exactly one replaces it, the other takes the winner\'s, and both claim under the SAME salt', async () => {
  const w = world();
  w.saltCorrupt.on = true;
  const a = storeOf(w);
  const b = storeOf(w);
  const answers = await Promise.all([a.claim(claimArgs('e1')), b.claim(claimArgs('e2'))]);
  assert.deepEqual(answers.slice().sort(), ['busy', 'won'], 'one salt, one row, one winner');
  assert.equal(w.rows.size, 1);
  const total = (a.takeCounts()['store-reset'] ?? 0) + (b.takeCounts()['store-reset'] ?? 0);
  assert.equal(total, 1, 'exactly one reset is counted: the loser of the race did not reset');
});

test('B4 a replace that loses and then meets a corrupt salt AGAIN is a fault, not a loop', async () => {
  const w = world();
  w.saltCorrupt.on = true;
  w.ports.salt.replaceCorrupt = async () => false; // another tab "replaced" it, but what is there still does not authenticate
  const s = storeOf(w);
  await assert.rejects(s.claim(claimArgs('env-1')), /does not authenticate/);
  assert.deepEqual(s.takeCounts(), {});
});

// ---- what is stored -----------------------------------------------------------------------------------------------------------------------------

test('N1 nothing identifying is stored: no pass id, nonce or envelope appears in any key or value, every key is under the tag, every value is sealed', async () => {
  const w = world();
  const s = storeOf(w);
  const envs = ['envelope-alpha.nonce-1', 'envelope-beta.nonce-2'];
  for (let i = 0; i < 2; i++) await s.claim(claimArgs(envs[i], { passId: bytes(0x10 * (i + 1), 16), nonce: bytes(0x60 + i, 16) }));
  const dump = JSON.stringify([...w.rows.entries()]);
  for (const b of [bytes(0x10, 16), bytes(0x20, 16), bytes(0x60, 16), bytes(0x61, 16)]) assert.ok(!dump.includes(hex(b)), `the bytes ${hex(b)} are not stored`);
  for (const p of [bytes(0x10, 16), bytes(0x20, 16)]) assert.ok(!dump.includes(claimPassTagHex(SALT_A, p)), 'nor is the tag of a pass: it is inside the seal');
  for (const e of envs) assert.ok(!dump.includes(e), `the envelope identity ${e} is not stored in the clear`);
  assert.ok(!dump.includes('pending') && !dump.includes('leaseUntil'), 'the record fields are inside the seal');
  for (const [k, v] of w.rows) {
    assert.match(k, new RegExp(`^${claimPrefix(OWNER_A, SALT_A)}[0-9a-f]{64}$`));
    assert.deepEqual(Object.keys(v as object).sort(), ['ct', 'iv']);
  }
});

test('N2 two owners on one table: the same (pass id, nonce) gives another key and another range, and each owner counts only its own', async () => {
  const shared = new Map<string, unknown>();
  const a = world(SALT_A, shared);
  const b = world(SALT_B, shared, { v: SALT_B.slice() }, makeSealer(), OWNER_B);
  assert.equal(await storeOf(a).claim(claimArgs('e')), 'won');
  assert.equal(await storeOf(b).claim(claimArgs('e')), 'won', 'B claims what A already holds: no A state is visible to B');
  assert.equal(shared.size, 2);
  assert.ok(shared.has(`${claimPrefix(OWNER_A, SALT_A)}${K_A}`) && shared.has(`${claimPrefix(OWNER_B, SALT_B)}${K_B}`));
  assert.equal(await a.ports.rows.count(claimPrefix(OWNER_A, SALT_A)), 1);
  assert.equal(await a.ports.rows.count(claimPrefix(OWNER_B, SALT_B)), 1);
  assert.notEqual(claimTagHex(SALT_A), claimTagHex(SALT_B));
  const capped = storeOf(a, { cap: 2 });
  assert.equal(await capped.claim(claimArgs('e', { nonce: bytes(5, 16) })), 'won', 'A holds 1, B holds 1, the table holds 2: A\'s cap of 2 counts A\'s rows only, so this fits');
  await assert.rejects(capped.claim(claimArgs('e', { nonce: bytes(6, 16) })), /full of live records/, 'A now holds 2 of its own: full');
});

// ---- the module is pure, dark, and out of every export -----------------------------------------------------------------------------------------

const code = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const moduleSrc = (): string => code(readFileSync(join(REPO, 'src/lib/sync/gate-claim-store.ts'), 'utf8'));

test('D1 pure: no clock, no randomness, no storage, no network, no environment, no console; it imports only three noble modules', () => {
  const src = moduleSrc();
  for (const bad of [/\bDate\b/, /Math\.random/, /\bcrypto\b/, /\bindexedDB\b/, /\blocalStorage\b/, /\bsessionStorage\b/, /\bfetch\b/, /\bprocess\b/, /\bwindow\b/, /\bdocument\b/, /\bconsole\b/, /\bsetTimeout\b/, /\bsetInterval\b/]) {
    assert.doesNotMatch(src, bad, String(bad));
  }
  const imports = [...src.matchAll(/^import .* from '([^']+)'/gm)].map((m) => m[1]).sort();
  assert.deepEqual(imports, ['@noble/hashes/hmac.js', '@noble/hashes/sha2.js', '@noble/hashes/utils.js']);
});

function walk(dir: string, out: string[]): void {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n === '.next' || n.startsWith('.')) continue;
    const full = join(dir, n);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.(ts|tsx|js|jsx|mjs)$/.test(n)) out.push(full);
  }
}
const shipped = (): string[] => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  return files.filter((f) => !/\.test\.(ts|tsx|js|jsx|mjs)$/.test(f)).map((f) => f.slice(REPO.length + 1));
};

test('D2 dark: the ONE shipped importer of the claim store is client-store.ts, the glue (slice RS-2a-2; slice RS-3 wires the session and edits this pin)', () => {
  const users = shipped().filter((f) => f !== 'src/lib/sync/gate-claim-store.ts' && /gate-claim-store/.test(readFileSync(join(REPO, f), 'utf8')));
  assert.deepEqual(users, ['src/lib/identity/client-store.ts', 'src/lib/sync/inbox-queue.ts']);
  // The queue's pure half names it for its TYPES only: it can't make a store.
  assert.deepEqual(readFileSync(join(REPO, 'src/lib/sync/inbox-queue.ts'), 'utf8').match(/^import .*gate-claim-store.*$/gm)?.map((l) => l.startsWith('import type ')), [true]);
});

test('D3 no export, backup or vault path names the claim rows or the claim module: a claim row cannot ride a backup (client-store.ts holds the glue since RS-2a-2, so the export FUNCTIONS in it are pinned by gate-claim-glue.test.ts G17, and the closed call lists by export-excludes-sealed-rows X1-X4)', () => {
  for (const f of ['src/components/export/VaultExportDialog.tsx', 'src/lib/sync/vault.ts']) {
    const t = code(readFileSync(join(REPO, f), 'utf8'));
    assert.doesNotMatch(t, /gate-claim/, `${f} does not name the claim module`);
    assert.doesNotMatch(t, /['"`]gc:/, `${f} does not name the gc: row prefix`);
  }
});

test('D4 the constants are what the plan says', () => {
  assert.equal(CLAIM_CAP, 100_000);
  assert.equal(CLAIM_LEASE_MS, 300_000);
  assert.equal(CLAIM_MAX_ATTEMPTS, 5);
  assert.equal(CLAIM_PRUNE_BUDGET, 2_000);
  assert.deepEqual([CLAIM_CAP / CLAIM_PRESSURE, CLAIM_CAP / CLAIM_SHARE, CLAIM_TIDY_PIECE], [50_000, 10_000, 50]);
});


// ---- the claim's write is atomic with "the salt row is still the one I loaded" -------------------------------------------------------
// One store object per owner lives in EACH tab, so an in-memory epoch cannot see another tab's rotation. The generation is the sealed salt ROW (the token): the port's add and cas write only while
// the salt row is still that token, in one transaction. Two stores over one fake database are two tabs. T1 T2 T5 T8 are the discriminating reds on the plumbing-only head; T3 T4 T7 T9 T10 T11 pin
// what must STAY true (they pass before and after).

const stale = (e: unknown): boolean => e instanceof ClaimSaltStale;
const claimE = (env: string, nonceSeed: number, nowEpoch = NOW + 20): ReturnType<typeof claimArgs> => claimArgs(env, { nonce: bytes(nonceSeed, 16), nowEpoch, keepUntilEpoch: nowEpoch + 10 });
const prefixOf = (w: World, salt: Uint8Array): string => claimPrefix(w.owner, salt);

test('T1 TWO TABS: tab A rotates the salt; tab B, still holding the old one, THROWS ClaimSaltStale, writes nothing and counts it; its next claim reloads and wins ONCE; A then sees it busy', async () => {
  const w = world(null);
  const a = storeOf(w);
  const b = storeOf(w);
  assert.equal(await b.claim(claimE('e0', 1, NOW)), 'won'); // B caches the salt
  const old = w.saltRaw.v!.slice();
  await a.rotateSalt(NOW + 20); // the only row is expired at this epoch: the prune empties the store, the salt rotates
  assert.ok(!same(w.saltRaw.v!, old), 'the salt rotated');
  const E = claimE('e-new', 2);
  await assert.rejects(b.claim(E), stale, 'B holds the OLD salt: its claim is a FAULT, never an answer');
  assert.equal(w.rows.size, 0, 'nothing was written, under the old prefix or the new');
  assert.deepEqual(b.takeCounts(), { 'salt-stale': 1 }, 'and it was counted');
  assert.equal(await b.claim(E), 'won', 'after the reload B wins ONCE');
  assert.equal([...w.rows.keys()].filter((k) => k.startsWith(prefixOf(w, old))).length, 0, 'and not under the old prefix');
  assert.equal(await a.claim({ ...E, env: 'e-other' }), 'busy', 'A, on the new salt, sees B\'s row: one message, one winner');
});

test('T2 SAME-TAB RACE: a claim derives its key, a rotation completes, the claim commits: it THROWS ClaimSaltStale; a repeat wins once', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const realCount = w.ports.rows.count;
  let armed = true;
  w.ports.rows.count = async (p) => { if (armed) { armed = false; await gate; } return realCount(p); };
  const E = claimE('e-race', 2);
  const racing = s.claim(E).then((v) => v, (e: unknown) => e); // derives under the old salt and blocks in count; never an unhandled rejection
  let outcome: unknown;
  try {
    await tick();
    await tick();
    await s.rotateSalt(NOW + 20);
  } finally {
    release(); // a gate ALWAYS opens, so a failing assertion cannot leave a promise pending
    outcome = await racing;
  }
  assert.ok(stale(outcome), `the racing claim must THROW ClaimSaltStale, got ${String(outcome)}`);
  assert.equal(await s.claim(E), 'won', 'the repeat reloads and wins once');
  assert.equal(await s.claim({ ...E, env: 'e2' }), 'busy');
});

test('T3 settle needs no token: under a rotated salt it finds no row, writes nothing and does not throw (wrong prefix = no row)', async () => {
  const w = world(null);
  const a = storeOf(w);
  const b = storeOf(w);
  assert.equal(await b.claim(claimE('e0', 1, NOW)), 'won');
  await a.rotateSalt(NOW + 20);
  const before = w.rows.size;
  await b.settle({ passId: PASS, nonce: bytes(1, 16), env: 'e0', nowEpoch: NOW + 20 });
  assert.equal(w.rows.size, before, 'a settle never creates a row');
});

test('T4 unload landing BETWEEN a claim\'s key derivation and its commit: the claim THROWS (the seal fails on a locked session), never returns won, writes nothing', async () => {
  const w = world(null);
  let sessionLocked = false;
  const baseSeal = w.sealer.seal;
  w.sealer.seal = async (v, k) => { if (sessionLocked) throw new Error('Session locked'); return baseSeal(v, k); }; // the model of the real seal: no session key, no seal
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const realCount = w.ports.rows.count;
  let armed = true;
  w.ports.rows.count = async (p) => { if (armed) { armed = false; await gate; } return realCount(p); };
  const racing = s.claim(claimE('e1', 2, NOW)).then((v) => v, (e: unknown) => e);
  let outcome: unknown;
  try {
    await tick();
    await tick();
    sessionLocked = true;
    s.unload();
  } finally {
    release();
    outcome = await racing;
  }
  assert.ok(outcome instanceof Error && /locked/i.test(outcome.message), `the racing claim must THROW (locked), got ${String(outcome)}`);
  assert.equal(w.rows.size, 1, 'only the first claim\'s row exists');
});

test('T5 purge landing between a claim\'s key derivation and its commit: the claim THROWS ClaimSaltStale (the salt row it loaded is gone), nothing is resurrected', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const realCount = w.ports.rows.count;
  let armed = true;
  w.ports.rows.count = async (p) => { if (armed) { armed = false; await gate; } return realCount(p); };
  const racing = s.claim(claimE('e1', 2, NOW)).then((v) => v, (e: unknown) => e);
  let outcome: unknown;
  try {
    await tick();
    await tick();
    await s.purge();
  } finally {
    release();
    outcome = await racing;
  }
  assert.ok(stale(outcome), `the racing claim must THROW ClaimSaltStale, got ${String(outcome)}`);
  assert.equal(w.rows.size, 0, 'the purged identity has no row, not even the racing claim\'s');
});

test('T7 a lost cas under an UNCHANGED salt is still retried: the token fails only on a salt change', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const real = w.ports.rows.cas;
  let n = 0;
  w.ports.rows.cas = async (k, e, nx, t) => (n++ === 0 ? 'lost' : real(k, e, nx, t));
  assert.equal(await s.claim(claimE('e1', 1, NOW + 20)), 'won', 'the expired row is taken over after one lost cas');
  assert.ok(n >= 2, 'the cas was retried');
});

test('T8 the expired-row TAKEOVER (cas) is guarded too: a rotation between its read and its cas makes it THROW ClaimSaltStale', async () => {
  const w = world(null);
  const a = storeOf(w);
  const b = storeOf(w);
  assert.equal(await b.claim(claimE('e0', 1, NOW)), 'won'); // B holds the salt; the row expires at epoch NOW+10
  const realGet = w.ports.rows.get;
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let armed = true;
  let parked!: () => void;
  const reached = new Promise<void>((r) => { parked = r; });
  w.ports.rows.get = async (k) => { const r = await realGet(k); if (armed) { armed = false; parked(); await gate; } return r; }; // B has READ the row, then waits
  const racing = b.claim(claimE('e1', 1, NOW + 20)).then((v) => v, (e: unknown) => e);
  let outcome: unknown;
  try {
    // B's path to this get runs a real WebCrypto seal, so two ticks are not enough: if A's rotation reached the gate first it would park on it and nothing would ever release it (the file hung, T8-T11 cancelled).
    // Wait for B itself to be parked (or to have settled, which the assertion below then reports).
    await Promise.race([reached, racing]);
    await a.rotateSalt(NOW + 20); // A's prune deletes the expired row and the salt rotates
  } finally {
    release();
    outcome = await racing;
  }
  assert.ok(stale(outcome), `the takeover must THROW ClaimSaltStale, got ${String(outcome)}`);
});

test('T9 a claim right after the store\'s OWN rotation wins without a spurious stale', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  await s.rotateSalt(NOW + 20);
  assert.equal(await s.claim(claimE('e1', 2)), 'won');
  assert.deepEqual(s.takeCounts(), {}, 'no salt-stale was counted');
});

test('T10 the store hands the port the very token load() gave it: opaque, never inspected, copied or replaced', async () => {
  const w = world(null);
  const token = { row: 'the sealed salt row' };
  const seen: unknown[] = [];
  const salt: ClaimSalt = { ...w.ports.salt, load: async () => ({ salt: SALT_A.slice(), token }) };
  const rows: ClaimRows = { ...w.ports.rows, add: async (k, sealed, t) => { seen.push(t); return w.ports.rows.add(k, sealed, undefined as never); } };
  const s = createGateClaimStore({ owner: OWNER_A, rows, salt, seal, open, now: () => w.t.ms, random });
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  assert.equal(seen[0], token, 'the SAME object');
});

test('T11 the sealed value is computed BEFORE the write: seal completes, then add is called (an awaited seal inside a transaction would auto-commit it and split the check from the write)', async () => {
  const w = world(null);
  const events: string[] = [];
  const baseSeal = w.sealer.seal;
  w.sealer.seal = async (v, k) => { events.push('seal:start'); const r = await baseSeal(v, k); events.push('seal:end'); return r; };
  const realAdd = w.ports.rows.add;
  w.ports.rows.add = async (k, sealed, t) => { events.push('add'); return realAdd(k, sealed, t); };
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  assert.deepEqual(events, ['seal:start', 'seal:end', 'add']);
});

// T12 and T13 pin, by BEHAVIOUR, the two cas calls that T8 and T3 cannot see: a salt row that is RE-SEALED (same bytes, a new row: the token changes) while the claim rows stay where they are.
// A takeover under the old token must be refused; a settle must not need the token.
test('T12 the expired-row takeover under a RE-SEALED salt row (the claim row untouched): its cas is refused by the token and the claim THROWS ClaimSaltStale, never a win under the old row', async () => {
  const w = world(null);
  const b = storeOf(w);
  assert.equal(await b.claim(claimE('e0', 1, NOW)), 'won'); // B holds the token; the row expires at epoch NOW+10
  const realGet = w.ports.rows.get;
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let parked!: () => void;
  const reached = new Promise<void>((r) => { parked = r; });
  let armed = true;
  w.ports.rows.get = async (k) => { const r = await realGet(k); if (armed) { armed = false; parked(); await gate; } return r; };
  const racing = b.claim(claimE('e1', 1, NOW + 20)).then((v) => v, (e: unknown) => e);
  let outcome: unknown;
  try {
    await Promise.race([reached, racing]);
    w.saltRaw.ver = (w.saltRaw.ver ?? 0) + 1; // another tab re-sealed the salt row: same salt, a new row; the expired claim row is still there
  } finally {
    release();
    outcome = await racing;
  }
  assert.ok(stale(outcome), `the takeover must THROW ClaimSaltStale, got ${String(outcome)}`);
});

test('T13 settle under a RE-SEALED salt row still finishes the claim: it needs no token (the row is found under the same salt)', async () => {
  const w = world(null);
  const b = storeOf(w);
  assert.equal(await b.claim(claimE('e0', 1, NOW)), 'won');
  w.saltRaw.ver = (w.saltRaw.ver ?? 0) + 1; // another tab re-sealed the salt row
  await b.settle({ passId: PASS, nonce: bytes(1, 16), env: 'e0', nowEpoch: NOW });
  const c = storeOf(w); // a fresh store loads the new row and its token
  assert.equal(await c.claim(claimE('e0', 1, NOW)), 'duplicate', 'the settled row reads done, not pending');
});

// ---- the salt buffer cannot be held across an await: the store hands a callback a DETACHED COPY and only strings come out ----------------------------------------------
// withDetachedSalt is the pure helper (exported so these tests reach it); the store reaches it only through its private withSalt, after ensureSalt() has loaded the row.

test('SD1 withDetachedSalt hands the callback a COPY (same bytes, not the same object), leaves the source untouched, and the copy is ZEROED before it is detached', () => {
  const salt = SALT_A.slice();
  const real = globalThis.structuredClone;
  const handedZero: boolean[] = [];
  globalThis.structuredClone = ((v: unknown, o?: StructuredSerializeOptions) => { handedZero.push(new Uint8Array(v as ArrayBuffer).every((b) => b === 0)); return real(v, o); }) as typeof structuredClone;
  const seen: Uint8Array[] = [];
  const atCall: Uint8Array[] = [];
  try {
    assert.equal(withDetachedSalt(salt, (c) => { seen.push(c); atCall.push(c.slice()); return 'x'; }), 'x');
  } finally {
    globalThis.structuredClone = real;
  }
  assert.notEqual(seen[0], salt, 'a copy, not the store\'s own buffer');
  assert.ok(same(atCall[0], SALT_A), 'the copy held the salt at call time');
  assert.ok(same(salt, SALT_A), 'the source is untouched');
  assert.deepEqual(handedZero, [true], 'the copy was zero-filled BEFORE it was handed to structuredClone');
});

test('SD2 two calls get two different buffers, and changing the copy inside one call changes nothing for the next', () => {
  const salt = SALT_A.slice();
  const bufs: Uint8Array[] = [];
  const first: Uint8Array[] = [];
  withDetachedSalt(salt, (c) => { bufs.push(c); c.fill(9); return 'a'; });
  withDetachedSalt(salt, (c) => { bufs.push(c); first.push(c.slice()); return 'b'; });
  assert.notEqual(bufs[0], bufs[1]);
  assert.ok(same(first[0], SALT_A), 'the second call saw the real salt, not the first call\'s writes');
  assert.ok(same(salt, SALT_A));
});

test('SD3 a copy KEPT by the callback is detached afterwards (length 0), and every derivation from it THROWS', () => {
  const salt = SALT_A.slice();
  const kept: Uint8Array[] = [];
  withDetachedSalt(salt, (c) => { kept.push(c); return 'k'; });
  assert.equal(kept[0].length, 0);
  assert.equal(kept[0].buffer.byteLength, 0);
  assert.throws(() => claimKeyHex(kept[0], PASS, NONCE), /exactly 32 bytes/);
  assert.throws(() => claimPrefix(OWNER_A, kept[0]), /exactly 32 bytes/);
});

test('SD4 the runtime guard: a buffer, a promise, an array or record holding a non-string, null and a number returned through a cast THROW, and the copy is still detached', () => {
  const salt = SALT_A.slice();
  const bad: Array<[string, () => unknown]> = [['a buffer', () => new Uint8Array(4)], ['a promise', () => Promise.resolve('x')], ['an array holding a number', () => ['a', 1]], ['a record holding a number', () => ({ k: 1 })], ['null', () => null], ['a number', () => 7]];
  for (const [label, make] of bad) {
    const kept: Uint8Array[] = [];
    assert.throws(() => withDetachedSalt(salt, (c) => { kept.push(c); return make() as string; }), /only strings/, label);
    assert.equal(kept[0].length, 0, `${label}: still detached`);
  }
});

test('SD5 a callback that THROWS: the same error object propagates and the copy is detached', () => {
  const salt = SALT_A.slice();
  const boom = new Error('boom');
  const kept: Uint8Array[] = [];
  let caught: unknown;
  try {
    withDetachedSalt(salt, (c) => { kept.push(c); throw boom; });
  } catch (e) {
    caught = e;
  }
  assert.equal(caught, boom);
  assert.equal(kept[0].length, 0);
});

// SD6: the compile NEGATIVES. Never called; tsc enforces them (every @ts-expect-error must be USED, so widening SaltDerived turns a line here into an error). tsc only: tsx does not typecheck.
function compileNegatives(salt: Uint8Array): void {
  // @ts-expect-error a buffer is not a SaltDerived
  withDetachedSalt(salt, (c) => c);
  // @ts-expect-error an array holding the buffer
  withDetachedSalt(salt, (c) => [c]);
  // @ts-expect-error a record holding the buffer
  withDetachedSalt(salt, (c) => ({ k: c }));
  // @ts-expect-error an async callback returns a Promise
  withDetachedSalt(salt, async (c) => String(c.length));
  // @ts-expect-error a number
  withDetachedSalt(salt, (c) => c.length);
  const one: string = withDetachedSalt(salt, (c) => String(c.length));
  const many: readonly string[] = withDetachedSalt(salt, (c) => [String(c.length)]);
  const rec: { readonly [k: string]: string } = withDetachedSalt(salt, (c) => ({ k: String(c.length) }));
  const typed: SaltDerived = one;
  void [many, rec, typed];
}
test('SD6 the compile negatives exist (tsc is what enforces them, not this run)', () => {
  assert.equal(typeof compileNegatives, 'function');
});

test('SD7 an unload that lands between the salt load and its use makes the claim THROW locked and write nothing: the buffer is read at the instant of use, never carried over an await', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won'); // the cache is warm
  const racing = s.claim(claimE('e1', 2, NOW)).then((v) => v, (e: unknown) => e);
  s.unload(); // synchronously, before the claim's continuation runs
  const out = await racing;
  assert.ok(out instanceof Error && /locked/.test(out.message), `the claim must THROW locked, got ${String(out)}`);
  assert.equal(w.rows.size, 1, 'the refused claim wrote no row (a row under an all-zero salt would be a second one)');
});

test('SD8 rotateSalt hands the port its OWN copy of the old salt: an unload that lands while the port is working does not change what the port was given; the copies are zeroed afterwards', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won'); // creates the salt; the row expires at NOW+10
  const realRotate = w.ports.salt.rotateIfEmpty;
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let parked!: () => void;
  const reached = new Promise<void>((r) => { parked = r; });
  const seen: { expected?: Uint8Array; next?: Uint8Array; atEntry?: Uint8Array; unchanged?: boolean } = {};
  w.ports.salt.rotateIfEmpty = async (prefix, expected, next) => {
    seen.expected = expected;
    seen.next = next;
    seen.atEntry = expected.slice();
    parked();
    await gate;
    seen.unchanged = same(expected, seen.atEntry);
    return realRotate(prefix, expected, next);
  };
  const rotating = s.rotateSalt(NOW + 20).then(() => 'done', (e: unknown) => e);
  await Promise.race([reached, rotating]);
  s.unload(); // zeroes the store's own buffer in place while the port still holds what it was given
  release();
  await rotating;
  assert.equal(seen.unchanged, true, 'the port\'s old-salt argument is not the buffer unload zeroes');
  assert.ok(seen.expected!.every((b) => b === 0) && seen.next!.every((b) => b === 0), 'both copies are zeroed once the port has returned');
});

test('SD9 source pin: saltBytes is gone, every claimKeyHex( / claimPrefix( call sits inside a withSalt( callback, takeSaltCopy is called once, and the claim writes with the token withSalt returned', () => {
  const src = moduleSrc();
  assert.doesNotMatch(src, /\bsaltBytes\b/, 'the buffer-returning accessor is deleted');
  const spans: Array<[number, number]> = [];
  for (const m of src.matchAll(/\bwithSalt\(/g)) {
    let depth = 0;
    let i = m.index! + m[0].length - 1;
    for (; i < src.length; i++) {
      if (src[i] === '(') depth++;
      else if (src[i] === ')' && --depth === 0) break;
    }
    spans.push([m.index!, i]);
  }
  assert.equal(spans.length, 8, 'withSalt is the way in: tidy (its prefix, and the tags of the book), prune, claim, settle, takePage, rotateSalt, sweepOrphans (purge reads no salt: it deletes the owner range)');
  for (const m of src.matchAll(/\b(claimKeyHex|claimPassTagHex|claimPrefix)\(/g)) {
    if (/function\s*$/.test(src.slice(Math.max(0, m.index! - 16), m.index!))) continue; // the exported definitions
    assert.ok(spans.some(([a, b]) => m.index! > a && m.index! < b), `${m[1]}( at ${m.index} is outside every withSalt callback`);
  }
  assert.equal((src.match(/\btakeSaltCopy\(/g) ?? []).length, 2, 'declared once, called once (rotateSalt)');
  assert.match(src, /const \{ value: \{ key, prefix, by \}, token \} = withSalt\(/, 'the key, the prefix, the pass tag and the token come out of ONE withSalt call');
  assert.match(src, /rows\.add\(key, await born\(\), token\)/);
  assert.equal((src.match(/rows\.cas\(key, raw, await born\(\), token\)/g) ?? []).length, 2);
});

test('SD10 a stale fault drops the cache only while it still holds the row THAT claim loaded: two claims derive under one salt row, the row is re-sealed, the first fault drops the cache, a third claim reloads a NEWER row, and the second fault spares it (the next claim does not reload)', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won'); // the cache is warm, under the first row
  let loads = 0;
  const realLoad = w.ports.salt.load;
  w.ports.salt.load = async () => { loads++; return realLoad(); };
  const releases: Array<() => void> = [];
  const gates = [0, 1].map(() => new Promise<void>((r) => { releases.push(r); }));
  let parked = 0;
  let bothParked!: () => void;
  const both = new Promise<void>((r) => { bothParked = r; });
  const realCount = w.ports.rows.count;
  w.ports.rows.count = async (p) => { if (parked < 2) { const mine = parked++; if (parked === 2) bothParked(); await gates[mine]; } return realCount(p); };
  const settleOf = (p: Promise<ClaimAnswer>) => p.then((v) => v, (e: unknown) => e);
  const c1 = settleOf(s.claim(claimE('e1', 2, NOW)));
  const c2 = settleOf(s.claim(claimE('e2', 3, NOW)));
  await both; // both claims derived their keys and tokens under the first row and are parked
  w.saltRaw.ver = (w.saltRaw.ver ?? 0) + 1; // another tab re-sealed the salt row: the first row is stale now
  releases[0]();
  assert.ok(stale(await c1), 'the first claim is stale');
  assert.equal(await s.claim(claimE('e3', 4, NOW)), 'won', 'a third claim reloads the NEWER row and wins');
  const loadsBefore = loads;
  releases[1]();
  assert.ok(stale(await c2), 'the second claim, still holding the first row, is stale too');
  assert.equal(await s.claim(claimE('e4', 5, NOW)), 'won');
  assert.equal(loads, loadsBefore, 'the second fault spared the newer cache: the next claim did NOT have to reload the salt');
});

// ---- purge deletes the OWNER's whole claim range, every salt generation, and nothing of anyone else's ----------------------------------------------------------------------

const ownerRows = (w: ReturnType<typeof world>, owner: string): string[] => [...w.rows.keys()].filter((k) => k.startsWith(`gc:${owner}:`));
const PLANTED_ROW = { key: 'planted', value: 'x' };

test('P1 purge removes the rows of EVERY salt generation of the owner: rows planted under a second tag go with the current ones, and so does the salt row', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  w.rows.set(`${claimPrefix(OWNER_A, SALT_B)}${'ab'.repeat(32)}`, PLANTED_ROW); // a dead tag of the same owner (what a store-reset leaves behind)
  assert.equal(ownerRows(w, OWNER_A).length, 2);
  await s.purge();
  assert.deepEqual(ownerRows(w, OWNER_A), [], 'no row of this owner is left under any tag');
  assert.equal(w.saltRaw.v, null, 'and the salt row is gone');
});

test('P2 purge keeps everyone else: another owner\'s rows (any tag) and the rows of an owner whose id shares its first 63 characters survive', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const NEAR = OWNER_A.slice(0, 63) + 'c'; // 64 hex, differs from OWNER_A in the last character only
  const keep = [`${claimPrefix(OWNER_B, SALT_A)}${'cd'.repeat(32)}`, `${claimPrefix(OWNER_B, SALT_B)}${'ef'.repeat(32)}`, `${claimPrefix(NEAR, SALT_A)}${'12'.repeat(32)}`];
  for (const k of keep) w.rows.set(k, PLANTED_ROW);
  await s.purge();
  assert.deepEqual(ownerRows(w, OWNER_A), []);
  for (const k of keep) assert.ok(w.rows.has(k), `${k.slice(0, 24)}... survived`);
});

test('P3 purge needs no salt: with a DAMAGED salt row it still deletes the range, and it loads nothing (no store-reset, no new salt)', async () => {
  const w = world(null);
  const s0 = storeOf(w);
  assert.equal(await s0.claim(claimE('e0', 1, NOW)), 'won');
  w.rows.set(`${claimPrefix(OWNER_A, SALT_B)}${'ab'.repeat(32)}`, PLANTED_ROW);
  w.saltCorrupt.on = true;
  let loads = 0;
  const realLoad = w.ports.salt.load;
  w.ports.salt.load = async () => { loads++; return realLoad(); };
  const s = storeOf(w); // a fresh store: nothing cached
  await s.purge();
  assert.equal(loads, 0, 'purge did not load the salt');
  assert.deepEqual(ownerRows(w, OWNER_A), []);
  assert.deepEqual(s.takeCounts(), {}, 'and nothing was reset');
  await assert.rejects(s.claim(claimE('e1', 2, NOW)), /locked/, 'the purged store is locked');
});

test('P4 source pin: purge passes claimOwnerPrefix(owner) to the port and reads no salt', () => {
  const src = moduleSrc();
  const a = src.indexOf('async purge()');
  assert.ok(a > 0);
  const body = src.slice(a, src.indexOf('\n    },', a));
  assert.match(body, /saltPort\.purge\(claimOwnerPrefix\(owner\)\)/);
  assert.doesNotMatch(body, /withSalt|ensureSalt|takeSaltCopy|claimPrefix/);
});

test('P5 claimOwnerPrefix acts only on a canonical owner: empty, 63 or 65 characters, upper case, a non-string all THROW (one definition of an owner, refused early); the real one gives gc:<owner>:', () => {
  assert.equal(claimOwnerPrefix(OWNER_A), `gc:${OWNER_A}:`);
  for (const bad of ['', 'ab'.repeat(31) + 'a', OWNER_A + '0', OWNER_A.toUpperCase(), 'gc:', 'ab'] as unknown[]) assert.throws(() => claimOwnerPrefix(bad as string), /canonical 64-character/, String(bad));
  assert.throws(() => claimOwnerPrefix(12345 as unknown as string), /canonical 64-character/);
});

test('P6 a purge never reaches the port with anything but a full owner prefix: the port sees exactly gc:<owner>: (64 hex), whatever rows exist', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const seen: string[] = [];
  const realPurge = w.ports.salt.purge;
  w.ports.salt.purge = async (prefix) => { seen.push(prefix); return realPurge(prefix); };
  await s.purge();
  assert.deepEqual(seen, [`gc:${OWNER_A}:`]);
});

test('P7 a non-canonical owner never reaches a delete: the store refuses to be built, no purge is ever requested, and every planted row of two owners is still there (COUNTED, not just the throw)', async () => {
  const rows = new Map<string, unknown>();
  const planted = [`${claimPrefix(OWNER_A, SALT_A)}${'ab'.repeat(32)}`, `${claimPrefix(OWNER_A, SALT_B)}${'cd'.repeat(32)}`, `${claimPrefix(OWNER_B, SALT_A)}${'ef'.repeat(32)}`];
  for (const k of planted) rows.set(k, PLANTED_ROW);
  let purges = 0;
  for (const bad of ['', 'ab', OWNER_A.slice(0, 63), OWNER_A.toUpperCase(), `${OWNER_A}0`, `${OWNER_A}:${claimTagHex(SALT_A)}`]) {
    const wb = world(null, rows, undefined, undefined, bad);
    const realPurge = wb.ports.salt.purge;
    wb.ports.salt.purge = async (prefix) => { purges++; return realPurge(prefix); };
    await assert.rejects(async () => { await storeOf(wb).purge(); }, /canonical 64-character/, `owner ${JSON.stringify(bad)}`);
  }
  assert.equal(purges, 0, 'the port was never asked to purge');
  assert.equal(rows.size, planted.length, 'every planted row is still there (counted)');
  for (const k of planted) assert.ok(rows.has(k));
});

test('P8 the boundary is the trailing colon of a fixed-width owner: the prefixes a short or empty owner would build match NO real row, so even a validation that failed would not delete another owner\'s rows', async () => {
  const w = world(null);
  const rows = w.rows;
  const keys = [`${claimPrefix(OWNER_A, SALT_A)}${'ab'.repeat(32)}`, `${claimPrefix(OWNER_B, SALT_A)}${'cd'.repeat(32)}`];
  for (const k of keys) rows.set(k, PLANTED_ROW);
  for (const short of ['gc::', 'gc:ab:', `gc:${OWNER_A.slice(0, 63)}:`, `gc:${OWNER_A}0:`]) await w.ports.salt.purge(short);
  assert.equal(rows.size, keys.length, 'nothing was deleted by any short prefix');
});

test('P9 purge refuses a LOCKED store: the port is never asked to purge and the owner\'s rows are still there', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  s.unload();
  let purges = 0;
  const realPurge = w.ports.salt.purge;
  w.ports.salt.purge = async (prefix) => { purges++; return realPurge(prefix); };
  await assert.rejects(s.purge(), /locked/);
  assert.equal(purges, 0, 'the port was never asked to purge');
  assert.equal(ownerRows(w, OWNER_A).length, 1, 'the row is still there');
});

test('P10 purge zeroes, in place, every salt buffer the store was handed, and leaves the store locked (a purged store is dropped from the registry, so nothing would ever unload it)', async () => {
  const w = world(null);
  const handed: Uint8Array[] = [];
  const realLoad = w.ports.salt.load;
  w.ports.salt.load = async () => { const r = await realLoad(); if (r) handed.push(r.salt); return r; };
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  assert.ok(handed.length >= 1 && handed[0].some((b) => b !== 0), 'the store holds a live salt before the purge');
  await s.purge();
  assert.ok(handed.every((b) => b.every((x) => x === 0)), 'every buffer the store was handed reads all zeros after the purge');
  await assert.rejects(s.claim(claimE('e1', 2, NOW)), /locked/, 'and the store is locked');
});

test('P11 a claim that starts while the purge\'s port call is finishing, on a COLD cache, is refused: the store is locked BEFORE the port is awaited, so no claim row and no fresh salt row survives the purge', async () => {
  const w = world(null);
  const first = storeOf(w);
  assert.equal(await first.claim(claimE('e0', 1, NOW)), 'won'); // the owner has a salt row and a claim row
  const s = storeOf(w); // a fresh store over the same rows: its cache is COLD, and purge no longer loads the salt
  const realPurge = w.ports.salt.purge;
  let racing: Promise<unknown> | undefined;
  w.ports.salt.purge = async (prefix) => {
    await realPurge(prefix); // the range and the salt row are gone ...
    racing = s.claim(claimE('e1', 2, NOW)).then((v) => v, (e: unknown) => e); // ... and a claim starts before purge() has resumed
  };
  await s.purge();
  const out = await racing;
  assert.ok(out instanceof Error && /the replay store is locked/.test(out.message), `the claim must be refused by the store's own lock, got ${String(out)}`);
  assert.deepEqual(ownerRows(w, OWNER_A), [], 'no claim row of this owner survives');
  assert.equal(w.saltRaw.v, null, 'and no fresh salt row was created under the old key');
});

test('P12 a claim that ENTERED the salt load before purge locked and is mid-create when the port deletes: the salt row it then creates must not survive the purge, and the buffer it was handed reads all zeros', async () => {
  const w = world(null);
  const handed: Uint8Array[] = [];
  const realLoad = w.ports.salt.load;
  w.ports.salt.load = async () => { const r = await realLoad(); if (r) handed.push(r.salt); return r; };
  const s = storeOf(w);
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let parked!: () => void;
  const reached = new Promise<void>((r) => { parked = r; });
  const realCreate = w.ports.salt.create;
  w.ports.salt.create = async (fresh) => { parked(); await gate; return realCreate(fresh); };
  const racing = s.claim(claimE('e1', 2, NOW)).then((v) => v, (e: unknown) => e);
  await reached; // the claim is inside the create: its load returned empty and nothing is written yet
  setTimeout(release, 25); // the create lands AFTER the port's delete when purge does not wait for it
  await s.purge();
  const out = await racing;
  assert.ok(out instanceof Error && /the replay store is locked/.test(out.message), `the claim is refused, got ${String(out)}`);
  assert.equal(w.saltRaw.v, null, 'no salt row survived the purge (a row sealed under the old key would)');
  assert.deepEqual(ownerRows(w, OWNER_A), [], 'and no claim row');
  assert.ok(handed.length >= 1 && handed.every((b) => b.every((x) => x === 0)), 'every buffer the store was handed reads all zeros');
});

// A claim that STARTED before purge was called, whose salt read lands after the purge began: it must not WRITE a salt row (create) or replace a damaged one (replaceCorrupt) under the old key while the purge runs.
for (const how of ['create', 'replaceCorrupt'] as const) {
  test(`P${how === 'create' ? 13 : 14} a claim that started BEFORE the purge, whose load lands after it began, never calls ${how}: no write under the old key during a purge, and no salt row survives`, async () => {
    const w = world(null);
    if (how === 'replaceCorrupt') {
      const seed = storeOf(w);
      assert.equal(await seed.claim(claimE('e0', 1, NOW)), 'won');
      w.saltCorrupt.on = true; // the stored salt row no longer authenticates: the load throws ClaimSaltCorrupt and the claim would REPLACE it
    }
    const s = storeOf(w);
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    let parked!: () => void;
    const reached = new Promise<void>((r) => { parked = r; });
    const realLoad = w.ports.salt.load;
    let slow = true;
    w.ports.salt.load = async () => { if (slow) { slow = false; parked(); await gate; } return realLoad(); }; // the FIRST load is slow: it reads after the purge began
    const writes: string[] = [];
    const realCreate = w.ports.salt.create;
    const realReplace = w.ports.salt.replaceCorrupt;
    w.ports.salt.create = async (fresh) => { writes.push('create'); return realCreate(fresh); };
    w.ports.salt.replaceCorrupt = async (fresh) => { writes.push('replaceCorrupt'); return realReplace(fresh); };
    const racing = s.claim(claimE('e1', 2, NOW)).then((v) => v, (e: unknown) => e); // started BEFORE the purge, parked inside its load
    await reached;
    setTimeout(release, 25); // its read lands after the purge has started
    await s.purge();
    const out = await racing;
    assert.ok(out instanceof Error && /the replay store is locked/.test(out.message), `the claim is refused, got ${String(out)}`);
    assert.deepEqual(writes, [], 'the claim wrote no salt row and replaced none while the purge ran');
    assert.equal(w.saltRaw.v, null, 'and no salt row survived the purge');
    assert.deepEqual(ownerRows(w, OWNER_A), [], 'and no claim row');
  });
}

// ---- the orphan sweep: rows of the owner under a tag that is NOT the current one ----------------------------------------------------------------------------------------

const TAG_Z = 'ffffffffffffffff'; // sorts after any real tag
const orphanKey = (owner: string, tag: string, n: number): string => `gc:${owner}:${tag}:${n.toString(16).padStart(64, '0')}`;

test('O1 sweepOrphans deletes the owner\'s rows under OTHER tags and nothing else: the current tag\'s rows and another owner\'s rows (any tag) stay, COUNTED', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const current = ownerRows(w, OWNER_A);
  assert.equal(current.length, 1);
  const orphans = [orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', 1), orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', 2), orphanKey(OWNER_A, 'bbbbbbbbbbbbbbbb', 3)];
  const others = [orphanKey(OWNER_B, 'aaaaaaaaaaaaaaaa', 4), orphanKey(OWNER_B, claimTagHex(SALT_A), 5)];
  for (const k of [...orphans, ...others]) w.rows.set(k, PLANTED_ROW);
  const before = w.rows.size;
  assert.deepEqual(await s.sweepOrphans(), { removed: 3, more: false });
  assert.equal(w.rows.size, before - 3, 'exactly the three orphans went (counted)');
  for (const k of orphans) assert.ok(!w.rows.has(k));
  for (const k of [...current, ...others]) assert.ok(w.rows.has(k), `${k.slice(0, 24)}... stayed`);
  assert.deepEqual(s.takeCounts(), { 'orphans-swept': 3 });
});

test('O2 a sweep whose salt row changed between its read and its write deletes NOTHING and throws ClaimSaltStale (a stale tab must not decide on a tag it does not hold)', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const orphan = orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', 1);
  w.rows.set(orphan, PLANTED_ROW);
  const realKeys = w.ports.rows.keysOutside;
  w.ports.rows.keysOutside = async (r, k, l) => { const out = await realKeys(r, k, l); w.saltRaw.ver = (w.saltRaw.ver ?? 0) + 1; return out; }; // another tab re-seals the salt row after the listing
  await assert.rejects(s.sweepOrphans(), (e: unknown) => stale(e));
  assert.ok(w.rows.has(orphan), 'nothing was deleted');
  assert.deepEqual(s.takeCounts(), { 'salt-stale': 1 });
});

test('O3 the budget: more orphans than CLAIM_PRUNE_BUDGET -> exactly the budget goes and more is true; a second call finishes', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  for (let i = 0; i < CLAIM_PRUNE_BUDGET + 5; i++) w.rows.set(orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', i), PLANTED_ROW);
  assert.deepEqual(await s.sweepOrphans(), { removed: CLAIM_PRUNE_BUDGET, more: true });
  assert.equal(ownerRows(w, OWNER_A).length, 1 + 5);
  assert.deepEqual(await s.sweepOrphans(), { removed: 5, more: false });
  assert.equal(ownerRows(w, OWNER_A).length, 1, 'only the current tag\'s row is left');
});

test('O4 a sweep on a LOCKED store throws and the port is never asked to list or delete', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  s.unload();
  let calls = 0;
  const realKeys = w.ports.rows.keysOutside;
  const realRm = w.ports.rows.removeAllIfSalt;
  w.ports.rows.keysOutside = async (r, k, l) => { calls++; return realKeys(r, k, l); };
  w.ports.rows.removeAllIfSalt = async (k, t) => { calls++; return realRm(k, t); };
  await assert.rejects(s.sweepOrphans(), /locked/);
  assert.equal(calls, 0);
});

test('O5 keys under the owner prefix that are NOT of the exact shape gc:<owner>:<16 hex>:<64 hex> are LEFT and counted: a delete acts only on what it recognises', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const odd = [`gc:${OWNER_A}:zzzz:abc`, `gc:${OWNER_A}:${'a'.repeat(16)}:short`, `gc:${OWNER_A}:${'A'.repeat(16)}:${'0'.repeat(64)}`, `gc:${OWNER_A}:${'a'.repeat(15)}:${'0'.repeat(64)}`];
  const good = orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', 1);
  for (const k of [...odd, good]) w.rows.set(k, PLANTED_ROW);
  assert.deepEqual(await s.sweepOrphans(), { removed: 1, more: false });
  for (const k of odd) assert.ok(w.rows.has(k), `${k.slice(0, 30)}... was left`);
  assert.ok(!w.rows.has(good));
  assert.deepEqual(s.takeCounts(), { 'orphans-swept': 1, 'orphans-unrecognised': odd.length });
});

test('O7 source pin: the sweep deletes ONLY through removeAllIfSalt, lists ONLY through keysOutside, and takes its prefix and its token from ONE withSalt call', () => {
  const src = moduleSrc();
  const a = src.indexOf('async sweepOrphans()');
  assert.ok(a > 0, 'sweepOrphans exists');
  const body = src.slice(a, src.indexOf('\n    },', a));
  assert.equal((body.match(/removeAllIfSalt\(/g) ?? []).length, 1);
  assert.equal((body.match(/rows\.keysOutside\(/g) ?? []).length, 1);
  assert.doesNotMatch(body, /rows\.remove\(|rows\.keys\(|rows\.count\(/);
  assert.match(body, /const \{ value: [A-Za-z]+, token \} = withSalt\(/, 'the prefix and the token come out of ONE call');
});

test('O8 no starvation: the current tag sorts FIRST and holds more rows than the budget, an orphan tag sorts after it: ONE sweep still reaches the orphans (the budget is spent on candidates only)', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const cur = claimTagHex(w.saltRaw.v!);
  assert.ok(cur < TAG_Z, 'the planted orphan tag sorts after the current one');
  for (let i = 0; i < CLAIM_PRUNE_BUDGET + 10; i++) w.rows.set(orphanKey(OWNER_A, cur, 100 + i), PLANTED_ROW); // current-tag rows, more than the budget, all sorting BEFORE the orphans
  const orphans = [orphanKey(OWNER_A, TAG_Z, 1), orphanKey(OWNER_A, TAG_Z, 2)];
  for (const k of orphans) w.rows.set(k, PLANTED_ROW);
  assert.deepEqual(await s.sweepOrphans(), { removed: 2, more: false });
  for (const k of orphans) assert.ok(!w.rows.has(k));
  assert.equal(ownerRows(w, OWNER_A).length, 1 + CLAIM_PRUNE_BUDGET + 10, 'every current-tag row is still there (counted)');
});

test('O9 a sweep that started BEFORE a purge, whose listing lands after the purge began, never asks the port to delete (check after every await, before every write)', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  w.rows.set(orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', 1), PLANTED_ROW);
  let deletes = 0;
  const realRm = w.ports.rows.removeAllIfSalt;
  w.ports.rows.removeAllIfSalt = async (k, t) => { deletes++; return realRm(k, t); };
  const realKeys = w.ports.rows.keysOutside;
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let parked!: () => void;
  const reached = new Promise<void>((r) => { parked = r; });
  w.ports.rows.keysOutside = async (r, k, l) => { parked(); await gate; return realKeys(r, k, l); };
  const sweeping = s.sweepOrphans().then((v) => v, (e: unknown) => e);
  await reached;
  const purging = s.purge(); // locks while the sweep's listing is in flight
  release();
  await purging;
  const out = await sweeping;
  assert.ok(out instanceof Error && /locked/.test(out.message), `the sweep is refused, got ${JSON.stringify(out)}`);
  assert.equal(deletes, 0, 'the sweep never asked the port to delete');
});

test('O10 the prefix and the token are PAIRED: another tab rotates the salt and this store reloads it while the sweep\'s listing is in flight; the sweep (old token) is refused and the NEWER tag\'s live row stays', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  const orphan = orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', 1);
  w.rows.set(orphan, PLANTED_ROW);
  const realKeys = w.ports.rows.keysOutside;
  let live: string[] = [];
  w.ports.rows.keysOutside = async (r, k, l) => {
    w.saltRaw.v = SALT_B.slice(); // another tab rotated the salt ...
    w.saltRaw.ver = (w.saltRaw.ver ?? 0) + 1;
    await s.claim(claimE('e1', 2, NOW)).then(() => undefined, () => undefined); // ... this store's next claim is stale and drops its cache ...
    assert.equal(await s.claim(claimE('e2', 3, NOW)), 'won'); // ... and the one after reloads the NEWER salt and writes a live row under the NEW tag
    live = ownerRows(w, OWNER_A).filter((x) => x.startsWith(claimPrefix(OWNER_A, SALT_B)));
    return realKeys(r, k, l); // listed AFTER that, relative to the OLD prefix: the new tag's live row is a "candidate"
  };
  await assert.rejects(s.sweepOrphans(), (e: unknown) => stale(e));
  assert.equal(live.length, 1, 'a live row exists under the newer tag');
  for (const k of live) assert.ok(w.rows.has(k), 'and the sweep did not delete it');
  assert.ok(w.rows.has(orphan), 'nothing was deleted at all');
});

test('O13 exactly the budget in orphans: all of them go and more is FALSE (the budget is a bound, not a sign that something is left)', async () => {
  const w = world(null);
  const s = storeOf(w);
  assert.equal(await s.claim(claimE('e0', 1, NOW)), 'won');
  for (let i = 0; i < CLAIM_PRUNE_BUDGET; i++) w.rows.set(orphanKey(OWNER_A, 'aaaaaaaaaaaaaaaa', i), PLANTED_ROW);
  assert.deepEqual(await s.sweepOrphans(), { removed: CLAIM_PRUNE_BUDGET, more: false });
  assert.equal(ownerRows(w, OWNER_A).length, 1);
});

test('O14 a stale tab\'s settle UPDATES an old-tag row in the gap between the sweep\'s listing and its delete: the sweep still deletes it, and the current tag\'s rows are untouched (the sentence in the module header)', async () => {
  const w = world(null);
  const a = storeOf(w); // the stale tab: it keeps the first salt in its cache
  assert.equal(await a.claim(claimE('e0', 1, NOW)), 'won'); // a pending row under the FIRST tag
  const oldRow = ownerRows(w, OWNER_A)[0];
  w.saltCorrupt.on = true; // the salt row is damaged: the next store RESETS it and writes under a NEW tag
  const b = storeOf(w);
  assert.equal(await b.claim(claimE('e1', 2, NOW)), 'won');
  assert.deepEqual(b.takeCounts(), { 'store-reset': 1 });
  const current = ownerRows(w, OWNER_A).filter((k) => k !== oldRow);
  assert.equal(current.length, 1);
  const before = JSON.stringify(w.rows.get(oldRow));
  let updated = false;
  const realKeys = w.ports.rows.keysOutside;
  w.ports.rows.keysOutside = async (r, k, l) => {
    const out = await realKeys(r, k, l);
    await a.settle({ passId: PASS, nonce: bytes(1, 16), env: 'e0', nowEpoch: NOW }); // the stale tab flips its row to done AFTER the listing
    updated = JSON.stringify(w.rows.get(oldRow)) !== before;
    return out;
  };
  assert.deepEqual(await b.sweepOrphans(), { removed: 1, more: false });
  assert.ok(updated, 'the old-tag row was updated in the gap');
  assert.ok(!w.rows.has(oldRow), 'and the sweep deleted it anyway');
  for (const k of current) assert.ok(w.rows.has(k), 'the current tag\'s row is untouched');
});

// ---- no contact can use the store up, and the rows of a pass that has left go (tidy) -------------------------------------------------
// cap 20: under pressure from 10 rows on, and then a pass may hold 2.

const ANN = bytes(0x10, 16);
const CY = bytes(0x20, 16);
const DEE = bytes(0x30, 16);
const CAP20 = { cap: 20 };
let nonceSeed = 0;
const from = (passId: Uint8Array, over: Parameters<typeof claimArgs>[1] = {}): ReturnType<typeof claimArgs> => {
  const nonce = new Uint8Array(16);
  new DataView(nonce.buffer).setUint32(0, ++nonceSeed);
  return claimArgs(`env-${nonceSeed}`, { passId, nonce, ...over });
};
const fill = async (s: GateClaimStore, passId: Uint8Array, n: number, over: Parameters<typeof claimArgs>[1] = {}): Promise<void> => {
  for (let i = 0; i < n; i++) assert.equal(await s.claim(from(passId, over)), 'won');
};
/** The owner's book, and what tidy needs of it. `book` can be changed while a tidy runs. */
const bookOf = (...passes: Uint8Array[]) => {
  const book = new Set(passes.map(hex));
  return { book, args: (nowEpoch: number | null = NOW, pause: () => Promise<void> = tick) => ({ nowEpoch, passIds: async () => { await tick(); return [...book]; }, pause }) };
};
const rowsBy = async (w: World, passId: Uint8Array): Promise<number> => {
  let n = 0;
  for (const k of w.rows.keys()) if ((await recordOf(w, k)).by === claimPassTagHex(SALT_A, passId)) n++;
  return n;
};

test('H1 the tag of a pass matches a value computed outside the module; its label and the salt are in it; one width only', () => {
  assert.equal(claimPassTagHex(SALT_A, PASS), BY_A);
  assert.notEqual(BY_A, BY_NO_LABEL);
  assert.notEqual(claimPassTagHex(SALT_B, PASS), BY_A);
  assert.throws(() => claimPassTagHex(bytes(1, 31), PASS), /salt must be exactly 32/);
  assert.throws(() => claimPassTagHex(SALT_A, bytes(0, 15)), /pass id must be exactly 16/);
});

test('H2 under half full nobody is refused, however many rows one pass holds', async () => {
  const s = storeOf(world(), CAP20);
  const { args } = bookOf(ANN);
  await fill(s, ANN, 3);
  await s.tidy(args());
  await fill(s, ANN, 7); // the tenth is still asked at nine rows
});

test('H3 from half full on a pass that holds its share is refused BEFORE its row is written; another pass is not, and gets its own share', async () => {
  const w = world();
  const s = storeOf(w, CAP20);
  const { args } = bookOf(ANN, CY);
  await s.tidy(args());
  const first = from(ANN);
  assert.equal(await s.claim(first), 'won');
  await fill(s, ANN, 9);
  const sealed = keysSeen.seal.length;
  for (let i = 0; i < 30; i++) assert.equal(await s.claim(from(ANN)), 'pass-full');
  assert.deepEqual([w.rows.size, keysSeen.seal.length], [10, sealed], 'thirty refusals wrote and sealed nothing: they can not fill the store either');
  assert.equal(await s.claim(first), 'busy', 'a message that has its row gets its own answer');
  await s.settle(first);
  assert.equal(await s.claim(first), 'duplicate');
  await fill(s, CY, 2);
  assert.equal(await s.claim(from(CY)), 'pass-full', 'the share is per pass');
});

test('H4 until tidy has run in this unlock nobody is refused by the share; the rows it finds on disk count', async () => {
  const w = world();
  await fill(storeOf(w, CAP20), ANN, 12);
  const s = storeOf(w, CAP20); // after a reload
  await fill(s, ANN, 1);
  await s.tidy(bookOf(ANN).args());
  assert.equal(await s.claim(from(ANN)), 'pass-full');
});

test('H5 tidy frees exactly the rows whose pass is not in the book, in pieces with a pause between them, and one more contact fits again', async () => {
  const w = world();
  const s = storeOf(w, { cap: 130 });
  await fill(s, ANN, 125);
  await fill(s, CY, 5);
  await assert.rejects(s.claim(from(CY)), /full of live records/, 'control: full, and CY pays for it');
  let pauses = 0;
  const got = await s.tidy(bookOf(CY).args(NOW, async () => { pauses++; }));
  assert.deepEqual(got, { freed: 125, expired: 0, kept: 5 });
  assert.equal(pauses, 2, '130 rows are three pieces of at most 50');
  assert.deepEqual([await rowsBy(w, ANN), await rowsBy(w, CY)], [0, 5]);
  assert.equal(await s.claim(from(CY)), 'won');
});

test('H6 stopped after the first piece (a closed tab): the first tidy of the next store does the rest, and nothing had to be written down for it', async () => {
  const w = world();
  const s = storeOf(w);
  await fill(s, ANN, 120);
  await fill(s, CY, 3);
  await assert.rejects(s.tidy(bookOf(CY).args(NOW, async () => { throw new Error('tab closed'); })), /tab closed/);
  const left = await rowsBy(w, ANN);
  assert.ok(left > 0 && left < 120, `some went, some did not (${left} left)`);
  await storeOf(w).tidy(bookOf(CY).args());
  assert.deepEqual([await rowsBy(w, ANN), await rowsBy(w, CY)], [0, 3]);
});

test('H7 the book is asked again before EVERY delete: a pass that is back in it at the second piece loses no further row', async () => {
  const w = world();
  const s = storeOf(w);
  await fill(s, ANN, 120);
  const { book, args } = bookOf();
  let left = -1;
  await s.tidy(args(NOW, async () => { if (left < 0) { left = await rowsBy(w, ANN); book.add(hex(ANN)); } }));
  assert.equal(left, 70);
  assert.equal(await rowsBy(w, ANN), 70);
});

test('H8 the rows are read BEFORE the book, piece by piece: a pass issued while the walk runs, whose first row another tab writes, keeps that row', async () => {
  const w = world();
  const s = storeOf(w);
  const tabB = storeOf(w);
  await fill(s, CY, 1);
  const { book, args } = bookOf(CY);
  const realKeys = w.ports.rows.keys;
  w.ports.rows.keys = async (p, l) => {
    book.add(hex(DEE)); // the pass is in the book first, then its first row
    await fill(tabB, DEE, 1);
    return realKeys(p, l);
  };
  const order: string[] = [];
  const realGet = w.ports.rows.get;
  w.ports.rows.get = async (k) => { order.push('row'); return realGet(k); };
  const a = args();
  await s.tidy({ ...a, passIds: () => { order.push('book'); return a.passIds(); } });
  assert.deepEqual(order, ['row', 'row', 'book']);
  assert.equal(await rowsBy(w, DEE), 1);
});

test('H9 another tab changed the salt under the walk: ClaimSaltStale, and nothing is deleted', async () => {
  const w = world();
  const s = storeOf(w);
  await fill(s, ANN, 3);
  const a = bookOf().args();
  await assert.rejects(s.tidy({ ...a, passIds: async () => { w.saltRaw.ver = (w.saltRaw.ver ?? 0) + 1; return []; } }), stale);
  assert.equal(w.rows.size, 3);
});

test('H10 a book that cannot be read, or gives something that is no pass id, deletes nothing and leaves the walk owed', async () => {
  const w = world();
  const s = storeOf(w);
  await fill(s, ANN, 3);
  const a = bookOf().args();
  await assert.rejects(s.tidy({ ...a, passIds: async () => { throw new Error('locked'); } }), /locked/);
  for (const bad of [null, ['zz'], [hex(ANN).toUpperCase()], [7]]) await assert.rejects(s.tidy({ ...a, passIds: async () => bad as unknown as string[] }), /pass book is unreadable/);
  assert.equal(w.rows.size, 3);
  assert.deepEqual(await s.tidy(bookOf(ANN).args()), { freed: 0, expired: 0, kept: 3 });
});

test('H11 owed once per unlock, then only when a pass with rows has left the book or the epoch changed; a new contact owes nothing', async () => {
  const w = world();
  const s = storeOf(w);
  const { book, args } = bookOf(ANN, CY);
  assert.deepEqual(await s.tidy(args()), { freed: 0, expired: 0, kept: 0 });
  await fill(s, ANN, 2);
  await fill(s, CY, 1);
  assert.equal(await s.tidy(args()), null);
  book.add(hex(DEE));
  assert.equal(await s.tidy(args()), null, 'one more contact');
  book.delete(hex(DEE));
  assert.equal(await s.tidy(args()), null, 'one that never wrote has no rows to free');
  book.delete(hex(ANN));
  assert.deepEqual(await s.tidy(args()), { freed: 2, expired: 0, kept: 1 });
  assert.equal(await s.tidy(args()), null);
  assert.deepEqual(await s.tidy(args(NOW + 1)), { freed: 0, expired: 0, kept: 1 }, 'a new epoch');
});

test('H12 in a new epoch the expired rows go, and a pass that was refused gets its room back', async () => {
  const s = storeOf(world(), CAP20);
  const { args } = bookOf(ANN);
  await s.tidy(args());
  await fill(s, ANN, 10, { keepUntilEpoch: NOW + 3 });
  assert.equal(await s.claim(from(ANN)), 'pass-full');
  assert.deepEqual(await s.tidy(args(NOW + 3)), { freed: 0, expired: 10, kept: 0 });
  assert.equal(await s.claim(from(ANN, { nowEpoch: NOW + 3 })), 'won');
});

test('H12b without a checked clock nothing expires, the rows of a pass that has left go all the same, and the next checked epoch still owes its walk', async () => {
  const w = world();
  const s = storeOf(w);
  await fill(s, ANN, 3, { keepUntilEpoch: NOW + 1 });
  await fill(s, CY, 2, { keepUntilEpoch: NOW + 1 });
  const { book, args } = bookOf(ANN, CY);
  assert.deepEqual(await s.tidy(args(null)), { freed: 0, expired: 0, kept: 5 });
  assert.equal(await s.tidy(args(null)), null);
  book.delete(hex(ANN));
  assert.deepEqual(await s.tidy(args(null)), { freed: 3, expired: 0, kept: 2 });
  assert.deepEqual(await s.tidy(args(NOW + 1)), { freed: 0, expired: 2, kept: 0 });
});

test('H13 rows claimed while the walk runs are counted once and stay; a second tidy meanwhile does nothing', async () => {
  const w = world();
  const s = storeOf(w, CAP20);
  await fill(s, ANN, 8);
  const { args } = bookOf(ANN, CY);
  const realKeys = w.ports.rows.keys;
  w.ports.rows.keys = async (p, l) => {
    w.ports.rows.keys = realKeys; // once: a second walk that did run must fail here, not start a third
    await fill(s, CY, 1); // before the listing: listed AND claimed meanwhile
    const listed = await realKeys(p, l);
    await fill(s, CY, 1); // after it
    assert.equal(await s.tidy(args()), null);
    return listed;
  };
  assert.deepEqual(await s.tidy(args()), { freed: 0, expired: 0, kept: 8 });
  assert.equal(await rowsBy(w, CY), 2);
  assert.equal(await s.claim(from(CY)), 'pass-full', 'two rows are its share: both were counted');
});

test('H13b counted once, not twice: one row claimed before the listing leaves room for a second', async () => {
  const w = world();
  const s = storeOf(w, CAP20);
  await fill(s, ANN, 9);
  const realKeys = w.ports.rows.keys;
  w.ports.rows.keys = async (p, l) => { await fill(s, CY, 1); return realKeys(p, l); };
  await s.tidy(bookOf(ANN, CY).args());
  assert.equal(await s.claim(from(CY)), 'won');
  assert.equal(await s.claim(from(CY)), 'pass-full');
});

test('H14 a lock in the middle of the walk stops it: it throws and deletes nothing more', async () => {
  const w = world();
  const s = storeOf(w);
  await fill(s, ANN, 60);
  await assert.rejects(s.tidy(bookOf().args(NOW, async () => { s.unload(); })), /locked/);
  assert.equal(w.rows.size, 10, 'the first piece went, the second did not');
});

test('H15 an expired row that a claim takes over between the read and the delete stays', async () => {
  const w = world();
  const s = storeOf(w);
  const old = from(ANN, { keepUntilEpoch: NOW + 1 });
  assert.equal(await s.claim(old), 'won');
  const { args } = bookOf(ANN);
  const a = args(NOW + 1);
  const got = await s.tidy({ ...a, passIds: async () => { assert.equal(await s.claim({ ...old, nowEpoch: NOW + 1, keepUntilEpoch: NOW + 9 }), 'won'); return a.passIds(); } });
  assert.deepEqual(got, { freed: 0, expired: 0, kept: 0 });
  assert.equal(w.rows.size, 1);
});
