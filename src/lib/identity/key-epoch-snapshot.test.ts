// src/lib/identity/key-epoch-snapshot.test.ts: a sealed write is judged by the session it was SEALED in, not by the session that happens to be live when it lands.
// An operation takes ONE snapshot {key, epochRow, revoked} at its start, seals every row of its commit with that snapshot's key, and hands the same snapshot to the write.
// The write compares the CARRIED epoch row, and refuses a snapshot that a lock, or a later unlock, has revoked, so a payload sealed before a lock can never land after one.
// A writer is held between its seal and its write by a one-shot gate on crypto.subtle.encrypt; the session then changes under it and the gate opens.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/key-epoch-snapshot.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { emptySuppression } from '@/lib/trust/suppression';
import { seedKey } from '@/lib/identity/beacon-seeds';
import { prepareOwedSend } from '@/lib/sync/owed-live';

const PASS = 'key-epoch-snapshot-passphrase';
const ROOT = join(__dirname, '..', '..', '..');
const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => src(rel).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const STORE = 'src/lib/identity/client-store.ts';

let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}5e`.repeat(16);
const peer = (c: string): string => c.repeat(64).slice(0, 64);
const bytes = (from: number, len: number): Uint8Array => Uint8Array.from({ length: len }, (_, i) => (from + i) & 0xff);

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function all<T>(storeName: string): Promise<T[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(storeName, 'readonly').objectStore(storeName).getAll(); q.onsuccess = () => res(q.result as T[]); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function putRaw(storeName: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function deleteRaw(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
const settings = () => all<{ key: string; value: unknown }>('settings');

async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'ks@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}

/** The app creates its object stores on its first open; a raw indexedDB.open() before that would make an EMPTY database. Unlock once, then lock, so the schema exists. */
let schemaReady: Promise<void> | null = null;
function ensureSchema(): Promise<void> {
  return (schemaReady ??= (async () => { store.lockSession(); await store.initSessionKey(PASS); store.lockSession(); })());
}
/** A clean unlock with the epoch row ABSENT (the state of every device today). */
async function unlockAbsent(): Promise<void> {
  await ensureSchema();
  store.lockSession();
  await deleteRaw('settings', 'key_epoch');
  await store.initSessionKey(PASS);
}
const moveEpoch = (value = 2) => putRaw('settings', { key: 'key_epoch', value });
const ns = store as unknown as Record<string, unknown>;
const isMoved = (e: unknown): boolean => typeof ns.KeyEpochMoved === 'function' && e instanceof (ns.KeyEpochMoved as new (...a: never[]) => Error);
/** A typed refusal for a locked session: any family's own "... locked" error (the claim store words it "the replay store is locked"), never KeyEpochMoved and never a raw failure. */
const isLocked = (e: unknown): boolean => e instanceof Error && e.name !== 'TypeError' && /\blocked\b/i.test(e.message) && !isMoved(e);

// ── the held writer ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
// A one-shot gate on crypto.subtle.encrypt: the first seal that runs while the gate is armed parks until released. The writer is then between its seal and its write
// with no database transaction open, so the session can be changed under it.
type Gate = { reached: Promise<void>; release: () => void };
let armed: { reach: () => void; released: Promise<void> } | null = null;
const subtle = crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<unknown> };
const realEncrypt = subtle.encrypt.bind(crypto.subtle);
subtle.encrypt = async (...args: unknown[]) => {
  const g = armed;
  if (g) { armed = null; g.reach(); await g.released; }
  return realEncrypt(...args);
};
function arm(): Gate {
  let reach!: () => void; let release!: () => void;
  const reached = new Promise<void>((r) => { reach = r; });
  const released = new Promise<void>((r) => { release = r; });
  armed = { reach, released };
  return { reached, release };
}
type Outcome = { ok: true } | { ok: false; error: unknown };
/** Start `write`, park it inside its first seal, run `between` (the session changes), release the gate, and report how the write ended. Fails loudly if the write never sealed. */
async function hold(write: () => Promise<unknown>, between: () => Promise<void>): Promise<Outcome> {
  const g = arm();
  const done: Promise<Outcome> = write().then(() => ({ ok: true as const }), (error) => ({ ok: false as const, error }));
  const first = await Promise.race([g.reached.then(() => 'sealing' as const), done.then(() => 'finished' as const)]);
  if (first === 'finished') { armed = null; throw new Error('the writer finished without reaching a seal: the gate proved nothing'); }
  try { await between(); } finally { g.release(); }
  return done;
}

// ── one writer per family ────────────────────────────────────────────────────────────────────────────────────────────────────────
type Family = { name: string; start: () => Promise<{ write: () => Promise<unknown>; committed: () => Promise<boolean> }> };
const FAMILIES: Family[] = [
  { name: 'key stores (storeKey)', start: async () => {
    const fp = owner();
    return { write: () => store.storeKey(fp, 'private-key-material', 'p'), committed: async () => (await all<{ fingerprint: string }>('keys')).some((r) => r.fingerprint === fp) };
  } },
  { name: 'raw-put sealed writers (the delivery default)', start: async () => {
    const o = owner();
    return { write: () => store.writeDeliveryDefault(o, { v: 1, value: 'on' } as never), committed: async () => (await settings()).some((r) => r.key.includes(o)) };
  } },
  { name: 'updateSealed writers (the suppression record)', start: async () => {
    const o = owner();
    return {
      write: () => store.updateSuppressionRecord(o)((held) => {
        const cur = held.state === 'ok' ? held.value : emptySuppression();
        return { write: { ...cur, persons: [...cur.persons, peer('c')] }, result: undefined };
      }),
      committed: async () => (await settings()).some((r) => r.key.includes(o)),
    };
  } },
  { name: 'contact writes (addContact)', start: async () => {
    const o = owner(); const k = await keyset('snap-' + o.slice(0, 4));
    return { write: () => store.addContact(o, { name: 'C', email: '', ...k, trust_level: 'known', metadata: {} } as never), committed: async () => (await all<Record<string, unknown>>('contacts')).some((c) => c.owner_fingerprint === o) };
  } },
  { name: 'beacon latch writes (setLatched)', start: async () => {
    const o = owner(); const p = store.blockLatchPortsFor(o); const pid = await p.pairIdFor(peer('d'));
    return { write: () => p.latch.setLatched(pid, 'local'), committed: async () => (await settings()).some((r) => r.key.startsWith(`beacon_latch:${o}:`)) };
  } },
  { name: 'gate-claim writes (claim)', start: async () => {
    const o = owner(); const claims = store.getGateClaimStore(o);
    return {
      write: () => claims.claim({ passId: bytes(0x60, 16), nonce: bytes(0x70, 16), env: 'e-snap-' + o.slice(0, 4), nowEpoch: 100, keepUntilEpoch: 110 } as never),
      committed: async () => (await settings()).some((r) => r.key.startsWith(`gc:${o}:`)),
    };
  } },
  { name: 'beacon seeds (updateBeaconSeeds)', start: async () => {
    const o = owner();
    const entry = { epoch: '2900', H_e: '12345', N: '67890', seed: Buffer.from(new Uint8Array(32).fill(7)).toString('base64'), expiresAtMs: 2_000_000_000_000 };
    return {
      write: () => store.updateBeaconSeeds(o, (cur) => ({ ...cur, [seedKey('12345', '67890')]: entry })),
      committed: async () => (await settings()).some((r) => r.key.startsWith(`beacon_seeds:${o}`)),
    };
  } },
  { name: 'gate-claim settle (the compare-and-swap path)', start: async () => {
    const o = owner(); const claims = store.getGateClaimStore(o);
    const a = { passId: bytes(0x61, 16), nonce: bytes(0x71, 16), env: 'e-settle-' + o.slice(0, 4), nowEpoch: 100, keepUntilEpoch: 110 };
    await claims.claim(a as never); // not held: this is the row the held settle will change
    const claimRows = async () => JSON.stringify((await settings()).filter((r) => r.key.startsWith(`gc:${o}:`)).sort((x, y) => x.key.localeCompare(y.key)));
    const before = await claimRows();
    return { write: () => claims.settle({ passId: a.passId, nonce: a.nonce, env: a.env, nowEpoch: a.nowEpoch } as never), committed: async () => (await claimRows()) !== before };
  } },
  { name: 'gate-claim salt rotation (the range commit)', start: async () => {
    const o = owner(); const claims = store.getGateClaimStore(o);
    await claims.claim({ passId: bytes(0x62, 16), nonce: bytes(0x72, 16), env: 'e-rot-' + o.slice(0, 4), nowEpoch: 100, keepUntilEpoch: 110 } as never); // expired by the rotation's nowEpoch, so the range is empty then
    const saltRow = async () => JSON.stringify((await settings()).filter((r) => r.key.includes(o) && !r.key.startsWith(`gc:${o}:`)));
    const before = await saltRow();
    return { write: () => claims.rotateSalt(200), committed: async () => (await saltRow()) !== before };
  } },
];

for (const fam of FAMILIES) {
  // ── CONTROL: the gate itself holds nothing back ────────────────────────────────────────────────────────────────────────────────
  test(`S0 CONTROL [${fam.name}]: held between seal and write with the session untouched, the write commits (the gate is a real hold, not a block)`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const f = await fam.start();
    const out = await hold(f.write, async () => {});
    assert.equal(out.ok, true, `the write completes: ${out.ok ? '' : String((out as { error: unknown }).error)}`);
    assert.equal(await f.committed(), true, 'and its row is there');
  });

  // ── R-19: sealed under one session, written after another unlock ───────────────────────────────────────────────────────────────
  test(`R19 [${fam.name}]: sealed before the device epoch moved and this context unlocked again, the write is REFUSED and nothing is committed`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const f = await fam.start();
    try {
      const out = await hold(f.write, async () => { await moveEpoch(2); await store.initSessionKey(PASS); });
      assert.equal(out.ok, false, 'a payload sealed under the old session must not land under the new one');
      const e = (out as { error: unknown }).error;
      assert.ok(isMoved(e) || isLocked(e), `refused with a typed error (KeyEpochMoved or Session locked), not an answer and not a raw failure: ${String(e)}`);
      assert.equal(await f.committed(), false, 'nothing was committed');
    } finally { await deleteRaw('settings', 'key_epoch'); }
  });

  // ── R-32: the snapshot is revoked by a lock and by a later unlock ──────────────────────────────────────────────────────────────
  test(`R32a [${fam.name}]: sealed, then the session is LOCKED, then the write lands: refused as locked (never as moved), nothing committed`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const f = await fam.start();
    const out = await hold(f.write, async () => { store.lockSession(); });
    assert.equal(out.ok, false, 'a lock ends the sealed write');
    const e = (out as { error: unknown }).error;
    assert.ok(isLocked(e), `the refusal is the locked error, not KeyEpochMoved (the person is not re-keyed, only locked): ${String(e)}`);
    assert.equal(await f.committed(), false, 'nothing was committed');
  });

  test(`R32b [${fam.name}]: sealed, the session is LOCKED and UNLOCKED again at the SAME epoch, then the write lands: refused (a lock does not move the epoch, so the carried epoch alone would let it in)`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const f = await fam.start();
    const out = await hold(f.write, async () => { store.lockSession(); await store.initSessionKey(PASS); });
    assert.equal(out.ok, false, 'the old snapshot died with the lock; the new session does not adopt it');
    assert.ok(isLocked((out as { error: unknown }).error) || isMoved((out as { error: unknown }).error), `typed refusal: ${String((out as { error: unknown }).error)}`);
    assert.equal(await f.committed(), false, 'nothing was committed');
  });

  test(`R32c [${fam.name}]: sealed, then an unlock runs WITHOUT a lock in between (same epoch), then the write lands: refused (the unlock revokes the snapshot it replaces)`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const f = await fam.start();
    const out = await hold(f.write, async () => { await store.initSessionKey(PASS); });
    assert.equal(out.ok, false, 'a snapshot the new unlock replaced is dead');
    assert.ok(isLocked((out as { error: unknown }).error) || isMoved((out as { error: unknown }).error), `typed refusal: ${String((out as { error: unknown }).error)}`);
    assert.equal(await f.committed(), false, 'nothing was committed');
  });
}

// ── a failure INSIDE a sealed write reaches the caller as itself ──────────────────────────────────────────────────────────────────
// The write runs inside the epoch read's callback, where a synchronous throw (a put that refuses its key or its value) cannot reach the caller's try/catch.
test('T1 a put that THROWS inside a sealed write reaches the caller as that error, not as a bare transaction abort, and nothing is written', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (...a: unknown[]) => unknown } } }).IDBObjectStore.prototype;
  const real = proto.put;
  proto.put = function (this: { name: string }, ...args: unknown[]) {
    if (this.name === 'keys') throw new Error('injected: put on keys');
    return real.apply(this, args);
  };
  const fp = owner();
  try {
    await assert.rejects(store.storeKey(fp, 'private-key-material', 'p'), /injected: put on keys/);
  } finally { proto.put = real; }
  assert.ok(!(await all<{ fingerprint: string }>('keys')).some((r) => r.fingerprint === fp), 'no key record');
});

test('T1b the same through an add: an add that THROWS inside a sealed write reaches the caller as that error, and nothing is written', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { add: (...a: unknown[]) => unknown } } }).IDBObjectStore.prototype;
  const real = proto.add;
  proto.add = function (this: { name: string }, ...args: unknown[]) {
    if (this.name === 'settings') throw new Error('injected: add on settings');
    return real.apply(this, args);
  };
  const o = owner();
  try {
    await assert.rejects(store.ensureBeaconKeyRecord(o), /injected: add on settings/);
  } finally { proto.add = real; }
  assert.equal((await settings()).filter((r) => r.key.includes(o)).length, 0, 'no row for this owner');
});

test('T2 no snapshot, no write: a sealed-store commit that carries NO snapshot (a claim row this module did not seal) is refused as locked and writes nothing', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  const key = `gc:${o}:forged`;
  await assert.rejects(store.gateClaimDeps(o).rows.add(key, { key, value: 'not-sealed-here' }, null as never), (e: unknown) => isLocked(e));
  assert.equal((await settings()).filter((r) => r.key === key).length, 0, 'no row was written');
});

test('T5a CONTROL: removeContact deletes the contact when nothing has moved', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner(); const k = await keyset('t5a');
  const c = await store.addContact(o, { name: 'C', email: '', ...k, trust_level: 'known', metadata: {} } as never);
  await store.removeContact(c.id);
  assert.equal((await all<Record<string, unknown>>('contacts')).filter((r) => r.owner_fingerprint === o).length, 0, 'the contact is gone');
});

test('T5b removeContact refuses once the epoch has moved: KeyEpochMoved, and the contact stays', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner(); const k = await keyset('t5b');
  const c = await store.addContact(o, { name: 'C', email: '', ...k, trust_level: 'known', metadata: {} } as never);
  await moveEpoch(2);
  try {
    await assert.rejects(store.removeContact(c.id), (e: unknown) => isMoved(e));
    assert.equal((await all<Record<string, unknown>>('contacts')).filter((r) => r.owner_fingerprint === o).length, 1, 'the contact is still there');
  } finally { await deleteRaw('settings', 'key_epoch'); }
});

test('T5c a Remove on a book that cannot be sealed carries the owed row in the same epoch: a key change before the commit writes nothing', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner(); const k = await keyset('t5c'); const person = peer('e'); const id = 'owed-remove-' + o.slice(0, 8);
  await prepareOwedSend(o, { method: 'email', value: 'owed@example.com', people: [person], at: new Date(2_000).toISOString() });
  await putRaw('contacts', { id, owner_fingerprint: o, name: 'Old', email: '', ...k, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' });
  const contactsBefore = await all<Record<string, unknown>>('contacts');
  const owedBefore = (await settings()).find((r) => r.key === `owed_updates:${o}`);
  assert.ok(owedBefore, 'control: the owed row exists before the Remove');
  const out = await hold(() => store.removeContact(id, { personSetsOf: person }), async () => { await moveEpoch(2); });
  try {
    assert.equal(out.ok, false, 'the moved epoch refuses the whole removal');
    if (!out.ok) assert.ok(isMoved(out.error) || isLocked(out.error), `a typed epoch refusal, not a raw failure: ${String(out.error)}`);
    assert.deepEqual(await all<Record<string, unknown>>('contacts'), contactsBefore, 'the plaintext contact is not deleted');
    assert.deepEqual((await settings()).find((r) => r.key === `owed_updates:${o}`), owedBefore, 'the owed row is not rewritten or dropped');
  } finally { await deleteRaw('settings', 'key_epoch'); }
});

test('T2b no snapshot, no write, through the compare-and-swap too: a claim row this module did not seal is refused as locked by cas, and writes nothing', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  const key = `gc:${o}:forged-cas`;
  const rows = store.gateClaimDeps(o).rows as unknown as { cas: (k: string, expected: unknown, next: unknown, token?: unknown) => Promise<unknown> };
  await assert.rejects(rows.cas(key, null, { key, value: 'not-sealed-here' }), (e: unknown) => isLocked(e));
  assert.equal((await settings()).filter((r) => r.key === key).length, 0, 'no row was written');
});

test('E0c an unlock REFUSED for an unusable key_epoch row locks the session it found: nothing stays unlocked, and a write sealed in the old session is refused as locked', { timeout: 180_000 }, async () => {
  await unlockAbsent();
  const fp = owner();
  try {
    const out = await hold(() => store.storeKey(fp, 'private-key-material', 'p'), async () => {
      await putRaw('settings', { key: 'key_epoch', value: '1' });
      await assert.rejects(store.initSessionKey(PASS), (e: unknown) => typeof ns.KeyEpochUnreadable === 'function' && e instanceof (ns.KeyEpochUnreadable as new (...a: never[]) => Error));
      assert.equal(store.isSessionUnlocked(), false, 'the refused unlock leaves NO unlocked session behind');
    });
    assert.equal(out.ok, false, 'the write sealed before the refused unlock does not land');
    assert.ok(isLocked((out as { error: unknown }).error), `refused as locked: ${String((out as { error: unknown }).error)}`);
    assert.ok(!(await all<{ fingerprint: string }>('keys')).some((r) => r.fingerprint === fp), 'nothing was committed');
  } finally { await deleteRaw('settings', 'key_epoch'); }
});

// ── a lock that lands INSIDE the write transaction: after the early liveness check passed, before the compare callback that issues the writes ─────────────────────────
// The hook wraps IDBObjectStore.prototype.get: when key_epoch is fetched inside a READWRITE transaction it counts it, and (armed) locks the session on the Nth. A control run counts how many
// such fetches the operation makes; the armed run fires on the LAST, so the lock lands in the commit under test and not in an earlier commit of the same operation.
let windowSeen = 0;
let windowFireAt = -1;
const idbStoreProto = (globalThis as unknown as { IDBObjectStore: { prototype: { get: (...a: unknown[]) => unknown } } }).IDBObjectStore.prototype;
const realStoreGet = idbStoreProto.get;
idbStoreProto.get = function (this: { transaction?: { mode?: string } }, ...args: unknown[]) {
  const req = realStoreGet.apply(this, args);
  if (args[0] === 'key_epoch' && this.transaction?.mode === 'readwrite') { windowSeen += 1; if (windowSeen === windowFireAt) store.lockSession(); }
  return req;
};
const WINDOW_SITES: Array<{ id: string; family: string; site: string }> = [
  { id: 'W1', family: 'key stores (storeKey)', site: 'guarded' },
  { id: 'W2', family: 'beacon seeds (updateBeaconSeeds)', site: 'commitIfUnchanged' },
  { id: 'W3', family: 'gate-claim salt rotation (the range commit)', site: 'commitIfRangeEmpty' },
];
for (const w of WINDOW_SITES) {
  const fam = FAMILIES.find((f) => f.name === w.family)!;
  test(`${w.id} CONTROL [${w.site}]: with the hook counting and never firing, the write lands and the commit fetches key_epoch inside its transaction`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const f = await fam.start();
    windowSeen = 0; windowFireAt = -1;
    await f.write();
    const seen = windowSeen; windowFireAt = -1;
    assert.ok(seen >= 1, 'the commit fetched key_epoch inside a readwrite transaction (the hook sees the window)');
    assert.equal(await f.committed(), true, 'and the write landed');
    store.lockSession();
  });
  test(`${w.id} [${w.site}]: a lock that lands INSIDE the write transaction refuses the write as locked, leaves the session locked, and nothing lands`, { timeout: 180_000 }, async () => {
    await unlockAbsent();
    const control = await fam.start();
    windowSeen = 0; windowFireAt = -1;
    await control.write();
    const last = windowSeen; // how many readwrite key_epoch fetches the operation makes
    await unlockAbsent();
    const f = await fam.start();
    windowSeen = 0; windowFireAt = last;
    let thrown: unknown;
    try { await f.write(); } catch (e) { thrown = e; }
    windowFireAt = -1;
    assert.equal(windowSeen >= last, true, 'the hook reached the commit it was aimed at');
    assert.equal(store.isSessionUnlocked(), false, 'the lock fired');
    assert.ok(thrown !== undefined && isLocked(thrown), `the write is refused as locked, not landed and not a raw error: ${String(thrown)}`);
    assert.equal(await f.committed(), false, 'nothing landed');
  });
}

// ── no snapshot, no write; the epoch is never read from the database to build a snapshot; one snapshot per operation ───────────
/** The function bodies of the file, by name, as source slices (comments already removed). */
function functionsOf(source: string): Map<string, string> {
  const heads = [...source.matchAll(/^(?:export )?(?:async )?function (\w+)/gm)].map((m) => ({ name: m[1], at: m.index as number }));
  const out = new Map<string, string>();
  heads.forEach((h, i) => out.set(h.name, source.slice(h.at, i + 1 < heads.length ? heads[i + 1].at : source.length)));
  return out;
}

test('P1 pin (no default): no write primitive has a default for its options, so a sealed-store write that carries no snapshot is a COMPILE error, and at runtime it is locked (never compared as absent)', () => {
  const s = code(STORE);
  assert.equal((s.match(/\bopts:\s*\w+(?:\s*\|\s*\w+)*\s*=\s*\{\}/g) ?? []).length, 0, 'no `opts: ... = {}` default on a primitive');
  assert.equal((s.match(/\bepoch:\s*Expect\s*=\s*epochExpect\(\)/g) ?? []).length, 0, 'sealedCommit has no default epoch read at call time');
  const g = functionsOf(s).get('guarded') ?? '';
  assert.ok(/Session locked/.test(g) || /assertLive\(/.test(g), 'guarded refuses a sealed write that carries no snapshot as locked');
});

test('P2 pin (carried epoch): guarded compares the epoch the write CARRIES, and never the context\'s current one; only sealSnapshot, initSessionKey and lockSession touch `_keyEpochRow`', () => {
  const s = code(STORE);
  const fns = functionsOf(s);
  const g = fns.get('guarded') ?? '';
  assert.ok(/opts\.snap\b/.test(g), 'guarded reads the carried snapshot');
  assert.ok(!/_keyEpochRow|epochExpect\(/.test(g), 'guarded does not read the context\'s epoch');
  const touching = [...fns].filter(([, body]) => /\b_keyEpochRow\b/.test(body)).map(([name]) => name).sort();
  assert.deepEqual(touching, ['initSessionKey', 'lockSession', 'sealSnapshot'], 'the context\'s epoch row is read in ONE place (the snapshot) and set/cleared with the session key');
});

test('P3 pin (the epoch is never fresh from the database): the key_epoch row is read from the database in exactly four places, the strict read at unlock, the compare inside a write transaction, the passphrase check and the keys-unchanged check, the last two keeping nothing of it', () => {
  const s = code(STORE);
  assert.equal((s.match(/\btxGet\b[^;\n]*KEY_EPOCH_KEY/g) ?? []).length, 3, 'three standalone reads, in initSessionKey, checkPassphraseFor and assertKeysUnchanged');
  assert.equal((s.match(/\.get\(KEY_EPOCH_KEY\)/g) ?? []).length, 1, 'one compare read, inside the write transaction (guarded)');
  const fns = functionsOf(s);
  assert.ok(/KEY_EPOCH_KEY/.test(fns.get('initSessionKey') ?? ''), 'the standalone read that is kept is in initSessionKey');
  assert.match(fns.get('checkPassphraseFor') ?? '', /try \{ parseKeyEpochRow\(await txGet<[^(]*>\('settings', KEY_EPOCH_KEY\)\); \} catch/, 'the check only asks whether the row is usable: what it read is assigned to nothing');
  assert.ok(/\.get\(KEY_EPOCH_KEY\)/.test(fns.get('guarded') ?? ''), 'the compare read is in guarded');
  const unchanged = fns.get('assertKeysUnchanged') ?? '';
  assert.match(unchanged, /if \(!sameStoredRow\(row as StoredRow, snap\.epochRow\)\) throw new KeyEpochMoved\(\);/, 'the keys-unchanged check only compares what it read with the snapshot');
  assert.doesNotMatch(unchanged, /_keyEpochRow\s*=|_snapshot\s*=|\.epochRow\s*=/, 'and keeps nothing of it');
});

test('P4 pin (one snapshot per operation, and no seal with the raw session key): every seal goes through a snapshot; no function takes a second one; the sites take their snapshot FIRST', () => {
  const s = code(STORE);
  assert.equal((s.match(/\bencrypt\w*\(\s*_sessionKey\b/g) ?? []).length, 0, 'no encrypt* call is handed the raw session key');
  const fns = functionsOf(s);
  const calls = [...fns].map(([name, body]) => [name, (body.match(/\bsealSnapshot\(\)/g) ?? []).length] as const).filter(([name, c]) => c > 0 && name !== 'sealSnapshot');
  assert.ok(calls.length >= 20, `at least 20 functions take a snapshot (found ${calls.length})`);
  // Two factories expose several INDEPENDENT operations (one method each, every method its own operation with its own snapshot); they are named here so a third cannot appear unnoticed.
  const FACTORIES = ['gateClaimRows', 'gateClaimSalt'];
  assert.deepEqual(calls.filter(([name, c]) => c > 1 && !FACTORIES.includes(name)).map(([name]) => name), [], 'no function takes a second snapshot mid-operation');
  assert.deepEqual(calls.filter(([name, c]) => c > 1 && FACTORIES.includes(name)).map(([name]) => name).sort(), FACTORIES, 'and the two named factories are the only ones with one snapshot per method');
});

test('P6 pin (a thrown write is not lost): every guarded primitive\'s abort handler rejects with the error its write threw, before the transaction\'s own error', () => {
  const s = code(STORE);
  const lines = s.split('\n').filter((l) => l.includes('state.moved') && l.includes('new KeyEpochMoved()'));
  assert.equal(lines.length, 5, 'the five guarded primitives: put, put-if-absent, add, delete, range delete (put-many is gone: every multi-store write is a compare-and-commit)');
  assert.ok(lines.every((l) => l.includes('state.thrown ??')), 'each abort handler names state.thrown');
  assert.ok(/try \{ (?:assertLive\(opts\.snap\); )?write\(\); \} catch \(e\) \{ state\.thrown = e; tx\.abort\(\); \}/.test(functionsOf(s).get('guarded') ?? ''), 'guarded keeps the error its write (or its liveness check) threw and aborts');
});

test('P4b pin (the key data is sealed with the snapshot, whole): the body of encryptKeyData reads neither the module key nor the module salt', () => {
  const body = functionsOf(code(STORE)).get('encryptKeyData') ?? '';
  assert.ok(body.length > 200, 'the function is found');
  assert.ok(!/\b_sessionKey\b|\b_sessionSalt\b/.test(body), 'the key AND the salt come from the snapshot it was handed');
  assert.ok(/snap\.key/.test(body) && /snap\.salt/.test(body), 'and it uses both');
});

test('P7 pin (the opt-outs are a closed list): the exact set of { plain: true } writes, by primitive, store and enclosing function, plus the one plainCommit caller; a new one is a review, not an accident', () => {
  const s = code(STORE);
  const heads = [...s.matchAll(/^(?:export )?(?:async )?function (\w+)/gm)].map((m) => ({ name: m[1], at: m.index as number }));
  const fnAt = (pos: number) => heads.filter((h) => h.at <= pos).at(-1)?.name ?? '?';
  const plain: string[] = [];
  for (const m of s.matchAll(/\{ plain: true \}/g)) {
    const before = s.slice(0, m.index);
    if (/type PlainOpt = $/.test(before)) continue; // the type itself
    const call = [...before.matchAll(/\b(txPut|txDelete|txAdd|txPutIfAbsent|txPutMany|txUpdateSettingPair)\(\s*'?([A-Za-z_]*)'?/g)].at(-1);
    plain.push(`${call?.[1] ?? '?'}:${call?.[2] ?? '?'}@${fnAt(m.index as number)}`);
  }
  const plainCommits = [...s.matchAll(/\bplainCommit\(/g)].filter((m) => !/function $/.test(s.slice(0, m.index))).map((m) => `plainCommit@${fnAt(m.index as number)}`);
  assert.deepEqual(plain.sort(), [
    'txDelete:settings@establishOrVerifyContactManifest', // the contact-integrity flag, cleared (the one per-owner manifest step)
    'txDelete:settings@readDeliveryDefaultMigrating',     // the delivery-restored flag, cleared
    // storeIdentity isn't here any more: it reads and writes its row in one transaction of its own, like bumpIdentityCardVersion (contact-key-writers.test.ts W1b). It never compared the epoch.
    'txPut:settings@establishOrVerifyContactManifest',    // the contact-integrity flag
    'txPut:settings@flagKeyRecordRefused',                // the per-owner key flag, written as a key row is refused (the session may be locked then; a failure never stops the refusal)
    'txPut:settings@markDeliveryRestored',                // the delivery-restored flag
    'txPut:settings@setActiveFingerprint',                // the active-identity pointer
    'txPut:settings@writeAskOnceNotNow',                  // the ask-once question's "Not now": one plain row holding the time of the last tap, about nobody
    'txPutIfAbsent:settings@initSessionKey',              // the device salt, written before any key exists and only if there is none (two tabs)
  ], 'a { plain: true } write skips the epoch compare: a new one must be reviewed and added here on purpose');
  // sealLegacyDevice: the put-back of an unopenable seal writes the OLD PLAINTEXT key row (under no session key), so a lock or a switch that landed meanwhile must not
  // stop it; its compare is the row the commit wrote + no manifest.
  // removeContact: an old book that could not be sealed just now. The Remove deletes one row that is still plaintext and writes nothing, so there is no key to judge it by;
  // its compare is that row exactly + no manifest.
  assert.deepEqual(plainCommits, ['plainCommit@sealLegacyDevice', 'plainCommit@removeContact', 'plainCommit@bumpIndexStallRow'], 'the set step\'s put-back, a Remove from an old book and the index stall counter are the only plain compare-and-commits');
});

test('P8 pin (one door for write transactions): the text \'readwrite\' stands exactly once in the code of client-store.ts, inside rwTx; a writer that opens its own transaction is a review, not an accident', () => {
  const s = code(STORE);
  assert.equal([...s.matchAll(/readwrite/g)].length, 1, 'exactly one readwrite in the code (comments are stripped)');
  assert.ok((functionsOf(s).get('rwTx') ?? '').includes("'readwrite'"), 'and it is the one inside rwTx');
});

test('P5 pin (revocation): lockSession revokes the live snapshot, and initSessionKey revokes the one it replaces BEFORE it publishes the new one', () => {
  const s = code(STORE);
  const fns = functionsOf(s);
  const lock = fns.get('lockSession') ?? '';
  assert.ok(/\brevokeSnapshot\(/.test(lock), 'lockSession revokes');
  assert.ok(lock.indexOf('revokeSnapshot(') < lock.indexOf('_sessionKey = null'), 'and does so before it clears the key, in the same synchronous step');
  const init = fns.get('initSessionKey') ?? '';
  const rev = init.indexOf('revokeSnapshot(');
  const publish = init.search(/\b_snapshot\s*=\s*\{/);
  assert.ok(rev >= 0 && publish >= 0 && rev < publish, 'initSessionKey revokes the old snapshot before it publishes the new one');
  assert.ok(/'lock'/.test(fns.get('revokeSnapshot') ?? '') && /'rekey'/.test(s), 'the two reasons exist: a lock, and a re-key');
  // A lock can land INSIDE an open transaction, after the early check and before the callback that issues the writes: so each of the four places that issue writes in a callback checks
  // liveness again there, before the first write. (The early check stays: it saves a transaction. A write already issued before the lock completes, as it always did.)
  const inCallback = (fn: string, call: string, callbackStart: string, firstWrite: string): void => {
    const body = fns.get(fn) ?? '';
    const start = body.indexOf(callbackStart);
    const write = body.indexOf(firstWrite, start);
    const at = body.indexOf(call, start);
    assert.ok(start >= 0 && write > start, `${fn}: the issuing callback is found`);
    assert.ok(at > start && at < write, `${fn}: ${call} sits in the callback that issues the writes, before the first one`);
  };
  inCallback('guarded', 'assertLive(opts.snap)', 'req.onsuccess = () => {', 'write()');
  inCallback('commitIfUnchanged', 'assertLive(carried)', 'const settle = () => {', 'for (const op of ops)');
  inCallback('commitIndexMigration', 'assertLive(plan.snap)', 'const settle = () => {', 'for (const row of plan.contactPuts)');
  inCallback('commitIfRangeEmpty', 'assertLive(carried)', 'const decide = () => {', 'for (const op of ops)');
});
