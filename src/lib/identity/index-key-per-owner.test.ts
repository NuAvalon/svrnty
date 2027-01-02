// src/lib/identity/index-key-per-owner.test.ts — one identity's address book must not be linkable to another's on the same device.
// The contact index key and the beacon pair ids are per OWNER (deriveOwnerIndexKey), and each owner's rows move once, all or nothing, from the shared
// pre-owner-key key to the owner's own (migrateIndexKeysForOwner). A write or read that races the move fails closed (the marker is in every compare set and
// every beacon read re-checks it). Runs the real client-store against fake-indexeddb (a test double: the real browser is the e2e specs' job).
// Run: npx tsx --test src/lib/identity/index-key-per-owner.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync, hkdfSync, createHmac } from 'node:crypto';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { deriveContactCryptoKeys, deriveOwnerIndexKey, blindFingerprint, decryptContactRecord, encryptContactRecord } from '@/lib/identity/contact-crypto';
import { beaconRowAad, beaconRowPrefixes } from '@/lib/trust/beacon-ports';
import { emptySuppression } from '@/lib/trust/suppression';
import { SAFETY_BOOK_LOCK } from '@/lib/contacts/safety-write';

const PASS = 'index-key-per-owner-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}dd`.repeat(16);
const peer = (c: string): string => c.repeat(64).slice(0, 64);

// ── the fake lock manager (FIFO, shared/exclusive, ifAvailable), as in safety-write.test.ts ─────────────────────────────────────────────────────
type Mode = 'shared' | 'exclusive';
class FakeLocks {
  private held = new Map<string, Mode[]>();
  private queue = new Map<string, Array<{ mode: Mode; grant: () => void }>>();
  private modes(name: string) { return this.held.get(name) ?? []; }
  private waiting(name: string) { return this.queue.get(name) ?? []; }
  private conflicts(name: string, mode: Mode) { const h = this.modes(name); return mode === 'exclusive' ? h.length > 0 : h.includes('exclusive'); }
  private grantable(name: string, mode: Mode) { return this.waiting(name).length === 0 && !this.conflicts(name, mode); }
  private take(name: string, mode: Mode) { this.held.set(name, [...this.modes(name), mode]); }
  private release(name: string, mode: Mode) {
    const h = [...this.modes(name)]; h.splice(h.indexOf(mode), 1); this.held.set(name, h);
    const q = this.waiting(name);
    while (q.length && !this.conflicts(name, q[0].mode)) { const w = q.shift()!; this.take(name, w.mode); w.grant(); }
  }
  async request(name: string, options: { mode?: Mode; ifAvailable?: boolean }, cb: (lock: unknown) => Promise<unknown> | unknown): Promise<unknown> {
    const mode: Mode = options.mode ?? 'exclusive';
    if (options.ifAvailable) { if (!this.grantable(name, mode)) return cb(null); this.take(name, mode); return this.run(name, mode, cb); }
    if (!this.grantable(name, mode)) await new Promise<void>((grant) => { this.queue.set(name, [...this.waiting(name), { mode, grant }]); });
    else this.take(name, mode);
    return this.run(name, mode, cb);
  }
  private async run(name: string, mode: Mode, cb: (lock: unknown) => Promise<unknown> | unknown) { try { return await cb({ name }); } finally { this.release(name, mode); } }
}

// ── fixtures ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'idx@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
type Keys = Awaited<ReturnType<typeof keyset>>;
const add = (o: string, k: Keys, name = 'C') => store.addContact(o, { name, email: '', ...k, trust_level: 'known', metadata: {} } as never);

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
const settings = () => all<{ key: string; value: unknown }>('settings');
const setting = async (key: string) => (await settings()).find((r) => r.key === key);
const contactsOf = async (o: string) => (await all<Record<string, unknown>>('contacts')).filter((c) => c.owner_fingerprint === o);
const beaconKeys = async (o: string) => { const [p, l] = beaconRowPrefixes(o); return (await settings()).map((r) => r.key).filter((k) => k.startsWith(p) || k.startsWith(l)).sort(); };
const ownerSnapshot = async (o: string) => JSON.stringify({ c: (await contactsOf(o)).sort((a, b) => String(a.id).localeCompare(String(b.id))), s: (await settings()).filter((r) => r.key.includes(o)).sort((a, b) => a.key.localeCompare(b.key)) });

/** The session key derived independently (same salt, same PBKDF2), so a test can seal a row no app writer makes (a 'frozen' latch) without a test hook in the app. */
let _sk: CryptoKey | null = null;
async function sessionKey(): Promise<CryptoKey> {
  if (_sk) return _sk;
  const salt = Uint8Array.from(Buffer.from(String((await setting('key_encryption_salt'))!.value), 'base64'));
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveKey']);
  _sk = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600_000, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return _sk;
}
async function putSealedLatch(o: string, key: string, value: unknown): Promise<void> {
  await putRaw('settings', { key, value: JSON.stringify(await encryptContactRecord(await sessionKey(), beaconRowAad(o, key)!, o, value)) });
}
const latchKey = (o: string, pid: string) => `beacon_latch:${o}:local:${pid}`;
const kindOf = async (o: string, durable: string) => { const p = store.createBeaconPorts(o); return p.latch.kindOf(await p.pairIdFor(durable), 'local'); };
/** What a Block leaves at rest: the person in the suppression record AND the local latch (a latch with no record or list entry is an orphan, see T7b). */
const block = async (o: string, durable: string) => {
  await store.updateSuppressionRecord(o)((held) => {
    const cur = held.state === 'ok' ? held.value : emptySuppression();
    return cur.persons.includes(durable) ? { result: undefined } : { write: { ...cur, persons: [...cur.persons, durable] }, result: undefined };
  });
  const p = store.blockLatchPortsFor(o);
  await p.latch.setLatched(await p.pairIdFor(durable), 'local');
};
const migrate = (o: string) => store.migrateIndexKeysForOwner(o);

const locks = new FakeLocks();
async function fresh(): Promise<void> {
  store.setIndexMigrationLocksForTests(null); // build OLD state: no lock manager, so no unlock moves anyone
  await store.initSessionKey(PASS);
  store.setIndexMigrationLocksForTests(locks);
}

// ── T5: the derivation, against an independent PBKDF2 + HKDF + HMAC ──────────────────────────────────────────────────────────────────────────
test('T5 known answer: owner key = HKDF(master, info = label || 0x00 || owner); blinded index = HMAC(owner key, fp)', { timeout: 60_000 }, async () => {
  const salt = new Uint8Array(32).fill(7);
  const keys = await deriveContactCryptoKeys('kat-pass', salt, 1000);
  const o = 'ab'.repeat(32), fp = 'cd'.repeat(32);
  const ours = await blindFingerprint(await deriveOwnerIndexKey(keys, o), fp);
  const master = pbkdf2Sync('kat-pass', salt, 1000, 32, 'sha256');
  const info = Buffer.concat([Buffer.from('svrnty/enc-b/index-key/v1'), Buffer.from([0]), Buffer.from(o)]);
  // 64 bytes: a WebCrypto HMAC key derived with no length is one hash BLOCK long (SHA-256: 512 bits)
  const k = Buffer.from(hkdfSync('sha256', master, salt, info, 64));
  assert.equal(ours, createHmac('sha256', k).update(fp).digest('base64'));
  const shared = await blindFingerprint(keys.indexKey, fp);
  const k0 = Buffer.from(hkdfSync('sha256', master, salt, Buffer.from('svrnty/enc-b/index-key/v1'), 64));
  assert.equal(shared, createHmac('sha256', k0).update(fp).digest('base64'), 'the harness reproduces the pre-owner-key shared key too');
  assert.notEqual(ours, shared, 'the owner key is not the shared key');
  assert.notEqual(ours, await blindFingerprint(await deriveOwnerIndexKey(keys, 'ab'.repeat(31) + 'ac'), fp), 'another owner, another key');
});

// ── T1: two owners on one device, same passphrase, one shared contact ────────────────────────────────────────────────────────────────────────
test('T1 two migrated owners: blinded indexes differ, pair ids differ, and BOTH books hold the shared contact', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner(), B = owner();
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.equal((await migrate(B)).outcome, 'migrated');
  const C = await keyset('t1');
  await add(A, C);
  await add(B, C); // under one shared key this hits the UNIQUE index and is refused
  const [a] = await contactsOf(A), [b] = await contactsOf(B);
  assert.ok(typeof a.fingerprint === 'string' && typeof b.fingerprint === 'string');
  assert.notEqual(a.fingerprint, b.fingerprint);
  assert.notEqual(await store.beaconPairIdFor(A, C.fingerprint), await store.beaconPairIdFor(B, C.fingerprint));
  assert.ok(await store.getContactByFingerprint(A, C.fingerprint));
  assert.ok(await store.getContactByFingerprint(B, C.fingerprint));
});

test('S22 an identity first stored while unlocked is born on its own key', { timeout: 60_000 }, async () => {
  await fresh();
  const o = owner();
  await store.storeIdentity(o, { name: 'new' });
  assert.ok(await setting(store.indexV2MarkerKey(o)), 'marker written at birth');
});

// ── T2/T8: the migration ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('T2/T8 migration: rows re-blinded, beacon rows re-sealed under new names, kinds unchanged, pair record and confirmations carried, nothing equal across owners', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner(), B = owner();
  const C = await keyset('t2c'), D = await keyset('t2d');
  const R = peer('7'); // removed: in no book, only in the removed list (T8)
  await add(A, C); await add(A, D, 'D');
  // under the shared key the second book cannot hold C; B gets its own latch for C instead, so B has pair ids too
  await block(A, C.fingerprint);
  await block(B, C.fingerprint);
  const oldD = await store.beaconPairIdFor(A, D.fingerprint);
  await putSealedLatch(A, latchKey(A, oldD), { v: 1, kind: 'frozen' });
  await store.recordRemovedContact(A, R);
  { const p = store.blockLatchPortsFor(A); await p.latch.setLatched(await p.pairIdFor(R), 'local'); } // a Remove: the removed list + the latch, NOT the suppression record
  const ports = store.createBeaconPorts(A);
  const oldC = await ports.pairIdFor(C.fingerprint);
  const rec = { pairId: oldC, observedMatch: true, spentEpochs: ['5'], refusedEpochs: [], rows: [], pendingWithdraws: [], version: 1 };
  assert.equal(await ports.store.cas(oldC, 0, rec as never), true);
  await store.markBeaconPairConfirmed(A, C.fingerprint, 3);
  const oldKeysA = await beaconKeys(A);
  const oldIdxC = (await contactsOf(A)).map((c) => c.fingerprint);

  // through the real unlock path: A and B are verified (A by its contacts; B is migrated directly)
  await store.initSessionKey(PASS);
  assert.ok(await setting(store.indexV2MarkerKey(A)), 'A migrated at unlock');
  assert.equal((await migrate(B)).outcome === 'migrated' || !!(await setting(store.indexV2MarkerKey(B))), true);

  assert.ok(await store.getContactByFingerprint(A, C.fingerprint), 'C findable');
  assert.ok(await store.getContactByFingerprint(A, D.fingerprint), 'D findable');
  assert.deepEqual((await contactsOf(A)).map((c) => c.fingerprint).filter((f) => oldIdxC.includes(f)), [], 'no old blinded value left');
  assert.equal(await kindOf(A, C.fingerprint), 'removed', 'the Block holds');
  assert.equal(await kindOf(A, D.fingerprint), 'frozen', 'frozen stays frozen (S2)');
  assert.equal(await kindOf(A, R), 'removed', 'a removed-only person keeps the latch (T8)');
  assert.equal(await store.isPeerLatched(A, C.fingerprint), true);
  const newKeysA = await beaconKeys(A);
  assert.equal(newKeysA.length, oldKeysA.length);
  assert.deepEqual(newKeysA.filter((k) => oldKeysA.includes(k)), [], 'every old beacon row name is gone');
  const p2 = store.createBeaconPorts(A);
  const newC = await p2.pairIdFor(C.fingerprint);
  assert.deepEqual(await p2.store.get(newC), { ...rec, pairId: newC }, 'the pair record round-trips field for field');
  assert.deepEqual(Object.keys(await store.readBeaconConfirmed(A)), [newC], 'the confirmation follows the pair (S14)');
});

test('T2b at rest: after both owners migrate, no pair id is shared between them (before, the same contact gave the same pair id under both)', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner(), B = owner();
  const C = await keyset('t2b');
  await add(A, C);
  await block(A, C.fingerprint); await block(B, C.fingerprint);
  const pids = async (o: string) => (await beaconKeys(o)).map((k) => k.split(':').pop() as string);
  const a0 = await pids(A), b0 = await pids(B);
  assert.equal(a0.filter((p) => b0.includes(p)).length, 1, 'before: one pair id under both owners (the finding)');
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.equal((await migrate(B)).outcome, 'migrated');
  const a = await pids(A), b = await pids(B);
  assert.deepEqual(a.filter((p) => b.includes(p)), [], 'after: none shared');
  assert.deepEqual(a.filter((p) => a0.includes(p)), [], 'and none kept from before');
});

// ── T3: interruption ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('T3 a commit broken at any point leaves the owner wholly old; the next attempt completes', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t3');
  await add(A, C); await block(A, C.fingerprint); await block(A, peer('3'));
  const before = await ownerSnapshot(A);
  for (const k of [1, 2, 3]) {
    store.setIndexCommitFaultForTests({ abortAfterOps: k });
    try { assert.equal((await migrate(A)).outcome, 'stalled'); } finally { store.setIndexCommitFaultForTests(null); }
    const now = JSON.parse(await ownerSnapshot(A));
    now.s = now.s.filter((r: { key: string }) => !r.key.startsWith('index_v2_stall:'));
    const was = JSON.parse(before); was.s = was.s.filter((r: { key: string }) => !r.key.startsWith('index_v2_stall:'));
    assert.deepEqual(now, was, `fault after ${k} ops: nothing moved`);
    assert.equal(await setting(store.indexV2MarkerKey(A)), undefined);
    assert.equal(await kindOf(A, C.fingerprint), 'removed', 'the Block holds on the old key');
  }
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.equal(await kindOf(A, C.fingerprint), 'removed');
});

// ── T4: rows created between M1 and M2 ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('T4 a NEW contact and a NEW latch landing between M1 and M2 abort the commit; the next attempt picks both up', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t4c'), E = await keyset('t4e');
  await add(A, C);
  store.setIndexBetweenForTests(async () => { await add(A, E, 'E'); await block(A, peer('4')); });
  try { assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'compare_failed' }); } finally { store.setIndexBetweenForTests(null); }
  assert.equal(await setting(store.indexV2MarkerKey(A)), undefined);
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.ok(await store.getContactByFingerprint(A, E.fingerprint));
  assert.equal(await kindOf(A, peer('4')), 'removed');
});

test('T4b a NEW contact alone (no other row changes) between M1 and M2 aborts the commit: the contact key set is compared, not only the rows read', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t4bc'), E = await keyset('t4be');
  await add(A, C);
  store.setIndexBetweenForTests(async () => { await add(A, E, 'E'); });
  try { assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'compare_failed' }); } finally { store.setIndexBetweenForTests(null); }
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.ok(await store.getContactByFingerprint(A, E.fingerprint), 'E is on the new key, not left behind the marker');
});

// ── T7: poisoned rows ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('T7a a contact row that will not open is skipped and counted; the owner still migrates', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t7a');
  await add(A, C);
  await putRaw('contacts', { id: 'poison-1', owner_fingerprint: A, fingerprint: 'not-a-real-index', enc_version: 2, iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAA' });
  const r = await migrate(A);
  assert.equal(r.outcome, 'migrated');
  assert.equal(r.outcome === 'migrated' && r.skipped, 1);
  assert.deepEqual(await store.readIndexStall(A), { consecutive: 0, by_reason: {}, skipped: 1 });
  assert.ok((await contactsOf(A)).some((c) => c.id === 'poison-1'), 'never deleted');
});

test('T7b a latch that will not open (person not rebuildable) or an orphan latch blocks the marker; every Block still holds', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t7b');
  await add(A, C);
  const pid = await store.beaconPairIdFor(A, C.fingerprint);
  await putRaw('settings', { key: latchKey(A, pid), value: 'garbage' });
  assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'cant_rebuild' });
  assert.equal(await setting(store.indexV2MarkerKey(A)), undefined);
  assert.equal(await kindOf(A, C.fingerprint), 'removed', 'an unopenable latch reads removed on the old key');
  assert.equal((await store.readIndexStall(A))?.consecutive, 1);

  const B = owner();
  await block(B, peer('5'));
  await putRaw('settings', { key: latchKey(B, 'f'.repeat(64)), value: (await setting((await beaconKeys(B))[0]))!.value }); // an orphan: no durable id
  const r = await migrate(B);
  assert.equal(r.outcome, 'stalled');
  assert.equal(await kindOf(B, peer('5')), 'removed');
});

// ── T10: the rebuild set ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('T10 an unopenable latch whose person IS a latch target is rebuilt in the SAME commit; one whose contact is back in the book stays (Trust tap untouched)', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const P = peer('a');
  await store.updateSuppressionRecord(A)(() => ({ write: { ...emptySuppression(), persons: [P] }, result: undefined }));
  const pid = await store.beaconPairIdFor(A, P);
  await putRaw('settings', { key: latchKey(A, pid), value: 'garbage' });
  const d = await db(); d.close();
  const proto = Object.getPrototypeOf(d) as { transaction: (...a: unknown[]) => unknown };
  const real = proto.transaction;
  let rw = 0;
  proto.transaction = function (this: unknown, ...a: unknown[]) { if (a[1] === 'readwrite') rw++; return real.apply(this, a); };
  let r;
  try { r = await migrate(A); } finally { proto.transaction = real; }
  assert.equal(r.outcome, 'migrated');
  assert.equal(r.outcome === 'migrated' && r.rebuilt, 1);
  assert.equal(rw, 1, 'one readwrite transaction: the rebuilt latch is in the marker\'s commit');
  assert.equal(await kindOf(A, P), 'removed');

  const B = owner();
  const Z = await keyset('t10z');
  await store.recordRemovedContact(B, Z.fingerprint);
  await add(B, Z, 'Z'); // back in the book (re-added, then Trusted: the book governs)
  await putRaw('settings', { key: latchKey(B, await store.beaconPairIdFor(B, Z.fingerprint)), value: 'garbage' });
  assert.deepEqual(await migrate(B), { outcome: 'stalled', reason: 'cant_rebuild' });
});

// ── T17: a contact that is filed under something else than the id its keys give ─────────────────────────────────────────────
/** Files the owner's only contact under another string, the way an older build or a card with a prefix left it: the same row, the same keys. */
async function refile(o: string, filed: string): Promise<void> {
  const raw = (await contactsOf(o))[0] as Record<string, unknown> & { id: string; iv: string; ciphertext: string; enc_version: number };
  const rec = await decryptContactRecord<Record<string, unknown>>(await sessionKey(), raw.id, o, raw);
  await putRaw('contacts', { ...raw, ...(await encryptContactRecord(await sessionKey(), raw.id, o, { ...rec, fingerprint: filed })) });
}
/** What an Unblock leaves: the list entry is gone, the stop stays. */
const stopOnly = async (o: string, durable: string) => { const p = store.blockLatchPortsFor(o); await p.latch.setLatched(await p.pairIdFor(durable), 'local'); };
const OTHER_ID = 'e7'.repeat(32);
const FILED: Array<[string, (fp: string) => string]> = [
  ['its own id (control)', (fp) => fp],
  ['its id in capitals with colons', (fp) => fp.toUpperCase().match(/.{4}/g)!.join(':')],
  ['a 16-letter prefix', (fp) => fp.slice(0, 16)],
  ['another full id', () => OTHER_ID],
];
for (const [how, filed] of FILED) {
  test(`T17 blocked and unblocked again, filed under ${how}: the owner migrates and the stop holds under the new name`, { timeout: 60_000 }, async () => {
    await fresh();
    const A = owner();
    const P = await keyset('t17');
    await add(A, P);
    await refile(A, filed(P.fingerprint));
    await stopOnly(A, P.fingerprint);
    const before = await beaconKeys(A);
    const r = await migrate(A);
    assert.equal(r.outcome, 'migrated');
    assert.equal(r.outcome === 'migrated' && r.beaconRows, 1);
    const after = await beaconKeys(A);
    assert.equal(after.length, 1);
    assert.notDeepEqual(after, before, 'the stop has its new name');
    assert.equal(await kindOf(A, P.fingerprint), 'removed', 'and is found by the person');
  });
}

test('T17b a removed person whose row is filed under another id: a stop that will not open is still rebuilt (the keys\' id is not taken for "in the book")', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const P = await keyset('t17b');
  await add(A, P);
  await refile(A, OTHER_ID);
  await store.recordRemovedContact(A, P.fingerprint);
  await putRaw('settings', { key: latchKey(A, await store.beaconPairIdFor(A, P.fingerprint)), value: 'garbage' });
  const r = await migrate(A);
  assert.equal(r.outcome, 'migrated');
  assert.equal(r.outcome === 'migrated' && r.rebuilt, 1);
  assert.equal(await kindOf(A, P.fingerprint), 'removed');
});

test('T17c a stop that names nobody in the book still blocks the marker, also beside a contact filed under another id', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const P = await keyset('t17c');
  await add(A, P);
  await refile(A, OTHER_ID);
  await stopOnly(A, peer('6'));
  assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'unopenable_latch' });
  assert.equal(await setting(store.indexV2MarkerKey(A)), undefined);
  assert.equal(await kindOf(A, peer('6')), 'removed');
});

test('T17d a stop on the id the contact is FILED under (not the one its keys give) moves too', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const P = await keyset('t17d');
  await add(A, P);
  await refile(A, OTHER_ID);
  await stopOnly(A, OTHER_ID);
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.equal(await kindOf(A, OTHER_ID), 'removed');
});

// ── T11/T12/T13: locks and the counter ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('T11 control: the fake queues a shared request behind a pending exclusive (FIFO), so a nested shared request HANGS', { timeout: 60_000 }, async () => {
  const l = new FakeLocks();
  let release!: () => void;
  const outer = l.request('x', { mode: 'shared' }, () => new Promise<void>((r) => { release = r; }));
  void l.request('x', { mode: 'exclusive' }, async () => undefined);
  let nested = false;
  void l.request('x', { mode: 'shared' }, async () => { nested = true; });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(nested, false, 'nested shared waits behind the queued exclusive');
  release(); await outer;
});

test('T11/T13 a held safety write makes M2 skip (lock_busy, never queued); a concurrent row then compare_failed; then success clears the counter in the marker commit', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t11');
  await add(A, C);
  let release!: () => void;
  const held = locks.request(SAFETY_BOOK_LOCK, { mode: 'shared' }, () => new Promise<void>((r) => { release = r; }));
  assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'lock_busy' });
  release(); await held;
  assert.deepEqual((await store.readIndexStall(A))?.by_reason, { lock_busy: 1 });
  store.setIndexBetweenForTests(async () => { await block(A, peer('b')); });
  try { assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'compare_failed' }); } finally { store.setIndexBetweenForTests(null); }
  assert.deepEqual(await store.readIndexStall(A), { consecutive: 2, by_reason: { lock_busy: 1, compare_failed: 1 }, skipped: 0 });
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.equal(await setting(store.indexV2StallKey(A)), undefined, 'cleared with the marker');
});

test('T11b a Block in flight and a migration started beside it both settle, and the latch lands under the key the marker names', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t11b');
  await add(A, C);
  const blocking = (async () => { for (let i = 0; i < 3; i++) { try { await block(A, C.fingerprint); return; } catch (e) { if (!(e instanceof store.IndexKeyMoved)) throw e; } } })();
  const moving = migrate(A);
  await Promise.all([blocking, moving]);
  assert.equal(await store.isPeerLatched(A, C.fingerprint), true);
});

test('T12 no lock manager: no migration, counted no_lock_manager, every Block holds', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  await block(A, peer('c'));
  store.setIndexMigrationLocksForTests(null);
  try { assert.deepEqual(await migrate(A), { outcome: 'stalled', reason: 'no_lock_manager' }); } finally { store.setIndexMigrationLocksForTests(locks); }
  assert.equal(await setting(store.indexV2MarkerKey(A)), undefined);
  assert.equal((await store.readIndexStall(A))?.by_reason.no_lock_manager, 1);
  assert.equal(await kindOf(A, peer('c')), 'removed');
});

// ── T9/T9b/T14: other contexts ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('T9 a context that computed its pair id BEFORE the migration cannot write under the old name after it; a fresh one lands under the new name', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t9');
  await add(A, C);
  const stale = store.blockLatchPortsFor(A);
  const oldPid = await stale.pairIdFor(C.fingerprint);
  assert.equal((await migrate(A)).outcome, 'migrated');
  await assert.rejects(stale.latch.setLatched(oldPid, 'local'), store.IndexKeyMoved);
  assert.equal((await beaconKeys(A)).some((k) => k.endsWith(oldPid)), false, 'nothing under the old name');
  await block(A, C.fingerprint);
  assert.equal(await store.isPeerLatched(A, C.fingerprint), true);
});

test('T9b a read whose pair id was computed before the migration answers removed, never "no latch"', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  await block(A, peer('d'));
  const stale = store.createBeaconPorts(A);
  const oldPid = await stale.pairIdFor(peer('d'));
  assert.equal((await migrate(A)).outcome, 'migrated');
  assert.equal(await stale.latch.kindOf(oldPid, 'local'), 'removed');
  await assert.rejects(stale.store.get(oldPid), store.IndexKeyMoved);
});

test('T9c a latch write whose read passed but whose swap lands after the migration is not committed under the old name (the marker is in the swap\'s compare set)', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t9c');
  await add(A, C);
  const stale = store.blockLatchPortsFor(A);
  const oldPid = await stale.pairIdFor(C.fingerprint);
  let once = false;
  store.setBeaconSwapHookForTests(async () => { if (!once) { once = true; assert.equal((await migrate(A)).outcome, 'migrated'); } });
  try { await assert.rejects(stale.latch.setLatched(oldPid, 'local'), store.IndexKeyMoved); } finally { store.setBeaconSwapHookForTests(null); }
  assert.equal((await beaconKeys(A)).some((k) => k.endsWith(oldPid)), false, 'nothing under the old name behind the marker');
});

test('T9d a single-shot pair-record CAS that loses to the migration says IndexKeyMoved, never a plain lost compare', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  await block(A, peer('e'));
  const stale = store.createBeaconPorts(A);
  const pid = await stale.pairIdFor(peer('e'));
  let once = false;
  store.setBeaconSwapHookForTests(async () => { if (!once) { once = true; await migrate(A); } });
  const rec = { pairId: pid, observedMatch: false, spentEpochs: [], refusedEpochs: [], rows: [], pendingWithdraws: [], version: 1 };
  try { await assert.rejects(stale.store.cas(pid, 0, rec as never), store.IndexKeyMoved); } finally { store.setBeaconSwapHookForTests(null); }
});

test('T15 a contact lookup that a migration crosses finds the contact, also when the marker moves back (an S21 violation, simulated): it goes by the person, so it never answers "not a contact"', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  const C = await keyset('t15');
  await add(A, C);
  let crossed = 0;
  store.setLookupBetweenForTests(async () => { crossed++; assert.equal((await migrate(A)).outcome, 'migrated'); });
  try { assert.ok(await store.getContactByFingerprint(A, C.fingerprint), 'found although the index moved in between'); } finally { store.setLookupBetweenForTests(null); }

  const B = owner();
  await add(B, C);
  store.setLookupBetweenForTests(async () => {
    crossed++; assert.equal((await migrate(B)).outcome, 'migrated');
    { const d = await db(); await new Promise<void>((res, rej) => { const tx = d.transaction('settings', 'readwrite'); tx.objectStore('settings').delete(store.indexV2MarkerKey(B)); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); }); d.close(); }
  });
  try { assert.ok(await store.getContactByFingerprint(B, C.fingerprint), 'found although the marker is gone'); } finally { store.setLookupBetweenForTests(null); }
  assert.equal(crossed, 2, 'CONTROL: both migrations landed inside a look-up');
});

test('T16 an index marker row that is not the one this file writes: every key choice THROWS, an add refuses, nothing is written under either key', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  await putRaw('settings', { key: store.indexV2MarkerKey(A), value: 'garbage' });
  await assert.rejects(store.indexKeyFor(A));
  const C = await keyset('t16');
  await assert.rejects(add(A, C));
  assert.deepEqual(await contactsOf(A), [], 'no contact row');
  await assert.rejects(block(A, peer('9')));
  assert.deepEqual(await beaconKeys(A), [], 'no beacon row');
  await assert.rejects(store.isPeerLatched(A, peer('9')), Error, 'the send gate cannot choose a pair id: it THROWS, which its planner holds as unknown (never "not latched")');
});

// ── T6 / S21: a restore after the migration ──────────────────────────────────────────────────────────────────────────────────────────────────
test('T6/S21 a contact restored into a migrated owner is written under the owner\'s current key, and the marker is never touched', { timeout: 60_000 }, async () => {
  await fresh();
  const A = owner();
  assert.equal((await migrate(A)).outcome, 'migrated');
  const marker = await setting(store.indexV2MarkerKey(A));
  const C = await keyset('t6');
  await store.addContactFromProvenRestore(A, { name: 'R', email: '', ...C, trust_level: 'known', metadata: {} } as never);
  assert.ok(await store.getContactByFingerprint(A, C.fingerprint));
  await store.initSessionKey(PASS);
  assert.deepEqual(await setting(store.indexV2MarkerKey(A)), marker);
});

// ── TH: a migration plan is judged by the session it was sealed in ─────────────────────────────────────────────────────────────
// The plan seals the owner's beacon rows under ONE snapshot and compares that snapshot's epoch with the rest in its one transaction. A one-shot gate on crypto.subtle.encrypt holds the
// plan inside its first seal; the session then changes under it and the gate opens. The commit must refuse: the owner stays on the shared key, with its marker absent.
type PlanGate = { reached: Promise<void>; release: () => void };
let planGate: { reach: () => void; released: Promise<void> } | null = null;
const planSubtle = crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<unknown> };
const planRealEncrypt = planSubtle.encrypt.bind(crypto.subtle);
planSubtle.encrypt = async (...args: unknown[]) => {
  const g = planGate;
  if (g) { planGate = null; g.reach(); await g.released; }
  return planRealEncrypt(...args);
};
function armPlanGate(): PlanGate {
  let reach!: () => void; let release!: () => void;
  const reached = new Promise<void>((r) => { reach = r; });
  const released = new Promise<void>((r) => { release = r; });
  planGate = { reach, released };
  return { reached, release };
}
async function heldMigration(o: string, between: () => Promise<void>): Promise<Awaited<ReturnType<typeof store.migrateIndexKeysForOwner>>> {
  const g = armPlanGate();
  const done = migrate(o);
  const first = await Promise.race([g.reached.then(() => 'sealing' as const), done.then(() => 'finished' as const)]);
  if (first === 'finished') { planGate = null; throw new Error('the migration finished without reaching a seal: the gate proved nothing'); }
  try { await between(); } finally { g.release(); }
  return done;
}
async function deleteRawRow(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function ownerWithABlockedContact(tag: string) {
  await fresh();
  const A = owner();
  const C = await keyset(tag);
  await add(A, C);
  await block(A, C.fingerprint); // a latch under the OLD pair id: the plan must re-seal it under the owner's own
  return { A, C };
}

test('TH0 CONTROL: a migration held inside its seal, with the session untouched, migrates', { timeout: 120_000 }, async () => {
  const { A } = await ownerWithABlockedContact('th0');
  const out = await heldMigration(A, async () => {});
  assert.equal(out.outcome, 'migrated', `the plan lands when nothing changed under it: ${JSON.stringify(out)}`);
  assert.ok(await setting(store.indexV2MarkerKey(A)), 'the marker is written');
});

test('TH1 a migration planned under one epoch is NOT committed once the device epoch has moved: the owner stays on the shared key', { timeout: 120_000 }, async () => {
  const { A } = await ownerWithABlockedContact('th1');
  const beforeKeys = await beaconKeys(A);
  try {
    const out = await heldMigration(A, async () => { await putRaw('settings', { key: 'key_epoch', value: 2 }); });
    assert.notEqual(out.outcome, 'migrated', `the plan must not land: ${JSON.stringify(out)}`);
    assert.equal(await setting(store.indexV2MarkerKey(A)), undefined, 'no marker');
    assert.deepEqual(await beaconKeys(A), beforeKeys, 'the beacon rows are exactly as they were');
  } finally { await deleteRawRow('settings', 'key_epoch'); }
});

test('TH2 a migration planned in one session is NOT committed once the session was locked: the owner stays on the shared key', { timeout: 120_000 }, async () => {
  const { A } = await ownerWithABlockedContact('th2');
  const beforeKeys = await beaconKeys(A);
  const out = await heldMigration(A, async () => { store.lockSession(); });
  assert.notEqual(out.outcome, 'migrated', `the plan must not land: ${JSON.stringify(out)}`);
  assert.equal(await setting(store.indexV2MarkerKey(A)), undefined, 'no marker');
  assert.deepEqual(await beaconKeys(A), beforeKeys, 'the beacon rows are exactly as they were');
});

// ── W4: a lock that lands INSIDE the migration's one transaction (after the early liveness check, before the compare callback that issues the writes) ──────────────────
// The hook counts key_epoch fetches inside readwrite transactions and, armed, locks the session on the Nth; a control run counts them so the armed run fires on the last.
let migWindowSeen = 0;
let migWindowFireAt = -1;
const migStoreProto = (globalThis as unknown as { IDBObjectStore: { prototype: { get: (...a: unknown[]) => unknown } } }).IDBObjectStore.prototype;
const migRealGet = migStoreProto.get;
migStoreProto.get = function (this: { transaction?: { mode?: string } }, ...args: unknown[]) {
  const req = migRealGet.apply(this, args);
  if (args[0] === 'key_epoch' && this.transaction?.mode === 'readwrite') { migWindowSeen += 1; if (migWindowSeen === migWindowFireAt) store.lockSession(); }
  return req;
};

test('W4 CONTROL [commitIndexMigration]: with the hook counting and never firing, the migration lands and its commit fetches key_epoch inside its transaction', { timeout: 120_000 }, async () => {
  const { A } = await ownerWithABlockedContact('w4c');
  migWindowSeen = 0; migWindowFireAt = -1;
  const out = await migrate(A);
  assert.equal(out.outcome, 'migrated', JSON.stringify(out));
  assert.ok(migWindowSeen >= 1, 'the commit fetched key_epoch inside a readwrite transaction');
  assert.ok(await setting(store.indexV2MarkerKey(A)), 'the marker is written');
});

test('W4 [commitIndexMigration]: a lock that lands INSIDE the migration transaction means it is NOT committed: the owner stays on the shared key and the session is locked', { timeout: 120_000 }, async () => {
  const c = await ownerWithABlockedContact('w4a');
  migWindowSeen = 0; migWindowFireAt = -1;
  await migrate(c.A);
  const last = migWindowSeen;
  const { A } = await ownerWithABlockedContact('w4b');
  const beforeKeys = await beaconKeys(A);
  migWindowSeen = 0; migWindowFireAt = last;
  const out = await migrate(A);
  migWindowFireAt = -1;
  assert.equal(store.isSessionUnlocked(), false, 'the lock fired');
  assert.notEqual(out.outcome, 'migrated', `the plan must not land: ${JSON.stringify(out)}`);
  assert.equal(await setting(store.indexV2MarkerKey(A)), undefined, 'no marker');
  assert.deepEqual(await beaconKeys(A), beforeKeys, 'the beacon rows are exactly as they were');
});
