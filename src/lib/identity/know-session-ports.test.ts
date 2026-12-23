// src/lib/identity/know-session-ports.test.ts — the Know session store over the app's IndexedDB (createKnowSessionPorts), and its row-id key.
// What is pinned: the row-id key is HKDF(master, info = label || 0x00 || owner) under its OWN label (never the index key); a row lives at
// know_session:<owner>:<hex HMAC(row-id key, peer)> and holds nothing readable; locked, every read throws and no reset is decided. That no export carries a row is
// pinned by SHAPE in export-excludes-sealed-rows.test.ts X1-X4 (a closed call list, no generic store read) and by NAME in owner-sealed-settings.test.ts S1b.
// Runs the real client-store against fake-indexeddb (a test double: the real browser is the e2e specs' job).
// Run: npx tsx --test src/lib/identity/know-session-ports.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync, hkdfSync, createHmac } from 'node:crypto';
import { randomBytes } from '@noble/hashes/utils.js';
import * as store from '@/lib/identity/client-store';
import { deriveContactCryptoKeys, deriveKnowRowIdKey, deriveOwnerIndexKey, KNOW_ROW_ID_INFO } from '@/lib/identity/contact-crypto';
import { buildKnowRegion, type BuiltRegion, type KnowProducerPorts } from '@/lib/trust/know-producer';
import { knowSessionPrefix } from '@/lib/trust/know-session-store';

const PASS = 'know-session-ports-passphrase';
const OWNER = 'a1'.repeat(32);
const PEER = 'b2'.repeat(32);
const CANDIDATES = ['0001'.repeat(16), '0002'.repeat(16)];
const ROLL = 500;
/** Every raw row of the settings store, read straight from IndexedDB (as index-key-per-owner.test.ts does). */
async function rawSettings(): Promise<Array<{ key: string; value: unknown }>> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await new Promise((res, rej) => { const q = d.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
const knowKeys = async (): Promise<string[]> => (await rawSettings()).map((r) => r.key).filter((k) => k.startsWith(knowSessionPrefix(OWNER))).sort();
const hmacHex = async (k: CryptoKey, msg: string): Promise<string> => Buffer.from(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg))).toString('hex');

async function build(): Promise<BuiltRegion> {
  let got: BuiltRegion | null = null;
  const ports: KnowProducerPorts = {
    isLatched: async () => false, hasIssuedPass: async () => true, hasOutboundRow: async () => true, rng: randomBytes,
    session: { view: async () => ({ kind: 'none' }), pendingInitiate: async () => null, getBuilt: async () => null, putBuilt: async (_p, r) => { got = r; } },
  };
  await buildKnowRegion({ owner: OWNER, peer: PEER, roll: ROLL, peerEdge: { open_visibility: true }, candidates: CANDIDATES, due: true }, ports);
  return got!;
}

test('K1 known answer: row-id key = HKDF(master, info = KNOW_ROW_ID_INFO || 0x00 || owner); it is not the owner index key', { timeout: 60_000 }, async () => {
  assert.equal(KNOW_ROW_ID_INFO, 'svrnty:know-session-rowid:v1');
  const salt = new Uint8Array(32).fill(9);
  const keys = await deriveContactCryptoKeys('kat-pass', salt, 1000);
  const ours = await hmacHex(await deriveKnowRowIdKey(keys, OWNER), PEER);
  const master = pbkdf2Sync('kat-pass', salt, 1000, 32, 'sha256');
  const k = Buffer.from(hkdfSync('sha256', master, salt, Buffer.concat([Buffer.from(KNOW_ROW_ID_INFO), Buffer.from([0]), Buffer.from(OWNER)]), 64));
  assert.equal(ours, createHmac('sha256', k).update(PEER).digest('hex'));
  assert.notEqual(ours, await hmacHex(await deriveOwnerIndexKey(keys, OWNER), PEER), 'its own label: never the index key');
  assert.notEqual(ours, await hmacHex(await deriveKnowRowIdKey(keys, 'c3'.repeat(32)), PEER), 'per owner');
});

test('K2 over the real store: a round trip, a key that never names the peer, and a value with nothing readable in it', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const ports = store.createKnowSessionPorts(OWNER);
  const rec = await build();
  await ports.putBuilt(PEER, rec);
  assert.deepEqual(await store.createKnowSessionPorts(OWNER).getBuilt(PEER, ROLL), rec.region, 'a fresh port reads the same bytes');
  const keys = await knowKeys();
  assert.equal(keys.length, 1);
  assert.match(keys[0]!, new RegExp(`^know_session:${OWNER}:[0-9a-f]{64}$`));
  assert.equal(keys[0]!.includes(PEER.slice(0, 16)), false);
  const raw = JSON.stringify((await rawSettings()).find((r) => r.key === keys[0]));
  for (const n of [PEER, ...CANDIDATES, Buffer.from(rec.scalar).toString('hex'), Buffer.from(rec.scalar).toString('base64')]) assert.equal(raw.includes(n), false);
});

test('K3 LOCKED: every read throws (never "absent"), and resetUnreadable decides nothing', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const before = await knowKeys();
  assert.ok(before.length >= 1, 'K2 left a row');
  const ports = store.createKnowSessionPorts(OWNER);
  store.lockSession();
  await assert.rejects(ports.view(PEER));
  await assert.rejects(ports.getBuilt(PEER, ROLL));
  assert.equal(await ports.resetUnreadable(), 'locked');
  assert.deepEqual(await knowKeys(), before, 'nothing deleted');
});

test('K4 the row id is KEYED: the same owner and peer get another row id under another passphrase, and the same one again under the first', { timeout: 60_000 }, async () => {
  const rowIdUnder = async (pass: string): Promise<string> => {
    store.lockSession();
    await store.initSessionKey(pass);
    const before = new Set(await knowKeys());
    const peer = 'e5'.repeat(32);
    await store.createKnowSessionPorts(OWNER).intakeInitiate(peer, { sessionId: new Uint8Array(16).fill(1), roll: ROLL, expiryRoll: ROLL + 1, points: Array.from({ length: 64 }, () => randomBytes(32)) });
    const added = (await knowKeys()).filter((k) => !before.has(k));
    assert.equal(added.length, 1, 'one new row');
    return added[0]!;
  };
  const a = await rowIdUnder(PASS);
  const b = await rowIdUnder(`${PASS}-other`);
  assert.notEqual(a, b, 'a plain hash of the peer would give the same row id');
  store.lockSession();
  await store.initSessionKey(PASS);
  const peer = 'e5'.repeat(32);
  assert.ok(await store.createKnowSessionPorts(OWNER).pendingInitiate(peer), 'under the first passphrase the first row opens again');
});
