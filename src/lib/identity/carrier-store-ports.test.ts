// src/lib/identity/carrier-store-ports.test.ts — the update carrier's sealed store over the app's IndexedDB (createCarrierStorePorts), and its tag key.
// What is pinned: the tag key is HKDF(master, info = label || 0x00 || owner) under its OWN label (never the Know row-id key or the index key); a contact's
// rows live under carrier_<kind>:<owner>:<hex HMAC(tag key, peer)>... and hold nothing readable; a row and its epoch are reset in ONE transaction;
// locked, every read throws and no reset is decided; under another passphrase the same contact gets another tag. That no export or held set reads a row
// is pinned by NAME in owner-sealed-settings.test.ts S1b/S3 and legacy-key-device.test.ts P2.
// Runs the real client-store against fake-indexeddb (a test double: the real browser is the e2e specs' job).
// Run: npx tsx --test src/lib/identity/carrier-store-ports.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync, hkdfSync, createHmac } from 'node:crypto';
import * as store from '@/lib/identity/client-store';
import { CARRIER_ROW_ID_INFO, deriveCarrierRowIdKey, deriveContactCryptoKeys, deriveKnowRowIdKey, deriveOwnerIndexKey } from '@/lib/identity/contact-crypto';
import { CARRIER_STORE_KEY_FAMILIES, type CarrierStoreLayout } from '@/lib/carrier/carrier-store';
import { carrierRowId, type PeerState } from '@/lib/carrier/update-carrier';

const PASS = 'carrier-store-ports-passphrase';
const OWNER = 'a1'.repeat(32);
const PEER = 'b2'.repeat(32);
const KEY_ID = '11'.repeat(16);
const ROW = carrierRowId(PEER, KEY_ID);
const EPOCH = new Uint8Array(16).fill(0x5a);
/** OWNER's layout under PASS (its generation comes from the tag key, so it is read from a store once unlocked). */
let P!: CarrierStoreLayout;
before(async () => { await store.initSessionKey(PASS); P = await store.createCarrierStorePorts(OWNER).layout(); });
const state = (): PeerState => ({ nextSeq: '2', recvEpoch: null, seenEpochs: [], out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });

/** Every raw row of the settings store, read straight from IndexedDB (as know-session-ports.test.ts does). */
async function rawSettings(): Promise<Array<{ key: string; value: unknown }>> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await new Promise((res, rej) => { const q = d.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
const carrierKeys = async (): Promise<string[]> => (await rawSettings()).map((r) => r.key).filter((k) => CARRIER_STORE_KEY_FAMILIES.some((f) => k.startsWith(f))).sort();
const hmacHex = async (k: CryptoKey, msg: string): Promise<string> => Buffer.from(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg))).toString('hex');

test('C1 known answer: tag key = HKDF(master, info = CARRIER_ROW_ID_INFO || 0x00 || owner); not the Know row-id key, not the index key', { timeout: 60_000 }, async () => {
  assert.equal(CARRIER_ROW_ID_INFO, 'svrnty:carrier-rowid:v1');
  const salt = new Uint8Array(32).fill(9);
  const keys = await deriveContactCryptoKeys('kat-pass', salt, 1000);
  const ours = await hmacHex(await deriveCarrierRowIdKey(keys, OWNER), PEER);
  const master = pbkdf2Sync('kat-pass', salt, 1000, 32, 'sha256');
  const k = Buffer.from(hkdfSync('sha256', master, salt, Buffer.concat([Buffer.from(CARRIER_ROW_ID_INFO), Buffer.from([0]), Buffer.from(OWNER)]), 64));
  assert.equal(ours, createHmac('sha256', k).update(PEER).digest('hex'));
  assert.notEqual(ours, await hmacHex(await deriveKnowRowIdKey(keys, OWNER), PEER), 'never the Know row-id key: a contact\'s carrier rows can\'t be linked to its Know rows');
  assert.notEqual(ours, await hmacHex(await deriveOwnerIndexKey(keys, OWNER), PEER), 'never the index key');
  assert.notEqual(ours, await hmacHex(await deriveCarrierRowIdKey(keys, 'c3'.repeat(32)), PEER), 'per owner');
});

test('C2 over the real store: a round trip, keys that never name the contact, values with nothing readable in them', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const s = store.createCarrierStorePorts(OWNER);
  await s.store.putRow(ROW, state());
  await s.device.setEpoch(ROW, EPOCH);
  await s.store.setRelink(PEER, 'pass-1');
  const again = store.createCarrierStorePorts(OWNER);
  assert.deepEqual(await again.store.getRow(ROW), state(), 'a fresh port reads the same row');
  assert.deepEqual(await again.device.getEpoch(ROW), EPOCH);
  assert.equal(await again.store.getRelink(PEER), 'pass-1');
  assert.deepEqual(await again.store.rows(), [ROW]);
  assert.equal(await again.canaryOpens(), true);
  const keys = await carrierKeys();
  assert.ok(keys.some((k) => k.startsWith(P.row)) && keys.some((k) => k.startsWith(P.epoch)) && keys.some((k) => k.startsWith(P.relink)) && keys.includes(P.canary));
  for (const k of keys) assert.equal(k.includes(PEER.slice(0, 16)), false, `a key names the contact: ${k}`);
  const raw = JSON.stringify((await rawSettings()).filter((r) => keys.includes(r.key)));
  for (const n of [PEER, ROW, 'pass-1', Buffer.from(EPOCH).toString('hex')]) assert.equal(raw.includes(n), false, `readable in a stored value: ${n}`);
});

test('C3 a row and its epoch are reset in ONE transaction; nothing else goes', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const s = store.createCarrierStorePorts(OWNER);
  const before = await carrierKeys();
  assert.equal(await s.resetRow(ROW), 'reset');
  const after = await carrierKeys();
  assert.deepEqual(before.filter((k) => !after.includes(k)).map((k) => k.slice(0, k.indexOf(':') + 1)).sort(), ['carrier_epoch:', 'carrier_row:']);
  assert.equal(await s.store.getRow(ROW), undefined);
  assert.equal(await s.device.getEpoch(ROW), undefined);
  assert.equal(await s.store.getRelink(PEER), 'pass-1', 'the relink flag stays');
  await s.store.putRow(ROW, state());
  await s.device.setEpoch(ROW, EPOCH);
});

test('C4 LOCKED: every read throws (never "absent"), no reset is decided, nothing is written', { timeout: 60_000 }, async () => {
  await store.initSessionKey(PASS);
  const before = await carrierKeys();
  const s = store.createCarrierStorePorts(OWNER);
  store.lockSession();
  await assert.rejects(s.store.getRow(ROW));
  await assert.rejects(s.store.getRelink(PEER));
  await assert.rejects(s.device.getEpoch(ROW));
  await assert.rejects(s.store.putRow(ROW, state()));
  assert.equal(await s.resetRow(ROW), 'locked');
  assert.deepEqual(await carrierKeys(), before, 'nothing deleted or written');
});

test('C5 the tag is KEYED: another passphrase gives the same contact another tag; the first passphrase finds its rows again', { timeout: 60_000 }, async () => {
  const rowKeysUnder = async (pass: string): Promise<string[]> => {
    store.lockSession();
    await store.initSessionKey(pass);
    await store.createCarrierStorePorts(OWNER).store.setRelink('e5'.repeat(32), 'p');
    return (await carrierKeys()).filter((k) => k.startsWith(`carrier_relink:${OWNER}:`)); // every generation: each passphrase has its own
  };
  const a = await rowKeysUnder(PASS);
  const b = await rowKeysUnder(`${PASS}-other`);
  assert.ok(b.length > a.length, 'a plain hash of the contact would give the same key');
  store.lockSession();
  await store.initSessionKey(PASS);
  assert.equal(await store.createCarrierStorePorts(OWNER).store.getRelink('e5'.repeat(32)), 'p', 'under the first passphrase the row opens again');
});

test('C6 ONE TRANSACTION: two instances on one database; a write that read before the other froze the generation loses its compare and is refused', { timeout: 60_000 }, async () => {
  store.lockSession();
  await store.initSessionKey(PASS);
  const writer = store.createCarrierStorePorts(OWNER);
  const copier = store.createCarrierStorePorts(OWNER);
  const before = await writer.store.getRow(ROW);
  assert.ok(before, 'the row C2/C3 left');
  await copier.freeze('ab'.repeat(8));
  await assert.rejects(writer.store.putRow(ROW, { ...before!, nextSeq: '77' }), (e: unknown) => (e as Error).name === 'CarrierFrozenError');
  assert.equal((await writer.store.getRow(ROW))!.nextSeq, before!.nextSeq, 'the write did not land');
  await copier.thaw();
  await writer.store.putRow(ROW, { ...before!, nextSeq: '78' });
  assert.equal((await copier.store.getRow(ROW))!.nextSeq, '78');
});
