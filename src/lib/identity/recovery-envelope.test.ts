// src/lib/identity/recovery-envelope.test.ts
// The recovery envelope on this device. Identities whose keys need the second secret get no backup without it, and no file replaces a good one unasked.
// Run: npx tsx --test src/lib/identity/recovery-envelope.test.ts
import 'fake-indexeddb/auto';
import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as store from './client-store';
import { WORDS_AND_SECRET } from './keys-from';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
import { BackupWithoutEnvelope, BackupWithoutFileKey, isKeyVaultLike } from '../crypto/recovery-envelope';
import { RESTORE_MESSAGES } from './restore-errors';
import { createShards, generateMasterSecret } from '../crypto/recovery';

const PASS = 'recovery-envelope-passphrase';
const WHEN = '2027-01-01T12:00:00.000Z';
const env = (tag: string) => ({ encrypted_keys: tag, iv: 'aXY=', auth_tag: 'dGFn', shamir: { threshold: 0, total: 0 }, master_secret_hash: 'ab' });
const HERE = env('here');
const FILE = env('file');
beforeEach(async () => { store.lockSession(); await store.clearAll('I understand this deletes all keys'); await store.initSessionKey(PASS); });

/** Writes the raw row, or takes it out. */
async function rawRow(fp: string, row: object | null): Promise<void> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => {
    const tx = db.transaction('vaults', 'readwrite');
    if (row) tx.objectStore('vaults').put({ fingerprint: fp, ...row }); else tx.objectStore('vaults').delete(fp);
    tx.oncomplete = () => ok(); tx.onabort = () => no(tx.error);
  });
  db.close();
}
async function owner(kind: 'words' | typeof WORDS_AND_SECRET): Promise<FixtureOwner> {
  const o = await mintFixtureOwner();
  await store.storeIdentity(o.fingerprint, o.identity, kind);
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  return o;
}
/** The two roads on which a file's envelope comes in without the words having been typed. Both answer with `noWayBackByWords`. */
const roads: Record<string, (o: FixtureOwner, vault: unknown, extra?: object) => Promise<{ noWayBackByWords?: true }>> = {
  'a plain backup': (o, vault, extra) => store.importAll({ version: '1.0', exported_at: WHEN, identity: { ...o.identity, ...extra }, contacts: [], vault } as never),
  'a backup by password': (o, vault, extra) => store.importVaultContentsReport({ version: '1.0', exported_at: WHEN, identity: { ...o.identity, ...extra }, contacts: [], trustGraph: { contacts: [] }, keys: {}, recovery: vault } as never, o.fingerprint),
};
const wrongKey = { enc_version: 1, iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' };
/** Every way in which there is no envelope here. */
const none: Record<string, (fp: string) => Promise<void>> = {
  'no row': (fp) => rawRow(fp, null),
  'a row that doesn\'t decrypt': async (fp) => { await store.storeVault(fp, HERE); await rawRow(fp, { ...wrongKey, enc_version: (await rowOf(fp)).enc_version }); },
  'a row whose text is no base64': async (fp) => { await store.storeVault(fp, HERE); await rawRow(fp, { ...wrongKey, iv: '%%', enc_version: (await rowOf(fp)).enc_version }); },
  'something that isn\'t an envelope': (fp) => store.storeVault(fp, { encrypted_keys: 'x' }),
  'an empty value': (fp) => store.storeVault(fp, null),
};
async function rowOf(fp: string): Promise<{ enc_version: unknown }> {
  const db = await new Promise<IDBDatabase>((ok) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); });
  const row = await new Promise<{ enc_version: unknown }>((ok) => { const g = db.transaction('vaults').objectStore('vaults').get(fp); g.onsuccess = () => ok(g.result); });
  db.close();
  return row;
}

test('T13 words and a secret: no envelope here = no backup, whatever is wrong with the row; a good one goes in', async () => {
  const o = await owner(WORDS_AND_SECRET);
  for (const [what, make] of Object.entries(none)) {
    await make(o.fingerprint);
    await assert.rejects(store.readFileLockParts(o.fingerprint), (e) => e instanceof BackupWithoutEnvelope, what);
  }
  assert.ok(await store.exportAll(o.fingerprint, false), 'without private keys there is nothing to open: as before');
  await store.storeVault(o.fingerprint, HERE);
  const noKey = (e: unknown) => e instanceof BackupWithoutFileKey;
  await assert.rejects(store.readFileLockParts(o.fingerprint), noKey, 'the envelope alone: without the file key there is no lock');
  await damageFileKey(o.fingerprint);
  await assert.rejects(store.readFileLockParts(o.fingerprint), noKey, 'a file key that does not open is as good as none');
  await store.storeFileKey(o.fingerprint, new Uint8Array(32).fill(7));
  assert.deepEqual(await store.readFileLockParts(o.fingerprint), { envelope: HERE, fileKey: new Uint8Array(32).fill(7) });
});

test('T13 words alone: a backup without an envelope is made as today', async () => {
  const o = await owner('words');
  const b = await store.exportAll(o.fingerprint, true);
  assert.ok(b.keys);
  assert.equal(await store.readFileLockParts(o.fingerprint), null);
  assert.equal(b.vault, undefined);
});

test('T13 a failed read or a locked session is its own error, never "no envelope"', async () => {
  const o = await owner(WORDS_AND_SECRET);
  await store.storeVault(o.fingerprint, HERE);
  await failingRead(async () => {
    await assert.rejects(store.readFileLockParts(o.fingerprint), (e) => !(e instanceof BackupWithoutEnvelope));
  });
  store.lockSession();
  await assert.rejects(store.readFileLockParts(o.fingerprint), (e) => !(e instanceof BackupWithoutEnvelope));
});

test('T13 the file key: a failed read or a locked session is its own error, never "no file key"; no identity here is not this kind', async () => {
  const o = await owner(WORDS_AND_SECRET);
  await store.storeVault(o.fingerprint, HERE);
  await store.storeFileKey(o.fingerprint, new Uint8Array(32).fill(7));
  const other = (e: unknown) => !(e instanceof BackupWithoutFileKey) && !(e instanceof BackupWithoutEnvelope);
  await failingRead(async () => { await assert.rejects(store.readFileLockParts(o.fingerprint), other); }, 'settings');
  store.lockSession();
  await assert.rejects(store.loadFileKey(o.fingerprint), other);
  await store.initSessionKey(PASS);
  assert.ok(await store.readFileLockParts(o.fingerprint), 'control: both pass by themselves');
  assert.equal(await store.readFileLockParts('0'.repeat(64)), null);
  await assert.rejects(store.exportAll('0'.repeat(64), false), /Identity not found/);
});

/** The sealed file key, with one letter of it changed. */
async function damageFileKey(fp: string): Promise<void> {
  await store.storeFileKey(fp, new Uint8Array(32).fill(7));
  const db = await new Promise<IDBDatabase>((ok) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); });
  await new Promise<void>((ok, no) => {
    const tx = db.transaction('settings', 'readwrite'), s = tx.objectStore('settings'), g = s.get(`file_key:${fp}`);
    g.onsuccess = () => { const c: string = g.result.value.ciphertext; s.put({ ...g.result, value: { ...g.result.value, ciphertext: (c[0] === 'A' ? 'B' : 'A') + c.slice(1) } }); };
    tx.oncomplete = () => { db.close(); ok(); };
    tx.onerror = () => no(tx.error);
  });
}

/** The vaults row can't be read while `run` goes on. */
async function failingRead(run: () => Promise<void>, table = 'vaults'): Promise<void> {
  const get = IDBObjectStore.prototype.get;
  let hit = 0;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, key: IDBValidKey) {
    if (this.name === table) { hit++; throw new DOMException('read failed', 'UnknownError'); }
    return get.call(this, key);
  } as typeof get;
  try { await run(); } finally { IDBObjectStore.prototype.get = get; }
  assert.ok(hit > 0, 'control: the read was reached');
}

/** The app locks at the n-th read of the vaults row (0: never). Answers how many such reads came before the identity was written. */
async function lockedAtRead(n: number, run: () => Promise<void>): Promise<number> {
  const { get, put } = IDBObjectStore.prototype;
  let reads = 0;
  let before: number | undefined;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, key: IDBValidKey) {
    if (this.name === 'vaults' && ++reads === n) store.lockSession();
    return get.call(this, key);
  } as typeof get;
  IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) {
    if (this.name === 'identities') before ??= reads;
    return put.apply(this, a);
  } as typeof put;
  try { await run(); } finally { Object.assign(IDBObjectStore.prototype, { get, put }); }
  assert.ok(reads >= n, 'control: the read was reached');
  return before ?? reads;
}

test('T13 and T19: the app locks while the envelope is read: no "no envelope", and a restore stops with nothing written', async () => {
  const o = await owner(WORDS_AND_SECRET);
  await store.storeVault(o.fingerprint, HERE);
  await lockedAtRead(1, async () => { await assert.rejects(store.readFileLockParts(o.fingerprint), /Session locked/); });
  const named = { ...o, identity: { ...o.identity, identity: { ...o.identity.identity, name: 'from the file' } } };
  for (const [road, bring] of Object.entries(roads)) {
    await store.initSessionKey(PASS);
    const reads = await lockedAtRead(0, async () => { await bring(o, FILE); });
    assert.ok(reads > 0, 'control');
    for (let n = 1; n <= reads; n++) {
      await store.initSessionKey(PASS);
      const open = await dump();
      await lockedAtRead(n, async () => { await assert.rejects(bring(named, FILE), Error, `${road}, read ${n}`); });
      const after = await dump();
      assert.deepEqual([after.identities, after.vaults], [open.identities, open.vaults], `${road}, read ${n}`);
    }
  }
});

for (const [road, bring] of Object.entries(roads)) {
  test(`T14 ${road}: an envelope that is here stays, for both kinds; with none here the file's comes in`, async () => {
    for (const kind of ['words', WORDS_AND_SECRET] as const) {
      const o = await owner(kind);
      await store.storeVault(o.fingerprint, HERE);
      const r = await bring(o, FILE);
      assert.deepEqual(await store.loadVault(o.fingerprint), HERE, `${kind}: stays`);
      assert.equal(r.noWayBackByWords, undefined);
      for (const [what, make] of Object.entries(none)) {
        await make(o.fingerprint);
        // A row this session's key doesn't open stops every restore earlier, before any write (restore-domain.ts), so there is nothing to replace.
        if (road === 'a plain backup' && /decrypt|base64/.test(what)) {
          const before = await dump();
          await assert.rejects(bring(o, FILE), { code: 'restore-domain' }, what);
          assert.deepEqual(await dump(), before);
          continue;
        }
        assert.equal((await bring(o, FILE)).noWayBackByWords, undefined);
        assert.deepEqual(await store.loadVault(o.fingerprint), FILE, `${kind}, ${what}: the file's comes in`);
      }
    }
  });

  test(`T19 ${road}: the envelope row can't be read: the restore stops with nothing written`, async () => {
    const o = await owner(WORDS_AND_SECRET);
    await store.storeVault(o.fingerprint, HERE);
    const before = await dump();
    await failingRead(async () => { await assert.rejects(bring({ ...o, identity: { ...o.identity, identity: { ...o.identity.identity, name: 'from the file' } } }, FILE)); });
    assert.deepEqual(await dump(), before);
  });

  test(`${road} for words and a secret without an envelope, on a device that has none: restored, and the report says that the words can't`, async () => {
    const mark = { keys_from: WORDS_AND_SECRET };
    const o = await mintFixtureOwner();
    for (const nothing of [undefined, null, { encrypted_keys: 'x' }]) assert.equal((await bring(o, nothing, mark)).noWayBackByWords, true);
    assert.ok(await store.loadIdentity(o.fingerprint), 'the identity is here');
    await store.storeVault(o.fingerprint, HERE);
    assert.equal((await bring(o, undefined, mark)).noWayBackByWords, undefined, 'one is here: nothing to say');
    const words = await mintFixtureOwner();
    assert.equal((await bring(words, undefined)).noWayBackByWords, undefined, 'words alone: nothing to say');
    const held = await owner(WORDS_AND_SECRET);
    assert.equal((held.identity as { keys_from?: string }).keys_from, undefined, 'control: this file says nothing of a second secret');
    assert.equal((await bring(held, undefined)).noWayBackByWords, true, 'the stored row decides, not the file');
  });
}

test('the recovery pieces of a file follow its envelope: beside one that stayed, only pieces of the same recovery secret come in', async () => {
  const o = await mintFixtureOwner();
  const pieces = async () => ({ threshold: 2, total: 3, shards: await createShards(generateMasterSecret(), 2, 3, o.fingerprint) });
  const mine = await pieces();
  const theirs = await pieces();
  await store.storeIdentity(o.fingerprint, o.identity);
  await store.storeVault(o.fingerprint, HERE);
  await store.storeShards(o.fingerprint, mine as never);
  const bring = (vault: object | undefined) => store.importAll({ version: '1.0', exported_at: WHEN, identity: o.identity, contacts: [], vault, shards: theirs } as never);
  for (const vault of [{ ...FILE, shamir: { threshold: 2, total: 3 }, master_secret_hash: 'cd' }, undefined]) {
    assert.equal((await bring(vault)).shardsDropped, undefined, 'this phone keeps its own record: nothing was lost');
    assert.deepEqual(await store.loadShards(o.fingerprint), mine);
  }
  for (const vault of [{ ...FILE, shamir: { threshold: 2, total: 3 }, master_secret_hash: 'cd' }, undefined]) {
    const bare = await mintFixtureOwner();
    await store.storeIdentity(bare.fingerprint, bare.identity);
    await store.storeVault(bare.fingerprint, HERE);
    const left = await store.importAll({ version: '1.0', exported_at: WHEN, identity: bare.identity, contacts: [], vault,
      shards: { threshold: 2, total: 3, shards: await createShards(generateMasterSecret(), 2, 3, bare.fingerprint) } } as never);
    assert.deepEqual([left.shardsDropped, await store.loadShards(bare.fingerprint)], [true, null], `left out, and none here: the report says so (${vault ? 'another envelope' : 'no envelope'} in the file)`);
    const again = { threshold: 2, total: 3, shards: await createShards(generateMasterSecret(), 2, 3, bare.fingerprint) };
    const copy = await store.importAll({ version: '1.0', exported_at: WHEN, identity: bare.identity, contacts: [], vault: { ...FILE, shamir: { threshold: 2, total: 3 } }, shards: again } as never);
    assert.deepEqual([copy.shardsDropped, await store.loadShards(bare.fingerprint)], [undefined, again], 'another copy, of the recovery secret this phone holds, brings the record back, as the sentence says');
  }
  await bring({ ...FILE, shamir: { threshold: 2, total: 3 } });
  assert.deepEqual(await store.loadShards(o.fingerprint), theirs, 'the same recovery secret');
  await rawRow(o.fingerprint, null);
  await store.storeShards(o.fingerprint, mine as never);
  await bring({ ...FILE, shamir: { threshold: 2, total: 3 }, master_secret_hash: 'cd' });
  assert.deepEqual(await store.loadShards(o.fingerprint), theirs, 'no envelope here: both come in');
});

async function dump(): Promise<Record<string, unknown[]>> {
  const db = await new Promise<IDBDatabase>((ok) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); });
  const out: Record<string, unknown[]> = {};
  for (const name of Array.from(db.objectStoreNames)) out[name] = await new Promise((ok) => { const g = db.transaction(name).objectStore(name).getAll(); g.onsuccess = () => ok(g.result); });
  db.close();
  return out;
}

test('the shape of an envelope, and the sentence on both restore screens', () => {
  assert.equal(isKeyVaultLike(HERE), true);
  for (const field of ['encrypted_keys', 'iv', 'auth_tag', 'master_secret_hash']) assert.equal(isKeyVaultLike({ ...HERE, [field]: undefined }), false, field);
  for (const x of [null, undefined, 'x', 1, {}]) assert.equal(isKeyVaultLike(x), false);
  const s = readFileSync(new URL('../../components/SoverentityFrontend.tsx', import.meta.url), 'utf8');
  assert.equal(s.split('noWayBackByWords').length - 1, 2);
  assert.equal(s.split('RESTORE_MESSAGES.wordsCantBringBack').length - 1, 2);
  assert.equal(RESTORE_MESSAGES.wordsCantBringBack, "Restored with your password. This file doesn't hold the part your recovery words open, so your words can't bring this identity back from this file. This phone can't make a new backup either.");
});
