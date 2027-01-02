// src/lib/identity/keys-from.test.ts
// The mark on an identity row: keys from the words alone, or from the words and a second secret. Who may set or remove it.
// Run: npx tsx --test src/lib/identity/keys-from.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as store from './client-store';
import { BrowserIdentity } from './browser-identity';
import { SoverentityIdentity } from './core';
import { madeFromWords, marksSecret, withKeysFrom, WORDS_AND_SECRET } from './keys-from';
import { KeysInNoFile, OlderFileForThisIdentity } from '../crypto/recovery-envelope';
import { createShards, generateMasterSecret } from '../crypto/recovery';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const MARK = { keys_from: WORDS_AND_SECRET };
const WHEN = '2027-01-01T12:00:00.000Z';
before(async () => { await store.initSessionKey('keys-from-passphrase'); });
const markOf = async (fp: string): Promise<unknown> => (await store.loadIdentity(fp))?.keys_from;

/** The four roads on which a file's identity comes in without the words having been typed. */
const roads: Record<string, (o: FixtureOwner, extra: object) => Promise<unknown>> = {
  'a plain backup': (o, extra) => store.importAll({ version: '1.0', exported_at: WHEN, identity: { ...o.identity, ...extra }, contacts: [] } as never),
  'a backup by password': (o, extra) => store.importVaultContentsReport({ version: '1.0', exported_at: WHEN, identity: { ...o.identity, ...extra }, contacts: [], trustGraph: { contacts: [] }, keys: {} } as never, o.fingerprint),
  'an identity file': (o, extra) => new BrowserIdentity().importIdentity({ identity: { ...o.identity, ...extra }, exported_at: WHEN } as never),
  // As SoverentityFrontend wraps it: the file's own fields lie one level down.
  'a raw identity object': (o, extra) => store.storeIdentity(o.fingerprint, { identity: { ...o.identity.identity, ...extra } }),
};

for (const [road, bring] of Object.entries(roads)) {
  test(`T15 ${road}: the row that is here keeps its answer; on a clean device the file's counts`, async () => {
    const raw = road === 'a raw identity object'; // the others are older kinds of file: for an identity with the mark they don't come in at all
    const marked = await mintFixtureOwner();
    await store.storeIdentity(marked.fingerprint, { ...marked.identity, n: 1 }, WORDS_AND_SECRET);
    if (raw) await bring(marked, {});
    else {
      await assert.rejects(bring(marked, {}), OlderFileForThisIdentity);
      assert.equal((await store.loadIdentity(marked.fingerprint)).n, 1, 'nothing written');
    }
    assert.equal(await markOf(marked.fingerprint), WORDS_AND_SECRET, 'left out of the file: stays');

    const words = await mintFixtureOwner();
    await store.storeIdentity(words.fingerprint, words.identity, 'words');
    if (raw) await bring(words, MARK);
    else await assert.rejects(bring(words, MARK), OlderFileForThisIdentity);
    assert.equal(marksSecret(await store.loadIdentity(words.fingerprint)), false, 'planted in the file: still none, on top or one level down');

    const clean = await mintFixtureOwner();
    if (raw) await bring(clean, MARK);
    else await assert.rejects(bring(clean, MARK), OlderFileForThisIdentity);
    assert.equal(await markOf(clean.fingerprint), raw ? WORDS_AND_SECRET : undefined, 'nothing here: the file\'s counts');
    const plain = await mintFixtureOwner();
    await bring(plain, {});
    assert.equal(marksSecret(await store.loadIdentity(plain.fingerprint)), false, 'nothing here, no mark in the file: none');
  });
}

test('whoever knows decides, in both directions, over the row and over the data', async () => {
  const o = await mintFixtureOwner();
  await store.storeIdentity(o.fingerprint, { ...o.identity, ...MARK }, 'words');
  assert.equal(marksSecret(await store.loadIdentity(o.fingerprint)), false);
  await store.storeIdentity(o.fingerprint, o.identity, WORDS_AND_SECRET);
  assert.equal(await markOf(o.fingerprint), WORDS_AND_SECRET);
  await store.storeIdentity(o.fingerprint, { ...o.identity, ...MARK }, 'words');
  assert.equal(marksSecret(await store.loadIdentity(o.fingerprint)), false);
});

test('a value nobody knows counts as the mark and is stored as the known one; it never stays one level down', () => {
  for (const v of ['something else', '', null, 0, false]) {
    assert.deepEqual(withKeysFrom<object>({ a: 1, keys_from: v }, undefined), { a: 1, ...MARK }, String(v));
    assert.deepEqual(withKeysFrom<object>({ a: 1 }, { identity: { fingerprint: 'f' }, keys_from: v }), { a: 1, ...MARK }, `row: ${String(v)}`);
  }
  assert.deepEqual(withKeysFrom({ identity: { fingerprint: 'f', ...MARK } }, undefined), { identity: { fingerprint: 'f' }, ...MARK });
  assert.deepEqual(withKeysFrom({ identity: { fingerprint: 'f', ...MARK } }, { identity: { fingerprint: 'f' } }), { identity: { fingerprint: 'f' } });
  assert.deepEqual(withKeysFrom({ identity: { fingerprint: 'f', ...MARK } }, undefined, 'words'), { identity: { fingerprint: 'f' } }, 'whoever knows clears it there too');
});

test('a record here that can\'t be read gives no answer of its own, but a mark on it still counts', () => {
  assert.equal(marksSecret(withKeysFrom({ a: 1, ...MARK }, {})), true);
  assert.equal(marksSecret(withKeysFrom<object>({ a: 1 }, MARK)), true);
  assert.equal(marksSecret(withKeysFrom<object>({ a: 1 }, {})), false);
});

test('the older mark on a readable row stays when a file leaves it out; whoever knows may drop it, and it is never made up', () => {
  const row = { identity: { fingerprint: 'f' }, seed_derived: true };
  const data: object = { a: 1 };
  assert.deepEqual(withKeysFrom(data, row), { a: 1, seed_derived: true });
  assert.deepEqual(data, { a: 1 }, 'the caller\'s data is not changed');
  assert.deepEqual(withKeysFrom(data, { ...row, ...MARK }), { a: 1, seed_derived: true, ...MARK }, 'both marks');
  assert.deepEqual(withKeysFrom(data, row, 'words'), { a: 1 });
  assert.deepEqual(withKeysFrom(data, { identity: { fingerprint: 'f' } }), { a: 1 });
  assert.deepEqual(withKeysFrom(data, { seed_derived: true } as never), { a: 1 }, 'a record that can\'t be read');
});

test('without a mark anywhere the very same data is stored, and the caller\'s data is never changed', () => {
  const data = { identity: { fingerprint: 'f' }, x: 1 };
  assert.equal(withKeysFrom(data, { identity: { fingerprint: 'f' } }), data);
  const marked = { identity: { fingerprint: 'f', ...MARK }, ...MARK };
  const before = structuredClone(marked);
  withKeysFrom(marked, undefined, 'words');
  assert.deepEqual(marked, before);
});

test('the other writers keep the mark: a new card number, a checked address', async () => {
  const o = await mintFixtureOwner();
  await store.storeIdentity(o.fingerprint, o.identity, WORDS_AND_SECRET);
  await store.bumpIdentityCardVersion(o.fingerprint);
  assert.equal(await markOf(o.fingerprint), WORDS_AND_SECRET);
  await new BrowserIdentity().verifyIdentifier({ fingerprint: o.fingerprint, type: 'email', value: 'x' });
  assert.equal(await markOf(o.fingerprint), WORDS_AND_SECRET);
});

test('two writes at once: the one that leaves the mark out can\'t take it away', async () => {
  const o = await mintFixtureOwner();
  await Promise.all([store.storeIdentity(o.fingerprint, o.identity, WORDS_AND_SECRET), store.storeIdentity(o.fingerprint, o.identity)]);
  assert.equal(await markOf(o.fingerprint), WORDS_AND_SECRET);
});

test('a write that can\'t be stored says why and leaves the row', async () => {
  const o = await mintFixtureOwner();
  await store.storeIdentity(o.fingerprint, o.identity, WORDS_AND_SECRET);
  await assert.rejects(store.storeIdentity(o.fingerprint, { ...o.identity, broken: () => 0 }), { name: 'DataCloneError' });
  assert.equal(await markOf(o.fingerprint), WORDS_AND_SECRET);
});

test('a row that can\'t be read is never "no row": the error goes up and nothing is written', async () => {
  const o = await mintFixtureOwner();
  await store.storeIdentity(o.fingerprint, { ...o.identity, n: 1 }, WORDS_AND_SECRET);
  const get = IDBObjectStore.prototype.get;
  let hit = 0;
  // A real request that fails: adding a key that is taken.
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, key: IDBValidKey) {
    if (this.name !== 'identities' || this.transaction.mode !== 'readwrite') return get.call(this, key);
    hit++;
    return this.add({ fingerprint: key }) as IDBRequest;
  } as typeof get;
  try { await assert.rejects(store.storeIdentity(o.fingerprint, { ...o.identity, n: 2 }), { name: 'ConstraintError' }); } finally { IDBObjectStore.prototype.get = get; }
  assert.equal(hit, 1, 'control: the read was reached');
  const row = await store.loadIdentity(o.fingerprint);
  assert.deepEqual([row.n, row.keys_from], [1, WORDS_AND_SECRET]);
});

test('an identity made from its words never has recovery pieces: none goes into a backup, and a file can\'t plant them, whether the row or the file says so', async () => {
  const pieces = async (o: FixtureOwner) => {
    const made = await createShards(generateMasterSecret(), 2, 3, o.fingerprint);
    return { threshold: 2, total: 3, shards: made };
  };
  const plant = async (o: FixtureOwner, extra: object) => {
    await store.importAll({ version: '1.0', exported_at: WHEN, identity: { ...o.identity, ...extra }, contacts: [], shards: await pieces(o) } as never);
    return store.loadShards(o.fingerprint);
  };
  const older = await mintFixtureOwner();
  assert.ok(await plant(older, {}), 'control: an older identity gets its pieces back');
  const byFile = await mintFixtureOwner();
  await assert.rejects(plant(byFile, MARK), OlderFileForThisIdentity);
  assert.equal(await store.loadShards(byFile.fingerprint), null);
  const byRow = await mintFixtureOwner();
  await store.storeIdentity(byRow.fingerprint, byRow.identity, WORDS_AND_SECRET);
  await assert.rejects(plant(byRow, {}), OlderFileForThisIdentity);
  assert.equal(await store.loadShards(byRow.fingerprint), null);

  const words = await mintFixtureOwner();
  await store.storeIdentity(words.fingerprint, { ...words.identity, seed_derived: true }, 'words');
  assert.equal(await plant(words, {}), null);

  for (const o of [older, words, byRow]) {
    await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
    await store.storeShards(o.fingerprint, await pieces(o) as never);
  }
  assert.ok((await store.exportAll(older.fingerprint, true)).shards, 'control');
  assert.equal((await store.exportAll(words.fingerprint, true)).shards, undefined);
  await assert.rejects(store.exportAll(byRow.fingerprint, true), (e) => e instanceof KeysInNoFile, 'no such backup at all');
  assert.equal((await store.exportAll(byRow.fingerprint, false)).shards, undefined);
});

test('unlocking makes no random mailbox root for an identity with the mark, also when its older mark is gone', async () => {
  const pass = 'keys-from-passphrase';
  const marked = await mintFixtureOwner();
  const old = await mintFixtureOwner();
  for (const o of [marked, old]) {
    await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
    await store.storePQKeys(o.fingerprint, o.pq);
    await store.storeIdentity(o.fingerprint, o.identity, o === marked ? WORDS_AND_SECRET : 'words');
  }
  store.lockSession();
  await store.initSessionKey(pass);
  assert.ok(await store.loadMailboxAuthRoot(old.fingerprint), 'control: an identity from before the words gets one');
  assert.equal(await store.loadMailboxAuthRoot(marked.fingerprint), null);
});

test('T8 the same rule in the file store: sign-up, import, a checked address', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'svrnty-keys-from-'));
  try {
    const id = new SoverentityIdentity({ storageDir: dir });
    const { identity, fingerprint } = await id.generateIdentity({ name: 'F', email: 'f@x.test' });
    const file = join(dir, `${fingerprint}.json`);
    const read = async () => JSON.parse(await readFile(file, 'utf8'));
    assert.ok((await readdir(dir)).includes(`${fingerprint}.json`));
    assert.equal(marksSecret(await read()), false, 'a sign-up today: the words alone');
    await id.importIdentity({ identity: { ...identity, ...MARK }, exported_at: WHEN } as never);
    assert.equal(marksSecret(await read()), false, 'planted: still none');
    await writeFile(file, JSON.stringify({ ...identity, ...MARK }));
    await id.importIdentity({ identity, exported_at: WHEN } as never);
    assert.equal((await read()).keys_from, WORDS_AND_SECRET, 'left out: stays');
    await writeFile(file, '{"keys_from":"words+sec');
    await assert.rejects(id.importIdentity({ identity, exported_at: WHEN } as never), SyntaxError);
    assert.equal(await readFile(file, 'utf8'), '{"keys_from":"words+sec', 'a file that does not parse is not "none here": nothing is written over it');
    await rm(file);
    await id.importIdentity({ identity: { ...identity, ...MARK }, exported_at: WHEN } as never);
    assert.equal((await read()).keys_from, WORDS_AND_SECRET, 'nothing here: the file\'s counts');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('nobody else writes an identity row', async () => {
  const src = await readFile(new URL('./client-store.ts', import.meta.url), 'utf8');
  const writes = [...src.matchAll(/rwTx\(db, [^)]*'identities'|txPut\('identities'|txDelete\('identities'/g)].map((m) => m[0]);
  assert.deepEqual(writes, ["rwTx(db, 'identities'", "rwTx(db, 'identities'"], 'storeIdentity and bumpIdentityCardVersion');
});

test('nobody asks for the older mark by itself: the one question is madeFromWords (what is sealed in the envelope has its own)', async () => {
  assert.deepEqual([madeFromWords({ seed_derived: true }), madeFromWords(MARK), madeFromWords({ identity: MARK }), madeFromWords({}), madeFromWords(null)], [true, true, true, false, false]);
  const root = new URL('../../', import.meta.url).pathname;
  const found: string[] = [];
  for (const f of await readdir(root, { recursive: true })) {
    if (!/\.tsx?$/.test(f) || /\.test\.tsx?$/.test(f) || f === 'lib/identity/keys-from.ts') continue;
    for (const m of (await readFile(join(root, f), 'utf8')).matchAll(/(\w+)\??\.seed_derived|\['seed_derived'\]|\{[^}=]*\bseed_derived\b[^}]*\} = /g)) found.push(`${f}: ${m[0]}`);
  }
  assert.deepEqual(found.sort(), ['components/recovery/seedVaultRestore.ts: bundle.seed_derived', 'lib/crypto/recovery.ts: bundle.seed_derived']);
});
