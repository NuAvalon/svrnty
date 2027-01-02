// src/lib/identity/two-half-keys.test.ts
// Keys made from the recovery words AND a second secret that lies in the recovery envelope: sign-up, and the way back with words + file. The switch is off
// in the app; the tests hand it in.
// Run: npx tsx --test src/lib/identity/two-half-keys.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as store from './client-store';
import { browser, password, reset, setup } from './own-document-test-kit';
import { SoverentityIdentity } from './core';
import { buildOwnCard } from './own-card';
import { marksSecret, WORDS_AND_SECRET } from './keys-from';
import { deriveIdentityKeyMaterial } from './seed-keys';
import { assertSignUpCanComeBack, seedGenesis } from './seed-genesis';
import { initNotesStore, listThreads, lockNotesStore, putThread } from '../messaging/store';
import { mailboxRootFromMasterSecret } from '../crypto/mailbox-auth-seed';
import { deriveDeviceMailboxKeypair } from '../crypto/mailbox-keys';
import { mailboxPublicOf } from './device-mailbox';
import { createKeyVault, decryptVault, seedPhraseToMasterSecret, type KeyVault, type PrivateKeyBundle } from '../crypto/recovery';
import { vaultSecretField, vaultSecretOf } from '../crypto/vault-secret';
import { fileKeyFromMasterSecret } from '../crypto/file-key';
import { KeysInNoFile } from '../crypto/recovery-envelope';
import { decryptKey, readPrivateKey } from 'openpgp';
import { packVault } from '../sync/vault';
import { v5FileMaker } from '../sync/vault-v5-test-kit';
import { v5Body } from '../sync/vault-v5-body';
import { NeedsBackupFile, restoreIdentityFromSeed, restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';

const USER = { name: 'Two Halves', email: 'two@x.test' };
const two = () => browser.generateIdentity(USER, { unlockPassphrase: password, twoHalfKeys: true });
const one = () => browser.generateIdentity(USER, { unlockPassphrase: password });
const masterOf = (words: string) => seedPhraseToMasterSecret(words);
const bundleOf = (vault: KeyVault, words: string) => decryptVault(vault, masterOf(words));
/** The same envelope with another bundle in it: only somebody with the words can make one. */
const reseal = async (bundle: PrivateKeyBundle, words: string, fp: string) => (await createKeyVault(bundle, 3, 5, fp, masterOf(words), { createShards: false })).vault;
type Setup = Awaited<ReturnType<typeof setup>>;
const makeV5 = v5FileMaker(password);
/** A genuine backup file (v5) of this identity with this envelope in it. `at`: where the body says its mailbox is. */
async function fileWith(envelope: unknown, made: Setup, at = { generation: 0, counter: 0 }): Promise<ArrayBuffer> {
  const contents = { ...made.contents, keys: { ...made.contents.keys, mailbox_auth: { ...at, root: '' } } };
  return makeV5(v5Body(contents as never), envelope as KeyVault, fileKeyFromMasterSecret(masterOf(made.words), vaultSecretOf(await bundleOf(made.vault, made.words))!));
}
const rootHeld = async (fp: string) => { const r = await store.loadMailboxAuthRoot(fp); return r && { generation: r.generation, root: Buffer.from(r.root).toString('hex') }; };
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
async function everyRow(): Promise<Record<string, unknown[]>> {
  const db = await new Promise<IDBDatabase>((ok) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); });
  const out: Record<string, unknown[]> = {};
  for (const name of Array.from(db.objectStoreNames)) out[name] = await new Promise((ok) => { const g = db.transaction(name).objectStore(name).getAll(); g.onsuccess = () => ok(g.result); });
  db.close();
  return out;
}

test('T5 sign-up with both halves, then words + file on a clean device: the same keys, mailbox root, device mailbox and document, and the mark is there', async () => {
  const made = await setup(two);
  const { fp, words, doc, vault, contents } = made;
  const s = vaultSecretOf(await bundleOf(vault, words))!;
  assert.equal(s.length, 32);
  assert.notEqual(deriveIdentityKeyMaterial(masterOf(words), 0).fingerprint, fp, 'the words alone make other keys');
  assert.equal(deriveIdentityKeyMaterial(masterOf(words), 0, s).fingerprint, fp);
  const fileKey = fileKeyFromMasterSecret(masterOf(words), s);
  assert.deepEqual(await store.loadFileKey(fp), fileKey);
  const before = { root: await rootHeld(fp), box: (await store.getMyDeviceMailbox(fp))!.fp, pub: (await store.loadIdentity(fp)).device_mailbox };
  assert.deepEqual(before.root, { generation: 0, root: hex(mailboxRootFromMasterSecret(masterOf(words), 0, s)) });
  assert.deepEqual(before.pub, mailboxPublicOf(deriveDeviceMailboxKeypair(masterOf(words), 0, s)));
  assert.equal((await store.loadIdentity(fp)).keys_from, WORDS_AND_SECRET);

  const file = await fileWith(vault, made);
  await reset();
  const r = await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  assert.equal(r.fingerprint, fp);
  const row = await store.loadIdentity(fp);
  assert.deepEqual([row.keys_from, row.seed_derived, row.identity.public_key === contents.identity.identity.public_key, row.post_quantum.kem_public_key], [WORDS_AND_SECRET, true, true, contents.identity.post_quantum!.kem_public_key]);
  assert.deepEqual({ root: await rootHeld(fp), box: (await store.getMyDeviceMailbox(fp))!.fp, pub: row.device_mailbox }, before);
  const back = await store.ownDocument(fp);
  assert.ok(typeof back === 'object');
  assert.deepEqual([back.did, back.stateHash], [doc.did, doc.stateHash]);
  const key = (await store.loadKey(fp))!;
  assert.ok((await decryptKey({ privateKey: await readPrivateKey({ armoredKey: key.privateKey }), passphrase: key.passphrase })).isDecrypted(), 'the key made again opens');
  assert.equal((await store.loadPQKeys(fp)).kem.publicKey, contents.identity.post_quantum!.kem_public_key);
  const next = (await store.readFileLockParts(fp))!;
  assert.deepEqual(next.fileKey, fileKey, 'the next backup gets the same lock');
  assert.deepEqual(vaultSecretOf(await bundleOf(next.envelope, words)), s, 'and holds the second secret again');
});

test('the chats on this phone open again after a restore with the words, for both kinds: the key record comes back with the same passphrase', async () => {
  const thread = { thread_id: 't1', kind: 'direct', participants: [], created_at: '2026-01-01T00:00:00Z', last_activity: '2026-01-01T00:00:00Z' } as unknown as Parameters<typeof putThread>[0];
  const chatsWith = async (passphrase: string, fp: string) => {
    lockNotesStore();
    await initNotesStore(passphrase, fp, { reconcile: false });
    return (await listThreads()).length;
  };
  for (const [what, signUp] of Object.entries({ 'words and a second secret': two, 'the words alone': one })) {
    const made = await setup(signUp);
    const { fp, words, vault, contents } = made;
    const before = (await store.loadKey(fp))!.passphrase;
    assert.equal(await chatsWith(before, fp), 0);
    await putThread(thread);
    const file = signUp === two ? await fileWith(vault, made) : await packVault({ ...contents, recovery: vault } as never, password);
    await reset(); // the identity is gone from this phone, its chats are not
    await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
    const after = (await store.loadKey(fp))!.passphrase;
    assert.equal(after, before, what);
    assert.equal(await chatsWith('another passphrase', fp), 0, `${what}, control: the chats are sealed under it`);
    assert.equal(await chatsWith(after, fp), 1, what);
  }
  lockNotesStore();
});

test('only a second secret makes the passphrase: for the words alone it is drawn, as it always was, and its envelope carries it', async () => {
  const master = new Uint8Array(32).fill(3);
  const [a, b] = [await seedGenesis(master), await seedGenesis(master)];
  assert.notEqual(a.passphrase, b.passphrase);
  assert.equal(a.keyBundle.classical_passphrase, a.passphrase);
  const secret = new Uint8Array(32).fill(4);
  const [c, d] = [await seedGenesis(master, secret), await seedGenesis(master, secret)];
  assert.equal(c.passphrase, d.passphrase);
  assert.equal(c.keyBundle.classical_passphrase, undefined, 'the envelope holds the second secret instead');
});

test('T12 the same words with two second secrets: two fingerprints, one id', async (t) => {
  const draw = crypto.getRandomValues.bind(crypto);
  const signUp = async (fill: number) => {
    let n = 0;
    const m = t.mock.method(crypto, 'getRandomValues', ((b: Uint8Array) => (n++ === 0 ? b.fill(5) : n === 2 ? b.fill(fill) : draw(b))) as never);
    try { return await setup(two); } finally { m.mock.restore(); }
  };
  const a = await signUp(1);
  const b = await signUp(2);
  assert.equal(a.words, b.words, 'control: the same words');
  assert.notEqual(a.fp, b.fp);
  assert.equal(a.doc.did, b.doc.did);
  assert.notEqual(a.doc.stateHash, b.doc.stateHash, 'the first state names the everyday keys');
});

test('T20 words + file brings back the mailbox root of the generation in the envelope', async () => {
  const made = await setup(two);
  const { fp, words, vault } = made;
  const bundle = await bundleOf(vault, words);
  const file = await fileWith(await reseal({ ...bundle, mailbox_generation: 1 }, words, fp), made, { generation: 1, counter: 0 });
  await reset();
  await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  assert.deepEqual(await rootHeld(fp), { generation: 1, root: hex(mailboxRootFromMasterSecret(masterOf(words), 1, vaultSecretOf(bundle))) });
});

test('T6 the opened envelope decides what the keys are made from: a planted mark goes, a missing or broken second secret stops the restore before any write', async () => {
  const plain = await setup(one);
  // (a) the file and the row say "words and a secret", the envelope knows better and the words alone fit
  plain.contents.identity = { ...plain.contents.identity, keys_from: WORDS_AND_SECRET } as never;
  const planted = await packVault(plain.contents, password); // a whole file: its identity carries the mark
  await store.storeIdentity(plain.fp, await store.loadIdentity(plain.fp), WORDS_AND_SECRET);
  await restoreIdentityFromSeedVault(planted, plain.words, password, 'lost_locked');
  assert.equal(marksSecret(await store.loadIdentity(plain.fp)), false);

  // (b) the keys need a second secret and the envelope has none, or a broken one
  const made = await setup(two);
  const { fp, words, vault } = made;
  const good = await bundleOf(vault, words);
  const field = good.vault_secret!;
  const bad: Record<string, [unknown, string]> = {
    missing: [undefined, 'vault-recovery-unreadable'], // neither keys nor a second secret in it
    null: [null, 'vault-recovery-unreadable'],
    empty: ['', 'vault-recovery-unreadable'],
    short: [btoa('x'.repeat(31)), 'vault-recovery-unreadable'],
    zeros: [btoa('\0'.repeat(32)), 'vault-recovery-unreadable'],
    'no base64': ['%%', 'vault-recovery-unreadable'],
    'another spelling': [field.replace(/=$/, ''), 'vault-recovery-unreadable'],
    bytes: [[1, 2, 3], 'vault-recovery-unreadable'],
    'another secret': [vaultSecretField(new Uint8Array(32).fill(3)), 'seed-backup-identity-mismatch'],
  };
  await reset();
  const before = await everyRow();
  for (const [what, [value, code]] of Object.entries(bad)) {
    const file = await fileWith(await reseal({ ...good, vault_secret: value as string }, words, fp), made);
    await assert.rejects(restoreIdentityFromSeedVault(file, words, password, 'lost_locked'), { code }, what);
    assert.deepEqual(await everyRow(), before, `${what}: nothing written`);
  }
});

test('T6 the claim is the envelope\'s own: another fingerprint in it, none, or another public key stops the restore before any write, though the words and the second secret are right', async () => {
  const made = await setup(two);
  const { fp, words, vault } = made;
  const good = await bundleOf(vault, words);
  await reset();
  const before = await everyRow();
  const other = Buffer.from(good.pq_signing_public_key!, 'base64');
  other[9] ^= 1;
  for (const [what, change] of Object.entries({
    'another fingerprint': { identity_fingerprint: 'ab'.repeat(32) }, 'no fingerprint': { identity_fingerprint: undefined }, 'another public key': { pq_signing_public_key: other.toString('base64') },
  })) {
    const file = await fileWith(await reseal({ ...good, ...change }, words, fp), made);
    await assert.rejects(restoreIdentityFromSeedVault(file, words, password, 'lost_locked'), Error, what);
    assert.deepEqual(await everyRow(), before, `${what}: nothing written`);
  }
});

test('the file key is written last, at the sign-up and in the restore: stopped at any write before it, it isn\'t there, and the same restore again completes it', async (t) => {
  const made = await setup(two);
  const { fp, words, vault } = made;
  const file = await fileWith(vault, made);
  const isFileKey = (v: unknown) => String((v as { key?: unknown } | null)?.key).startsWith('file_key:');
  /** The order of the writes, and a stop at the n-th. */
  const watched = async (stopAt: number, run: () => Promise<unknown>) => {
    const order: string[] = [];
    const mocks = (['put', 'add'] as const).map((name) => {
      const real = IDBObjectStore.prototype[name];
      return t.mock.method(IDBObjectStore.prototype, name, function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) {
        order.push(isFileKey(a[0]) ? 'file key' : this.name);
        if (order.length === stopAt) throw new Error('stopped here');
        return real.apply(this, a);
      });
    });
    try { await run(); } finally { for (const m of mocks) m.mock.restore(); }
    return order;
  };
  for (const [what, run] of Object.entries({ 'the sign-up': two, 'the restore': () => restoreIdentityFromSeedVault(file, words, password, 'lost_locked') })) {
    await reset();
    const order = await watched(0, run);
    const at = order.indexOf('file key');
    assert.equal(order.lastIndexOf('file key'), at, `${what}: written once`);
    for (const name of ['mailbox_auth', 'keys', 'pq_keys', 'vaults', 'identities', 'device_mailbox']) assert.ok(order.includes(name) && order.lastIndexOf(name) < at, `${what}: ${name} before it (${order})`);
    for (const n of [at - 1, at, at + 1]) {
      await reset();
      await assert.rejects(watched(n, run));
      assert.ok(!JSON.stringify((await everyRow()).settings.map((r) => (r as { key: string }).key)).includes('file_key:'), `${what}: stopped at write ${n}`);
    }
  }
  await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  assert.ok(await store.loadFileKey(fp));
  assert.ok(await store.loadKey(fp));
});

test('T14 with the words typed the envelope of the file replaces the one here: the words have just opened it', async () => {
  const made = await setup(two);
  const { fp, words, vault } = made;
  const file = await fileWith(vault, made);
  await store.storeVault(fp, { ...vault, encrypted_keys: 'dead' });
  await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  assert.deepEqual(await store.loadVault(fp), vault);
});

test('T7 words alone: refused before any write with the switch on, as today with it off', async () => {
  const { fp, words } = await setup(one);
  await reset();
  const before = await everyRow();
  await assert.rejects(restoreIdentityFromSeed(words, password, 'lost_locked', true), NeedsBackupFile);
  assert.deepEqual(await everyRow(), before);
  assert.equal((await restoreIdentityFromSeed(words, password, 'lost_locked')).fingerprint, fp);
});

test('T10 switch off: no second secret in the envelope, no mark, and the keys of the words alone', async () => {
  const { fp, words, vault } = await setup(one);
  const bundle = await bundleOf(vault, words);
  assert.equal('vault_secret' in bundle, false);
  assert.equal(marksSecret(await store.loadIdentity(fp)), false);
  assert.equal(deriveIdentityKeyMaterial(masterOf(words), 0).fingerprint, fp);
});

test('T18 the row has lost both marks: with a second secret in the envelope it is still no "older" identity, and another mailbox root is refused', async () => {
  const made = await setup(two);
  const { fp, words, vault } = made;
  const file = await fileWith(vault, made);
  const row = await store.loadIdentity(fp);
  delete row.seed_derived;
  await store.storeIdentity(fp, row, 'words');
  await store.commitExtra(async () => ({ expects: [], ops: [{ store: 'mailbox_auth', delete: fp }] }));
  await store.storeMailboxAuthRoot(fp, { generation: 0, counter: 0, root: new Uint8Array(32).fill(7) });
  await assert.rejects(restoreIdentityFromSeedVault(file, words, password, 'lost_locked'), { code: 'mailbox-generation-mismatch' });
  assert.equal((await rootHeld(fp))!.root, '07'.repeat(32));
});

test('T11 and T16: a second secret broken between drawing and storing stops the sign-up before the first write, and both secrets are wiped', async (t) => {
  await reset();
  const before = await everyRow();
  const held: Uint8Array[] = [];
  const draw = crypto.getRandomValues.bind(crypto);
  t.mock.method(crypto, 'getRandomValues', ((b: Uint8Array) => { if (b instanceof Uint8Array && b.length === 32 && held.length < 2) held.push(b); return draw(b); }) as never);
  // The envelope is sealed over JSON: what goes in is changed there, as a slip in the code would.
  const real = JSON.stringify;
  const s = t.mock.method(JSON, 'stringify', ((v: unknown, ...rest: never[]) => real((v as { vault_secret?: string } | null)?.vault_secret ? { ...(v as object), vault_secret: vaultSecretField(new Uint8Array(32).fill(4)) } : v, ...rest)) as never);
  await assert.rejects(browser.prepareIdentity(USER, { twoHalfKeys: true }), /does not hold the second secret/);
  s.mock.restore();
  assert.equal(held.length, 2, 'control: the words\' secret and the second one');
  for (const b of held) assert.deepEqual(b, new Uint8Array(32));
  assert.deepEqual(await everyRow(), before);
});

test('T16 a good envelope whose second secret gives another fingerprint than this sign-up\'s is refused', async () => {
  const { fp, words, vault } = await setup(two);
  const s = vaultSecretOf(await bundleOf(vault, words))!;
  await assertSignUpCanComeBack(vault, masterOf(words), s, fp);
  await assert.rejects(assertSignUpCanComeBack(vault, masterOf(words), s, fp.replace(/^./, (c: string) => (c === 'a' ? 'b' : 'a'))), /do not make this identity/);
});

test('T16 the file store: a second secret broken before it is stored stops the sign-up, and the folder holds nothing of it', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'svrnty-two-half-'));
  try {
    const real = JSON.stringify;
    let hit = 0;
    const s = t.mock.method(JSON, 'stringify', ((v: unknown, ...rest: never[]) => real((v as { vault_secret?: string } | null)?.vault_secret ? (hit++, { ...(v as object), vault_secret: vaultSecretField(new Uint8Array(32).fill(4)) }) : v, ...rest)) as never);
    await assert.rejects(new SoverentityIdentity({ storageDir: dir }).generateIdentity(USER, { twoHalfKeys: true }), /does not hold the second secret/);
    s.mock.restore();
    assert.ok(hit > 0, 'control: the envelope was changed');
    assert.deepEqual(await readdir(dir), []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('T11 a restore with the words wipes the second secret it took out of the envelope, after a success and after a refusal', async (t) => {
  const made = await setup(two);
  const { fp, words, vault } = made;
  const good = await bundleOf(vault, words);
  const other = vaultSecretField(new Uint8Array(32).fill(3));
  const cases = { success: good.vault_secret!, refusal: other };
  for (const [what, field] of Object.entries(cases)) {
    const file = await fileWith(what === 'success' ? vault : await reseal({ ...good, vault_secret: field }, words, fp), made);
    await reset();
    const taken: Uint8Array[] = [];
    const from = Uint8Array.from;
    const m = t.mock.method(Uint8Array, 'from', function (this: typeof Uint8Array, ...a: Parameters<typeof from>) {
      const out = Reflect.apply(from, this, a) as Uint8Array;
      if (typeof a[0] === 'string' && Buffer.from(out).toString('base64') === field) taken.push(out); // the field read out of the opened envelope
      return out;
    } as never);
    const run = restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
    try { if (what === 'success') await run; else await assert.rejects(run, { code: 'seed-backup-identity-mismatch' }); } finally { m.mock.restore(); }
    assert.ok(taken.length > 0, `control, ${what}: it was taken out`);
    for (const b of taken) assert.deepEqual(b, new Uint8Array(32), what);
  }
});

test('T11 both secrets are wiped after a sign-up, after one that is thrown away, and after one that fails halfway', async (t) => {
  const ends = {
    done: async () => { const p = await browser.prepareIdentity(USER, { twoHalfKeys: true }); const w = p.seedPhrase.split(' '); await browser.commitIdentity(p, p.positions.map((index) => ({ index, word: w[index] })), password); return p; },
    'thrown away': async () => { const p = await browser.prepareIdentity(USER, { twoHalfKeys: true }); browser.discardIdentity(p); return p; },
    halfway: async () => {
      const p = await browser.prepareIdentity(USER, { twoHalfKeys: true });
      const w = p.seedPhrase.split(' ');
      const put = IDBObjectStore.prototype.put;
      const m = t.mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) { if (this.name === 'vaults') throw new Error('full'); return put.apply(this, a); });
      try { await assert.rejects(browser.commitIdentity(p, p.positions.map((index) => ({ index, word: w[index] })), password)); } finally { m.mock.restore(); }
      return p;
    },
  };
  for (const [what, run] of Object.entries(ends)) {
    await reset();
    const p = await run();
    assert.ok(p.vaultSecret, 'control');
    assert.deepEqual([p.masterSecret, p.vaultSecret], [new Uint8Array(32), new Uint8Array(32)], what);
  }
});

test('T17 no mailbox root could be stored: with both halves the sign-up fails; with the words alone it goes on as today', async (t) => {
  const add = IDBObjectStore.prototype.add;
  const put = IDBObjectStore.prototype.put;
  const fail = function (real: typeof add) { return function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) { if (this.name === 'mailbox_auth') throw new Error('full'); return real.apply(this, a); }; };
  t.mock.method(IDBObjectStore.prototype, 'add', fail(add));
  t.mock.method(IDBObjectStore.prototype, 'put', fail(put));
  await reset();
  await assert.rejects(two(), /No mailbox root/);
  assert.equal(await store.getActiveFingerprint(), null);
  // Nothing of it stays, no private key either (the settings hold the device's own salt): the next sign-up starts clean.
  assert.deepEqual(Object.entries(await everyRow()).filter(([, rows]) => rows.length > 0).map(([name]) => name), ['settings']);
  t.mock.restoreAll();
  const next = await two();
  assert.equal(await store.getActiveFingerprint(), next.fingerprint);
  t.mock.method(IDBObjectStore.prototype, 'add', fail(add));
  t.mock.method(IDBObjectStore.prototype, 'put', fail(put));
  await reset();
  assert.ok((await one()).fingerprint);
});

test('T9 the second secret is in no row, file body, card or log line, and the mark is in no card', async (t) => {
  const lines: unknown[][] = [];
  for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) t.mock.method(console, level, (...a: unknown[]) => { lines.push(a); });
  const { fp, words, vault, backup, contents } = await setup(two);
  const s = Buffer.from(vaultSecretOf(await bundleOf(vault, words))!);
  const needles = [s.toString('hex'), s.toString('base64'), s.toString('base64').replace(/=+$/, ''), s.toString('base64url'), [...s].join(',')];
  const card = await buildOwnCard(await store.loadIdentity(fp));
  assert.ok(card, 'control: there is a card');
  const everything = JSON.stringify({ rows: await everyRow(), backup, contents, card, lines }, (_k, v) => (v instanceof Uint8Array ? [...v].join(',') : v));
  assert.ok(everything.includes(fp), 'control: something was searched');
  for (const n of needles) assert.ok(!everything.includes(n), n.slice(0, 6));
  assert.ok(!JSON.stringify(card).includes('keys_from') && !JSON.stringify(card).includes(WORDS_AND_SECRET), 'the mark is in no card');
  // Every sealed row opened again: the identity's keys, its mailbox, and the envelope as it lies there.
  const opened = JSON.stringify([await store.loadKey(fp), await store.loadPQKeys(fp), await store.loadVault(fp), await store.loadIdentity(fp)]);
  for (const n of needles) assert.ok(!opened.includes(n));
});

test('T8 the file store makes the same identity as the browser from the same words and second secret', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'svrnty-two-half-'));
  const draw = crypto.getRandomValues.bind(crypto);
  const fixed = async <T,>(run: () => Promise<T>): Promise<T> => {
    let n = 0;
    const m = t.mock.method(crypto, 'getRandomValues', ((b: Uint8Array) => (n++ === 0 ? b.fill(6) : n === 2 ? b.fill(8) : draw(b))) as never);
    try { return await run(); } finally { m.mock.restore(); }
  };
  try {
    const b = await fixed(() => setup(two));
    const f = await fixed(() => new SoverentityIdentity({ storageDir: dir }).generateIdentity(USER, { twoHalfKeys: true }));
    assert.deepEqual([f.seedPhrase, f.fingerprint, f.identity.device_mailbox], [b.words, b.fp, (await store.loadIdentity(b.fp)).device_mailbox]);
    assert.equal((await bundleOf(f.vault, f.seedPhrase)).vault_secret, (await bundleOf(b.vault, b.words)).vault_secret);
    assert.equal(JSON.parse(await readFile(join(dir, `${f.fingerprint}.json`), 'utf8')).keys_from, WORDS_AND_SECRET);
    const files = new SoverentityIdentity({ storageDir: dir });
    assert.equal((await files.loadDevice(f.fingerprint)).file_key, hex((await store.loadFileKey(b.fp))!), 'the same file key too');
    await assert.rejects(files.exportIdentity(f.fingerprint, true), (e) => e instanceof KeysInNoFile);
    const plain = await new SoverentityIdentity({ storageDir: dir }).generateIdentity(USER);
    assert.equal((await files.loadDevice(plain.fingerprint)).file_key, undefined);
    assert.ok((await files.exportIdentity(plain.fingerprint, true)).private_key);
    assert.equal(marksSecret(JSON.parse(await readFile(join(dir, `${plain.fingerprint}.json`), 'utf8'))), false);
    const secret = (await bundleOf(f.vault, f.seedPhrase)).vault_secret!;
    for (const name of await readdir(dir)) assert.ok(!(await readFile(join(dir, name), 'utf8')).includes(secret), name);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
