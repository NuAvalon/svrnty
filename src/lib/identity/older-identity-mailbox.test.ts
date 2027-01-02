// src/lib/identity/older-identity-mailbox.test.ts
// An identity made before the seed release has no mailbox auth root. Unlock gives it a random one, once. The real client-store and restore run against fake-indexeddb.
import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { BrowserIdentity } from './browser-identity';
import * as store from './client-store';
import { createKeyVault, decryptVault, seedPhraseToMasterSecret } from '../crypto/recovery';
import { mailboxRootFromMasterSecret } from '../crypto/mailbox-auth-seed';
import { createVaultContents, packVault } from '../sync/vault';
import { restoreIdentityFromSeed, restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';

const PASS = 'test device with no network';
const web = () => { const m = new Map<string, string>(); return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => { m.set(k, v); }, removeItem: (k: string) => { m.delete(k); }, clear: () => m.clear(), key: () => null, length: 0 }; };
Object.assign(globalThis, { localStorage: web(), sessionStorage: web() });

async function mint() {
  store.lockSession();
  await store.clearAll('I understand this deletes all keys');
  return new BrowserIdentity().generateIdentity({ name: 'Local Ada', email: 'local@example.test' }, { unlockPassphrase: PASS });
}
async function dropRoot(fp: string): Promise<void> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => { const t = db.transaction('mailbox_auth', 'readwrite'); t.objectStore('mailbox_auth').delete(fp); t.oncomplete = () => ok(); t.onerror = () => no(t.error); });
  db.close();
}
/** An identity as it was before the seed release: no seed mark, no root. */
async function older() {
  const made = await mint();
  const fp = made.fingerprint;
  const data = await store.loadIdentity(fp);
  assert.equal(data.seed_derived, true, 'control: today\'s sign-up sets the mark');
  delete data.seed_derived;
  await store.storeIdentity(fp, data, 'words'); // said outright: a write that only leaves the mark out doesn't take it off
  await dropRoot(fp);
  assert.equal(await store.loadMailboxAuthRoot(fp), null, 'control: no root is held');
  return { ...made, fp };
}
const unlock = async () => { store.lockSession(); await store.initSessionKey(PASS); };
const rootHex = async (fp: string) => { const r = await store.loadMailboxAuthRoot(fp); return r ? bytesToHex(r.root) : null; };

test('P1 an older identity gets one random root at unlock, generation 0 and counter 0, and keeps it', async () => {
  const { fp, seedPhrase } = await older();
  await unlock();
  const rec = await store.loadMailboxAuthRoot(fp);
  assert.ok(rec);
  assert.deepEqual([rec.generation, rec.counter, rec.root.length], [0, 0, 32]);
  assert.ok(rec.root.some((b) => b !== 0), 'the stored root is not the wiped copy');
  assert.notEqual(bytesToHex(rec.root), bytesToHex(mailboxRootFromMasterSecret(seedPhraseToMasterSecret(seedPhrase), 0)), 'it is not derived from the words');
  const first = bytesToHex(rec.root);
  await unlock();
  assert.equal(await rootHex(fp), first, 'a second unlock changes nothing');
  assert.equal(store.mailboxRootLost(fp), false);
});

test('P2 a seed-derived identity without a root gets none from unlock', async () => {
  const { fingerprint: fp } = await mint();
  await dropRoot(fp);
  await unlock();
  assert.equal(await rootHex(fp), null);
  assert.equal(store.mailboxRootLost(fp), false);
});

test('P3 passes given out and no root = the root was lost: none is made, and the owner is told', async () => {
  const { fp } = await older();
  await store.issueGatePass(fp, 'a'.repeat(64));
  await unlock();
  assert.equal(await rootHex(fp), null, 'no new root hides the loss');
  assert.equal(store.mailboxRootLost(fp), true);
  await store.storeMailboxAuthRoot(fp, { generation: 0, counter: 0, root: new Uint8Array(32).fill(7) });
  await unlock();
  assert.equal(store.mailboxRootLost(fp), false, 'the report ends once a root is held again');
});

test('P4 another tab stores its root between the look and the write: that one stays', async () => {
  const { fp } = await older();
  const add = IDBObjectStore.prototype.add;
  let hit = 0;
  IDBObjectStore.prototype.add = function (this: IDBObjectStore, ...a: Parameters<typeof add>) {
    if (this.name === 'mailbox_auth' && hit === 0) { hit = 1; add.apply(this, a); }
    return add.apply(this, a);
  } as typeof add;
  try { await unlock(); } finally { IDBObjectStore.prototype.add = add; }
  assert.equal(hit, 1, 'control: the write was reached');
  const kept = await rootHex(fp);
  await unlock();
  assert.equal(await rootHex(fp), kept);
});

/** An older identity's backup file: random identity keys, so the words do not derive them. */
async function olderBackup(fp: string, vault: Parameters<typeof decryptVault>[0], seedPhrase: string) {
  const bundle = await decryptVault(vault, seedPhraseToMasterSecret(seedPhrase));
  delete bundle.seed_derived;
  const words = crypto.getRandomValues(new Uint8Array(32));
  const b = await store.exportAll(fp, true);
  const contents = createVaultContents(b.identity, { classical: b.keys!, pq: b.pq_keys }, { contacts: [], edges: [] } as never, {}, b.vault);
  contents.recovery = (await createKeyVault(bundle, 2, 3, fp, words)).vault;
  return { file: await packVault(contents, PASS), words: bytesToHex(words) };
}

test('P5 an older identity restored from its words on the same phone keeps the root unlock gave it', async () => {
  const { fp, vault, seedPhrase } = await older();
  const { file, words } = await olderBackup(fp, vault, seedPhrase);
  await unlock();
  const given = await rootHex(fp);
  assert.ok(given, 'control: unlock gave a root');
  store.lockSession();
  assert.equal((await restoreIdentityFromSeedVault(file, words, PASS, 'lost_locked')).fingerprint, fp);
  assert.equal(await rootHex(fp), given, 'the mailbox the contacts write to is kept');
});

const OTHER = { generation: 0, counter: 0, root: new Uint8Array(32).fill(7) };
const refused = { code: 'mailbox-generation-mismatch' };

test('P6 a file that calls itself older does not decide it: the stored identity has the seed mark, so a different root is refused and kept', async () => {
  const { fingerprint: fp, vault, seedPhrase } = await mint();
  const { file, words } = await olderBackup(fp, vault, seedPhrase);
  await dropRoot(fp);
  await store.storeMailboxAuthRoot(fp, OTHER);
  store.lockSession();
  await assert.rejects(restoreIdentityFromSeedVault(file, words, PASS, 'lost_locked'), refused);
  await store.initSessionKey(PASS);
  assert.equal(await rootHex(fp), bytesToHex(OTHER.root));
});

test('P7 the seed mark was taken out, but the typed words derive this identity: a different root is refused', async () => {
  const { fp, seedPhrase } = await older();
  await store.storeMailboxAuthRoot(fp, OTHER);
  store.lockSession();
  await assert.rejects(restoreIdentityFromSeed(seedPhrase, PASS, 'lost_locked'), refused);
  await store.initSessionKey(PASS);
  assert.equal(await rootHex(fp), bytesToHex(OTHER.root));
});

test('P8 a root is held but the identity is not stored: a different root is refused', async () => {
  const { fp, vault, seedPhrase } = await older();
  const { file, words } = await olderBackup(fp, vault, seedPhrase);
  await store.storeMailboxAuthRoot(fp, OTHER);
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => { const t = db.transaction('identities', 'readwrite'); t.objectStore('identities').delete(fp); t.oncomplete = () => ok(); t.onerror = () => no(t.error); });
  db.close();
  assert.equal(await store.loadIdentity(fp), null, 'control: the identity is gone');
  store.lockSession();
  await assert.rejects(restoreIdentityFromSeedVault(file, words, PASS, 'lost_locked'), refused);
});

test('P9 both older marks are gone, but the row says words and a second secret: it is not an older identity, a different root is refused', async () => {
  const { fp, vault, seedPhrase } = await older();
  const { file, words } = await olderBackup(fp, vault, seedPhrase);
  await unlock();
  const given = await rootHex(fp);
  assert.ok(given, 'control: a root is held');
  await store.storeIdentity(fp, await store.loadIdentity(fp), 'words+secret'); // without the mark this very restore goes through: P5
  store.lockSession();
  await assert.rejects(restoreIdentityFromSeedVault(file, words, PASS, 'lost_locked'), refused);
  await store.initSessionKey(PASS);
  assert.equal(await rootHex(fp), given);
});
