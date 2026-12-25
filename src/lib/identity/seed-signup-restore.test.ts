import 'fake-indexeddb/auto';
import { commitFailureMessage } from '../../components/soverentity-frontend-copy';
import { watchRecoveryPage } from '../../components/recovery/SoulSeedReveal';
import { registerGenesisHook, __clearGenesisHooksForTest } from './identity-genesis-hooks';
import { RestoreDomainRefused, restoreDomainRefusalMessage } from './restore-domain';
import test from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import { idFromKeys } from '../contacts/person-lookup';
import { derivedIdOfStoredRow } from '../trust/admit-person';
import { assembleOwnerMessageKeys, parseStoredPqBundle, unlockArmoredIdentityKey } from '../../components/encrypt-decrypt/encrypt-decrypt-keys';
import { encryptToContact, decryptFromContact } from '../crypto/contact-message';
import assert from 'node:assert/strict';
import { hkdfSync } from 'node:crypto';
import { readKey } from 'openpgp';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { seedGenesis } from './seed-genesis';
import { readFileSync } from 'node:fs';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { ActiveIdentityChanged, assertWordsComparable, BrowserIdentity, CONFIRM_WORD_COUNT, WordMismatch, wordMismatchMessage, type PendingIdentity } from './browser-identity';
import * as store from './client-store';
import { deriveDeviceMailboxKeypair, mailboxFpOf } from '../crypto/mailbox-keys';
import { sealToMailbox, openMailboxEnvelope } from '../crypto/mailbox-envelope';
import { deriveMailboxAuthKeypairV2, mailboxRootFromMasterSecret, generationAfterPhraseEntry,
  MAILBOX_ROOT_DOMAIN_V2, MAILBOX_KEY_DOMAIN_V2 } from '../crypto/mailbox-auth-seed';
import { deriveMailboxIdV2 } from '../relay/mailbox-auth-v2';
import { deriveMailboxId, signMailboxPollRequest, verifyMailboxPollAuth } from '../relay/mailbox-auth';
import { createShards, reconstructFromShards, type Shard, createKeyVault, decryptVault, seedPhraseToMasterSecret, masterSecretToSeedPhrase } from '../crypto/recovery';
import { RestoreThrow } from '../crypto/coded-error';
import { extractRecoveryVault, createVaultContents, packVault, unpackVault } from '../sync/vault';
import { restoreIdentityFromSeed, restoreIdentityFromSeedVault, NeedsBackupFile, NotYetSupported } from '../../components/recovery/seedVaultRestore';
import { restoreIdentityFromVault } from '../../components/recovery/vaultPassphraseRestore';
import { canonicalPubsFromArmoredPublicKey, deriveNextAuthorityKeypair, derivedIdIfKeyMatches, buildSatelliteRegisterFields } from './fingerprint';
import { deriveDid } from './did-peer';
import { publicsBindTo } from './key-bind';
import { rowDerivedId } from '../trust/beacon-row-id';
import { bindLinkTarget } from '../contacts/contact-lane';
import { buildOwnCard } from './own-card';
import { classifyImportedCard } from './identity-card-sign';

const password = 'test device with no network';
const answer = 'lost_locked';
const words = 'abandon '.repeat(23) + 'art';
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

// In-memory browser surfaces for the persistence scan.
class WebStore {
  rows = new Map<string, string>();
  get length() { return this.rows.size; }
  key(i: number) { return [...this.rows.keys()][i] ?? null; }
  getItem(k: string) { return this.rows.get(k) ?? null; }
  setItem(k: string, v: string) { this.rows.set(k, String(v)); }
  removeItem(k: string) { this.rows.delete(k); }
  clear() { this.rows.clear(); }
}
const cacheRows = new Map<string, Map<string, Response>>();
Object.assign(globalThis, {
  localStorage: new WebStore(), sessionStorage: new WebStore(),
  caches: {
    keys: async () => [...cacheRows.keys()],
    async open(name: string) {
      if (!cacheRows.has(name)) cacheRows.set(name, new Map());
      const rows = cacheRows.get(name)!;
      return {
        put: async (request: Request | string, response: Response) => rows.set(typeof request === 'string' ? request : request.url, response.clone()),
        keys: async () => [...rows.keys()].map(url => new Request(url)),
        match: async (r: Request) => rows.get(r.url)?.clone(),
      };
    },
  },
});

async function fresh() {
  store.lockSession();
  await store.clearAll('I understand this deletes all keys');
  localStorage.clear();
  sessionStorage.clear();
  cacheRows.clear();
}

function result<T>(r: IDBRequest<T>) {
  return new Promise<T>((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function persisted() {
  const rows: unknown[] = [];
  for (const { name } of await indexedDB.databases()) {
    const db = await result(indexedDB.open(name!));
    try {
      for (const table of Array.from(db.objectStoreNames)) {
        const os = db.transaction(table).objectStore(table);
        rows.push([name, table, ...await Promise.all([result(os.getAllKeys()), result(os.getAll())])]);
      }
    } finally { db.close(); }
  }
  for (const storage of [localStorage, sessionStorage]) {
    for (let i = 0; i < storage.length; i++) rows.push([storage.key(i), storage.getItem(storage.key(i)!)]);
  }
  for (const name of await caches.keys()) {
    const cache = await caches.open(name);
    for (const req of await cache.keys()) {
      const res = (await cache.match(req))!;
      rows.push([name, req.url, [...req.headers], [...res.headers], await res.arrayBuffer()]);
    }
  }
  return rows;
}

async function scan(value: unknown, forbidden: Buffer[]): Promise<void> {
  if (value instanceof Blob) return scan(await value.arrayBuffer(), forbidden);
  if (value instanceof Map || value instanceof Set) return scan([...value], forbidden);
  if (value == null) return;
  let bytes: Buffer;
  if (ArrayBuffer.isView(value)) bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  else if (value instanceof ArrayBuffer) bytes = Buffer.from(value);
  else if (Array.isArray(value) && value.length && value.every(Number.isInteger)) bytes = Buffer.from(value);
  else if (typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      await scan(key, forbidden);
      await scan(child, forbidden);
    }
    return;
  } else bytes = Buffer.from(String(value));
  for (const needle of forbidden) if (bytes.includes(needle)) assert.fail('forbidden secret in persisted data');
}

async function mint() {
  await fresh();
  return new BrowserIdentity().generateIdentity({ name: 'Local Ada', email: 'local@example.test' }, { unlockPassphrase: password });
}

function contentsOf(b: store.SovereignBackup) {
  return createVaultContents(b.identity, { classical: b.keys!, pq: b.pq_keys },
    { contacts: [], edges: [] } as never, {}, b.vault);
}

async function backup(fp: string) {
  const b = await store.exportAll(fp, true);
  const contents = contentsOf(b);
  return { b, contents, file: await packVault(contents, password) };
}

async function messageKeys(fp: string) {
  const key = (await store.loadKey(fp))!;
  const pq = parseStoredPqBundle(await store.loadPQKeys(fp));
  assert.ok(pq);
  return assembleOwnerMessageKeys(await unlockArmoredIdentityKey(key.privateKey, key.passphrase), pq);
}

async function snapshot(fp: string) {
  const id = await store.loadIdentity(fp);
  const auth = await store.loadMailboxAuthRoot(fp);
  assert.ok(auth);
  const keys = await store.loadDeviceMailbox(fp);
  assert.ok(keys);
  return {
    fp: id.identity.fingerprint, armor: id.identity.public_key, pq: id.post_quantum,
    pin: id.next_authority_commitment, receive: id.device_mailbox,
    mailbox: deriveMailboxIdV2(deriveMailboxAuthKeypairV2(auth.root, auth.counter)), keys,
  };
}

test('T1 same entropy twice reproduces the complete identity and mailboxes', async () => {
  async function recover() {
    await fresh();
    return snapshot((await restoreIdentityFromSeed(words, password, answer)).fingerprint);
  }
  const a = await recover();
  const b = await recover();
  assert.equal(a.armor, b.armor);
  assert.equal(a.pin, b.pin);
  assert.ok(isDeepStrictEqual(a, b), 'different identity or mailbox material');
});

test('T2 fresh seed-only restore opens a note sealed before loss', async () => {
  const { fingerprint, seedPhrase } = await mint();
  const before = await snapshot(fingerprint);
  const contact = {
    fingerprint, public_key: before.armor,
    pq_kem_public_key: before.pq.kem_public_key, pq_sig_public_key: before.pq.sig_public_key,
  };
  const signed = await encryptToContact('sealed before loss', contact, (await messageKeys(fingerprint)).sender);
  const note = new TextEncoder().encode('before loss');
  const sealed = await sealToMailbox(note, before.keys);
  await fresh();
  const restored = await restoreIdentityFromSeed(seedPhrase, password, answer);
  assert.equal(restored.fingerprint, fingerprint);
  const after = await snapshot(fingerprint);
  assert.deepEqual(await openMailboxEnvelope(sealed, after.keys, mailboxFpOf(after.keys)), note);
  assert.ok(isDeepStrictEqual(after, before), 'restore changed the identity or mailbox');
  const opened = await decryptFromContact(signed, (await messageKeys(fingerprint)).me, contact);
  assert.equal(opened?.message, 'sealed before loss');
  assert.equal(opened?.senderVerified, true);
});

test('T3 compromised and unknown answers refuse both routes without writes', async () => {
  await fresh();
  const prior = await persisted();
  for (const a of ['compromised', undefined, false] as const) {
    await assert.rejects(restoreIdentityFromSeed(words, password, a as 'compromised'), NotYetSupported);
    await assert.rejects(restoreIdentityFromSeedVault(new ArrayBuffer(1), words, password, a as 'compromised'), NotYetSupported);
  }
  await assert.rejects(restoreIdentityFromSeed(words, 'short', answer));
  assert.deepEqual(await persisted(), prior);
});

test('T4 restore keeps the authenticated generation and counter, only rotation advances', async () => {
  assert.equal(generationAfterPhraseEntry([]), 1);
  const { fingerprint, seedPhrase, vault } = await mint();
  const ms = seedPhraseToMasterSecret(seedPhrase);
  const bundle = await decryptVault(vault, ms);
  const contents = contentsOf(await store.exportAll(fingerprint, true));
  contents.recovery = (await createKeyVault({ ...bundle, mailbox_generation: 4, mailbox_counter: 3 }, 2, 3, fingerprint, ms)).vault;
  const file = await packVault(contents, password);
  await fresh();
  await restoreIdentityFromSeedVault(file, seedPhrase, password, answer);
  assert.deepEqual(await store.loadMailboxAuthRoot(fingerprint), {
    generation: 4, counter: 3, root: mailboxRootFromMasterSecret(ms, 4),
  });
});

async function assertRowsAbsent(fp: string, tables: string[]) {
  const db = await result(indexedDB.open('svrnty'));
  try {
    for (const table of tables) {
      assert.equal(await result(db.transaction(table).objectStore(table).getKey(fp)), undefined, table);
    }
  } finally { db.close(); }
}

test('P2 existing generation or root mismatch leaves session and owner stores untouched', async () => {
  const ms = seedPhraseToMasterSecret(words);
  const { fingerprint } = await seedGenesis(ms);
  for (const generation of [1, 0]) {
    await fresh();
    await store.initSessionKey(password);
    // generation 1 is ahead. At generation 0 the root itself is wrong.
    await store.storeMailboxAuthRoot(fingerprint, { generation, counter: 0, root: mailboxRootFromMasterSecret(ms, 1) });
    if (generation) store.lockSession();
    const stamp = store.openSessionStamp();
    const before = await persisted();
    await assert.rejects(restoreIdentityFromSeed(words, password, answer), { code: 'mailbox-generation-mismatch' });
    await assertRowsAbsent(fingerprint, ['identities', 'keys', 'pq_keys', 'vaults']);
    assert.deepEqual(await persisted(), before);
    assert.equal(store.openSessionStamp(), stamp);
  }
});

// Gather pieces across surfaces, including serialized copies. Try every distinct subset of size >= 2.
async function reconstructs(values: unknown[], ms: Uint8Array) {
  const found = new Map<string, Shard>();
  function collect(value: unknown) {
    if (typeof value === 'string' && /^[\s]*[\[{]/.test(value)) {
      let parsed;
      try { parsed = JSON.parse(value); } catch { return; }
      collect(parsed);
    }
    if (!value || typeof value !== 'object' || ArrayBuffer.isView(value)) return;
    const piece = value as Shard;
    if (typeof piece.data === 'string' && Number.isInteger(piece.index)) found.set(piece.data, piece);
    for (const child of Object.values(value)) collect(child);
  }
  collect(values);
  const pieces = [...found.values()];
  async function trySet(start: number, selected: Shard[]): Promise<boolean> {
    if (selected.length >= 2) {
      const candidate = await reconstructFromShards(selected);
      try { if (Buffer.from(candidate).equals(ms)) return true; }
      finally { candidate.fill(0); }
    }
    for (let i = start; i < pieces.length; i++) {
      if (await trySet(i + 1, [...selected, pieces[i]])) return true;
    }
    return false;
  }
  const rebuilt = await trySet(0, []);
  return { rebuilt, count: found.size };
}

test('T5 no seed, phrase or next authority secret in storage, vault or exports', async () => {
  const { fingerprint, seedPhrase, shards } = await mint();
  const ms = seedPhraseToMasterSecret(seedPhrase);
  const control = await createShards(ms, 3, 5, fingerprint);
  assert.equal((await reconstructs([{ nested: JSON.stringify(control) }], ms)).rebuilt, true);
  const next = deriveNextAuthorityKeypair(ms, 1);
  const forbidden = [ms, next.edSecret, next.dsaSecret].flatMap(b => [
    Buffer.from(b), Buffer.from(hex(b)), Buffer.from(hex(b).toUpperCase()),
    Buffer.from(Buffer.from(b).toString('base64')), Buffer.from(Buffer.from(b).toString('base64url')),
  ]);
  forbidden.push(Buffer.from(seedPhrase), Buffer.from(hex(ms).match(/.{8}/g)!.join(' ')));
  async function inspect() {
    await scan(await persisted(), forbidden);
    const { b, file, contents } = await backup(fingerprint);
    const stored = await store.loadShards(fingerprint);
    const envelope = extractRecoveryVault(file);
    const unpacked = (await unpackVault(file, password)).contents;
    const surfaces = [shards, stored, await persisted(), b, file, contents, unpacked, envelope,
      await decryptVault(b.vault, ms), await decryptVault(envelope, ms),
      await store.loadMailboxAuthRoot(fingerprint), await store.loadDeviceMailbox(fingerprint),
      await store.getInstall(fingerprint)];
    assert.deepEqual(await reconstructs(surfaces, ms), { rebuilt: false, count: 0 });
    assert.deepEqual(shards, []);
    assert.equal(stored, null);
    await assertRowsAbsent(fingerprint, ['shards']);
    assert.ok(!('shards' in b));
    assert.ok(!('shards' in unpacked));
    assert.deepEqual(envelope.shamir, { threshold: 0, total_shares: 0 });
    await scan(surfaces, forbidden);
    return file;
  }
  const file = await inspect();
  await fresh();
  await restoreIdentityFromSeed(seedPhrase, password, answer);
  await inspect();
  await fresh();
  await restoreIdentityFromSeedVault(file, seedPhrase, password, answer);
  await inspect();
});

test('T6 BIP-39 English 256-bit zero vector, checksum, NFKD, hex and fixed errors', () => {
  // BIP-39 English reference vector: 256 zero bits and checksum 0x66.
  const zero = new Uint8Array(32);
  assert.equal(masterSecretToSeedPhrase(zero), words);
  assert.deepEqual(seedPhraseToMasterSecret(words), zero);
  assert.deepEqual(seedPhraseToMasterSecret('  Ａ' + words.slice(1).toUpperCase().replaceAll(' ', '  \n')), zero);
  assert.deepEqual(seedPhraseToMasterSecret('00000000 '.repeat(8)), zero);
  for (const bad of [words.replace('art', 'abandon'), words.replace('art', 'privateword')]) {
    assert.throws(() => seedPhraseToMasterSecret(bad), (err: unknown) => {
      assert.ok(err instanceof RestoreThrow);
      assert.equal(err.code, 'recovery-code-malformed');
      for (const w of bad.split(' ')) assert.ok(!err.message.toLowerCase().includes(w));
      return true;
    });
  }
});

test('T7 legacy hex requires its file, random-key file works and derived mismatch refuses', async () => {
  const { fingerprint, vault, seedPhrase } = await mint();
  const contents = contentsOf(await store.exportAll(fingerprint, true));
  const bundle = await decryptVault(vault, seedPhraseToMasterSecret(seedPhrase));
  const old = crypto.getRandomValues(new Uint8Array(32));
  const legacy = { ...bundle };
  delete legacy.seed_derived;
  contents.recovery = (await createKeyVault(legacy, 2, 3, fingerprint, old)).vault;
  const file = await packVault(contents, password);
  await fresh();
  const prior = await persisted();
  await assert.rejects(restoreIdentityFromSeed(hex(old), password, answer), NeedsBackupFile);
  contents.recovery = (await createKeyVault(bundle, 2, 3, fingerprint, old)).vault;
  const mismatch = await packVault(contents, password);
  await assert.rejects(restoreIdentityFromSeedVault(mismatch, hex(old), password, answer), { code: 'seed-backup-identity-mismatch' });
  assert.deepEqual(await persisted(), prior);
  assert.equal((await restoreIdentityFromSeedVault(file, hex(old), password, answer)).fingerprint, fingerprint);
});

test('T9 device labels are distinct from identity and mailbox authentication labels', () => {
  const ms = new Uint8Array(32).fill(7);
  for (const epoch of [0, 1, 0xffffffff]) {
    const labels = ['x25519', 'mlkem'].map(k => `svrnty:mailbox-enc:v1:epoch-${epoch}:${k}`);
    const all = [...labels, ...['ed', 'x25519', 'kem', 'dsa'].map(k => `svrnty:identity-key:v1:epoch-${epoch}:${k}`),
      `${MAILBOX_ROOT_DOMAIN_V2}:gen-${epoch}`, ...['ed', 'dsa'].map(k => `${MAILBOX_KEY_DOMAIN_V2}:counter-${epoch}:${k}`)];
    assert.equal(new Set(all).size, all.length);
    const derive = (label: string, n: number) => new Uint8Array(hkdfSync('sha256', ms, '', label, n));
    const actual = deriveDeviceMailboxKeypair(ms, epoch);
    assert.deepEqual(actual.x25519Sec, derive(labels[0], 32));
    assert.deepEqual(actual.mlkem1024Pub, ml_kem1024.keygen(derive(labels[1], 64)).publicKey);
  }
  assert.throws(() => deriveDeviceMailboxKeypair(ms, -1));
  assert.throws(() => deriveDeviceMailboxKeypair(ms.slice(1), 0));
});

test('T10 canonical readers agree and the separate manual paste route binds OpenPGP armor', async () => {
  const { fingerprint: fp, identity } = await mint();
  const { public_key, name } = identity.identity;
  const { kem_public_key: kem, sig_public_key: sig } = identity.post_quantum!;
  assert.equal(name, 'Local Ada');
  const key = await readKey({ armoredKey: public_key });
  assert.deepEqual(key.getUserIDs(), ['svrnty']);
  assert.equal((await bindLinkTarget(key.getFingerprint(), public_key)).fingerprint, key.getFingerprint());
  const pubs = await canonicalPubsFromArmoredPublicKey(public_key, kem, sig);
  assert.equal(pubs.fingerprint, fp);
  assert.equal(deriveDid(pubs.signPub, pubs.encPub, pubs.kemPub, pubs.sigPub), 'did:svrnty:' + fp);
  assert.equal(await derivedIdIfKeyMatches(fp, public_key, identity.post_quantum), fp);
  assert.equal((await buildSatelliteRegisterFields(identity))?.fingerprint, fp);
  assert.ok((await publicsBindTo(fp, public_key, { kem, sig })).binds);
  const card = await buildOwnCard(identity);
  assert.ok(card);
  assert.equal(card.identity.fingerprint, fp);
  assert.equal((await classifyImportedCard(card)).alarm, 'quiet');
  const owner = 'a'.repeat(64);
  const contact = await store.addContact(owner, {
    name, fingerprint: fp, public_key, pq_kem_public_key: kem, pq_sig_public_key: sig,
  } as Parameters<typeof store.addContact>[1]);
  assert.equal(contact.fingerprint, fp);
  const saved = await store.getContactByFingerprint(owner, fp);
  assert.equal(saved?.fingerprint, fp);
  assert.ok(saved);
  assert.equal(await rowDerivedId(saved), fp);
  assert.equal(await idFromKeys(saved), fp);
  assert.equal(await derivedIdOfStoredRow(saved), fp);
  assert.equal((await messageKeys(fp)).fingerprint, fp);
  const credentials = (await store.loadKey(fp))!;
  const now = Date.now();
  const mailboxId = deriveMailboxId(fp);
  const headers = await signMailboxPollRequest({
    fingerprint: fp, mailboxId, now, publicKeyArmored: public_key,
    privateKeyArmored: credentials.privateKey, passphrase: credentials.passphrase,
    kemPublicKey: kem, sigPublicKey: sig,
  });
  assert.ok(await verifyMailboxPollAuth(new Request('https://relay.invalid/', { headers }), mailboxId, now));
});

test('T11 fresh sealed install at mint, two seed restores, seed+file, passphrase vault and JSON import', async () => {
  const { fingerprint, seedPhrase } = await mint();
  const ids = new Set<string>();
  async function check() {
    const rec = await store.getInstall(fingerprint);
    assert.ok(rec);
    assert.match(rec.id, /^[0-9a-f]{32}$/);
    assert.ok(Number.isFinite(Date.parse(rec.installedAt)));
    assert.ok(!ids.has(rec.id), 'reused install id');
    ids.add(rec.id);
    await scan([await persisted(), await store.exportAll(fingerprint, true)], [Buffer.from(rec.id)]);
    return rec.id;
  }
  const original = await check();
  const { b, contents, file } = await backup(fingerprint);
  await scan([contents, file], [Buffer.from(original)]);
  for (let n = 0; n < 2; n++) {
    await fresh();
    await restoreIdentityFromSeed(seedPhrase, password, answer);
    await check();
  }
  await fresh();
  await restoreIdentityFromSeedVault(file, seedPhrase, password, answer);
  await check();
  await fresh();
  const opened = (await unpackVault(file, password)).contents;
  Object.assign(opened.identity, { install: { id: original } });
  await restoreIdentityFromVault(opened, password);
  await check();
  await store.importAll(b);
  await check();
  store.lockSession();
  await assert.rejects(store.getInstall(fingerprint));
});

test('P1 a valid pieces record cannot ride a seed identity through JSON import or export', async () => {
  const { fingerprint } = await mint();
  const shards = await createShards(crypto.getRandomValues(new Uint8Array(32)), 3, 5, fingerprint);
  const record = { threshold: 3, total: 5, shards };
  const backup = await store.exportAll(fingerprint, true);
  await fresh();
  await store.initSessionKey(password);
  const report = await store.importAll({ ...backup, shards: record });
  assert.equal(report.shardsDropped, true);
  assert.equal(await store.loadShards(fingerprint), null);
  // Simulate a stale record. Export must exclude it even if storage is populated.
  await store.storeShards(fingerprint, record);
  assert.ok(!('shards' in await store.exportAll(fingerprint, true)));
  await fresh();
});

test('P2 a matching existing mailbox keeps its live counter on restore', async () => {
  await fresh();
  const ms = seedPhraseToMasterSecret(words);
  const { fingerprint } = await seedGenesis(ms);
  const held = { generation: 0, counter: 12, root: mailboxRootFromMasterSecret(ms, 0) };
  await store.initSessionKey(password);
  await store.storeMailboxAuthRoot(fingerprint, held);
  store.lockSession();
  await restoreIdentityFromSeed(words, password, answer);
  assert.deepEqual(await store.loadMailboxAuthRoot(fingerprint), held);
});

test('Q1 interrupted restore with only a mailbox root refuses a different passphrase and retries with the original', async () => {
  await fresh();
  const ms = seedPhraseToMasterSecret(words);
  const { fingerprint } = await seedGenesis(ms);
  await store.initSessionKey(password);
  const held = { generation: 0, counter: 0, root: mailboxRootFromMasterSecret(ms, 0) };
  await store.storeMailboxAuthRoot(fingerprint, held);
  store.lockSession();
  const before = await persisted();
  await assert.rejects(restoreIdentityFromSeed(words, 'different device password', answer), (err: unknown) => {
    assert.ok(err instanceof RestoreDomainRefused);
    assert.match(restoreDomainRefusalMessage(err), /different passphrase/);
    return true;
  });
  assert.equal(store.openSessionStamp(), null);
  assert.deepEqual(await persisted(), before);
  assert.equal((await restoreIdentityFromSeed(words, password, answer)).fingerprint, fingerprint);
  assert.deepEqual(await store.loadMailboxAuthRoot(fingerprint), held);
});

test('Q2 an authenticated file with an invalid mailbox counter refuses before writes', async () => {
  const { fingerprint, vault, seedPhrase } = await mint();
  const ms = seedPhraseToMasterSecret(seedPhrase);
  const bundle = await decryptVault(vault, ms);
  const contents = contentsOf(await store.exportAll(fingerprint, true));
  contents.recovery = (await createKeyVault({ ...bundle, mailbox_counter: -1 }, 0, 0, fingerprint, ms)).vault;
  const file = await packVault(contents, password);
  await fresh();
  const before = await persisted();
  await assert.rejects(restoreIdentityFromSeedVault(file, seedPhrase, password, answer), { code: 'invalid-mailbox-index' });
  assert.deepEqual(await persisted(), before);
});

test('T12 a restore from the words and the file gives back the name and email typed at sign-up; the words alone never give the neutral id as a name', async () => {
  const { fingerprint, seedPhrase, vault } = await mint();
  assert.ok(!JSON.stringify(vault).includes('Local Ada'), 'the name lives only inside the encrypted bundle');
  const { file } = await backup(fingerprint);
  await fresh();
  await restoreIdentityFromSeedVault(file, seedPhrase, password, answer);
  const restored = await store.loadIdentity(fingerprint);
  assert.equal(restored.identity.name, 'Local Ada');
  assert.equal(restored.identity.email, 'local@example.test');
  await fresh();
  await restoreIdentityFromSeed(seedPhrase, password, answer);
  const wordsOnly = await store.loadIdentity(fingerprint);
  assert.notEqual(wordsOnly.identity.name, 'svrnty');
  assert.equal(wordsOnly.identity.name, 'Recovered identity');
});

const browser = new BrowserIdentity();
const prepare = () => browser.prepareIdentity({ name: 'Local Ada', email: '' });
function answers(p: PendingIdentity) {
  return p.positions.map(index => ({ index, word: p.seedPhrase.split(' ')[index] }));
}
function assertWiped(p: PendingIdentity) {
  assert.ok(p.masterSecret.every(byte => byte === 0), 'master secret survived');
  assert.ok(p.keyBytes.every(byte => byte === 0), 'key bytes survived');
  assert.ok(!p.seedPhrase);
}

test('confirm words: discard leaves every store empty on reopen', async () => {
  await fresh();
  const before = await persisted();
  const p = await prepare();
  assert.ok(!store.isSessionUnlocked());
  browser.discardIdentity(p);
  store.lockSession();
  assert.ok(isDeepStrictEqual(await persisted(), before), 'prepare or discard wrote storage');
  const reopened = new BrowserIdentity();
  assert.equal(await reopened.hasIdentity(), false);
  assert.equal(await reopened.getActiveIdentity(), null);
});

test('confirm words: check before session, then exactly one ordered commit', async t => {
  await fresh();
  const writes: string[] = [];
  for (const op of ['put', 'add'] as const) {
    const original = IDBObjectStore.prototype[op];
    t.mock.method(IDBObjectStore.prototype, op, function (this: IDBObjectStore, row: { key: string }, key?: IDBValidKey) {
      writes.push(this.name === 'settings' ? row.key.split(':')[0] : this.name);
      return original.call(this, row, key);
    });
  }
  registerGenesisHook(() => { writes.push('hook'); });
  t.after(__clearGenesisHooksForTest);
  const p = await prepare();
  const right = answers(p);
  const wrong = right.slice();
  wrong[0] = { ...wrong[0], word: 'invalid-input' };
  await assert.rejects(browser.commitIdentity(p, wrong, password), WordMismatch);
  assert.deepEqual(writes, []);
  assert.ok(!store.isSessionUnlocked());
  await assert.rejects(browser.commitIdentity(p, right.slice(1), password), WordMismatch);
  await assert.rejects(browser.commitIdentity(p, right.map(() => right[0]), password), WordMismatch);
  const committing = browser.commitIdentity(p, right.map(({ index, word }) => ({ index, word: ' ' + word.toUpperCase() + ' ' })), password);
  await assert.rejects(browser.commitIdentity(p, right, password), /no longer pending/);
  await committing;
  assertWiped(p);
  const order = ['key_encryption_salt', 'keys', 'pq_keys', 'mailbox_auth', 'device_mailbox', 'vaults',
    'install', 'identities', 'active_fingerprint', 'hook', 'visibility_default'];
  assert.deepEqual(writes.filter(w => order.includes(w)), order);
  assert.equal(await browser.getActiveFingerprint(), p.fingerprint);
  assert.ok(await browser.hasIdentity());
});

test('confirm words: scan after discard and commit for phrase, master and private keys', async () => {
  for (const commit of [false, true]) {
    await fresh();
    const p = await prepare();
    const { privateKey, passphrase, pq } = JSON.parse(new TextDecoder().decode(p.keyBytes));
    const forbidden = [p.masterSecret, p.keyBytes, Buffer.from(p.seedPhrase), Buffer.from(privateKey),
      Buffer.from(passphrase), Buffer.from(pq.signing.secretKey), Buffer.from(pq.kem.secretKey)].flatMap(bytes => [
      Buffer.from(bytes), Buffer.from(hex(bytes)), Buffer.from(Buffer.from(bytes).toString('base64')),
      Buffer.from(String(new Uint8Array(bytes))), Buffer.from(JSON.stringify(new Uint8Array(bytes))),
    ]);
    // A serialized armored private key may have escaped line breaks.
    forbidden.push(Buffer.from(privateKey.split('\n').find((line: string) => line.length >= 60)));
    if (commit) await browser.commitIdentity(p, answers(p), password);
    else browser.discardIdentity(p);
    await scan(await persisted(), forbidden);
  }
});

test('confirm words: no network through prepare and commit', async t => {
  await fresh();
  const calls: string[] = [];
  t.mock.method(globalThis, 'fetch', async () => { calls.push('fetch'); return new Response(); });
  function stub(target: object, key: string, value: unknown) {
    const old = Object.getOwnPropertyDescriptor(target, key);
    Object.defineProperty(target, key, { configurable: true, value });
    t.after(() => {
      if (old) Object.defineProperty(target, key, old);
      else Reflect.deleteProperty(target, key);
    });
  }
  stub(globalThis, 'XMLHttpRequest', class {
    open() {}
    send() { calls.push('XMLHttpRequest'); }
  });
  stub(globalThis, 'WebSocket', class { constructor() { calls.push('WebSocket'); } });
  stub(navigator, 'sendBeacon', () => { calls.push('sendBeacon'); return true; });
  const p = await prepare();
  assert.deepEqual(calls, []);
  await browser.commitIdentity(p, answers(p), password);
  assert.deepEqual(calls, []);
});

test('confirm words: distinct random positions vary across challenges', async () => {
  const draws = new Set<string>();
  for (let i = 0; i < 5; i++) {
    const pending = await prepare();
    const { positions } = pending;
    browser.discardIdentity(pending);
    assert.equal(positions.length, CONFIRM_WORD_COUNT);
    assert.equal(new Set(positions).size, CONFIRM_WORD_COUNT);
    assert.ok(positions.every(index => Number.isInteger(index) && index >= 0 && index < 24));
    draws.add(positions.join(','));
  }
  assert.ok(draws.size > 1, 'fixed challenge');
});

test('confirm words: discard zeros live buffers', async () => {
  const p = await prepare();
  assert.ok(p.masterSecret.some(Boolean) && p.keyBytes.some(Boolean));
  browser.discardIdentity(p);
  assertWiped(p);
  await assert.rejects(browser.commitIdentity(p, [], password), /no longer pending/);
});

test('confirm words: app switch keeps the same words until pagehide or unmount', async () => {
  for (const hide of [true, false]) {
    const target = new EventTarget();
    const p = await prepare();
    const phrase = p.seedPhrase;
    const unmount = watchRecoveryPage(target, () => browser.discardIdentity(p));
    target.dispatchEvent(new Event('visibilitychange'));
    target.dispatchEvent(new Event('visibilitychange'));
    assert.ok(p.state === 'pending' && p.seedPhrase === phrase, 'app switch lost pending words');
    if (hide) target.dispatchEvent(new Event('pagehide'));
    else unmount();
    assertWiped(p);
    if (hide) unmount();
  }
});

test('confirm words: mismatch gives only the requested positions', async () => {
  const p = await prepare();
  assert.equal(wordMismatchMessage([2, 8, 13]), "That doesn't match. Enter words 3, 9 and 14 again.");
  const typed = answers(p);
  typed[0].word = 'invalid-input';
  await assert.rejects(browser.commitIdentity(p, typed, password), (err: unknown) => {
    const numbers = p.positions.map(i => i + 1).join(', ').replace(/, (\d+)$/, ' and $1');
    assert.ok(err instanceof WordMismatch && err.message === `That doesn't match. Enter words ${numbers} again.`, 'unsafe mismatch message');
    return true;
  });
  browser.discardIdentity(p);
});

for (const [step, store, saved] of [['the device salt', 'settings', 'no'], ['the first key', 'keys', 'maybe'], ['the vault', 'vaults', 'maybe']] as const) {
  test(`confirm words: a failure while writing ${step} leaves no active identity, says '${saved}' and wipes both buffers`, async t => {
    await fresh();
    const p = await prepare();
    let reached = false;
    for (const method of ['put', 'add'] as const) {
      const original = IDBObjectStore.prototype[method];
      t.mock.method(IDBObjectStore.prototype, method, function (this: IDBObjectStore, row: unknown, key?: IDBValidKey) {
        if (this.name === store) {
          reached = true;
          throw new Error('interrupted');
        }
        return original.call(this, row, key);
      });
    }
    await assert.rejects(browser.commitIdentity(p, answers(p), password));
    assert.ok(reached);
    assert.equal(p.saved, saved);
    assert.equal(await browser.hasIdentity(), false);
    t.mock.method(console, 'error', () => {});
    assert.match(commitFailureMessage(new Error(), p.saved), saved === 'no' ? /don't open anything/ : /Keep the words you wrote down/);
    assertWiped(p);
  });
}

test('confirm words: every English seed word fits the comparison, and a longer one is refused before it is shown', () => {
  assert.equal(wordlist.length, 2048);
  assert.doesNotThrow(() => assertWordsComparable(wordlist));
  assert.throws(() => assertWordsComparable(['abandon', 'abcdefghi']), /longer than the check can compare/);
  assert.throws(() => assertWordsComparable(['ééééé']), /longer than the check can compare/);
  const source = readFileSync(new URL('./browser-identity.ts', import.meta.url), 'utf8');
  const prepareSource = source.slice(source.indexOf('async prepareIdentity('), source.indexOf('discardIdentity(pending'));
  assert.match(prepareSource, /assertWordsComparable\(seedPhrase\.split\(' '\)\)/);
});

test('confirm words: discard during commit preserves both mailbox derivations', async () => {
  await fresh();
  const p = await prepare();
  const master = p.masterSecret.slice();
  const committing = browser.commitIdentity(p, answers(p), password);
  browser.discardIdentity(p);
  await committing;
  assertWiped(p);
  const root = (await store.loadMailboxAuthRoot(p.fingerprint))?.root;
  const device = await store.loadDeviceMailbox(p.fingerprint);
  const zero = new Uint8Array(master.length);
  assert.ok(!isDeepStrictEqual(root, mailboxRootFromMasterSecret(zero, 0)), 'zero-derived auth root');
  assert.ok(!isDeepStrictEqual(device, deriveDeviceMailboxKeypair(zero, 0)), 'zero-derived device keys');
  assert.ok(isDeepStrictEqual(root, mailboxRootFromMasterSecret(master, 0)), 'wrong auth root');
  assert.ok(isDeepStrictEqual(device, deriveDeviceMailboxKeypair(master, 0)), 'wrong device keys');
  master.fill(0);
});

test('confirm words: a changed active fingerprint refuses before session setup or writes', async () => {
  await fresh();
  const stale = await prepare();
  const other = new BrowserIdentity();
  const winner = await other.prepareIdentity({ name: 'Other tab', email: '' });
  await other.commitIdentity(winner, answers(winner), password);
  store.lockSession();
  assert.equal(stale.activeAtStart, null);
  const later = await prepare();
  assert.equal(later.activeAtStart, winner.fingerprint);
  browser.discardIdentity(later);
  const before = await persisted();
  await assert.rejects(browser.commitIdentity(stale, answers(stale), password), ActiveIdentityChanged);
  assert.ok(!store.isSessionUnlocked());
  assert.ok(isDeepStrictEqual(await persisted(), before), 'a stale commit wrote storage');
  assert.equal(await other.getActiveFingerprint(), winner.fingerprint);
  assertWiped(stale);
});

test('confirm words: identity write lands but reports failure and the words must be kept', async t => {
  await fresh();
  const p = await prepare();
  const original = IDBObjectStore.prototype.put;
  t.mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, row: unknown, key?: IDBValidKey) {
    const request = original.call(this, row, key);
    // Let IndexedDB commit the row, then deliver the failure callback instead of acknowledging it.
    if (this.name === 'identities') this.transaction.oncomplete = this.transaction.onabort;
    return request;
  });
  await assert.rejects(browser.commitIdentity(p, answers(p), password), /transaction aborted/);
  assert.ok(await store.loadIdentity(p.fingerprint));
  assert.equal(await browser.hasIdentity(), false);
  assert.equal(p.saved, 'maybe');
  t.mock.method(console, 'error', () => {});
  assert.match(commitFailureMessage(new Error(), p.saved), /Keep the words you wrote down/);
  assertWiped(p);
});

test('confirm words: activation failure cannot promise that reload will open the identity', async t => {
  await fresh();
  const p = await prepare();
  const original = IDBObjectStore.prototype.put;
  t.mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, row: { key?: string }, key?: IDBValidKey) {
    if (this.name === 'settings' && row.key === 'active_fingerprint') throw new Error('activation interrupted');
    return original.call(this, row, key);
  });
  await assert.rejects(browser.commitIdentity(p, answers(p), password));
  assert.ok(await store.loadIdentity(p.fingerprint));
  assert.equal(await browser.hasIdentity(), false);
  assert.equal(p.saved, 'maybe');
  t.mock.method(console, 'error', () => {});
  assert.doesNotMatch(commitFailureMessage(new Error(), p.saved), /Reload the page to open it/);
  assertWiped(p);
});

test('confirm words: lock wait rechecks the fingerprint after a competing tab finishes', async t => {
  await fresh();
  const p = await prepare();
  const old = Object.getOwnPropertyDescriptor(navigator, 'locks');
  t.after(() => {
    if (old) Object.defineProperty(navigator, 'locks', old);
    else Reflect.deleteProperty(navigator, 'locks');
  });
  const other = 'b'.repeat(64);
  Object.defineProperty(navigator, 'locks', { configurable: true, value: {
    async request(name: string, enter: () => Promise<unknown>) {
      assert.equal(name, 'svrnty:signup');
      // The lock holder activates its identity just before handing over the lock.
      await store.setActiveFingerprint(other);
      return enter();
    },
  } });
  await assert.rejects(browser.commitIdentity(p, answers(p), password), ActiveIdentityChanged);
  assert.equal(await store.getActiveFingerprint(), other);
  assert.ok(!store.isSessionUnlocked());
  assertWiped(p);
});

test('confirm words: a throwing genesis hook sees an open identity after activation', async t => {
  await fresh();
  const p = await prepare();
  const failure = new Error('hook interrupted');
  let atHook: PendingIdentity['saved'] | undefined;
  registerGenesisHook(() => {
    atHook = p.saved;
    throw failure;
  });
  t.after(__clearGenesisHooksForTest);
  // Individual hook errors are caught by the best-effort registry.
  const warn = t.mock.method(console, 'warn', () => {});
  await browser.commitIdentity(p, answers(p), password);
  assert.ok(warn.mock.callCount() > 0);
  assert.equal(atHook, 'open');
  assert.equal(p.saved, 'open');
  assert.equal(await browser.hasIdentity(), true);
  t.mock.method(console, 'error', () => {});
  assert.match(commitFailureMessage(failure, p.saved), /Reload the page to open it/);
  assertWiped(p);
});
