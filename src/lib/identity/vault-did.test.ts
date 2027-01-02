import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey } from 'openpgp';
import * as store from './client-store';
import { mintCanonicalFingerprint } from './fingerprint';
import { extractRawSign } from './raw-sign';
import { generatePQKeypairBundle, serializeKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { encodeFirst, readFirst } from './identity-chain';
import { decryptContactRecord, encryptContactRecord } from './contact-crypto';
import { ownerHasVerified, sealSourceOf } from '../trust/trust-recipe';
import { readFileSync } from 'node:fs';
import { createVaultContents, packVault, unpackVault, type VaultContents } from '../sync/vault';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';
import { formatVaultRestoreReport } from '../contacts/restore-report';
import { toContactBookJson } from '../contacts/book-export';
import { ownFileBook } from '../contacts/own-file-export';
import { vcfEdge } from '../contacts/exportable';
import { contactRecordToEdge } from '../trust/contact-edge';
import { toVCardFile } from '../contacts/vcard';
import { toEncryptableContacts } from '../../components/encrypt-decrypt/encrypt-decrypt-contacts';

const pass = 'book-test-passphrase';
async function keys() {
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error OpenPGP accepts this curve at runtime
    curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored',
  });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint, signPub, encPub } = await mintCanonicalFingerprint({
    decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey,
  });
  return {
    privateKey, pq: serializeKeypairBundle({ kem, signing }),
    bytes: Buffer.concat([signPub, encPub, kem.publicKey, signing.publicKey]),
    secret: { sign: extractRawSign(key).seed, sig: signing.secretKey },
    pubs: Buffer.concat([signPub, signing.publicKey]),
    card: { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey),
      pq_sig_public_key: uint8ToBase64(signing.publicKey), name: 'test', email: '', trust_level: 'known' as const },
  };
}
const fixtures = Promise.all([keys(), keys(), keys(), keys(), keys()]);
const setting = store.OWNER_SEALED_SETTINGS.find(x => x.name === 'proven-identities')!;
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
async function packet() {
  const [daily, root, authority] = await fixtures;
  const result = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret,
    everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(result.ok);
  const { first, firstKeys } = result.value;
  const parsed = readFirst(first);
  assert.ok(parsed.ok);
  const entry = { did: hex(parsed.value.did), current_fp: hex(parsed.value.fingerprint), root: hex(parsed.value.stateHash) };
  const record = (o: string) => store.recordFirstIdentity(o, first, firstKeys);
  return { entry, record, card: daily.card };
}
const proof = packet();
async function raw(o: string) {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open('svrnty');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  try {
    return await new Promise<store.SealedRow | undefined>((resolve, reject) => {
      const q = db.transaction('settings').objectStore('settings').get(setting.settingKey(o));
      q.onsuccess = () => resolve(q.result);
      q.onerror = () => reject(q.error);
    });
  } finally { db.close(); }
}
async function list(o: string) {
  const row = await raw(o);
  if (!row) return [];
  let result: unknown;
  await store.commitExtra(async snap => {
    result = await decryptContactRecord(snap.key, setting.recordId, o, row.value);
    return { expects: [], ops: [] };
  });
  return result;
}
async function putList(o: string, entries: unknown) {
  await store.commitExtra(async snap => ({ expects: [], ops: [{ store: 'settings', value: {
    key: setting.settingKey(o), value: await encryptContactRecord(snap.key, setting.recordId, o, entries),
  } }] }));
}
const memory = () => {
  const values = new Map<string, string>();
  return { getItem: (key: string) => values.get(key) ?? null, setItem: (k: string, v: string) => values.set(k, v),
    removeItem: (k: string) => values.delete(k), clear: () => values.clear(), length: 0, key: () => null };
};
Object.assign(globalThis, { localStorage: memory(), sessionStorage: memory() });

let owner: string, file: VaultContents;
const rows = (v: VaultContents) => (v.trustGraph as unknown as { contacts: store.ContactRecord[] }).contacts;
const restore = (v: VaultContents) => store.importVaultContentsReport(v, owner);
const book = () => store.getAllContacts(owner);
const read = async () => (await book()).find(r => r.name === 'bound')!;
async function empty() {
  const read: NonNullable<Parameters<typeof store.getAllContacts>[1]> = [];
  const contacts = await store.getAllContacts(owner, read);
  await store.commitExtra(async () => ({ expects: read.filter(e => e.store === 'contacts'), ops: [
    ...contacts.map(c => ({ store: 'contacts', delete: c.id })),
    { store: 'settings', delete: setting.settingKey(owner) },
    { store: 'settings', delete: 'contact_manifest:' + owner },
  ] }));
}
before(async () => {
  await store.initSessionKey(pass);
  const [, , , self, other] = await fixtures;
  owner = self.card.fingerprint;
  await store.storeIdentity(owner, { identity: self.card, post_quantum: {
    kem_public_key: self.card.pq_kem_public_key, sig_public_key: self.card.pq_sig_public_key,
  } });
  await store.storeKey(owner, self.privateKey, '');
  await store.storePQKeys(owner, self.pq);
  const { record, card } = await proof;
  for (const [name, data] of [['bound', card], ['ordinary', other.card]] as const) {
    const c = await store.addContact(owner, { ...data, name });
    if (name === 'bound') assert.equal(await record(owner), 'recorded');
    await store.ownerVerifyContact(c.id, 'in_person', data.fingerprint);
    await store.updateContact(c.id, { trust_level: 'trusted' });
  }
  const backup = await store.exportAll(owner, true, 'defer-book');
  const { contacts, identityMembers } = await store.readVaultBook(owner);
  file = createVaultContents(backup.identity, { classical: backup.keys!, pq: backup.pq_keys, ...identityMembers },
    { contacts, edges: [] } as never, { safeWord: '' }, { encrypted_keys: 'test', iv: 'test', auth_tag: 'test', master_secret_hash: 'test' });
});

test('V1 V2 V7 sealed file restores both forms of Verify on an empty device', async () => {
  const { entry } = await proof;
  assert.deepEqual(file.keys.proven_identities, { v: 1, list: [entry] }, 'list in sealed keys');
  const packed = await packVault(file, pass);
  const bytes = Buffer.from(packed), end = 12 + bytes.readUInt32BE(8);
  const recovery = bytes.subarray(end + 4 + bytes.readUInt32BE(end));
  assert.ok(recovery.length);
  for (const part of [bytes.subarray(0, end), recovery]) {
    assert.ok(!part.includes('proven_identities') && !part.includes(entry.did));
  }
  store.lockSession();
  await store.clearAll('I understand this deletes all keys');
  const result = await restoreIdentityFromVaultReport((await unpackVault(packed, pass)).contents, pass);
  const bound = await read();
  assert.equal(bound.did, entry.did);
  assert.equal(sealSourceOf(bound), entry.did);
  assert.equal(ownerHasVerified(bound), true, 'Verify survived the contact add');
  assert.equal(bound.trust_level, 'trusted');
  const other = (await book()).find(r => r.name === 'ordinary')!;
  assert.deepEqual([other.did, ownerHasVerified(other), other.trust_level], [undefined, true, 'trusted']);
  assert.equal(result.contacts.provenIdentities?.restored, 1);
});

test('V7 stored rows only in plain exports, vault graph and manifest', async () => {
  const { entry } = await proof;
  const joined = await book();
  assert.ok(joined.some(r => r.did === entry.did));
  assert.ok(joined.every(r => r.fingerprint !== entry.did));
  const held = store.parseProvenIdentities(await list(owner));
  assert.deepEqual(held, [entry]);
  for (const data of [JSON.stringify(await store.exportAll(owner)), JSON.stringify(await store.exportAll(owner, true)),
    JSON.stringify(rows(file)), toContactBookJson(joined, ''), ownFileBook(joined, { owner, exportedAt: '', includePublicKeys: true }).json,
    toVCardFile(joined.map(r => vcfEdge(contactRecordToEdge(r)))), JSON.stringify(toEncryptableContacts(joined))]) {
    for (const { did } of held) assert.equal(data.includes(did), false, 'DID in exported bytes');
    assert.doesNotMatch(data, /proven_identities|"did":/);
  }
  const src = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const client = src('./client-store.ts');
  const plain = client.split('export async function exportAll(')[1].split('\n}')[0];
  assert.ok(plain.includes("getAllContacts(fingerprint, undefined, 'stored')"));
  assert.doesNotMatch(plain, /proven_identities|readVaultBook|identityMap/);
  // The manifest is made from the rows as they are stored, never from the joined view: every writer takes its entries from storedEntries, which opens a row and joins nothing.
  const entriesOf = client.split('async function storedEntries(')[1].split('\n}')[0];
  assert.ok(entriesOf.includes('toManifestEntry(await decryptContactIfNeeded(row))'));
  assert.doesNotMatch(entriesOf, /identityMap|openContact\(|joinIdentity/);
  assert.equal(client.split('await storedEntries(').length - 1, 4, 'the single add, the two group adds and the update');
  assert.match(client, /txGetTogether\(\[\s*\{ store: 'contacts', index: 'owner', key: owner \},\s*\{ store: 'settings', key: provenIdentitiesSettingKey\(owner\)/);
  const dialog = src('../../components/export/VaultExportDialog.tsx');
  assert.match(dialog, /readVaultBook\(fingerprint\);\s*backup.contacts = contacts;/);
  assert.match(dialog, /const vaultKeys = \{[^;]*\.\.\.identityMembers,/);
  const vault = src('../sync/vault.ts');
  assert.doesNotMatch(vault.split('const header: VaultHeader = {')[1].split('};')[0], /contents|proven_identities/);
  assert.match(vault, /new TextEncoder\(\).encode\(JSON.stringify\(contents\)\)/);
  assert.ok(vault.includes('const recoveryBytes = serializeRecoveryEnvelope(contents.recovery)'));
  assert.doesNotMatch(vault.split('function serializeRecoveryEnvelope(')[1].split('\n}')[0], /proven_identities|contents/);
});

function checkExportRows(exported: store.ContactRecord[], stored: store.ContactRecord[]) {
  assert.equal(exported.length, stored.length);
  for (const row of exported) {
    for (const field of ['did', 'current_fp', 'proven_identities']) assert.ok(!Object.hasOwn(row, field), field);
    const saved = stored.find(r => r.name === row.name)!;
    assert.deepEqual(row.owner_verify, saved.owner_verify);
    assert.deepEqual(row.metadata?.owner_verify, saved.metadata?.owner_verify);
  }
}

test('V7 no joined fields on any row, both stamp forms preserved', async () => {
  const stored = await store.getAllContacts(owner, undefined, 'stored');
  for (const includeKeys of [true, false]) checkExportRows((await store.exportAll(owner, includeKeys)).contacts, stored);
  checkExportRows(rows(file), stored);
});

test('V7 a contact whose own number equals a held DID exports that number and nothing joined', async () => {
  const { entry } = await proof;
  const root = (await fixtures)[1].card;
  assert.equal(root.fingerprint, entry.did);
  const c = await store.addContact(owner, { ...root, name: 'overlap' });
  await store.ownerVerifyContact(c.id, 'in_person', root.fingerprint);
  const exported = (await store.exportAll(owner)).contacts;
  assert.equal(exported.find(r => r.id === c.id)?.fingerprint, entry.did);
  checkExportRows(exported, await store.getAllContacts(owner, undefined, 'stored'));
});

test('V3 a carried row cannot supply its own join', async () => {
  await empty();
  const v = structuredClone(file);
  delete v.keys.proven_identities;
  Object.assign(rows(v).find(r => r.name === 'bound')!, (await proof).entry);
  const r = await restore(v);
  assert.deepEqual(r.contacts.backAsKnown, ['bound']);
  const c = await read();
  assert.deepEqual([c.did, c.current_fp, ownerHasVerified(c)], [undefined, undefined, false]);
  assert.equal(await raw(owner), undefined);
  assert.deepEqual((await store.readVaultBook(owner)).identityMembers, {});
});

test('V4 orphan and unbound spelling give nobody a DID', async () => {
  await empty();
  const v = structuredClone(file);
  const [c] = rows(v).filter(r => r.name === 'bound');
  c.public_key = '';
  v.keys.proven_identities!.list.push({ ...((await proof).entry), did: 'a'.repeat(64), current_fp: 'b'.repeat(64) });
  await restore(v);
  assert.ok((await book()).every(r => !r.did));
  assert.deepEqual(await list(owner), []);
});

test('V5 one bad entry refuses the whole list and reports lost Trust', async () => {
  const { entry } = await proof;
  const other = { ...entry, did: 'a'.repeat(64), current_fp: 'b'.repeat(64) };
  for (const bad of [{ ...other, extra: 1 }, { ...other, did: entry.did }, { ...other, did: other.current_fp }, { ...other, root: 'aa' }]) {
    await empty();
    const v = structuredClone(file);
    v.keys.proven_identities!.list.push(bad);
    await store.commitExtra(async () => ({ expects: [], ops: [{ store: 'keys', delete: owner }] }));
    const { contacts } = await restore(v);
    assert.equal(contacts.provenIdentities?.refused, 1);
    assert.equal(contacts.restored, 2);
    assert.match(formatVaultRestoreReport(contacts)!, /Back as known, not trusted: bound/);
    assert.equal((await read()).did, undefined);
    assert.equal((await store.loadKey(owner))?.privateKey, file.keys.classical.privateKey);
    assert.equal(await raw(owner), undefined);
  }
});

test('V6 held binding wins without rewriting the list, damage stays untouched', async () => {
  const { entry } = await proof;
  for (const held of [[{ ...entry, did: 'a'.repeat(64) }], ['damage']]) {
    await empty();
    await putList(owner, held);
    const before = await raw(owner);
    const r = await restore(file);
    assert.equal(r.contacts.provenIdentities?.leftOut, 1);
    assert.deepEqual(await raw(owner), before);
    if (typeof held[0] === 'string') {
      assert.deepEqual((await store.readVaultBook(owner)).identityMembers, { proven_identities_left_out: true });
      assert.deepEqual(r.contacts.backAsKnown, ['bound']);
    } else assert.equal((await read()).did, held[0].did);
  }
});

function older(match: boolean) {
  const v = structuredClone(file);
  delete v.keys.proven_identities;
  const c = rows(v).find(r => r.name === 'bound')!;
  const stamp = { method: 'in_person', owner_verified_at: 'then', fingerprint: match ? c.fingerprint : 'f'.repeat(64) };
  c.owner_verify = stamp;
  c.metadata = { ...c.metadata, owner_verify: stamp };
  return v;
}
test('V8 old vault keeps the original stamp and creates no list', async () => {
  await empty();
  const old = older(true);
  const r = await restore(old);
  assert.equal(r.contacts.provenIdentities?.missing, 1);
  assert.equal(await raw(owner), undefined);
  const stable = (row: store.ContactRecord) => JSON.stringify({ ...row, id: '', added_at: '' });
  for (const c of await book()) assert.equal(stable(c), stable(rows(old).find(x => x.name === c.name)!));
});

test('V9 stopping before the first contact then retrying is idempotent', async () => {
  await empty();
  const stopped = structuredClone(file);
  Object.defineProperty(stopped.trustGraph, 'contacts', { get() { throw new Error('stop here'); } });
  await assert.rejects(restore(stopped), /stop here/);
  assert.deepEqual(await list(owner), [(await proof).entry]);
  assert.equal((await book()).length, 0);
  assert.equal((await restore(file)).contacts.provenIdentities?.held, 1);
  assert.ok(ownerHasVerified(await read()));
  assert.equal((await read()).trust_level, 'trusted');
});

test('V10 only the old comparison for these keys moves on restore', async () => {
  for (const match of [true, false]) {
    await empty();
    await putList(owner, [(await proof).entry]);
    const r = await restore(older(match));
    const c = await read();
    assert.equal(ownerHasVerified(c), match, 'carry exactly the old comparison');
    assert.equal(c.trust_level, match ? 'trusted' : 'known');
    assert.deepEqual(r.contacts.backAsKnown, match ? [] : ['bound']);
  }
});

function singlePersonVault() {
  const v = structuredClone(file);
  const original = rows(v).find(r => r.name === 'bound')!;
  rows(v).splice(0, rows(v).length, original);
  return v;
}

test('two rows of one person restore only the first stamp and Trust, even on retry', async () => {
  for (const verifiedFirst of [true, false]) {
    await empty();
    const v = singlePersonVault();
    const [original] = rows(v);
    const twin: store.ContactRecord = { ...original, name: 'twin', id: 'twin', fingerprint: original.fingerprint.toUpperCase(), trust_level: 'known', metadata: {} };
    delete twin.owner_verify;
    if (verifiedFirst) rows(v).push(twin);
    else rows(v).unshift(twin);
    const [first] = rows(v);
    for (let n = 0; n < 2; n++) {
      assert.deepEqual((await restore(v)).contacts.skipped, []);
      const saved = await book();
      assert.equal(saved.length, 1);
      const [c] = saved;
      assert.equal(c.did, (await proof).entry.did);
      assert.equal(c.name, first.name);
      assert.equal(c.trust_level, first.trust_level);
      assert.deepEqual(c.owner_verify, first.owner_verify);
      assert.deepEqual(c.metadata?.owner_verify, first.metadata?.owner_verify);
      assert.equal(ownerHasVerified(c), verifiedFirst);
    }
  }
});

test('Trust removed here stays removed when one or two trusted rows come back', async () => {
  for (const count of [1, 2]) {
    await empty();
    const v = singlePersonVault();
    await restore(v);
    const here = await read();
    assert.equal(here.did, (await proof).entry.did);
    assert.equal(here.trust_level, 'trusted');
    await store.updateContact(here.id, { trust_level: 'known', trusted: false });
    assert.equal((await read()).trust_level, 'known');
    if (count === 2) rows(v).push({ ...rows(v)[0], id: 'twin' });
    assert.ok(rows(v).every(c => c.trust_level === 'trusted' && c.owner_verify));
    assert.deepEqual((await restore(v)).contacts.skipped, []);
    const saved = await book();
    assert.deepEqual(saved.map(c => c.trust_level), ['known'], 'a backup cannot bring Trust back through a second row');
    assert.equal(saved[0].id, here.id);
    assert.equal(saved[0].did, here.did);
  }
});

test('a list change during the contact add makes Trust use the new list', async () => {
  await empty();
  const v = singlePersonVault();
  const subtle = crypto.subtle, encrypt = subtle.encrypt;
  const decisions: string[] = [];
  subtle.encrypt = async (...args: Parameters<SubtleCrypto['encrypt']>) => {
    // The contact is sealed after the decision and before the compare-and-put.
    const text = new TextDecoder().decode(args[2]);
    if (text.includes('"name":"bound"')) {
      decisions.push(JSON.parse(text).trust_level);
      if (decisions.length === 1) await putList(owner, []);
    }
    return encrypt.apply(subtle, args);
  };
  try {
    const result = await restore(v);
    assert.deepEqual(result.contacts.skipped, []);
    assert.equal((await read()).trust_level, 'known', 'the stale Trust decision must not commit');
    assert.deepEqual(decisions, ['trusted', 'known']);
    assert.deepEqual(result.contacts.backAsKnown, ['bound']);
    assert.equal((await read()).did, undefined);
  } finally { subtle.encrypt = encrypt; }
});

test('an unrelated edit during every list seal cannot stop merge or tidy', async () => {
  await empty();
  const busy = await store.addContact(owner, { name: 'busy', public_key: '', fingerprint: '', trust_level: 'known', email: '' });
  const v = structuredClone(file);
  v.keys.proven_identities!.list.push({ ...(await proof).entry, did: 'a'.repeat(64), current_fp: 'b'.repeat(64) });
  const subtle = crypto.subtle, encrypt = subtle.encrypt;
  let edits = 0;
  subtle.encrypt = async (...args: Parameters<SubtleCrypto['encrypt']>) => {
    const aad = (args[0] as AesGcmParams).additionalData;
    if (aad && new TextDecoder().decode(aad).includes(setting.recordId)) {
      await store.updateContact(busy.id, { psi_try_seq: ++edits });
    }
    return encrypt.apply(subtle, args);
  };
  try { await restore(v); } finally { subtle.encrypt = encrypt; }
  assert.equal(edits, 2);
  assert.deepEqual(await list(owner), [(await proof).entry]);
  assert.equal((await store.getContact(busy.id, owner))?.psi_try_seq, 2);
});

test('an explicitly omitted list reports a trusted contact back as known', async () => {
  await empty();
  const v = structuredClone(file);
  delete v.keys.proven_identities;
  v.keys.proven_identities_left_out = true;
  const result = await restore(v);
  assert.match(formatVaultRestoreReport(result.contacts)!, /Back as known, not trusted: bound/);
  assert.equal((await read()).trust_level, 'known');
  assert.equal(await raw(owner), undefined);
});

test('a held DID for different keys wins and never joins the carried row', async () => {
  await empty();
  const held = { ...(await proof).entry, current_fp: (await fixtures)[4].card.fingerprint };
  await putList(owner, [held]);
  const result = await restore(file);
  assert.deepEqual(result.contacts.provenIdentities, { restored: 0, held: 0, leftOut: 1, refused: 0, missing: 0 });
  assert.deepEqual(await list(owner), [held]);
  assert.equal((await read()).did, undefined);
  assert.deepEqual(result.contacts.backAsKnown, ['bound']);
});

test('a Block on either carried twin leaves one blocked row without Trust', async () => {
  for (const first of [true, false]) {
    await empty();
    const v = singlePersonVault();
    const [original] = rows(v);
    const blocked = { ...original, id: 'blocked', name: 'blocked', blocked: true };
    if (first) rows(v).unshift(blocked);
    else rows(v).push(blocked);
    const r = await restore(v);
    assert.deepEqual(r.contacts.skipped, []);
    const saved = await book();
    assert.equal(saved.length, 1);
    assert.equal(saved[0].did, (await proof).entry.did);
    assert.equal(saved[0].blocked, true);
    assert.equal(saved[0].trusted, false);
    assert.equal(saved[0].trust_level, 'unverified');
  }
});

test('a failed tidy leaves the merged list intact and another owner untouched', async () => {
  await empty();
  const v = structuredClone(file);
  const other = (await fixtures)[2].card.fingerprint;
  await putList(other, [(await proof).entry]);
  const before = await raw(other);
  v.keys.proven_identities!.list.push({ ...(await proof).entry, did: 'a'.repeat(64), current_fp: 'b'.repeat(64) });
  const subtle = crypto.subtle, encrypt = subtle.encrypt;
  let seals = 0;
  subtle.encrypt = async (...args: Parameters<SubtleCrypto['encrypt']>) => {
    const aad = (args[0] as AesGcmParams).additionalData;
    if (aad && new TextDecoder().decode(aad).includes(setting.recordId) && ++seals === 2) throw new Error('tidy failed');
    return encrypt.apply(subtle, args);
  };
  try { await restore(v); } finally { subtle.encrypt = encrypt; }
  assert.equal(seals, 2);
  assert.deepEqual(await list(owner), v.keys.proven_identities!.list);
  assert.deepEqual(await raw(other), before);
  assert.equal((await read()).trust_level, 'trusted');
});
