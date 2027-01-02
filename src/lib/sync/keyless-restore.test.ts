// src/lib/sync/keyless-restore.test.ts
// Coming back from a backup file without keys (v5): the recovery words and the file bring everything, the file alone brings nothing. The real sign-up, store and restore.
// Run: npx tsx --test src/lib/sync/keyless-restore.test.ts
import 'fake-indexeddb/auto';
import { fingerprintMatchesKey } from '../identity/fingerprint';
import { decryptKey, readKey, readPrivateKey, reformatKey } from 'openpgp';
import { before, beforeEach, test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '../identity/client-store';
import { BrowserIdentity } from '../identity/browser-identity';
import { mailboxRootFromMasterSecret } from '../crypto/mailbox-auth-seed';
import { fileKeyFromMasterSecret } from '../crypto/file-key';
import { vaultSecretOf } from '../crypto/vault-secret';
import { attachPieceCommitments, createKeyVault, createShards, decryptVault, seedPhraseToMasterSecret, type KeyVault, type PrivateKeyBundle } from '../crypto/recovery';
import { createVaultContents, packVault, readVaultHeader, unpackVault, type VaultKeys } from './vault';
import { openV5, packV5 } from './vault-v5';
import { v5FileMaker } from './vault-v5-test-kit';
import { readV5Body, v5Body, type V5Body } from './vault-v5-body';
import { emptySuppression, suppressPerson } from '../trust/suppression';
import { restoreIdentityFromPieces, restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';
import { verifiedByFileLine } from '../contacts/restore-report';
import { contactRecordToEdge } from '../trust/contact-edge';
import { ownerHasVerified } from '../trust/trust-recipe';
import { repairFileKey } from '../../components/recovery/repairFileKey';
import { BackupWithoutEnvelope, BackupWithoutFileKey } from '../crypto/recovery-envelope';

const PASS = 'keyless-restore-passphrase';
const NEW_PASS = 'another-phone-passphrase';
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const rep = (b: string, n: number) => b.repeat(n);
const without = <T extends object>(x: T, ...names: string[]) => Object.fromEntries(Object.entries(x).filter(([n]) => !names.includes(n)));
const wipe = async () => { store.lockSession(); await store.clearAll('I understand this deletes all keys'); };
type Contact = Parameters<typeof store.addContact>[1];
type Row = Record<string, unknown>;

async function rows(): Promise<Record<string, Row[]>> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  const out: Record<string, Row[]> = {};
  for (const name of Array.from(db.objectStoreNames)) out[name] = await new Promise((ok) => { const g = db.transaction(name).objectStore(name).getAll(); g.onsuccess = () => ok(g.result); });
  db.close();
  return out;
}
async function change(name: string, key: string, to: (row: Row | undefined) => Row | null): Promise<void> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => {
    const t = db.transaction(name, 'readwrite');
    const g = t.objectStore(name).get(key);
    g.onsuccess = () => { const next = to(g.result as Row | undefined); if (next) t.objectStore(name).put(next); else t.objectStore(name).delete(key); };
    t.oncomplete = () => ok(); t.onerror = () => no(t.error);
  });
  db.close();
}

let bea: Contact, cal: Contact;
let me: string, words: string, master: Uint8Array, secret: Uint8Array, fileKey: Uint8Array, bundle: PrivateKeyBundle, envelope: KeyVault;
let body: V5Body, file: ArrayBuffer, here: Awaited<ReturnType<typeof state>>;

/** What the person has on a phone, opened. */
async function state() {
  const root = await store.loadMailboxAuthRoot(me);
  const id = await store.loadIdentity(me);
  const people = (await store.getAllContacts(me)).map((c) => ({ fingerprint: c.fingerprint, name: c.name, blocked: c.blocked === true })).sort((a, b) => String(a.name).localeCompare(String(b.name)));
  const doc = await store.ownDocument(me);
  return {
    people, root: root && { generation: root.generation, counter: root.counter, root: hex(root.root) }, box: (await store.getMyDeviceMailbox(me))?.fp,
    issued: await store.readIssuedGatePasses(me), out: await store.readOutboundGatePasses(me), pair: await store.readPairKeys(me), delivery: await store.readDeliveryDefault(me),
    name: id.identity.name, email: id.identity.email, created: id.created_at, mark: id.keys_from, pin: id.next_authority_commitment, doc: typeof doc === 'object' ? [doc.did, doc.stateHash] : doc,
    fileKey: hex((await store.loadFileKey(me))!),
  };
}
const makeV5 = v5FileMaker(PASS);
const fileOf = (b: unknown, env: KeyVault = envelope, key = fileKey) => makeV5(b, env, key);
const sealed = async (b: PrivateKeyBundle) => (await createKeyVault(b, 3, 5, me, master, { createShards: false })).vault;
const back = (f: ArrayBuffer, w = words, pass = NEW_PASS) => restoreIdentityFromSeedVault(f, w, pass, 'lost_locked');

before(async () => {
  const people: Contact[] = [];
  for (const name of ['Bea', 'Cal']) {
    await wipe();
    const { fingerprint } = await new BrowserIdentity().generateIdentity({ name, email: `${name}@example.test` }, { unlockPassphrase: PASS });
    const d = await store.loadIdentity(fingerprint);
    people.push({ fingerprint, name, public_key: d.identity.public_key, pq_kem_public_key: d.post_quantum.kem_public_key, pq_sig_public_key: d.post_quantum.sig_public_key, trust_level: 'unverified' } as unknown as Contact);
  }
  [bea, cal] = people;
  await wipe();
  const made = await new BrowserIdentity().generateIdentity({ name: 'Ada', email: 'ada@example.test' }, { unlockPassphrase: PASS, twoHalfKeys: true });
  me = made.fingerprint; words = made.seedPhrase; master = seedPhraseToMasterSecret(words);
  bundle = await decryptVault(made.vault as KeyVault, master);
  secret = vaultSecretOf(bundle)!; fileKey = fileKeyFromMasterSecret(master, secret);
  // A phone in use: the mailbox has moved on, the name has changed, somebody is linked and somebody is blocked.
  bundle = { ...bundle, mailbox_generation: 2, mailbox_counter: 7 };
  envelope = await sealed(bundle);
  await store.storeVault(me, envelope);
  await change('mailbox_auth', me, () => null);
  await store.storeMailboxAuthRoot(me, { generation: 2, counter: 7, root: mailboxRootFromMasterSecret(master, 2, secret) });
  const row = await store.loadIdentity(me);
  await store.storeIdentity(me, { ...row, created_at: '2026-05-04T03:02:01.000Z', identity: { ...row.identity, name: 'Ada Today', email: 'today@example.test' } });
  const { id: beaId } = (await store.addContact(me, bea)) as unknown as { id: string };
  await store.ownerVerifyContact(beaId, 'in_person', bea.fingerprint as string);
  const { id: calId } = (await store.addContact(me, cal)) as unknown as { id: string };
  await store.issueGatePass(me, bea.fingerprint);
  await store.setPairKey(me, bea.fingerprint, rep('a1', 32));
  await store.setOutboundGatePass(me, { peer: bea.fingerprint, passId: rep('11', 16), pass: rep('11', 32), peerMailboxId: 'mbx2_' + rep('11', 32), seq: 5 }, async () => false);
  await store.updateContact(calId ?? (await store.getAllContacts(me)).find((c) => c.name === 'Cal')!.id, { blocked: true } as never);
  await store.setSuppressionRecord(me, suppressPerson(emptySuppression(), cal.fingerprint as string));
  await store.writeDeliveryDefault(me, { v: 1, value: 'off' });
  here = await state();
  const backup = await store.exportAll(me, false, 'defer-book');
  const { contacts, identityMembers } = await store.readVaultBook(me);
  const keys = { classical: { privateKey: '', passphrase: '' }, pq: null, ...await store.readLinksForVault(me), ...identityMembers } as VaultKeys;
  const suppression = await store.exportSuppressionCarry(me);
  body = JSON.parse(JSON.stringify(v5Body(createVaultContents(backup.identity, keys, { contacts, edges: [], delivery_receipts_default: backup.delivery_receipts_default, ...(suppression ? { suppression } : {}) } as never, { safeWord: '' }, envelope)))) as V5Body;
  file = await packV5(body, envelope, PASS, fileKey); // the main file is the real maker's
});
beforeEach(wipe);

test('T1 a clean phone, the words and the file: everything is as on the phone that made it', async () => {
  assert.deepEqual([here.people.map((p) => [p.name, p.blocked]), here.root!.generation, here.root!.counter, here.issued.state, here.out.state, here.pair.state],
    [[['Bea', false], ['Cal', true]], 2, 7, 'ok', 'ok', 'ok'], 'control: the phone that made it had all of it');
  const r = await back(file);
  assert.deepEqual(await state(), here);
  assert.deepEqual([r.lists?.links.state, r.lists?.links.restored, r.lists?.mailboxRoot, r.lists?.contacts.restored], ['restored', 1, 'restored', 2]);
  assert.equal(await store.getActiveFingerprint(), me);
  assert.deepEqual(await store.readBeaconKeyRecord(me), { state: 'none' }, 'a restore makes no beacon key');
  const mark = await store.readRestoreMark(me);
  assert.deepEqual(mark.state === 'ok' && [mark.value.links, mark.value.made_at], ['restored', body.sync.lastModified]);
});

/** The order of the writes (store, and the kind of row), and a stop at the n-th. */
async function watched(t: TestContext, stopAt: number, run: () => Promise<unknown>): Promise<string[]> {
  const order: string[] = [];
  const mocks = (['put', 'add'] as const).map((name) => {
    const real = IDBObjectStore.prototype[name];
    return t.mock.method(IDBObjectStore.prototype, name, function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) {
      order.push(this.name === 'settings' ? `settings:${String((a[0] as Row).key).split(':')[0]}` : this.name);
      if (order.length === stopAt) throw new Error('stopped here');
      return real.apply(this, a);
    });
  });
  try { await run(); } finally { for (const m of mocks) m.mock.restore(); }
  return order;
}

test('T2 the mailbox root goes in after the links and after the blocks, the file key after everything, and the phone never says "words only"', async (t) => {
  const order = await watched(t, 0, () => back(file));
  const first = (x: string) => order.indexOf(x);
  const root = first('mailbox_auth');
  assert.equal(order.lastIndexOf('mailbox_auth'), root, 'once');
  for (const before of ['contacts', 'settings:pair_keys', 'settings:gate_passes', 'settings:gate_outbound', 'settings:suppression', 'identities', 'keys']) {
    assert.ok(first(before) >= 0 && first(before) < root, `${before} before the root (${order.join(' ')})`);
  }
  assert.ok(first('settings:suppression') < first('contacts'), 'the block list before the book');
  assert.ok(first('settings:file_key') > root && first('settings:active_fingerprint') > first('settings:file_key'), order.join(' '));
});

test('T3 and T4 a changed file, another lock and wrong words: nothing written, and each says what it is', async () => {
  const empty = await rows();
  const flip = (at: number) => { const b = new Uint8Array(file.slice(0)); b[at] ^= 1; return b.buffer as ArrayBuffer; };
  const size = file.byteLength;
  const view = new DataView(file);
  const bodyAt = 12 + view.getUint32(8) + 4;
  const cases: Array<[string, () => Promise<unknown>, string]> = [
    ['one bit of the header', () => back(flip(20)), 'file-lock-refused'],
    ['one bit of the body', () => back(flip(bodyAt + 40)), 'file-lock-refused'],
    ['one bit of the lock', () => back(flip(size - 5)), 'file-lock-refused'],
    ['the genuine envelope under another lock', async () => back(await fileOf(body, envelope, new Uint8Array(32).fill(9))), 'file-lock-refused'],
    ['a word that isn\'t in the list', () => back(file, words.replace(/^\S+/, 'svrnty')), 'recovery-words-malformed'],
    ['a word too few', () => back(file, words.replace(/^\S+ /, '')), 'recovery-words-malformed'],
    ['24 words whose check doesn\'t fit', () => back(file, 'abandon '.repeat(24).trim()), 'recovery-words-malformed'],
    ['wrong words', () => back(file, 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'), 'recovery-words-wrong'],
  ];
  for (const [what, run, code] of cases) {
    await assert.rejects(run(), { code }, what);
    assert.deepEqual(await rows(), empty, `${what}: nothing written`);
  }
});

test('T5 and T15 the body is read strictly: another identity, another generation or another counter than the envelope\'s is refused before the first write', async () => {
  const empty = await rows();
  const at = (generation: unknown, counter: unknown) => ({ ...body, members: { ...body.members, mailbox_at: { generation, counter } } });
  const named = (fingerprint: string) => ({ ...body, identity: { ...body.identity, identity: { ...body.identity.identity, fingerprint } } });
  for (const [what, b] of Object.entries({
    'another fingerprint': named(bea.fingerprint), 'an older generation': at(1, 7), 'a later generation': at(3, 7), 'a counter that went back': at(2, 0), 'a counter one further': at(2, 8), 'a counter far ahead': at(2, 9999), 'generation -1': at(-1, 7), 'generation 1.5': at(1.5, 7),
    'no place at all, and the links are said to be in it': { ...body, members: { ...body.members, mailbox_at: undefined } }, 'no identity': { ...body, identity: undefined }, 'a list': [body],
    'other public keys': { ...body, identity: { ...body.identity, identity: { ...body.identity.identity, public_key: bea.public_key } } },
  })) {
    await assert.rejects(back(await fileOf(b)), { code: 'file-lock-refused' }, what);
    assert.deepEqual(await rows(), empty, `${what}: nothing written`);
  }
  await back(await fileOf(at(2, 7)));
  assert.deepEqual((await state()).root, here.root, 'control: the envelope\'s own numbers are taken');
});

test('T15 the generation is the one INSIDE the envelope\'s seal: a number written beside it changes nothing', async () => {
  await back(await fileOf(body, { ...envelope, mailbox_generation: 5, mailbox_counter: 99 } as KeyVault));
  assert.deepEqual((await state()).root, here.root);
});

test('T5 a field that isn\'t on the list never comes out of the body', () => {
  const read = readV5Body({ ...body, extra: 1, members: { ...body.members, classical: { privateKey: 'x' }, pq: 'x', beacon: 'x', device_mailbox: 'x', mailbox_auth: 'x', constructor: 'x', new_field: 'x' } })!;
  assert.deepEqual(Object.keys(read.members).sort(), Object.keys(body.members).sort());
  assert.ok(!('extra' in read));
});

test('T16 the own document and the pin are the same whatever name, e-mail and date the body holds', async () => {
  const other = { ...body, identity: { ...body.identity, created_at: 'no date', next_authority_commitment: 'planted', identity: { ...body.identity.identity, name: 'Somebody Else', email: 'x@example.test' } } };
  await back(await fileOf(other));
  const s = await state();
  assert.deepEqual([s.doc, s.pin, s.name, s.email], [here.doc, here.pin, 'Somebody Else', 'x@example.test']);
  assert.ok(Number.isFinite(Date.parse(s.created)));
});

test('T21 the public key on the identity row is the one the words make, never the file\'s text, even when that text holds the same raw key under another name', async () => {
  await back(file);
  const own = (await store.loadIdentity(me)).identity.public_key as string;
  const key = (await store.loadKey(me))!;
  const open = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: key.privateKey }), passphrase: key.passphrase });
  const renamed = (await reformatKey({ privateKey: open, userIDs: [{ name: 'Somebody Else', email: 'x@example.test' }], format: 'armored' })).publicKey;
  assert.notEqual(renamed, own);
  const pq = body.identity.post_quantum!;
  assert.equal(await fingerprintMatchesKey(me, renamed, { kem_public_key: pq.kem_public_key, sig_public_key: pq.sig_public_key }), true, 'control: the check before the writes lets it pass');
  await wipe();
  await back(await fileOf({ ...body, identity: { ...body.identity, identity: { ...body.identity.identity, public_key: renamed } } }));
  const held = (await store.loadIdentity(me)).identity.public_key as string;
  const ids = async (armoredKey: string) => (await readKey({ armoredKey })).getUserIDs();
  assert.deepEqual(await ids(held), await ids(own));
  assert.equal((await ids(held)).some((id) => id.includes('Somebody Else')), false);
  assert.deepEqual(await state(), here);
});

test('T6 the file and its password alone: no road opens it, and nothing is written', async () => {
  const empty = await rows();
  await assert.rejects(unpackVault(file, PASS));
  assert.deepEqual(await rows(), empty);
  assert.equal((readVaultHeader(file) as { version: number }).version, 5, 'the screen can tell what it is, and ask for the words');
});

test('T7 stopped at any write: the phone shows no identity, holds no file key, and the same restore again is whole', async (t) => {
  const order = await watched(t, 0, () => back(file));
  const active = order.indexOf('settings:active_fingerprint');
  // Every kind of step once, and the last ones; each of them is a stop with something already written.
  const stops = [...new Set(order.slice(0, active).map((x) => order.indexOf(x) + 1)), active, active + 1];
  for (const n of stops) {
    await wipe();
    await watched(t, n, () => back(file)).catch(() => undefined); // some lists are best-effort: their stop is reported, not thrown
    const active_ = await store.getActiveFingerprint();
    const book = await store.getAllContacts(me).catch(() => []);
    if (active_ === null) assert.equal(book.some((c) => c.fingerprint === cal.fingerprint && !c.blocked), false, `stopped at ${n} (${order[n - 1]}): a blocked person is never there unblocked`);
    await back(file);
    const s = await state();
    assert.deepEqual([s.people, s.root, s.pair, s.fileKey, s.name], [here.people, here.root, here.pair, here.fileKey, here.name], `stopped at ${n} (${order[n - 1]}), then again`);
  }
});

test('T17 the same restore twice is fine; another file key here is refused before the first write and never written over', async () => {
  await back(file);
  await back(file);
  assert.deepEqual(await state(), here);
  await store.storeFileKey(me, new Uint8Array(32).fill(8));
  const held = await rows();
  await assert.rejects(back(file), { code: 'seed-backup-identity-mismatch' });
  assert.deepEqual(await rows(), held);
});

test('T13 enough recovery pieces do the same as the words', async () => {
  const pieces = (await createShards(master, 2, 3, me)).slice(0, 2);
  assert.deepEqual((await restoreIdentityFromPieces(file, pieces, NEW_PASS, 'lost_locked')).leftOut, []);
  assert.deepEqual(await state(), here);
  // An envelope that lists its pieces: a wrong one among them is named, never passed over in silence; too few stop it before the first write.
  const all = await createShards(master, 2, 3, me);
  const listed = await attachPieceCommitments({ ...envelope, shamir: { ...envelope.shamir, threshold: 2, total_shares: 3 } }, all);
  assert.ok(listed.ok);
  const withList = await fileOf(body, listed.vault);
  const wrong = { ...all[1], data: (await createShards(new Uint8Array(32).fill(5), 2, 3, me))[1].data };
  await wipe();
  const before = await rows();
  await assert.rejects(restoreIdentityFromPieces(withList, [all[0], wrong], NEW_PASS, 'lost_locked'), { code: 'recovery-pieces-insufficient' });
  assert.deepEqual(await rows(), before);
  const r = await restoreIdentityFromPieces(withList, [all[0], wrong, all[2]], NEW_PASS, 'lost_locked');
  assert.deepEqual(r.leftOut.map((p) => p.index), [all[1].index]);
  assert.deepEqual(await state(), here);
});

test('T14 refused at any step or done: the words\' secret, the second one and the file key are wiped', async (t) => {
  const at = { ...body, members: { ...body.members, mailbox_at: { generation: 1, counter: 7 } } };
  const files: Record<string, ArrayBuffer> = { done: file, 'refused at the lock': await fileOf(body, envelope, new Uint8Array(32).fill(9)), 'refused at the body': await fileOf([body]), 'refused at the generation': await fileOf(at) };
  const wanted = new Map([['words', hex(master)], ['second secret', hex(secret)], ['file key', hex(fileKey)], ['root', here.root!.root]]);
  for (const [what, f] of Object.entries(files)) {
    await wipe();
    const seen = new Map<string, Uint8Array[]>();
    const note = (x: unknown) => { if (x instanceof Uint8Array && x.length === 32) for (const [name, h] of wanted) if (hex(x) === h) seen.set(name, [...(seen.get(name) ?? []), x]); };
    // The restore keeps a second copy of the root until the lists are in: each copy it makes is looked at, not only one of them.
    const copies: Uint8Array[] = [];
    const realSlice = Uint8Array.prototype.slice;
    const mocks = [
      t.mock.method(Uint8Array.prototype, 'slice', function (this: Uint8Array, ...a: [number?, number?]) {
        const made = realSlice.apply(this, a);
        if (made.length === 32 && hex(made) === here.root!.root && /seedVaultRestore/.test((new Error().stack ?? '').split('\n').slice(1, 7).join())) copies.push(made);
        return made;
      } as never),
      t.mock.method(Uint8Array.prototype, 'fill', function (this: Uint8Array, ...a: [number, number?, number?]) { if (a[0] === 0) note(this); return Uint8Array.prototype.set.call(this, new Uint8Array(this.length).map((v, i) => (i >= (a[1] ?? 0) && i < (a[2] ?? this.length) ? a[0] : this[i]))) ?? this; } as never),
    ];
    try { await back(f).catch(() => undefined); } finally { for (const m of mocks) m.mock.restore(); }
    for (const name of what === 'done' ? ['words', 'second secret', 'file key', 'root'] : ['words', 'second secret', 'file key']) {
      assert.ok((seen.get(name)?.length ?? 0) > 0, `${what}: ${name} was wiped`);
      for (const b of seen.get(name)!) assert.deepEqual(b, new Uint8Array(32), `${what}: ${name}`);
    }
    assert.equal(copies.length, what === 'done' ? 1 : 0, `${what}: control, the copy of the root was seen`);
    for (const b of copies) assert.deepEqual(b, new Uint8Array(32), `${what}: the copy of the root`);
  }
});

test('T8 an older kind of file never comes in over such an identity: the mark on the phone, in the file, or a row nobody can read beside a file key', async () => {
  await wipe();
  const one = await new BrowserIdentity().generateIdentity({ name: 'Bob', email: 'bob@example.test' }, { unlockPassphrase: PASS });
  const fp = one.fingerprint;
  const plain = await store.exportAll(fp, true);
  const contents = createVaultContents(plain.identity, { classical: plain.keys!, pq: plain.pq_keys }, { contacts: [], edges: [] } as never, {}, plain.vault);
  const marked = <T extends object>(x: T): T => ({ ...x, keys_from: 'words+secret' });
  const roads: Record<string, (mark: boolean) => Promise<unknown>> = {
    'the vault with its password': (m) => restoreIdentityFromVaultReport(m ? { ...contents, identity: marked(contents.identity) } : contents, PASS),
    'the store behind it': (m) => store.importVaultContentsReport(m ? { ...contents, identity: marked(contents.identity) } : contents, fp),
    'the plain backup': (m) => store.importAll(m ? { ...plain, identity: marked(plain.identity) } : plain),
    'the plain backup with a password': (m) => store.importAllWithPassword(m ? { ...plain, identity: marked(plain.identity) } : plain, { filePassword: PASS }),
    'the key file': (m) => store.checkKeyFileRestore(fp, m ? marked(plain.keys!) : plain.keys!, PASS),
  };
  const row = (await rows()).identities.find((r) => r.fingerprint === fp)!;
  const no = { code: 'older-file-for-this-identity' };
  for (const [what, run] of Object.entries(roads)) {
    await change('identities', fp, () => row);
    await run(false); // control: for an identity from the words alone this road is open, as before
    const held = await rows();
    await assert.rejects(run(true), no, `${what}: the mark in the file`);
    assert.deepEqual(await rows(), held, `${what}: nothing written`);
    await change('identities', fp, (r) => ({ ...r, data: marked(r!.data as object) }));
    await assert.rejects(run(false), no, `${what}: the mark on the phone`);
    await change('identities', fp, (r) => ({ ...r, data: { broken: 1 } }));
    await store.storeFileKey(fp, new Uint8Array(32).fill(7));
    await assert.rejects(run(false), no, `${what}: an identity row nobody can read, beside a file key`);
    await change('identities', fp, () => row);
    await assert.rejects(run(false), no, `${what}: a good identity row that has lost its mark, beside a file key`);
    await change('identities', fp, (r) => ({ ...r, data: { broken: 1 } }));
    await change('settings', `file_key:${fp}`, () => null);
    await assert.doesNotReject(store.assertOlderFileFits(fp), 'an unreadable row without a file key: as today');
  }
});

test('T8 every road that brings an identity in asks: who checks the password domain checks the kind of file too', () => {
  const src = join(process.cwd(), 'src');
  const asks: string[] = [];
  for (const f of readdirSync(src, { recursive: true }) as string[]) {
    if (!/\.tsx?$/.test(f) || /\.(test|selftest)\./.test(f)) continue;
    const s = readFileSync(join(src, f), 'utf8');
    const [domain, kind] = ['assertRestoreKeepsOwnerDomain(', 'assertOlderFileFits('].map((x) => s.split(`await ${x}`).length - 1);
    if (domain > 0) asks.push(`${f} ${domain} ${kind}`);
  }
  // domain checks and kind checks per file. seedVaultRestore has none of the second: there the opened envelope decides. client-store: also the store behind the vault road and the key file.
  assert.deepEqual(asks.sort(), ['components/SoverentityFrontend.tsx 2 2', 'components/recovery/seedVaultRestore.ts 1 0', 'components/recovery/vaultPassphraseRestore.ts 1 1', 'lib/identity/browser-identity.ts 1 1', 'lib/identity/client-store.ts 2 4']);
});

test('an older file whose envelope holds a second secret is refused: no app ever made one', async () => {
  const v4 = await packVault(createVaultContents(body.identity, { classical: { privateKey: '', passphrase: '' }, pq: null }, { contacts: [], edges: [] } as never, {}, envelope), PASS);
  const empty = await rows();
  await assert.rejects(back(v4), { code: 'older-file-for-this-identity' });
  assert.deepEqual(await rows(), empty);
  assert.ok(await openV5(file, fileKey, PASS), 'control: the v5 file is good');
});

test('T10 and T19 a lost or damaged file key: the words make it again on this phone, and nothing else is written', async () => {
  await back(file);
  const lost: Record<string, () => Promise<void>> = {
    missing: () => change('settings', `file_key:${me}`, () => null),
    damaged: () => change('settings', `file_key:${me}`, (r) => ({ ...r, value: { ...(r!.value as object), ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' } })),
  };
  const others = async () => { const all = await rows(); return { ...all, settings: all.settings.filter((r) => r.key !== `file_key:${me}`) }; };
  const other = await new BrowserIdentity().generateIdentity({ name: 'Other', email: 'o@example.test' }, { unlockPassphrase: NEW_PASS, twoHalfKeys: true });
  for (const [what, lose] of Object.entries(lost)) {
    await lose();
    await assert.rejects(store.readFileLockParts(me), BackupWithoutFileKey, `${what}: control`);
    const before = await rows();
    for (const wrong of [other.seedPhrase, 'not words at all', '']) await assert.rejects(repairFileKey(me, wrong), Error, `${what}: wrong words`);
    assert.deepEqual(await rows(), before, `${what}: wrong words write nothing`);
    const rest = await others();
    await repairFileKey(me, words);
    assert.deepEqual(await others(), rest, `${what}: only the file key`);
    const parts = (await store.readFileLockParts(me))!;
    assert.equal(hex(parts.fileKey), hex(fileKey), what);
    assert.ok(await openV5(await fileOf(body, parts.envelope, parts.fileKey), fileKey), `${what}: the next backup opens with the words again`);
  }
  // The envelope of ANOTHER identity in this one's place opens with that one's words, but the two don't make this identity.
  const mine = await store.readEnvelopeHere(me);
  await store.storeVault(me, other.vault as KeyVault);
  await lost.missing();
  const before = await rows();
  await assert.rejects(repairFileKey(me, other.seedPhrase));
  assert.deepEqual(await rows(), before);
  // Both gone: the envelope is asked for first, because then there is nothing the words could repair here.
  await change('vaults', me, () => null);
  await assert.rejects(store.readFileLockParts(me), BackupWithoutEnvelope);
  await assert.rejects(repairFileKey(me, words));
  await store.storeVault(me, mine);
  await repairFileKey(me, words);
  // An identity from the words alone has no such key, and gets none.
  const one = await new BrowserIdentity().generateIdentity({ name: 'One', email: 'one@example.test' }, { unlockPassphrase: NEW_PASS });
  await assert.rejects(repairFileKey(one.fingerprint, one.seedPhrase));
  assert.equal(await store.loadFileKey(one.fingerprint), null);
});

test('T18 the restore counts who came back Verified by the file, as the book shows them; nobody = no line', async () => {
  const shown = async () => (await store.getAllContacts(me)).filter((c) => ownerHasVerified(contactRecordToEdge(c))).map((c) => c.name);
  assert.equal((await back(file)).lists?.verifiedByFile, 1);
  assert.deepEqual(await shown(), ['Bea'], 'control: the mark came back');
  assert.equal(verifiedByFileLine(1), '1 of these contacts came back marked Verified by the file.');
  // Verified on this phone already and not in the file: the file didn't say so, so it isn't counted.
  const noBea = JSON.parse(JSON.stringify({ ...body, trustGraph: { ...body.trustGraph, contacts: (body.trustGraph as unknown as { contacts: Row[] }).contacts.filter((c) => c.name !== 'Bea') } }));
  assert.equal((await back(await fileOf(noBea))).lists?.verifiedByFile, 0);
  assert.deepEqual(await shown(), ['Bea'], 'control: still here, still Verified');
  await wipe();
  const plain = (c: Row): Row => ({ ...without(c, 'owner_verify'), metadata: { ...(c.metadata as object), owner_verify: undefined } });
  const none = JSON.parse(JSON.stringify({ ...body, trustGraph: { ...body.trustGraph, contacts: (body.trustGraph as unknown as { contacts: Row[] }).contacts.map(plain) } }));
  assert.equal((await back(await fileOf(none))).lists?.verifiedByFile, 0);
  assert.deepEqual(await shown(), []);
  assert.equal(verifiedByFileLine(0), null);
});

test('T20 one link record can\'t be read when the backup is made: the file still opens, the mailbox lives, letters are held and the owner is told', async (t) => {
  await back(file);
  await change('settings', `pair_keys:${me}`, (r) => ({ ...r, value: { ...(r!.value as object), ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' } }));
  const members = await store.readLinksForVault(me);
  assert.deepEqual([members.links_left_out, members.links, members.mailbox_auth], [true, undefined, undefined], 'control: the export leaves them out');
  const rest = without(body.members, 'links', 'gate_outbound', 'mailbox_at');
  const left = v5Body({ ...body, keys: { ...rest, ...members } } as never);
  assert.ok(!('mailbox_at' in left.members), 'control: the maker names no place');
  // The place comes from the envelope then, so this one is sealed at the counter the phone is at.
  const now = await sealed({ ...bundle, mailbox_counter: 7 });
  await wipe();
  const leftFile = await fileOf(left, now);
  let r!: Awaited<ReturnType<typeof back>>;
  const order = await watched(t, 0, async () => { r = await back(leftFile); });
  const [iMark, iRoot] = ['settings:restore_mark', 'mailbox_auth'].map((x) => order.indexOf(x));
  assert.ok(iMark > order.lastIndexOf('contacts') && iRoot > iMark && order.lastIndexOf('mailbox_auth') === iRoot, `the lists, the mark, then the root (${order.join(' ')})`);
  assert.deepEqual([r.lists?.links.state, r.lists?.linksInFile, r.lists?.mailboxRoot, r.lists?.contacts.restored], ['missing', 'missing', 'restored', 2]);
  const root = (await store.loadMailboxAuthRoot(me))!;
  assert.deepEqual([root.generation, root.counter, hex(root.root)], [2, 7, hex(mailboxRootFromMasterSecret(master, 2, secret))]);
  const mark = await store.readRestoreMark(me);
  assert.equal(mark.state === 'ok' && mark.value.links, 'missing');
  assert.equal(await store.restoreIsRecent(me), true, 'a letter under a pass this phone lacks is held');
  assert.match((await store.readRestoredLinksLine(me, true))!, /links weren't saved or can't be read/);
  // The mark is written twice: alone with the lists, best-effort, and again in one commit with the root. There is never a root without a mark, or those letters would be refused and
  // deleted at the relay. Without the first one the second still says it; without the second no root goes in, nothing is active, and the same file works the next time.
  for (const nth of [1, 2]) {
    await wipe();
    const realPut = IDBObjectStore.prototype.put;
    let marks = 0;
    const stop = t.mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) {
      if (String((a[0] as Row).key).startsWith('restore_mark:') && ++marks === nth) throw new Error('the mark fails');
      return realPut.apply(this, a);
    });
    try {
      if (nth === 1) assert.equal((await back(leftFile)).lists?.mailboxRoot, 'restored');
      else await assert.rejects(back(leftFile));
    } finally { stop.mock.restore(); }
    assert.equal(marks, 2, `mark ${nth}, control: both were tried`);
    const held = await store.readRestoreMark(me);
    assert.equal(held.state === 'ok' && held.value.links, 'missing', `mark ${nth}`);
    if (nth === 2) {
      assert.deepEqual([await store.loadMailboxAuthRoot(me), await store.loadFileKey(me), await store.getActiveFingerprint()], [null, null, null]);
      assert.equal((await back(leftFile)).lists?.mailboxRoot, 'restored', 'the same file again');
    }
  }
  // "Left out" excuses a place that is missing, never a wrong one.
  for (const at of [{ generation: 1, counter: 7 }, { generation: 3, counter: 7 }, { generation: 2, counter: 6 }, { generation: 2, counter: 1.5 }]) {
    await wipe();
    await assert.rejects(back(await fileOf({ ...left, members: { ...left.members, mailbox_at: at } }, now)), { code: 'file-lock-refused' }, JSON.stringify(at));
    assert.deepEqual(Object.values(await rows()).flat(), [], 'nothing written');
  }
  // A phone that holds its mailbox already, further on than the envelope says: its counter stays.
  await wipe();
  await back(file);
  await change('mailbox_auth', me, () => null);
  await store.storeMailboxAuthRoot(me, { generation: 2, counter: 9, root: mailboxRootFromMasterSecret(master, 2, secret) });
  const again = await back(leftFile);
  assert.deepEqual([(await store.loadMailboxAuthRoot(me))!.counter, again.lists?.mailboxRoot], [9, 'kept']);
  assert.equal((await store.readPairKeys(me)).state, 'ok', 'and its links stay');
  // The other lists: "left out" is told, never read as "there were none".
  await wipe();
  const others = without(body.members, 'gate', 'gate_documents', 'proven_identities');
  const told = await back(await fileOf({ ...body, members: { ...others, gate_left_out: true, proven_identities_left_out: true } }, envelope));
  assert.deepEqual([told.lists?.gate.state, told.lists?.contacts.provenIdentities?.missing], ['left-out', 1]);
  // Links that are in the file but refused: no root, and the file can be used again.
  await wipe();
  const bad = await back(await fileOf({ ...body, members: { ...body.members, links: { not: 'links' } } } as never, envelope));
  assert.deepEqual([bad.lists?.links.state, await store.loadMailboxAuthRoot(me)], ['refused', null]);
});
