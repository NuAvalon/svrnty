// src/lib/sync/keyless-backup.test.ts
// An identity whose keys come from the words and a second secret, made by the real sign-up: nothing the app writes for it holds a key.
// Run: npx tsx --test src/lib/sync/keyless-backup.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { readPrivateKey, decryptKey } from 'openpgp';
import * as store from '../identity/client-store';
import { BrowserIdentity } from '../identity/browser-identity';
import { deriveIdentityKeyMaterial } from '../identity/seed-keys';
import { deriveDeviceMailboxKeypair } from '../crypto/mailbox-keys';
import { mailboxRootFromMasterSecret } from '../crypto/mailbox-auth-seed';
import { fileKeyFromMasterSecret } from '../crypto/file-key';
import { vaultSecretOf } from '../crypto/vault-secret';
import { KeysInNoFile } from '../crypto/recovery-envelope';
import { marksSecret } from '../identity/keys-from';
import { createShards, decryptVault, recoverFromShardsReported, seedPhraseToMasterSecret, type KeyVault } from '../crypto/recovery';
import { createVaultContents, packVault, unpackVault, type VaultKeys } from './vault';
import { openV5, packV5 } from './vault-v5';
import { v5Body, V5_MEMBERS } from './vault-v5-body';

const PASS = 'keyless-backup-passphrase';
const id = new BrowserIdentity();
type Made = Awaited<ReturnType<BrowserIdentity['generateIdentity']>>;
let two: Made, one: Made, master: Uint8Array, secret: Uint8Array;
before(async () => {
  two = await id.generateIdentity({ name: 'Ada', email: 'ada@example.org' }, { twoHalfKeys: true, unlockPassphrase: PASS });
  one = await id.generateIdentity({ name: 'Bob', email: 'bob@example.org' }, { twoHalfKeys: false });
  master = seedPhraseToMasterSecret(two.seedPhrase);
  secret = vaultSecretOf(await decryptVault(two.vault as KeyVault, master))!;
});

/** Every secret of the identity, by name. */
async function secrets(): Promise<Record<string, Uint8Array>> {
  const m = deriveIdentityKeyMaterial(master, 0, secret);
  const box = deriveDeviceMailboxKeypair(master, 0, secret);
  const key = (await store.loadKey(two.fingerprint))!;
  const open = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: key.privateKey }), passphrase: key.passphrase });
  return {
    // ML-DSA's secret key starts with the 32 bytes its PUBLIC key starts with (rho), then K, 64 bytes of hash, then the secret vectors. ML-KEM's ends with z.
    sign: m.sign.secret, enc: m.enc.secret, kem: m.kem.secretKey, kemZ: m.kem.secretKey.slice(-32), sigK: m.sig.secretKey.slice(32, 64), sigVectors: m.sig.secretKey.slice(128, 160), x25519: box.x25519Sec, mlkem: box.mlkem1024Sec,
    root: mailboxRootFromMasterSecret(master, 0, secret), W: fileKeyFromMasterSecret(master, secret), S: secret, master,
    armour: utf8ToBytes(key.privateKey.split('\n').slice(2, 5).join('\n')), passphrase: utf8ToBytes(key.passphrase), opened: utf8ToBytes(open.armor().split('\n').slice(2, 5).join('\n')),
  };
}
/** The spellings in which the start of a secret could lie in a text. Base64 has three, by where it starts. */
function spellings(s: Uint8Array): string[] {
  const hex = Buffer.from(s).toString('hex');
  const b64 = [0, 1, 2].map((skip) => Buffer.from(s.slice(skip)).toString('base64').replace(/=+$/, '').slice(0, 30));
  return [hex.slice(0, 48), hex.slice(0, 48).toUpperCase(), ...b64, ...b64.map((x) => x.replaceAll('+', '-').replaceAll('/', '_')), Buffer.from(s).toString('latin1').slice(0, 24)];
}
const found = (text: string, all: Record<string, Uint8Array>) => {
  const flat = [text, text.replaceAll('\\n', '\n')];
  return Object.entries(all).filter(([, s]) => spellings(s).some((x) => flat.some((t) => t.includes(x)))).map(([name]) => name);
};

/** The body as the dialog makes it, and the file. */
async function dialogFile(fp: string) {
  const lock = (await store.readFileLockParts(fp))!;
  const backup = await store.exportAll(fp, false, 'defer-book');
  const { contacts, identityMembers } = await store.readVaultBook(fp);
  const keys = { classical: { privateKey: '', passphrase: '' }, pq: null, ...await store.readLinksForVault(fp), ...identityMembers } as VaultKeys;
  const contents = createVaultContents(backup.identity, keys, { contacts } as never, {}, lock.envelope);
  return { contents, lock, file: await packV5(v5Body(contents), lock.envelope, PASS, lock.fileKey) };
}

test('U1 no secret of the identity is in the file, its opened body or its opened envelope; the second secret is in the envelope only', async () => {
  const all = await secrets();
  const sig = deriveIdentityKeyMaterial(master, 0, secret).sig;
  assert.deepEqual(sig.secretKey.slice(0, 32), sig.publicKey.slice(0, 32), 'control: why the start of this one isn\'t searched for');
  const { contents, lock, file } = await dialogFile(two.fingerprint);
  assert.ok(found(JSON.stringify(contents.keys), all).includes('root'), 'control: the search finds what the links reader hands over');
  assert.ok(found(JSON.stringify(contents.keys), all).includes('x25519') && found(JSON.stringify(contents.keys), all).includes('mlkem'), 'control: the device mailbox too');
  assert.ok(found(JSON.stringify(await store.loadKey(two.fingerprint)), all).includes('armour'), 'control: an armoured key is found');
  const pq = found(JSON.stringify(await store.loadPQKeys(two.fingerprint)), all);
  for (const part of ['kem', 'kemZ', 'sigK', 'sigVectors']) assert.ok(pq.includes(part), `control: ${part} is found where it lies`);
  assert.deepEqual(found(JSON.stringify(await openV5(file, lock.fileKey, PASS)), all), []);
  assert.deepEqual(found(Buffer.from(file).toString('latin1'), all), []);
  const bundle = await decryptVault(lock.envelope, master);
  assert.deepEqual(found(JSON.stringify(bundle), all), ['S']);
  for (const f of ['classical_private_key', 'classical_passphrase', 'pq_signing_secret_key', 'pq_kem_secret_key']) assert.ok(!(f in bundle), f);
});

test('U2 the body is the list and nothing beside it', async () => {
  const everything = Object.fromEntries(Object.keys(V5_MEMBERS).map((k) => [k, k === 'mailbox_auth' ? { generation: 3, counter: 5, root: 'ff' } : `a ${k}`]));
  const body = v5Body(createVaultContents({ id: 1 } as never, { ...everything, new_field: 'x' } as never, {} as never, {}, { an: 'envelope' }));
  assert.deepEqual(Object.keys(body).sort(), ['identity', 'members', 'settings', 'sync', 'trustGraph']);
  assert.deepEqual(Object.keys(body.members).sort(), ['ended_invites', 'gate', 'gate_documents', 'gate_left_out', 'gate_outbound', 'links', 'links_left_out', 'mailbox_at', 'proven_identities', 'proven_identities_left_out']);
  assert.deepEqual(body.members.mailbox_at, { generation: 3, counter: 5 });
});

test('the file key kept at sign-up is the one the words and the second secret make, sealed on the device, and gone after a clear', async () => {
  assert.deepEqual(await store.loadFileKey(two.fingerprint), fileKeyFromMasterSecret(master, secret));
  assert.equal(await store.loadFileKey(one.fingerprint), null, 'the words alone make none');
});

test('U8 keys from the words alone: the file is v4 as before, with its keys', async () => {
  assert.equal(await store.readFileLockParts(one.fingerprint), null);
  const backup = await store.exportAll(one.fingerprint, true);
  assert.ok(backup.keys?.privateKey && backup.pq_keys && backup.vault && backup.device_mailbox);
  const packed = await packVault(createVaultContents(backup.identity, { classical: backup.keys, pq: backup.pq_keys }, {} as never, {}, backup.vault), PASS);
  assert.equal(new Uint8Array(packed)[7], 4);
  assert.equal((await unpackVault(packed, PASS)).contents.keys.classical.privateKey, backup.keys.privateKey);
  const bundle = await decryptVault(one.vault as KeyVault, seedPhraseToMasterSecret(one.seedPhrase));
  for (const f of ['classical_private_key', 'classical_passphrase', 'pq_signing_secret_key', 'pq_kem_secret_key'] as const) assert.ok(bundle[f], f);
});

test('U9 every other way out refuses for this kind, and only for this kind', async () => {
  const no = (e: unknown) => e instanceof KeysInNoFile;
  for (const [what, run] of Object.entries({
    'the plain full backup': (fp: string) => store.exportAll(fp, true), 'as the dialog asks': (fp: string) => store.exportAll(fp, true, 'defer-book'),
    'the second format': (fp: string) => id.exportEncryptedBackup(fp, PASS), 'the sovereign backup': (fp: string) => id.exportSovereignBackup(fp), 'the raw identity': (fp: string) => id.exportIdentity(fp, true),
  })) {
    await assert.rejects(run(two.fingerprint), no, what);
    assert.ok(await run(one.fingerprint), what);
  }
  assert.deepEqual(found(JSON.stringify([await store.exportAll(two.fingerprint, false), await id.exportIdentity(two.fingerprint)]), await secrets()), []);
});

test('U9 the key file is not offered to this kind, from the sign-up on', async () => {
  assert.deepEqual([two, one].map((m) => marksSecret(m.identity)), [true, false], 'the identity the sign-up hands to the screen');
  assert.deepEqual([marksSecret(await store.loadIdentity(two.fingerprint)), marksSecret(await store.loadIdentity(one.fingerprint))], [true, false], 'and the stored one');
  const screen = readFileSync(new URL('../../components/SoverentityFrontend.tsx', import.meta.url), 'utf8');
  assert.equal(screen.split("setPendingExportAuth('keys')").length - 1, 1, 'one way to the key file');
  assert.match(screen, /\{!marksSecret\(identity\) && \(\s*<CardMenuItem\s+label="Download Keys"\s+onClick=\{\(\) => \{\s+setPendingExportAuth\('keys'\);/);
});

test('U16 the recovery pieces hand on the words\' secret for this kind only, and wipe it otherwise', async () => {
  const report = await recoverFromShardsReported(two.vault as KeyVault, (await createShards(master, 2, 3, two.fingerprint)).slice(0, 2));
  assert.deepEqual(report.masterSecret, master);
  const other = seedPhraseToMasterSecret(one.seedPhrase);
  const plain = await recoverFromShardsReported(one.vault as KeyVault, (await createShards(other, 2, 3, one.fingerprint)).slice(0, 2));
  assert.ok(!('masterSecret' in plain));
  assert.ok(plain.bundle.classical_private_key);
});

test('U16 the secret the pieces gave is wiped when it isn\'t handed on: after a success, and when the envelope doesn\'t open', async (t) => {
  const other = seedPhraseToMasterSecret(one.seedPhrase);
  const damaged = { ...(two.vault as KeyVault), auth_tag: Buffer.alloc(16).toString('base64') };
  for (const [what, vault, from, opens] of [['a success', one.vault as KeyVault, other, true], ['a failure', damaged, master, false]] as const) {
    const pieces = (await createShards(from, 2, 3, 'f')).slice(0, 2);
    const imported: Uint8Array[] = [];
    const real = crypto.subtle.importKey;
    const m = t.mock.method(crypto.subtle, 'importKey', function (this: SubtleCrypto, ...a: Parameters<typeof real>) {
      const raw = a[1] as unknown;
      if (raw instanceof Uint8Array && Buffer.from(raw).equals(Buffer.from(from))) imported.push(raw);
      return Reflect.apply(real, this, a);
    } as never);
    const run = recoverFromShardsReported(vault, pieces);
    try { if (opens) await run; else await assert.rejects(run); } finally { m.mock.restore(); }
    assert.ok(imported.length > 0, `control, ${what}: the secret was used`);
    for (const b of imported) assert.deepEqual(b, new Uint8Array(32), what);
  }
});

test('U9c the file key is gone after everything is cleared', async () => {
  await store.clearAll('I understand this deletes all keys');
  await store.initSessionKey(PASS);
  assert.equal(await store.loadFileKey(two.fingerprint), null);
});
