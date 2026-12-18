// src/lib/identity/own-card.test.ts: the mailbox block on the owner's card comes from the sealed row, never from the identity row (which is stored unencrypted).
// Every card ends in the real receiver (classifyImportedCard). The store is the real client-store on fake-indexeddb (a test double).
// Run: npx tsx --test src/lib/identity/own-card.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import * as store from './client-store';
import { buildOwnCard } from './own-card';
import { classifyImportedCard, signIdentityCard, type SignedIdentityCard } from './identity-card-sign';
import { mailboxPublicOf, mailboxToStore, peerDeviceMailbox, type DeviceMailboxPublic } from './device-mailbox';
import { generateMailboxKeypair, serializeMailboxKeypair, toPublicKeys } from '../crypto/mailbox-keys';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS = 'own-card-passphrase', OTHER = 'own-card-other-passphrase';
const ROOT = join(__dirname, '..', '..', '..');
const block = (): DeviceMailboxPublic => mailboxPublicOf(toPublicKeys(generateMailboxKeypair()));

async function withDb<T>(run: (d: IDBDatabase) => Promise<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await run(d); } finally { d.close(); }
}
const edit = (name: string, act: (s: IDBObjectStore) => void) => withDb((d) => new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); act(t.objectStore(name)); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }));

/** An owner with everything sealed under PASS. `real` is the block of the pair in the sealed row. The session stays open. */
async function owner(): Promise<{ o: FixtureOwner; real: DeviceMailboxPublic }> {
  const o = await mintFixtureOwner('own-card');
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(o.fingerprint, o.identity);
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  await store.storePQKeys(o.fingerprint, o.pq);
  return { o, real: await store.initDeviceMailboxAtGenesis(o.fingerprint) };
}
/** The identity as the app reads it back after somebody wrote `planted` onto the unencrypted row, in both places the old builder looked. */
async function plantedIdentity(fp: string, planted: DeviceMailboxPublic) {
  const id = await store.loadIdentity(fp);
  id.device_mailbox = planted;
  if (id.identity) id.identity.device_mailbox = planted;
  await store.storeIdentity(fp, id);
  return store.loadIdentity(fp);
}
async function received(card: SignedIdentityCard | null) {
  assert.ok(card, 'a card was made');
  const d = await classifyImportedCard(JSON.parse(JSON.stringify(card)));
  assert.equal(d.alarm, 'quiet', 'the receiver accepts the card');
  assert.equal(d.importClassical, true);
  return d;
}
const MAILBOX_FIELDS = ['mailbox_fp', 'mailbox_x25519_pk', 'mailbox_mlkem1024_pk', 'mailbox_sealed'];
const noBlock = (card: SignedIdentityCard | null) => assert.deepEqual(MAILBOX_FIELDS.filter((f) => f in (card!.identity as object)), [], 'no mailbox field at all');

test('B1 a block planted on the identity row never reaches a card: the card carries the sealed row\'s, marked', async () => {
  const { o, real } = await owner();
  const planted = block();
  const d = await received(await buildOwnCard(await plantedIdentity(o.fingerprint, planted)));
  assert.deepEqual(d.deviceMailbox, { ...real, sealed: true });
  assert.notEqual(d.deviceMailbox!.mailbox_fp, planted.mailbox_fp);
  assert.equal(peerDeviceMailbox({ device_mailbox: d.deviceMailbox })!.fp, real.mailbox_fp, 'and the receiver may seal to it');
});

test('B2 no sealed row: the card is made without a block, whatever the identity row says', async () => {
  const { o } = await owner();
  const id = await plantedIdentity(o.fingerprint, block());
  await edit('device_mailbox', (s) => s.delete(o.fingerprint));
  const card = await buildOwnCard(id);
  noBlock(card);
  assert.equal((await received(card)).deviceMailbox, null);
});

test('B3 a sealed row that does not open: the card is made without a block', async () => {
  const { o } = await owner();
  const id = await plantedIdentity(o.fingerprint, block());
  // a form svrnty doesn't know
  await edit('device_mailbox', (s) => s.put({ fingerprint: o.fingerprint, enc_version: 99, privateKey: 'x' }));
  noBlock(await buildOwnCard(id));
  // sealed under another passphrase
  store.lockSession();
  await store.initSessionKey(OTHER);
  await store.storeDeviceMailbox(o.fingerprint, serializeMailboxKeypair(generateMailboxKeypair()));
  store.lockSession();
  await store.initSessionKey(PASS);
  const card = await buildOwnCard(id);
  noBlock(card);
  await received(card);
});

test('B4 no private key to sign with: null, so each screen says its own words, and the mailbox row is not even read', async () => {
  const { o } = await owner();
  let read = 0;
  const card = await buildOwnCard(o.identity, { loadKey: async () => null, getMyDeviceMailbox: async () => { read++; return null; } });
  assert.equal(card, null);
  assert.equal(read, 0);
  await assert.rejects(() => buildOwnCard({}), /no fingerprint/);
});

test('B5 the mark is under the signature: taken off or put on afterwards, the card is refused loudly', async () => {
  const { o } = await owner();
  const card = (await buildOwnCard(o.identity))!;
  const rest = { ...card.identity };
  delete rest.mailbox_sealed;
  const off = await classifyImportedCard({ ...card, identity: rest });
  assert.deepEqual([off.alarm, off.deviceMailbox], ['loud', null]);
  const old = await signIdentityCard({ version: card.version, type: card.type, created_at: card.created_at, identity: rest }, o.classical.privateKey, o.classical.passphrase);
  const on = await classifyImportedCard({ ...old, identity: { ...old.identity, mailbox_sealed: true } });
  assert.deepEqual([on.alarm, on.deviceMailbox], ['loud', null]);
});

test('B6 a card from an app without the mark: the block is kept as it came, and never sealed to', async () => {
  const { o, real } = await owner();
  const card = (await buildOwnCard(o.identity))!;
  const rest = { ...card.identity };
  delete rest.mailbox_sealed;
  for (const mark of [undefined, false, 1, 'true']) {
    const identity = (mark === undefined ? rest : { ...rest, mailbox_sealed: mark }) as typeof rest;
    const d = await received(await signIdentityCard({ version: card.version, type: card.type, created_at: card.created_at, identity }, o.classical.privateKey, o.classical.passphrase));
    assert.deepEqual(d.deviceMailbox, real, `mark ${String(mark)} counts as none`);
    assert.equal(peerDeviceMailbox({ device_mailbox: d.deviceMailbox }), null);
  }
});

test('B7 which block is written on a contact', () => {
  const a = block(), b = block();
  const A = { ...a, sealed: true as const }, B = { ...b, sealed: true as const };
  assert.equal(mailboxToStore(undefined, null), null);
  assert.equal(mailboxToStore(a, null), null, 'a card without a block takes nothing away');
  assert.deepEqual(mailboxToStore(undefined, b), b, 'nothing held: the first one is kept, marked or not');
  assert.deepEqual(mailboxToStore(undefined, B), B);
  assert.deepEqual(mailboxToStore(a, B), B, 'a marked one takes the place of an unmarked one');
  assert.equal(mailboxToStore(a, b), null, 'unmarked over unmarked: no');
  assert.equal(mailboxToStore(A, b), null, 'unmarked over marked: no');
  assert.equal(mailboxToStore(A, B), null, 'marked over marked: never');
  for (const junk of ['', 0, 'x', {}]) assert.equal(mailboxToStore(junk, b), null, 'something held that is no block is not overwritten by an unmarked one');
});

test('B8 one builder: no screen calls the signer itself, and the signer never reads a block off the identity', () => {
  const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return f === 'node_modules' ? [] : files(p);
    return /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f) ? [p] : [];
  });
  const code = (p: string) => readFileSync(p, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"])\/\/.*$/gm, '$1');
  const all = [...files(join(ROOT, 'src')), ...files(join(ROOT, 'app'))];
  const naming = (re: RegExp) => all.filter((p) => re.test(code(p))).map((p) => relative(ROOT, p)).sort();
  assert.deepEqual(naming(/\bbuildSignedIdentityCard\b/), ['src/lib/identity/headless-mint.ts', 'src/lib/identity/identity-card-sign.ts', 'src/lib/identity/own-card.ts']);
  assert.deepEqual(naming(/\bsignIdentityCard\b/), ['src/lib/identity/identity-card-sign.ts']);
  assert.deepEqual(naming(/\bbuildOwnCard\b/), ['src/components/Ceremony.tsx', 'src/components/ContactManagement.tsx', 'src/components/GrowSheet.tsx', 'src/components/SoverentityFrontend.tsx', 'src/lib/identity/own-card.ts']);
  assert.doesNotMatch(code(join(ROOT, 'src/lib/identity/identity-card-sign.ts')), /device_mailbox/);
});
