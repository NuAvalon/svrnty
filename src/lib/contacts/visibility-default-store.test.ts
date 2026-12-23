// The sealed GLOBAL visibility default (client-store.ts: readVisibilityDefault / writeVisibilityDefault / ...IfAbsent ), on the real store:
// fake-indexeddb, real sealing. Slice 1: only the record and its start rule; no contact field and no screen yet.
//
// Run: npx tsx --test src/lib/contacts/visibility-default-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, getAllContacts, commitExtra,
  readVisibilityDefault, writeVisibilityDefault, writeVisibilityDefaultIfAbsent, OWNER_SEALED_SETTINGS,
} from '@/lib/identity/client-store';
import { startKnowChoice } from './visibility-default';
import { applyVisibility } from './contact-visibility';
import { BrowserIdentity } from '@/lib/identity/browser-identity';

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });

beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const A = () => alice.fingerprint;
const key = () => `visibility_default:${alice.fingerprint}`;
const value = async () => { const r = await readVisibilityDefault(A()); return r.state === 'ok' ? r.rec.value : r.state; };
const start = async () => startKnowChoice(await readVisibilityDefault(A()));
async function putRawRow(raw: unknown) {
  const write = async () => ({ expects: [], ops: [{ store: 'settings', value: { key: key(), value: raw } }] });
  assert.equal(await commitExtra(write as never), true);
}
const contactOf = (p: HybridRecipient) => ({
  name: 'Existing', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey,
  pq_sig_public_key: p.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0, metadata: applyVisibility({}, true),
}) as never;

test('R1 a device nothing has written reads ABSENT, and a new person starts PENDING (reads private): a read never writes, so it STAYS absent (no migration to On)', async () => {
  assert.equal(await value(), 'absent');
  assert.equal(await start(), 'pending');
  for (let i = 0; i < 3; i++) await readVisibilityDefault(A());
  assert.equal(await value(), 'absent', 'reads left no row');
  assert.equal(await start(), 'pending');
});

test('R2 locked: the read is unreadable (a new person would start pending), the writes throw, and nothing is stored', async () => {
  lockSession();
  assert.deepEqual(await readVisibilityDefault(A()), { state: 'unreadable' });
  assert.equal(startKnowChoice(await readVisibilityDefault(A())), 'pending', 'a locked read is unreadable, which is a fault and not an answer (the add itself refuses while locked)');
  await assert.rejects(() => writeVisibilityDefault(A(), { v: 1, value: 'on' }), /Session locked/);
  await assert.rejects(() => writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' }), /Session locked/);
  await initSessionKey('session-pass');
  assert.equal(await value(), 'absent', 'the locked calls wrote nothing');
});

test('R3 the if-absent write (a new identity starting value) writes once and never overwrites an answer; only the owner own tap replaces', async () => {
  assert.equal(await writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' }), true);
  assert.equal(await value(), 'on');
  assert.equal(await writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'off' }), false, 'a second if-absent reports it wrote nothing');
  assert.equal(await value(), 'on');
  await writeVisibilityDefault(A(), { v: 1, value: 'off' });
  assert.equal(await writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' }), false);
  assert.equal(await value(), 'off', 'the owner\'s answer stands');
  assert.equal(await start(), 'private');
});

test('R4 only exactly "on" starts a person shown, through the real record: on shown; off private; unknown and absent pending', async () => {
  assert.equal(await start(), 'pending');
  for (const [v, want] of [['on', 'shown'], ['off', 'private'], ['unknown', 'pending']] as const) {
    await writeVisibilityDefault(A(), { v: 1, value: v });
    assert.equal(await start(), want, v);
  }
});

test('R5 a row that will not open is UNREADABLE and a read leaves it alone: the owner is not silently put back to ON', async () => {
  for (const raw of ['garbage', { iv: 'x', ciphertext: 'y' }, 42]) {
    await putRawRow(raw);
    assert.equal(await value(), 'unreadable', JSON.stringify(raw));
    assert.equal(await start(), 'pending', JSON.stringify(raw));
    assert.equal(await value(), 'unreadable', `still unreadable after the start read: ${JSON.stringify(raw)}`);
  }
});

test('R5b F2 a default row WITHOUT a value reads UNREADABLE with its real row, and a new person is still added (pending) instead of losing every attempt', async () => {
  for (const row of [{ iv: 'x', ciphertext: 'y' }, null, '']) {
    const put = async () => ({ expects: [], ops: [{ store: 'settings', value: { key: key(), value: row } }] });
    assert.equal(await commitExtra(put as never), true);
    assert.equal(await value(), 'unreadable', `row value ${JSON.stringify(row)} is a row that is there`);
    assert.equal(await start(), 'pending');
    await addContact(A(), contactOf(bob)); // throws ContactConflictError today: the commit expects "no row" and finds one
    assert.equal(startKnowChoice(await readVisibilityDefault(A())), 'pending');
    assert.equal((await getAllContacts(A())).length, 1, `added with value ${JSON.stringify(row)}`);
    lockSession();
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
  }
});

test('R6 a sealed record with the wrong shape (a later version, a value outside the three) is UNREADABLE and starts private', async () => {
  for (const bad of [{ v: 2, value: 'on' }, { v: 1, value: 'yes' }, { v: 1 }, 'on']) {
    await writeVisibilityDefault(A(), bad as never);
    assert.equal(await value(), 'unreadable', JSON.stringify(bad));
    assert.equal(await start(), 'pending', JSON.stringify(bad));
  }
});

test('R7 the record is sealed (no plaintext "on"/"off" in the row) and bound to its owner: another owner reads absent, not this value', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'off' });
  const raw = await new Promise<string>((resolve, reject) => {
    const open = indexedDB.databases().then((dbs) => dbs[0]?.name ?? '');
    open.then((name) => {
      const req = indexedDB.open(name);
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const get = req.result.transaction('settings', 'readonly').objectStore('settings').get(key());
        get.onsuccess = () => { req.result.close(); resolve(JSON.stringify(get.result)); };
        get.onerror = () => reject(get.error);
      };
    });
  });
  assert.match(raw, /ciphertext/);
  assert.doesNotMatch(raw, /"value":"(on|off|unknown)"/, 'the choice is not readable at rest');
  assert.equal((await readVisibilityDefault(bob.fingerprint)).state, 'absent');
});

test('R8 changing the default never rewrites a contact that already exists', async () => {
  await addContact(A(), contactOf(bob));
  const before = JSON.stringify(await getAllContacts(A()));
  for (const v of ['off', 'on', 'unknown'] as const) await writeVisibilityDefault(A(), { v: 1, value: v });
  await writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' });
  assert.equal(JSON.stringify(await getAllContacts(A())), before);
});

test('R9 two tabs: concurrent if-absent writers leave ONE value, and the owner\'s tap racing them is never lost to a starting value written after it', async () => {
  const wrote = await Promise.all([1, 2, 3, 4, 5].map(() => writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' })));
  assert.equal(wrote.filter(Boolean).length, 1, 'exactly one writer won');
  assert.equal(await value(), 'on');
  await writeVisibilityDefault(A(), { v: 1, value: 'off' });
  await Promise.all([writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' }), writeVisibilityDefaultIfAbsent(A(), { v: 1, value: 'on' })]);
  assert.equal(await value(), 'off', 'a late starting value does not undo the tap');
});

test('R10 the record is in the owner-sealed list under its reserved id and its key format is pinned', () => {
  const e = OWNER_SEALED_SETTINGS.find((s) => s.name === 'visibility-default');
  assert.ok(e, 'listed');
  assert.equal(e.recordId, 'piece2:visibility-default');
  assert.equal(e.settingKey(A()), key());
});

test('R11 (axis, turned round) no restore or import path names the visibility default: absent is private, so nothing there may write it', () => {
  const root = join(new URL('../../..', import.meta.url).pathname);
  const read = (rel: string) => readFileSync(join(root, rel), 'utf8');
  const store = read('src/lib/identity/client-store.ts');
  for (const fn of ['export async function importAll(', 'export async function importVaultContentsReport(', 'export async function exportAll(']) {
    const i = store.indexOf(fn);
    assert.ok(i >= 0, fn);
    const body = store.slice(i, store.indexOf('\n}\n', i));
    assert.doesNotMatch(body, /VisibilityDefault|visibility_default|visibility-default/, `${fn} must not read or write the visibility default`);
  }
  assert.doesNotMatch(read('src/components/recovery/seedVaultRestore.ts'), /VisibilityDefault/, 'seed-only restore');
  const bi = read('src/lib/identity/browser-identity.ts');
  const importIdentity = bi.slice(bi.indexOf('async importIdentity('), bi.indexOf('async importIdentity(') + 900);
  assert.doesNotMatch(importIdentity, /VisibilityDefault/, 'importIdentity');
  assert.doesNotMatch(read('src/components/SoverentityFrontend.tsx'), /VisibilityDefault/, 'the three restore sites in the frontend');
  const iface = store.indexOf('export interface SovereignBackup');
  assert.ok(iface >= 0 && iface < store.indexOf('export async function exportAll('), 'the backup shape is found');
  assert.doesNotMatch(store.slice(iface, store.indexOf('export async function exportAll(')), /visibility/i, 'no backup field');
});

test('R12 a NEW identity starts with the default ON; a second genesis-style write never undoes the owner answer', async () => {
  const gen = await new BrowserIdentity().generateIdentity({ name: 'Fresh', email: 'fresh@example.com' } as never, { unlockPassphrase: 'session-pass' });
  const read = await readVisibilityDefault(gen.fingerprint);
  assert.deepEqual(read, { state: 'ok', rec: { v: 1, value: 'on' } });
  assert.equal(startKnowChoice(read), 'shown');
  await writeVisibilityDefault(gen.fingerprint, { v: 1, value: 'off' });
  assert.equal(await writeVisibilityDefaultIfAbsent(gen.fingerprint, { v: 1, value: 'on' }), false);
  assert.equal((await readVisibilityDefault(gen.fingerprint)).state === 'ok' && (await readVisibilityDefault(gen.fingerprint) as { rec: { value: string } }).rec.value, 'off');
});

test('R13 (axis) generateIdentity never uses the overwriting write, and importIdentity never writes the default (the real mint, the failed write and no silent repair are run in visibility-genesis-store.test.ts)', () => {
  const root = join(new URL('../../..', import.meta.url).pathname);
  const bi = readFileSync(join(root, 'src/lib/identity/browser-identity.ts'), 'utf8');
  const gen = bi.slice(bi.indexOf('async generateIdentity('), bi.indexOf('async loadIdentityData('));
  assert.doesNotMatch(gen, /writeVisibilityDefault\(/, 'genesis never uses the overwriting write');
  const imp = bi.slice(bi.indexOf('async importIdentity('), bi.indexOf('async importIdentity(') + 900);
  assert.doesNotMatch(imp, /VisibilityDefault/, 'importIdentity never writes it');
});
