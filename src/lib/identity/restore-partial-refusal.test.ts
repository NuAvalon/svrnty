// A refused restore says "a different passphrase" only when that is so. When the tested key opens the identity's own key record and another held record does not open,
// the screen gets the sentences of copy ledger row 402. Real client-store against fake-indexeddb: the guard itself runs, nothing is stubbed.
// Run: npx tsx --test src/lib/identity/restore-partial-refusal.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as store from '@/lib/identity/client-store';
import { restoreDomainRefusalMessage, type RestoreKeyUse } from './restore-domain';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS = 'partial-refusal-passphrase', OTHER = 'some-other-passphrase';
const USES = ['keeps-open-session', 'always-derives'] as const;
const CONTACT_ENC = Number(/const CONTACT_ENC_VERSION = (\d+)/.exec(readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8'))?.[1]);

function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function rows(name: string, work: (s: IDBObjectStore) => void): Promise<void> {
  const d = await db();
  try { await new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); work(t.objectStore(name)); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); } finally { d.close(); }
}
async function getRow(name: string, key: string): Promise<Record<string, unknown>> {
  const d = await db();
  try { return await new Promise((res, rej) => { const r = d.transaction(name, 'readonly').objectStore(name).get(key); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); } finally { d.close(); }
}
async function snapshot(): Promise<string> {
  const d = await db();
  try {
    const out: Record<string, unknown> = {};
    for (const name of Array.from(d.objectStoreNames).sort()) out[name] = await new Promise((res, rej) => { const v = d.transaction(name, 'readonly').objectStore(name).getAll(); v.onsuccess = () => res(v.result); v.onerror = () => rej(v.error); });
    return JSON.stringify(out);
  } finally { d.close(); }
}
/** The same record form, sealed under a key nobody has. */
async function sealedElsewhere(): Promise<{ iv: string; ciphertext: string }> {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode('{}')));
  return { iv: Buffer.from(iv).toString('base64'), ciphertext: Buffer.from(ct).toString('base64') };
}
/** A locked device that holds one owner: the key row and the post-quantum row, both under PASS. */
async function device(tag: string): Promise<FixtureOwner> {
  const a = await mintFixtureOwner(tag);
  store.lockSession(); await store.initSessionKey(PASS); store.lockSession();
  const d = await db(); const names = Array.from(d.objectStoreNames); d.close();
  for (const n of names) await rows(n, (s) => { s.clear(); });
  await store.initSessionKey(PASS);
  await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
  await store.storePQKeys(a.fingerprint, a.pq);
  store.lockSession();
  return a;
}
const strayContact = async (fp: string) => { const r = { id: `stray-${fp.slice(0, 8)}`, owner_fingerprint: fp, enc_version: CONTACT_ENC, ...(await sealedElsewhere()) }; await rows('contacts', (s) => { s.put(r); }); };
const changeRow = async (name: string, fp: string, over: Record<string, unknown>) => { const r = { ...(await getRow(name, fp)), ...over }; await rows(name, (s) => { s.put(r); }); };

async function refusal(fp: string, pass: string, use: RestoreKeyUse): Promise<{ partial: unknown; text: string }> {
  const before = await snapshot(); let caught: { code?: unknown; partial?: unknown } | undefined;
  try { await store.assertRestoreKeepsOwnerDomain(fp, pass, use); } catch (e) { caught = e as typeof caught; }
  assert.equal(caught?.code, 'restore-domain', 'the restore is refused');
  assert.equal(await snapshot(), before, 'nothing was changed');
  return { partial: caught?.partial, text: restoreDomainRefusalMessage(caught) };
}
const NEW_WORDS = /opens this identity's key/, OLD_WORDS = /protected by a different passphrase/;
async function older(fp: string, pass: string, why: string): Promise<void> {
  for (const use of USES) { const r = await refusal(fp, pass, use); assert.equal(r.partial, undefined, `${why} (${use})`); assert.match(r.text, OLD_WORDS); assert.doesNotMatch(r.text, NEW_WORDS); }
}

test('control: a device whose every record opens under the passphrase lets the restore through, on both paths, locked and unlocked', async () => {
  const a = await device('p0');
  for (const use of USES) await store.assertRestoreKeepsOwnerDomain(a.fingerprint, PASS, use);
  await store.initSessionKey(PASS);
  for (const use of USES) await store.assertRestoreKeepsOwnerDomain(a.fingerprint, PASS, use);
});

test('the key record opens and one contact row is under another passphrase: refused, with the new sentence about the passphrase just typed', async () => {
  const a = await device('p1'); await strayContact(a.fingerprint);
  for (const use of USES) { const r = await refusal(a.fingerprint, PASS, use); assert.equal(r.partial, 'typed', use); assert.match(r.text, /^The passphrase you entered opens/); assert.doesNotMatch(r.text, OLD_WORDS); }
});

test('a MALFORMED record is never skipped: with everything else opening, it alone refuses the restore', async () => {
  const a = await device('p7');
  await rows('contacts', (s) => { s.put({ id: 'odd', owner_fingerprint: a.fingerprint, enc_version: 99, iv: 'x', ciphertext: 'y' }); });
  for (const use of USES) assert.equal((await refusal(a.fingerprint, PASS, use)).partial, 'typed', use);
});

test('a corrupt row-local invite record is outside the restore key-domain check: it neither refuses nor is rewritten', async () => {
  const a = await device('p8');
  const bad = await sealedElsewhere();
  await rows('settings', (s) => {
    s.put({ key: `atrest:codes:${a.fingerprint}`, value: bad });
    s.put({ key: `atrest:gate:${a.fingerprint}`, value: { enc_version: 99, iv: 'x', ciphertext: 'y' } });
  });
  for (const use of USES) await store.assertRestoreKeepsOwnerDomain(a.fingerprint, PASS, use);
  assert.deepEqual(await getRow('settings', `atrest:codes:${a.fingerprint}`), { key: `atrest:codes:${a.fingerprint}`, value: bad }, 'the corrupt row itself is left exactly as evidence');
});

test('the same with another KEY store as the record that does not open: the answer is about the identity\'s own key row, not about "some key"', async () => {
  const a = await device('p2'); await changeRow('pq_keys', a.fingerprint, await sealedElsewhere());
  for (const use of USES) assert.equal((await refusal(a.fingerprint, PASS, use)).partial, 'typed', use);
});

test('unlocked, the path that keeps the session: the SESSION\'s key is what was tested, whatever was typed; the path that derives still speaks about the typed one', async () => {
  const a = await device('p3'); await strayContact(a.fingerprint); await store.initSessionKey(PASS);
  for (const typed of ['', OTHER, PASS]) { const r = await refusal(a.fingerprint, typed, 'keeps-open-session'); assert.equal(r.partial, 'session', JSON.stringify(typed)); assert.match(r.text, /^The passphrase this device is unlocked with opens/); }
  assert.equal((await refusal(a.fingerprint, PASS, 'always-derives')).partial, 'typed');
  assert.equal((await refusal(a.fingerprint, OTHER, 'always-derives')).partial, undefined, 'the open session is no use to the path that derives');
});

test('the key record does NOT open and everything else does: the older sentence', async () => {
  const a = await device('p4'); await changeRow('keys', a.fingerprint, await sealedElsewhere());
  await older(a.fingerprint, PASS, 'key row under another passphrase');
});

test('no key record, an old unencrypted one, or a malformed one is never "opens your key"', async () => {
  const a = await device('p5'); await strayContact(a.fingerprint); const good = await getRow('keys', a.fingerprint);
  await rows('keys', (s) => { s.delete(a.fingerprint); }); await older(a.fingerprint, PASS, 'no key row');
  await rows('keys', (s) => { s.put({ fingerprint: a.fingerprint, privateKey: 'x', passphrase: '' }); }); await older(a.fingerprint, PASS, 'old unencrypted key row');
  for (const over of [{ salt: undefined }, { iv: 7 }, { enc_version: 99 }]) { await rows('keys', (s) => { s.put({ ...good, ...over }); }); await older(a.fingerprint, PASS, JSON.stringify(over)); }
});

test('nobody typed anything (an empty passphrase, no session) or the passphrase is wrong: the older sentence', async () => {
  const a = await device('p6'); await strayContact(a.fingerprint);
  await older(a.fingerprint, '', 'empty'); await older(a.fingerprint, OTHER, 'wrong');
});
