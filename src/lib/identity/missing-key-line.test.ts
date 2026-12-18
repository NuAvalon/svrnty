// src/lib/identity/missing-key-line.test.ts: a lock screen never tells a person their passphrase is wrong when no key was checked against it.
// When the store has NO key row for the identity, loadKey answers null: nothing is decrypted and every passphrase ends in the same place. The main lock screen used to answer that with its
// wrong-passphrase sentence. Here the sentence for that case is pinned byte for byte, shown only while the key row's form still reads 'missing', and every other case keeps its sentence.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/missing-key-line.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import * as store from './client-store';
import * as uf from './unlock-failure';
import * as copy from './key-epoch-copy';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
// a stored key row must bind to its owner's canonical id, so the device holds a REAL owner (minted as genesis mints), not a placeholder string.
let FIXTURE: FixtureOwner | undefined;
const fixtureOwner = async (): Promise<FixtureOwner> => (FIXTURE ??= await mintFixtureOwner('unlock'));

/** The sentence, byte for byte (ASCII apostrophes). */
const LINE = "This device doesn't have this identity's key, so svrnty can't unlock it here.";
const LINE_SHA256 = '36747ff64689042802f599393d0228333829981dcc5bcff82db789623640fd03';
/** What the main lock screen showed for a key read that found no row, before this sentence existed. It stays for every other case. */
const TODAYS = 'Could not decrypt keys — wrong passphrase?';
const WRONG_LINES = [
  'Incorrect passphrase',
  TODAYS,
  'Unlock failed — check passphrase.',
  'That passphrase didn’t unlock your identity. Please try again.',
  'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.',
];

const PASS = 'missing-key-line-test';
const KEY_TEXT = 'private-key-material';
const ns = store as unknown as Record<string, unknown>;
const form = (f: uf.KeyRecordFormLabel) => async (): Promise<uf.KeyRecordFormLabel> => f;
const missingKeyLine = (readForm: () => Promise<uf.KeyRecordFormLabel>, existing: string): Promise<string> =>
  (uf as unknown as { missingKeyLine: (r: typeof readForm, e: string) => Promise<string> }).missingKeyLine(readForm, existing);

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function deleteRaw(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function putRaw(storeName: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
/** A device whose identity key is stored encrypted under PASS, then locked, with the epoch row absent. */
async function deviceWithEncryptedKey(fp: string): Promise<void> {
  store.lockSession();
  await store.initSessionKey(PASS);
  store.lockSession();
  await deleteRaw('settings', 'key_epoch');
  await store.initSessionKey(PASS);
  const o = await fixtureOwner();
  await store.storeIdentity(fp, o.identity);
  await store.storeKey(fp, o.classical.privateKey, o.classical.passphrase);
  store.lockSession();
}
async function caught(p: Promise<unknown>): Promise<{ code?: unknown } & Error> {
  try { await p; } catch (e) { return e as never; }
  throw new Error('expected a rejection');
}

// ---------- the sentence itself ----------

test('N1 the sentence is exported and is byte for byte the frozen one: length, sha256, ASCII only', () => {
  const c = (copy as unknown as Record<string, unknown>).NO_KEY_ON_DEVICE_COPY;
  assert.equal(c, LINE);
  assert.equal((c as string).length, 77);
  assert.equal(Buffer.byteLength(c as string, 'utf8'), 77, 'one byte per character: no curly apostrophe, no hidden character');
  assert.equal(createHash('sha256').update(c as string).digest('hex'), LINE_SHA256);
  assert.ok(/^[\x20-\x7e]+$/.test(c as string), 'printable ASCII only');
});

test('N2 the sentence does not mention the passphrase at all, and is not (and does not contain) any wrong-passphrase sentence or the other unlock sentences', () => {
  const c = (copy as unknown as Record<string, string>).NO_KEY_ON_DEVICE_COPY;
  assert.ok(typeof c === 'string', 'the constant exists');
  assert.ok(!/passphrase/i.test(c), 'no passphrase word: nothing was checked against a key that is not there');
  for (const w of WRONG_LINES) { assert.notEqual(c, w); assert.ok(!c.includes(w), w); }
  for (const other of [copy.UNLOCK_FAULT_COPY, copy.EXPORT_UNLOCK_FAULT_COPY, copy.KEY_EPOCH_UNREADABLE_COPY, copy.KEY_EPOCH_UNREADABLE_CREATE_COPY]) { assert.notEqual(c, other); }
  assert.ok(!/restore|backup|lost|deleted/i.test(c), 'no restore promise and no guess at the cause');
});

// ---------- which form shows it ----------

test('N3 a key read that found no row and whose form reads missing shows the sentence, never the wrong-passphrase one', async () => {
  const shown = await missingKeyLine(form('missing'), TODAYS);
  assert.equal(shown, LINE);
  assert.notEqual(shown, TODAYS);
});

/** One test per form, so a mutant that mishandles only one of them cannot hide in a loop. Each keeps the screen's own sentence. */
async function keepsTodays(f: uf.KeyRecordFormLabel): Promise<void> {
  const shown = await missingKeyLine(form(f), TODAYS);
  assert.equal(shown, TODAYS, f);
  assert.notEqual(shown, LINE, f);
}
test('N4a a LEGACY key row keeps the screen\'s own sentence', async () => { await keepsTodays('legacy'); });
test('N4b a MALFORMED key row keeps the screen\'s own sentence', async () => { await keepsTodays('malformed'); });
test('N4c a SEALED key row keeps the screen\'s own sentence (a null read for it would be a second null return in the store, which must not read as "missing")', async () => { await keepsTodays('encrypted'); });

test('N5 a form read that THROWS keeps the screen\'s own sentence: we cannot prove the row is missing, so we do not claim it', async () => {
  const bad = async (): Promise<uf.KeyRecordFormLabel> => { throw new Error('storage fault'); };
  assert.equal(await missingKeyLine(bad, TODAYS), TODAYS);
});

test('N6 the form is read exactly once, and the screen\'s own sentence is the only thing passed through (any text, unchanged)', async () => {
  let reads = 0;
  const counted = async (): Promise<uf.KeyRecordFormLabel> => { reads++; return 'legacy'; };
  assert.equal(await missingKeyLine(counted, 'any sentence at all'), 'any sentence at all');
  assert.equal(reads, 1);
});

// ---------- the real store ----------

test('N7 REAL STORE: an identity with NO key row: three different passphrases all derive a session key (nothing is checked), loadKey answers null every time, and the form reads missing, so the sentence shows for every one of them', { timeout: 120_000 }, async () => {
  const fp = 'ab'.repeat(32);
  for (const typed of ['first-guess-passphrase', 'a-second-one', PASS]) {
    store.lockSession();
    await store.initSessionKey(typed);
    assert.equal(await store.loadKey(fp), null, `${typed}: no key row, so no passphrase can get past this`);
    assert.equal(await store.readKeyRecordForm(fp), 'missing');
    assert.equal(await missingKeyLine(() => store.readKeyRecordForm(fp), TODAYS), LINE, typed);
  }
  store.lockSession();
});

test('N8 REAL STORE CONTROL: a sealed key row + a REAL wrong passphrase THROWS the typed error (never null), so the screen takes its failure road and shows its own wrong-passphrase sentence, not this one', { timeout: 120_000 }, async () => {
  const fp = (await fixtureOwner()).fingerprint;
  await deviceWithEncryptedKey(fp);
  await store.initSessionKey('not-the-passphrase');
  const e = await caught(store.loadKey(fp));
  assert.equal(e.code, 'key-record-wrong-passphrase');
  assert.equal(await store.readKeyRecordForm(fp), 'encrypted');
  const cls = await uf.classifyUnlockFailure(e, () => store.readKeyRecordForm(fp));
  assert.equal(cls, 'wrong-passphrase');
  assert.equal(uf.unlockFailureLineFor(cls, copy.INCORRECT_PASSPHRASE_COPY), 'Incorrect passphrase');
  assert.notEqual(uf.unlockFailureLineFor(cls, copy.INCORRECT_PASSPHRASE_COPY), LINE);
  store.lockSession();
});

test('N9 REAL STORE CONTROL: the right passphrase on the sealed row loads the key as before', { timeout: 120_000 }, async () => {
  const fp = (await fixtureOwner()).fingerprint;
  await store.initSessionKey(PASS);
  assert.equal((await store.loadKey(fp))?.privateKey, (await fixtureOwner()).classical.privateKey);
  store.lockSession();
});

test('N10 REAL STORE: a legacy plaintext key row and a malformed one are not "missing": the form says so and the screen keeps its own sentence', { timeout: 120_000 }, async () => {
  const legacy = 'ef'.repeat(32);
  await putRaw('keys', { fingerprint: legacy, privateKey: 'plain', passphrase: 'p' });
  assert.equal(await store.readKeyRecordForm(legacy), 'legacy');
  assert.equal(await missingKeyLine(() => store.readKeyRecordForm(legacy), TODAYS), TODAYS);
  await deleteRaw('keys', legacy);
  const bad = '12'.repeat(32);
  await putRaw('keys', { fingerprint: bad, enc_version: 99, salt: 'AAAA', iv: 'AAAA', ciphertext: 'AAAA' });
  assert.equal(await store.readKeyRecordForm(bad), 'malformed');
  assert.equal(await missingKeyLine(() => store.readKeyRecordForm(bad), TODAYS), TODAYS);
  await deleteRaw('keys', bad);
});

// ---------- source pins ----------

const ROOT = join(__dirname, '..', '..', '..');
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const read = (rel: string) => stripComments(readFileSync(join(ROOT, rel), 'utf8'));

test('N11 source pin: loadKey has exactly ONE null return, directly under "no record", so "loadKey answered null" means "there is no key row" and nothing else', () => {
  const s = read('src/lib/identity/client-store.ts');
  // loadKey delegates to loadKeyChecked (the same read plus the binding check), and nothing else: the null rule is pinned on the one body that reads the row.
  const outer = s.slice(s.indexOf('export async function loadKey('), s.indexOf('\n}\n', s.indexOf('export async function loadKey(')));
  assert.ok(/^export async function loadKey\(fingerprint: string\): Promise<\{ privateKey: string; passphrase: string \} \| null> \{\s*return loadKeyChecked\(fingerprint, 'before-use'\);\s*$/.test(outer), 'loadKey is only the delegation');
  const at = s.indexOf('async function loadKeyChecked(');
  assert.ok(at > 0);
  const body = s.slice(at, s.indexOf('\nexport ', at + 1));
  assert.equal((body.match(/return null/g) ?? []).length, 1, 'a second null return would make the sentence untrue');
  assert.ok(/const record = await txGet<any>\('keys', fingerprint\);\s*if \(!record\) return null;/.test(body), 'the one null return sits directly under the "no record" read');
});

test('N12 source pin: the main lock screen\'s null branch asks the store for the key row\'s form and takes its sentence from missingKeyLine; its own sentence is still there, passed in, and not set directly', () => {
  const s = read('app/page.tsx');
  const at = s.indexOf('const finishUnlockFromSession = async');
  assert.ok(at > 0);
  const fn = s.slice(at, s.indexOf('const id = await loadIdentity(lockedIdentity.fingerprint)', at));
  assert.ok(/if \(!key\) \{\s*lockSession\(\);\s*setUnlockError\(await missingKeyLine\(\(\) => readKeyRecordForm\(lockedIdentity\.fingerprint\), 'Could not decrypt keys — wrong passphrase\?'\)\);\s*return;\s*\}/.test(fn), 'one branch: lock, set the sentence from the helper, stop');
  assert.ok(!/setUnlockError\('Could not decrypt keys/.test(s), 'the wrong-passphrase sentence is never set directly for the null read');
  assert.equal((s.match(/Could not decrypt keys — wrong passphrase\?/g) ?? []).length, 1, 'the screen\'s own sentence appears once, as the helper\'s fallback');
  assert.ok(/import \{[^}]*\bmissingKeyLine\b[^}]*\} from '@\/lib\/identity\/unlock-failure';/.test(s));
});

test('N13 source pin: only the main lock screen uses the missing-key sentence (the messaging screen, the joiner, the export gate and the rest are unchanged)', () => {
  const users: string[] = [];
  for (const dir of ['src', 'app']) {
    for (const rel of readdirSync(join(ROOT, dir), { recursive: true }) as string[]) {
      if (!/\.(ts|tsx)$/.test(rel) || /\.test\.tsx?$/.test(rel)) continue;
      const t = stripComments(readFileSync(join(ROOT, dir, rel), 'utf8'));
      if (/\bmissingKeyLine\b|\bNO_KEY_ON_DEVICE_COPY\b/.test(t)) users.push(`${dir}/${rel}`);
    }
  }
  assert.deepEqual(users.sort(), ['app/page.tsx', 'src/lib/identity/key-epoch-copy.ts', 'src/lib/identity/unlock-failure.ts']);
  assert.equal(ns.missingKeyLine, undefined, 'the store does not own the sentence');
});
