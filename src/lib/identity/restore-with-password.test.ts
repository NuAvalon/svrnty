// src/lib/identity/restore-with-password.test.ts
// Static pins for the order and the rules of a restore with a password. There is no IndexedDB harness in this suite; the browser spec
// e2e/restore-with-password.spec.ts is the proof of behaviour. These stop the ORDER and the contact rules from being edited away.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { OWNER_SEALED_SETTINGS } from './client-store';
import { STORED_THINGS } from './sealed-stores';

const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
const body = (start: string, end: string) => {
  const a = src.indexOf(start);
  assert.ok(a >= 0, `${start} exists`);
  const b = src.indexOf(end, a + start.length);
  assert.ok(b > a, `${end} follows`);
  return src.slice(a, b);
};
const before = (s: string, a: string, b: string, why: string) => {
  const i = s.indexOf(a), j = s.indexOf(b);
  assert.ok(i >= 0 && j >= 0 && i < j, why);
};

test('importAllWithPassword: reads first (binds, then the domain check), then the session key, then the writes', () => {
  const s = body('export async function importAllWithPassword(', '/**\n * Persist an already-decrypted .svrnty VaultContents');
  before(s, 'assertPlaintextBackupIdentityBinds(backup)', 'assertRestoreKeepsOwnerDomain(', 'the identity binds before the domain check');
  before(s, 'assertRestoreKeepsOwnerDomain(', 'initSessionKey(', 'a refusal must leave no salt and no session');
  before(s, 'initSessionKey(', 'importAll(backup)', 'the session exists before the writes');
  before(s, 'throw new DevicePasswordRequired()', 'initSessionKey(', 'asking for a password writes nothing');
});

test('importAllWithPassword: a password shorter than the floor never becomes the device password on a fresh device', () => {
  const s = body('export async function importAllWithPassword(', '/**\n * Persist an already-decrypted .svrnty VaultContents');
  assert.match(s, /filePassword\.length >= DEVICE_PASSWORD_MIN/);
  assert.match(s, /devicePassword\.length >= DEVICE_PASSWORD_MIN/);
  // a device that already holds the owner is never asked for a new password: the file password has to open what is held
  before(s, 'deviceHoldsOwner(fingerprint)', 'filePassword.length >= DEVICE_PASSWORD_MIN', 'the held-owner case is decided before the length floor');
});

test('importPlaintextContacts: a re-run adds nothing twice (multiset for keyless rows) and a backup only tightens a block', () => {
  const s = body('export async function importPlaintextContacts(', 'export async function importAll(');
  assert.match(s, /pool\.shift\(\)/, 'each incoming keyless row consumes ONE existing identical row');
  assert.match(s, /byFingerprint\.get\(/, 'a keyed row is matched by fingerprint');
  assert.match(s, /keylessSignature\(/, 'keyless rows are matched through the pinned-field signature');
  assert.match(src, /const KEYLESS_MATCH_FIELDS = \['name', 'email', 'metadata'\] as const;/, 'the matched fields are named, not fuzzy');
  // both block fields, on a matched row and on an entry the add gave back (blockHere, one updateContactIf), and on a new row
  assert.match(s, /const blockHere = async \(id: string\) => \{[\s\S]{0,400}?const tightened = await updateContactIfWithin\(id, /);
  assert.match(s, /const sets = await personSetsLeaveRows\(ownerFingerprint, here \? \(\(await idOfEntry\(here\)\) \?\? here\.fingerprint\) : '', undefined, snap\);/, 'the backup\'s Block takes the person\'s set in its commit (M4)');
  assert.equal((s.match(/updateContactIf\(/g) ?? []).length, 1, 'the only plain update in the import is the one that hides');
  assert.equal((s.match(/updateContactIfWithin\(/g) ?? []).length, 1, 'and the one that blocks carries the set');
  // the answer about showing somebody only TIGHTENS: a row shown here is written private through applyVisibility, never given the file's value, never loosened
  assert.match(s, /const hideHere = async \(id: string\) => \{\s*const hidden = await updateContactIf\(id, \(ex\) => \(readVisibility\(ex\.metadata\) === 'visible' \? \{ metadata: applyVisibility\(ex\.metadata, false\)/);
  assert.match(s, /if \(hidden\.applied && hereBefore\.has\(id\)\) hiddenAgainHere\+\+;/, 'only somebody who was here before is counted as made private');
  assert.match(s, /const fileMeta = \(contact as \{ metadata\?: unknown \}\)\.metadata;[^\n]*\n\s*if \(backupHides\(fileMeta\)\) await hideHere\(match\.id\);/, 'the hide reads the file\'s own row, not the sanitized one');
  assert.doesNotMatch(s, /applyVisibility\([^)]*, true\)/, 'a backup never shows anybody');
  assert.match(s, /if \(match\) \{\s*if \(backupBlocked && [^\n]*\) \{\s*await blockHere\(match\.id\);/);
  assert.match(s, /if \(backupBlocked && admitContact\(stored\)\) await blockHere\(stored\.id\);/);
  assert.match(s, /blocked: true, metadata: \{ \.\.\.\(\(ex\.metadata as object\) \|\| \{\}\), blocked: true \}/);
  assert.match(s, /next\.blocked = true; next\.metadata = \{ \.\.\.\(\(next\.metadata as object\) \|\| \{\}\), blocked: true \}/);
  assert.doesNotMatch(s, /blocked: false|delete (next|match)\.blocked|\.blocked = false/, 'a backup never clears a block');
  assert.doesNotMatch(s, /txPut\('contacts'/);
});

test('storeIdentity: writing the same identity again keeps the row\'s created_at', () => {
  const s = body('export async function storeIdentity(', 'export async function loadIdentity(');
  assert.match(s, /data\.created_at \|\| here\?\.created_at \|\| new Date\(\)\.toISOString\(\)/);
});

test('importPlaintextContacts: only a row addContact REFUSED is skipped; a failed write stops the restore (so the same file can be run again)', () => {
  const s = body('export async function importPlaintextContacts(', 'export async function importAll(');
  assert.match(s, /if \(!\(e instanceof ContactRefused\)\) throw e;/);
  // The one add: what it decides about the record alone (two functions the restore's group add asks too), and its body.
  const add = ['draftOfAdd', 'judgeAdd', 'addContactChecked'].map((fn) => body(`async function ${fn}(`, '\n}\n')).join('\n');
  assert.equal((add.match(/throw new ContactRefused\(/g) || []).length, 4, 'the four deliberate refusals are typed, the first two with their messages unchanged');
  assert.match(add, /ContactRefused\('owner-stamp'/);
  assert.match(add, /fingerprint↔key binding failed/);
  assert.match(add, /verify-before-trust/);
  assert.match(add, /ContactRefused\('hand-not-linked'/);
});

test('keyless contact matching ignores the block flag (a row blocked in the backup and the same row unblocked here are one contact, so the restore tightens it instead of adding a copy)', () => {
  assert.match(src, /function withoutBlockFlag\(/);
  assert.match(src, /delete rest\.blocked;/);
  assert.match(src, /f === 'metadata' \? withoutOwnerState\(c\[f\]\)/);
  assert.match(src, /function withoutOwnerState\(metadata: unknown\): unknown \{\s*const rest = withoutBlockFlag\(metadata\);/, 'the owner-state drop starts from the block-flag drop');
});

test('keyless contact matching ignores what the owner holds about the person (the answer, the old mark kept in step with it, who added them, what their frames said about me), at exactly those paths', () => {
  const s = body('function withoutOwnerState(', 'function keylessSignature(');
  assert.match(s, /delete m\[SHOWS_ME_KEY\];/);
  assert.match(s, /delete kept\[KNOW_CHOICE_KEY\];\s*delete kept\[KNOW_ORIGIN_KEY\];\s*delete kept\.per_contact_private;/);
  assert.equal((s.match(/delete /g) ?? []).length, 5, 'four keys and an emptied share_settings, nothing else');
});

test('passphraseOpensEveryHeldKeyRecord: the contact rows are in the check, opened under the settings salt, and a failure refuses', () => {
  const rows = body('async function storedRowsOf(', 'type SealedPayload =');
  const record = body('function heldRecordOf(', '/**\n * THE ONE DEFINITION of what a device holds');
  const loop = body('async function openHeldRecords(', '/**\n * Call after the owner\'s fingerprint is derived');
  const held = (name: string) => STORED_THINGS.find((t) => t.name === name)?.held;
  assert.equal(held('contacts'), 'member');
  assert.match(rows, /txGetByIndex<RowAsStored>\('contacts', 'owner', fingerprint\)/, 'the owner\'s contact rows are read');
  assert.match(loop, /'settings', 'key_encryption_salt'/, 'contacts are opened under the device salt, not a record\'s own salt');
  assert.match(record, /kind: 'contact', keySource: 'settings-salt'[^\n]*decryptContactRecord\(k, row\.id as string, row\.owner_fingerprint as string,/, 'every encrypted contact row is decrypted, with its id and owner as AAD');
  assert.match(loop, /try \{ return await rec\.open\(await keyFor\(salt\)\); \} catch \{ return false; \}/, 'a record that does not open refuses the restore');
  for (const s of OWNER_SEALED_SETTINGS) assert.ok(held(s.name), `${s.name}: read, and a member with no condition on contacts: the check runs when ONLY a sealed record is held`);
  for (const n of ['beacon-pair-rows', 'beacon-latch-rows']) assert.equal(held(n), 'member', `and so is ${n}`);
  assert.match(body('const HELD_LINES = [', '] as const satisfies ReadonlyArray<{ name: HeldName }'), /\.\.\.OWNER_SEALED_SETTINGS\.map\(\(s\) => \(\{ name: s\.name, [^\n]*aad: \(\) => s\.recordId \}\)\)/, 'each sealed record is opened with its reserved id, from the one list (no per-record code)');
  assert.match(record, /kind: how\.kind, keySource: 'settings-salt', form,[^\n]*decryptContactRecord\(k, aad!, fingerprint,/, 'under the settings salt, with the owner as AAD');
  assert.match(record, /const form: HeldForm = aad === null \? 'malformed' : sealedPayloadForm\(payload\);/, 'a sealed record is classified: encrypted, or malformed (no old plaintext form exists for it)...');
  assert.match(loop, /if \(rec\.form !== 'encrypted'\) return false;[\s\S]*?if \(rec\.form === 'legacy' \|\| rec\.rowLocal === true\) continue;\s*if \(!\(await opens\(rec\)\)\) \{[\s\S]{0,120}return \{ every: false,/, '...and a malformed key-domain one refuses the restore, while row-local invite rows are skipped');
  assert.match(loop, /for \(const rec of held\) \{\s*if \(rec\.form === 'legacy' \|\| rec\.rowLocal === true\) continue;/, 'every held record is visited; legacy rows and row-local invite rows are skipped by rule, never guessed open');
});
