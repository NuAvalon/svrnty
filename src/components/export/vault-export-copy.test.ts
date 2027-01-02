// Run: npx tsx --test src/components/export/vault-export-copy.test.ts
// The vault-export dialog shows ONE fixed sentence when the export does not finish (copy ledger row 232h), never an error's own text. The real error is logged by tag only, and the blocked-upgrade stop keeps its own sentence.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { KEYLESS_EXPORT, VAULT_EXPORT_FAILED, VAULT_EXPORT_NOT_STARTED, VAULT_EXPORT_NO_ENVELOPE, VAULT_EXPORT_NO_FILE_KEY, vaultExportFailureMessage } from './vault-export-copy';
import { BackupWithoutEnvelope, BackupWithoutFileKey } from '@/lib/crypto/recovery-envelope';
import { Argon2StartTimeout } from '@/lib/crypto/kdf-offthread';
import { DB_UPGRADE_BLOCKED_MESSAGE, DbUpgradeBlocked } from '@/lib/db-upgrade-blocked';

const HERE = dirname(fileURLToPath(import.meta.url));
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const dialog = (): string => stripComments(readFileSync(join(HERE, 'VaultExportDialog.tsx'), 'utf8'));
const quiet = <T,>(fn: () => T): { out: T; logged: unknown[][] } => {
  const logged: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { logged.push(a); };
  try { return { out: fn(), logged }; } finally { console.error = real; }
};

test('VE1 the sentence is the copy owner\'s words byte for byte (row 232h) and plain ASCII', () => {
  assert.equal(VAULT_EXPORT_FAILED, "The vault export didn't finish. Try again.");
  assert.ok(/^[\x20-\x7e]+$/.test(VAULT_EXPORT_FAILED));
});

test('VE2 any other failure shows the fixed sentence and never the error\'s own text', () => {
  for (const e of [new Error('Identity not found'), new Error('Session locked — call initSessionKey() first'), new TypeError('x is not a function 4242'), 'a string', null, undefined, { message: 'looks like an error 4242' }]) {
    const { out } = quiet(() => vaultExportFailureMessage(e));
    assert.equal(out, VAULT_EXPORT_FAILED);
  }
});

test('VE3 the blocked-upgrade stop keeps its own sentence, by CODE (a look-alike message is not it), and is not logged as an unknown failure', () => {
  const real = quiet(() => vaultExportFailureMessage(new DbUpgradeBlocked()));
  assert.equal(real.out, DB_UPGRADE_BLOCKED_MESSAGE);
  assert.deepEqual(real.logged, []);
  const lookalike = quiet(() => vaultExportFailureMessage(new Error(DB_UPGRADE_BLOCKED_MESSAGE)));
  assert.equal(lookalike.out, VAULT_EXPORT_FAILED);
});

test('VE3b no readable recovery envelope: its own sentence, not logged as an unknown failure', () => {
  const r = quiet(() => vaultExportFailureMessage(new BackupWithoutEnvelope()));
  assert.deepEqual([r.out, r.logged], [VAULT_EXPORT_NO_ENVELOPE, []]);
  assert.equal(VAULT_EXPORT_NO_ENVELOPE, "No backup was made. The part your recovery words open is missing or damaged on this phone, and without it a backup couldn't bring this identity back with your words.");
});

test('VE3c the envelope is here and the file key is not: a sentence of its own, not logged as an unknown failure', () => {
  const r = quiet(() => vaultExportFailureMessage(new BackupWithoutFileKey()));
  assert.deepEqual([r.out, r.logged], [VAULT_EXPORT_NO_FILE_KEY, []]);
  assert.equal(VAULT_EXPORT_NO_FILE_KEY, "No backup was made. The key on this phone that locks your backups is missing or damaged; your identity itself still works. Trying again won't help. Typing your recovery words on this phone repairs it.");
});

test('VE3d the worker that encrypts never started: its own sentence, byte for byte, not logged as an unknown failure', () => {
  const { out, logged } = quiet(() => vaultExportFailureMessage(new Argon2StartTimeout()));
  assert.equal(out, "No backup was made. The part of the app that encrypts it didn't start. Close the app, open it again, and try once more.");
  assert.equal(out, VAULT_EXPORT_NOT_STARTED);
  assert.equal(logged.length, 0);
});

test('VE4 an unknown failure is logged ONCE and by class and code only: exactly the tag, never the error object or its message', () => {
  class Coded extends Error { code = 'x-code'; }
  // The logged arguments are pinned EXACTLY. (JSON.stringify of an Error is "{}", so a text search cannot tell whether an error object was logged; the exact arguments can.)
  for (const [err, tag] of [[new Error('SECRET-MESSAGE-4242 something broke'), 'Error'], [new TypeError('SECRET-MESSAGE-4242'), 'TypeError'], [new Coded('SECRET-MESSAGE-4242'), 'Error:x-code'], ['SECRET-MESSAGE-4242', 'string']] as const) {
    const { logged } = quiet(() => vaultExportFailureMessage(err));
    assert.deepEqual(logged, [['Vault export failed:', tag]]);
  }
});

test('VE6 the file without keys: the copy owner\'s four lines byte for byte, each beside the line it replaces, and the kind is known before they show', () => {
  assert.deepEqual(KEYLESS_EXPORT, {
    before: "Choose a password for this backup (12+ characters). The file holds your contacts and trust, not your keys.",
    sealed: "Encryption uses Argon2id · AES-256-GCM. The file opens with this password or with your recovery words: anyone who has the file and either one can read your contacts and trust in it.",
    after: "Store the .svrnty file somewhere safe. On a new phone you'll need it and your recovery words.",
    done: "Your encrypted backup downloaded. Keep this file and your recovery words somewhere you'll still have them: a new phone needs both.",
  });
  const c = dialog().replace(/\s+/g, ' ');
  for (const [name, old] of [['after', "'Store the .svrnty file somewhere safe. Restore needs"], ['before', "'Choose an encryption password (12+ characters). This protects keys"], ['sealed', '<> Encryption uses the fleet vault packer'], ['done', '<> Your encrypted vault downloaded.']]) {
    assert.ok(c.includes(`keyless ? KEYLESS_EXPORT.${name} : ${old}`), name);
  }
  assert.ok(c.includes('onAuthenticated={() => void toPassphrase()}'));
  assert.equal(c.split("setStep('passphrase')").length - 1, 1, 'one way to the password step');
  assert.ok(c.includes("if (round.current !== mine) return; if (failure !== null) { showFailure(failure); setStep('unread'); return; } setKeyless(kind); setStep('passphrase');"), 'closed while the kind was read: the next opening starts at the unlock question');
  assert.ok(c.includes('const reset = () => { round.current++;'));
});

test('VE7 a kind that could not be read is never taken for "the file holds keys": no identity counts as a failed read, and that step shows no line about the file', () => {
  const c = dialog().replace(/\s+/g, ' ');
  const look = c.slice(c.indexOf('const toPassphrase = async'), c.indexOf('const handleClose ='));
  assert.ok(look.includes("if (!identity) throw new Error('No usable identity record to back up'); kind = marksSecret(identity); } catch (err) { failure = err; }"));
  assert.doesNotMatch(look, /\.catch\(/, 'no failure is turned into an answer');
  assert.ok(c.includes("step === 'unread' ? null : keyless ? KEYLESS_EXPORT.before"));
  assert.ok(c.includes("{step === 'passphrase' && ("), 'the password fields and every notice belong to the password step alone');
});

test('VE5 THE DIALOG asks the helper once, reads no error text, and the old fallback is gone', () => {
  const c = dialog();
  const once = (needle: string): void => assert.equal(c.split(needle).length - 1, 1, `exactly once in the dialog: ${needle}`);
  once("import { vaultExportFailureMessage } from './vault-export-copy';");
  once('setError(vaultExportFailureMessage(err));');
  once('backup.vault || null');
  assert.ok(!/\bloadVault\b/.test(c), 'the envelope in the file is the one exportAll read and judged');
  assert.ok(!/\.message\b/.test(c), 'the dialog must not read an error\'s own text');
  assert.ok(!c.includes('Vault export failed'), 'the old fallback must not return');
  assert.ok(!c.includes("didn't finish"), 'the sentence lives in the copy module only');
});
