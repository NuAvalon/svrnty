// src/lib/sync/cancel-reaches-the-key.test.ts
// Cancel in a window gives a signal; each function that seals or opens a file with a password has to hand it on to the key step, and the backup window has to give it to both of its kinds of file.
// Run: npx tsx --test src/lib/sync/cancel-reaches-the-key.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DeriveCancelled } from '../crypto/kdf-offthread';
import { openWithPassword, sealWithPassword } from '../crypto/password-envelope';
import { packVault, type VaultContents } from './vault';
import { packV5 } from './vault-v5';
import type { KeyVault } from '../crypto/recovery';

const PW = 'a-password-of-this-test';
const ended = AbortSignal.abort();
const envelope = { encrypted_keys: 'ZW52', iv: 'aXY=', auth_tag: 'dGFn', master_secret_hash: 'ab', shamir: { threshold: 0, total_shares: 0 } } as unknown as KeyVault;

test('H1 a signal already given ends each of them before a key is made: both kinds of backup file, the sealed export and the opening of one', async () => {
  const sealed = await sealWithPassword(new Uint8Array([1, 2, 3]), PW); // the control: without a signal it does seal
  assert.deepEqual([...(await openWithPassword(sealed, PW)).plaintext], [1, 2, 3]);
  await assert.rejects(sealWithPassword(new Uint8Array([1]), PW, ended), DeriveCancelled);
  await assert.rejects(openWithPassword(sealed, PW, ended), DeriveCancelled);
  await assert.rejects(packVault({ sync: {}, recovery: null } as unknown as VaultContents, PW, ended), DeriveCancelled);
  await assert.rejects(packV5({}, envelope, PW, new Uint8Array(32).fill(1), ended), DeriveCancelled);
});

test('H2 the backup window hands its signal to both kinds of file, and looks once more directly before the file is saved', () => {
  const dialog = readFileSync(join(process.cwd(), 'src', 'components', 'export', 'VaultExportDialog.tsx'), 'utf8').replace(/\/\/.*$/gm, '');
  assert.match(dialog, /await packV5\([^;]*lockParts\.fileKey, ctl\.signal\)\s*: await packVault\(contents, password, ctl\.signal\);\s*if \(!here\(\)\) return;\s*downloadVault\(packed\);/);
});
