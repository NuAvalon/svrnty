// the pq-migrate step is offered only to a pre-canonical (40-hex) identity; a canonical one never mints PQ keys it can't own.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { offersPqMigration } from './pq-migrate-gate';

const backupOf = (fp: unknown, pq?: unknown) => ({ identity: { identity: { fingerprint: fp } }, ...(pq === undefined ? {} : { pq_keys: pq }) });

test('a 64-hex backup without pq_keys is NOT offered the step (either case), so nothing mints a pq row for it', () => {
  assert.equal(offersPqMigration(backupOf('ab'.repeat(32))), false);
  assert.equal(offersPqMigration(backupOf('AB'.repeat(32))), false);
});

test('a 40-hex backup without pq_keys is offered it, exactly as before', () => {
  assert.equal(offersPqMigration(backupOf('ab'.repeat(20))), true);
});

test('unchanged: a backup that carries pq_keys, or has no fingerprint, is never offered it', () => {
  assert.equal(offersPqMigration(backupOf('ab'.repeat(20), { signing: {}, kem: {} })), false);
  assert.equal(offersPqMigration(backupOf('')), false);
  assert.equal(offersPqMigration(backupOf(undefined)), false);
  assert.equal(offersPqMigration(null), false);
});

const ROOT = join(__dirname, '..', '..', '..');
const read = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');

test('source pin: the ONLY road into pq-migrate is offersPqMigration, and the only storePQKeys on that screen is the step itself', () => {
  const s = read('src/components/SoverentityFrontend.tsx');
  assert.equal((s.match(/setGateMode\('pq-migrate'\)/g) ?? []).length, 1, 'one entry into the step');
  const at = s.indexOf("setGateMode('pq-migrate')");
  assert.ok(/if \(offersPqMigration\(backup\)\) \{\s*setPendingPqMigration\(/.test(s.slice(Math.max(0, at - 400), at)), 'guarded by offersPqMigration');
});

test('seed restore never reaches the step (it neither imports the gate nor sets the mode)', () => {
  const seed = read('src/components/recovery/seedVaultRestore.ts');
  assert.ok(!/pq-migrate|offersPqMigration|setPendingPqMigration/.test(seed));
});
