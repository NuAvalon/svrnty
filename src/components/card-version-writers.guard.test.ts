// Run: npx tsx --test src/components/card-version-writers.guard.test.ts
// Pins the wiring unit tests can't reach: no owner-email save may rebuild the identity from a copy held in memory, or it erases
// card_version and the next contact update is dropped by every recipient. A real browser run proves the behaviour; this keeps it wired.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const frontend = readFileSync(join(__dirname, 'SoverentityFrontend.tsx'), 'utf8');
const page = readFileSync(join(__dirname, '..', '..', 'app', 'page.tsx'), 'utf8');
const emailHelper = readFileSync(join(__dirname, '..', 'lib', 'identity', 'save-owner-email.ts'), 'utf8');
const clientStore = readFileSync(join(__dirname, '..', 'lib', 'identity', 'client-store.ts'), 'utf8');
const STALE = /\.\.\.identity\.identity,\s*email: value/;

test('no email save rebuilds the identity from the copy in memory', () => {
  assert.doesNotMatch(frontend, STALE);
  assert.doesNotMatch(page, STALE);
});

test('all three email saves go through the helper', () => {
  assert.equal(frontend.match(/await saveOwnerEmail\(fp, value, identity, \{ load: loadIdentity, store: storeIdentity \}\)/g)?.length, 2);
  assert.equal(page.match(/await saveOwnerEmail\(fp, value, identity, \{ load: loadIdentity, store: storeIdentity \}\)/g)?.length, 1);
});

test('a send tells the parent about the new version, so a remount cannot bring back the old copy', () => {
  assert.match(frontend, /const bumpedVersion = await nextCardVersionLocked\(fp\)[\s\S]*?const bumped = bumpedVersion\.record;\s*\n\s*setIdentity\(bumped\);\s*\n\s*onIdentityUpdate\?\.\(bumped\);/);
});

test('the email helper takes the same version lock around its load and store', () => {
  assert.match(emailHelper, /import \{ withCardVersionLock \} from '\.\/card-version-lock';/);
  assert.match(emailHelper, /return withCardVersionLock\(fingerprint, async \(\) => \{\s*const base = \(\(await deps\.load\(fingerprint\)\) \?\? inMemory\) as T;[\s\S]*?await deps\.store\(fingerprint, next\);/);
});

test('ensureDeviceMailboxesOnUnlock takes the same version lock around its identity-row load and store', () => {
  const ensureStart = clientStore.indexOf('async function ensureDeviceMailboxesOnUnlock(');
  const ensureEnd = clientStore.indexOf('\n// Owners whose mailbox auth root is gone', ensureStart);
  assert.ok(ensureStart >= 0 && ensureEnd > ensureStart, 'the unlock ensure function is present');
  const ensure = clientStore.slice(ensureStart, ensureEnd);
  assert.match(ensure, /await cacheDeviceMailboxPublicBlock\(fp, pub\);/, 'the unlock path uses the locked cache writer');
  assert.doesNotMatch(ensure, /const data = await loadIdentity\(fp\);[\s\S]*?await storeIdentity\(fp, data\);/, 'planted fault: the unlock path loads and stores the row without the lock');

  const helperStart = clientStore.indexOf('export async function cacheDeviceMailboxPublicBlock(');
  const helperEnd = clientStore.indexOf('\n// ── mailbox_auth:', helperStart);
  assert.ok(helperStart >= 0 && helperEnd > helperStart, 'the cache writer is present');
  const helper = clientStore.slice(helperStart, helperEnd);
  assert.match(helper, /return withCardVersionLock\(fingerprint, async \(\) => \{\s*const data = await \(io\?\.load \?\? loadIdentity\)\(fingerprint\);[\s\S]*?await \(io\?\.store \?\? storeIdentity\)\(fingerprint, data\);/, 'the load and store are inside the card-version lock');
});
