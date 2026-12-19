// Unlock-time writes run only for owners whose existing encrypted records open under the session key. The behaviour is proven in a real
// browser (e2e/unlock-migrations-verified.spec.ts); these pins stop a later edit from dropping a gate. Same style as blocker-c-failclosed.
//   npx tsx --test src/lib/identity/unlock-migrations-verified.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
function fnBody(signature: string): string {
  const start = src.indexOf(signature);
  assert.ok(start >= 0, `${signature} not found`);
  const ends = ['\nexport ', '\nasync function ', '\n/**', '\nfunction '].map((m) => src.indexOf(m, start + 1)).filter((i) => i !== -1);
  return src.slice(start, Math.min(...ends));
}
const GATE = '_unlockVerifiedOwners.has(';

test('initSessionKey decides who is verified before the first migration runs', () => {
  const s = fnBody('export async function initSessionKey');
  const decided = s.indexOf('_unlockVerifiedOwners = await ownersVerifiedBySession()');
  const first = s.indexOf('await migrateAndVerifyContactsOnUnlock()');
  assert.ok(decided > 0 && first > decided);
  assert.ok(s.indexOf('const derived = await deriveSessionKey') < decided, 'it needs the session key');
  const cleared = s.indexOf('_unlockVerifiedOwners = new Set()');
  assert.ok(cleared > 0 && cleared < s.indexOf('const derived = await deriveSessionKey'), 'the old verified set must be gone before the key changes');
  assert.ok(cleared < s.indexOf('await txGet'), 'it is the first thing the function changes');
});

test('locking forgets who was verified', () => {
  assert.match(fnBody('export function lockSession'), /_unlockVerifiedOwners = new Set\(\)/);
});

for (const fn of ['migratePerContactPrivacyOnUnlock', 'purgeAffirmWireMutualTaintOnUnlock', 'eagerMigrateIdentityStoresOnUnlock', 'ensureDeviceMailboxesOnUnlock']) {
  test(`${fn} skips an owner the session did not verify`, () => {
    assert.ok(fnBody(`async function ${fn}(`).includes(GATE));
  });
}

test('the contact heal and the manifest step are each gated', () => {
  const s = fnBody('async function migrateAndVerifyContactsOnUnlock(');
  const gate = 'if (!_unlockVerifiedOwners.has(owner)) continue;'; // one walk per owner: the heal and the manifest step both come after it
  assert.equal(s.split(gate).length - 1, 1);
  assert.ok(s.indexOf(gate) >= 0 && s.indexOf(gate) < s.indexOf('healOwnerBook(') && s.indexOf('healOwnerBook(') < s.indexOf('establishOrVerifyContactManifest('), 'gate before the heal and the manifest');
});

test('the shared contact heal carries its own gate, before anything is sealed; its callers are known, and the legacy-device heal marks the owner first', () => {
  const heal = fnBody('async function healOwnerBook(');
  const gate = "if (!snap || !(_unlockVerifiedOwners.has(owner) || (await sessionVerifiesOwner(owner, rows)))) return 'lost';"; // the unlock's proof, or the same proof asked now
  assert.ok(heal.indexOf(gate) >= 0 && heal.indexOf(gate) < heal.indexOf('buildStoredContactNow(') && heal.indexOf(gate) < heal.indexOf('sealedCommit('), 'the gate comes before the first seal');
  const callers = [...src.matchAll(/healOwnerBook\((?!owner: string)/g)].map((m) => {
    const head = [...src.slice(0, m.index).matchAll(/^(?:export )?(?:async )?function (\w+)/gm)].at(-1);
    return head?.[1];
  }).sort();
  assert.deepEqual(callers, ['healBeforeWrite', 'markVerifiedAndHealOwner', 'migrateAndVerifyContactsOnUnlock', 'removeContact']);
  const mark = fnBody('async function markVerifiedAndHealOwner(');
  assert.ok(mark.indexOf('_unlockVerifiedOwners.add(fingerprint)') >= 0 && mark.indexOf('_unlockVerifiedOwners.add(fingerprint)') < mark.indexOf('healOwnerBook('), 'the mark comes first');
});

for (const [fn, field] of [['loadKey', 'privateKey'], ['loadPQKeys', 'bundle'], ['loadVault', 'vault'], ['loadShards', 'shards_data']]) {
  test(`${fn}'s lazy heal needs a verified owner`, () => {
    // loadKey / loadPQKeys delegate to the reader that binds before it heals; the heal condition is pinned where the heal is.
    const healer = fn === 'loadKey' || fn === 'loadPQKeys' ? `async function ${fn}Checked(` : `export async function ${fn}(`;
    if (healer !== `export async function ${fn}(`) assert.match(fnBody(`export async function ${fn}(`), new RegExp(`return ${fn}Checked\\(fingerprint, 'before-use'\\);`), `${fn} only delegates`);
    assert.ok(fnBody(healer).includes(`if (_sessionKey && _unlockVerifiedOwners.has(fingerprint) && record.${field})`));
  });
}

test('verification fails closed and reads only', () => {
  const owners = fnBody('async function ownersVerifiedBySession(');
  assert.match(owners, /catch \{\s*verified\.clear\(\);/);
  assert.doesNotMatch(owners, /txPut|txDelete|store[A-Z]/);
  // The sources the check tries live in ONE list (ownerVerifyChecks), shared with the question "why was a held piece refused?": the facts about them are pinned on the list, and the check walks it.
  const one = fnBody('async function sessionVerifiesOwner(');
  const list = fnBody('function ownerVerifyChecks(');
  assert.match(one, /ownerVerifyChecks\(/, 'the unlock check walks the shared list');
  assert.match(list, /opens: async \(\) => ownerRowOpens\(store, owner, await read\(\), key\)/, 'a key-store row opens through the one row opener');
  const row = fnBody('async function ownerRowOpens(');
  assert.match(row, /if \(!isOwnerBoundKit\(store, record\)\) return keyRecordOpens\(record, key, ENC_VERSION\);/, 'every other row still opens with keyRecordOpens');
  assert.match(row, /catch \{ return false; \}/, 'an owner-bound row that does not open verifies nobody');
  assert.doesNotMatch(row, /txPut|txDelete/);
  assert.doesNotMatch(one, /txPut|txDelete/);
  assert.doesNotMatch(list, /txPut|txDelete/);
  assert.match(list, /r\.enc_version && typeof r\.ciphertext === 'string'/,
    'a row without real ciphertext proves nothing: decryptContactIfNeeded would return it unchanged');
});
