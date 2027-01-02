// src/components/legacy-device-screens.test.ts: the screens of a device whose key record is still the old plaintext form, pinned against the copy ledger and the store's rule.
// The store decides (client-store deviceKeyState / sealLegacyDevice / openMixedDevice / proveUnlockFor, tested in legacy-key-device.test.ts). These pins hold the screens to it:
// no screen may treat "loadKey did not throw" or "skipped-plaintext" as a passphrase check on a plaintext key, and every line shown is the ledger's, byte for byte.
// Run: npx tsx --test src/components/legacy-device-screens.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { GENESIS_PASSPHRASE_RULE, LEGACY_DEVICE_COPY, setStepError } from './legacy-device-copy';

const read = (p: string) => readFileSync(p, 'utf8');
const code = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

test('C1 the copy is row 377, byte for byte (377a-j)', () => {
  assert.deepEqual(
    {
      a: LEGACY_DEVICE_COPY.setTitle, b: LEGACY_DEVICE_COPY.setWhy, c: LEGACY_DEVICE_COPY.setBound,
      d: [LEGACY_DEVICE_COPY.newPlaceholder, LEGACY_DEVICE_COPY.confirmPlaceholder, LEGACY_DEVICE_COPY.setButton],
      e: [LEGACY_DEVICE_COPY.joinerNeedsPassphrase, LEGACY_DEVICE_COPY.openSetStep], f: LEGACY_DEVICE_COPY.exportNeedsPassphrase,
      g: LEGACY_DEVICE_COPY.msgNeedsPassphrase, h: LEGACY_DEVICE_COPY.notFinished,
      i1: LEGACY_DEVICE_COPY.setRefused, j: LEGACY_DEVICE_COPY.continueButton,
    },
    {
      a: 'Set a passphrase for this device',
      b: "Your keys on this device aren't protected by a passphrase yet. Set one to protect them.",
      c: "This protects your keys from now on. It can't reach copies made before, and the old unprotected version can stay in this browser's files for a while.",
      d: ['New passphrase', 'Confirm passphrase', 'Set passphrase'],
      e: ['This device needs a passphrase before it can add anyone or keep a piece. Set one first.', 'Set a passphrase'],
      f: 'Set a passphrase for this device before exporting.',
      g: 'This device needs a passphrase before it can send messages. Set one first.',
      h: "Your passphrase is set. svrnty couldn't finish updating everything on this device; it will try again the next time you unlock.",
      i1: "Your passphrase wasn't set, and nothing was changed. Try again.",
      j: 'Continue',
    },
  );
});

test('C2 nothing claims "secure", "safe" or "encrypted", says earlier copies are protected, or names key rotation (the ledger\'s FORBIDDEN list)', () => {
  for (const [k, v] of Object.entries(LEGACY_DEVICE_COPY)) {
    assert.doesNotMatch(v, /\b(secure|safe|safely|encrypted)\b/i, k);
    assert.doesNotMatch(v, /rotat/i, k);
    assert.doesNotMatch(v, /(earlier|previous|before)[^.]*\b(now )?protected/i, k);
  }
});

test('C3 the strength rule, its error and the mismatch line are genesis\'s own, byte for byte, and the store refuses below the same minimum', () => {
  const sf = read('src/components/SoverentityFrontend.tsx');
  assert.ok(sf.includes(`setUnlockError('${GENESIS_PASSPHRASE_RULE.tooShort}')`), 'genesis too-short line');
  assert.ok(sf.includes(`setUnlockError('${GENESIS_PASSPHRASE_RULE.mismatch}')`), 'genesis mismatch line');
  assert.ok(sf.includes(`label="${GENESIS_PASSPHRASE_RULE.meterLabel}"`), 'genesis meter label');
  assert.match(sf, /unlockPassphrase\.length < 12\)/, 'genesis minimum is 12');
  assert.equal(GENESIS_PASSPHRASE_RULE.minLength, 12);
  assert.match(read('src/lib/crypto/kdf.ts'), /export const MIN_PASSPHRASE_LENGTH = 12;/, 'the store\'s minimum is the same number');
  assert.equal(setStepError('short', 'short'), GENESIS_PASSPHRASE_RULE.tooShort);
  assert.equal(setStepError('a-long-enough-passphrase', 'a-long-enough-passphrasX'), GENESIS_PASSPHRASE_RULE.mismatch, 'mismatch line, nothing submitted');
  assert.equal(setStepError('a-long-enough-passphrase', 'a-long-enough-passphrase'), null);
});

test('S1 the set step has no skip control and submits only through the store (sealLegacyDevice), after the genesis rule', () => {
  const c = code(read('src/components/LegacyDeviceSetStep.tsx'));
  assert.match(c, /const ruleLine = setStepError\(passphrase, confirm\);\s*if \(ruleLine\) \{ setError\(ruleLine\); return; \}/);
  assert.ok(c.indexOf('setStepError(') < c.indexOf('sealLegacyDevice('), 'the rule first, then the store');
  assert.doesNotMatch(c, /skip|later|not now/i, 'no skip control');
  assert.doesNotMatch(c, /initSessionKey|loadKey|storeKey/, 'the screen derives and writes nothing itself');
  assert.match(c, /if \(result\.finished\) onDone\(result\);\s*else setNotFinished\(result\);/, '377h is shown for a not-finished result (T2d), never silence');
  assert.match(c, /if \(reason === 'not-legacy-only'\) onRecheck\?\.\(\);\s*else if \(reason === 'changed-after-seal'\) \{[^}]*onRecheck\?\.\(C\.setNotReturned\); \}\s*else setError\(C\.setRefused\);/, '377i-2 routes with no line; changed-after-seal routes carrying 379b; every other refusal is 377i-1');
  assert.match(c, /onClick=\{\(\) => onDone\(notFinished\)\}[^>]*>\{C\.continueButton\}/, '377j: the one control after 377h');
  assert.doesNotMatch(c, /onDone\([^)]*\)[^;]*setNotReturned|setNotReturned[\s\S]{0,80}onDone/, 'changed-after-seal never reaches onDone: the passphrase was not set');
  // Each caller shows the notice ONCE in its own lock view's error slot (379b is the user's one chance to hear it).
  for (const [file, slot] of [['app/page.tsx', 'setUnlockError'], ['app/msg/page.tsx', 'setUnlockError'], ['src/components/JoinerCeremony.tsx', 'setUnlockError'], ['src/components/export/ExportAuthGate.tsx', 'setError']] as const) {
    const src = code(read(file));
    const at = src.indexOf('onRecheck={(notice) =>');
    assert.ok(at >= 0, `${file}: onRecheck takes the notice`);
    const handler = file === 'app/page.tsx' ? src.slice(src.indexOf('const handleSetStepRecheck'), src.indexOf('const handleIdentityUpdate')) : src.slice(at, src.indexOf('}}', at));
    assert.ok(new RegExp(`if \\(notice\\) ${slot}\\(notice\\);`).test(handler), `${file}: shows the notice in ${slot}`);
  }
});

test('S2 the main screen routes by deviceKeyState: legacy-only -> the set step (never "unlocked"), mixed -> the lock screen, and the unlock proves through proveUnlockFor', () => {
  const c = code(read('app/page.tsx'));
  const check = c.slice(c.indexOf('async function checkIdentity'), c.indexOf('checkIdentity();'));
  assert.match(check, /const state = await deviceKeyState\(fp\);/);
  assert.ok(check.indexOf("state === 'legacy-only'") < check.indexOf("setAppState('unlocked')"), 'legacy-only is decided before any path to unlocked');
  assert.match(check, /if \(state === 'legacy-only'\) \{[\s\S]*?setAppState\('set-passphrase'\);\s*return;/);
  assert.match(check, /\|\| state === 'mixed'\)/, 'mixed always shows the lock screen');
  assert.doesNotMatch(check, /hasEncryptedKeys/, 'the old test (a plaintext key opened unlocked) is gone from the start');
  const unlock = c.slice(c.indexOf('const handleUnlock = async'), c.indexOf('// Phase-1: when locked'));
  assert.ok(unlock.indexOf('initSessionKey(passphrase)') < unlock.indexOf('proveUnlockFor(') && unlock.indexOf('proveUnlockFor(') < unlock.indexOf('finishUnlockFromSession()'), 'unlock: derive, prove, finish');
  const sw = c.slice(c.indexOf('const handleSwitchIdentity = async'), c.indexOf('const handleSetStepDone'));
  assert.match(sw, /if \(\(await deviceKeyState\(fingerprint\)\) === 'legacy-only'\) setAppState\('set-passphrase'\);/, 'switching to a plaintext-key vault goes to the set step, not a lock screen that accepts anything');
});

test('S3 the joiner proves through proveUnlockFor, not loadKey, and shows 377e + the set step on a legacy-only device (peer and shard)', () => {
  const c = code(read('src/components/JoinerCeremony.tsx'));
  const submit = c.slice(c.indexOf('const submitUnlock = useCallback'), c.indexOf('const keepShard = useCallback'));
  assert.doesNotMatch(submit, /loadKey\(/, 'loadKey not throwing is no proof on a plaintext key');
  assert.match(submit, /initSessionKey\(unlockPass\);\s*if \(\(await proveUnlockFor\(ownerFp\)\) === 'needs-set-step'\)/);
  assert.match(c, /\) : legacyOnly && ownerFp \? \(\s*legacyGate\(\(\) => void drawSheet\(\)\)/, 'peer branch: the set step, then the sheet is drawn as after an unlock');
  assert.match(c, /shardNeedsUnlock && legacyOnly && ownerFp \? \(\s*legacyGate\(\(\) => \{ setShardNeedsUnlock\(false\); void keepShard\(false\); \}\)/, 'shard branch');
  assert.match(c, /LEGACY_DEVICE_COPY\.joinerNeedsPassphrase/);
});

test('S4 the export gate never passes a plaintext key: legacy-only -> needs-passphrase (377f), mixed -> the store\'s proof; only a missing key row keeps "skipped-plaintext"', () => {
  const v = code(read('src/components/export/verifyUnlock.ts'));
  assert.doesNotMatch(v, /hasEncryptedKeys/, 'the old test (any non-sealed row skipped the check) is gone');
  assert.match(v, /if \(state === 'legacy-only'\) return 'needs-passphrase';\s*if \(state === 'none'\) return 'skipped-plaintext';/);
  assert.match(v, /const found = await checkPassphraseFor\(fingerprint, passphrase\);\s*if \(replaced\(\)\) return 'session-ended';\s*if \(found !== 'ok'\) \{\s*lockSession\(\);\s*return found === 'skipped-plaintext' \? 'fault' : found;/, 'the store decides, and anything but its pass is returned');
  assert.match(v, /\(await deviceKeyState\(fingerprint\)\) === 'sealed' \|\| \(await sessionOpensOwner\(fingerprint\)\)/, 'beside a plaintext key the open session has to open the sealed records too');
  const g = code(read('src/components/export/ExportAuthGate.tsx'));
  assert.match(g, /if \(result === 'needs-passphrase'\) \{[\s\S]*?setNeedsSetStep\(true\);[\s\S]*?return;/, 'needs-passphrase never reaches onAuthenticated directly');
  assert.match(g, /LEGACY_DEVICE_COPY\.exportNeedsPassphrase/);
});

test('S5 /msg says 377g on a legacy-only device and identityKeysMissing only where the key record is really absent; it proves through proveUnlockFor', () => {
  const c = code(read('app/msg/page.tsx'));
  const h = c.slice(c.indexOf('const handleUnlock = async'), c.indexOf('return ('));
  assert.match(h, /if \(state === 'none'\) \{\s*setUnlockError\(NOTES_COPY\.identityKeysMissing\);/);
  assert.match(h, /if \(state === 'legacy-only'\) \{ setPassphrase\(''\); setLegacyOnly\(true\); return; \}/);
  assert.doesNotMatch(h, /loadKey\(|hasEncryptedKeys/);
  // An exact statement, not an indexOf order: indexOf of a removed call is -1, which is "before" everything (that let a mutant skip the proof here and pass).
  assert.match(h, /await initSessionKey\(passphrase\);\s*if \(\(await proveUnlockFor\(fingerprint\)\) === 'needs-set-step'\) \{ setPassphrase\(''\); setLegacyOnly\(true\); return; \}\s*await initNotesStore\(passphrase, fingerprint\);/, 'derive, prove, then (only then) open the notes store');
  assert.match(c, /LEGACY_DEVICE_COPY\.msgNeedsPassphrase/);
});

test('S6 (copy term T1) after the set step, the waiting action runs ONLY while the session is open (result.open); otherwise each screen goes to its own lock / passphrase view', () => {
  const page = code(read('app/page.tsx'));
  assert.match(page, /const handleSetStepDone = async \(r: \{ open: boolean \}\) => \{\s*if \(!r\.open\) \{[\s\S]*?setAppState\('locked'\);\s*return;/, 'main: not open -> the lock screen');
  assert.ok(page.indexOf('if (!r.open)') < page.indexOf('await finishUnlockFromSession();', page.indexOf('const handleSetStepDone')), 'the finish runs only after the open check');
  const j = code(read('src/components/JoinerCeremony.tsx'));
  assert.match(j, /onDone=\{\(r\) => \{ setLegacyOnly\(false\); setSetStepOpen\(false\); if \(r\.open\) onDone\(\);/, 'joiner: add / keep only when open');
  const g = code(read('src/components/export/ExportAuthGate.tsx'));
  assert.match(g, /onDone=\{\(r\) => \{ if \(r\.open\) \{ if \(asked\.current !== setStepAsked\) return; asked\.current \+= 1; reset\(\); onAuthenticated\(\); \} else \{/, 'export: authenticated only when open, and only for the question that is still asked');
  assert.match(g, /if \(late\(\)\) return;\s*asked\.current \+= 1;\s*reset\(\);\s*onAuthenticated\(\);/, 'export: one question, one pass');
});
