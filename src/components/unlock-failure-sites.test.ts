// src/components/unlock-failure-sites.test.ts: where each unlock screen decides which sentence a failure shows. These are SOURCE pins (the handlers are React and are proved in the browser
// specs); they pin that the four wrong-passphrase screens classify, that the shard-keep screen and the biometric screen do not, and that the new sentences exist in one place only.
// Run: npx tsx --test src/components/unlock-failure-sites.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..');
const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => src(rel).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
/** The text from `from` to the first `to` after it. */
function between(s: string, from: string, to: string): string {
  const a = s.indexOf(from);
  assert.ok(a >= 0, `found: ${from}`);
  const b = s.indexOf(to, a + from.length);
  assert.ok(b > a, `found after it: ${to}`);
  return s.slice(a, b);
}
const JOINER_WRONG = 'That passphrase didn’t unlock your identity. Please try again.';

test('D1 main lock screen: the catch locks, classifies against THIS identity\'s key row and shows unlockFailureLineFor with its own existing sentence; no unlockFailureLine(e) left', () => {
  const body = between(code('app/page.tsx'), 'const handleUnlock = async', '} finally {');
  assert.ok(body.includes('lockSession();'));
  assert.match(body, /classifyUnlockFailure\(e, \(\) => readKeyRecordForm\(lockedIdentity\.fingerprint\)\)/);
  assert.match(body, /unlockFailureLineFor\(/);
  assert.ok(body.includes('INCORRECT_PASSPHRASE_COPY'), 'its own existing sentence is the wrong-passphrase line');
  assert.ok(!/unlockFailureLine\(e\)/.test(body), 'the old catch-all call is gone');
});

test('D2 messaging lock screen: same shape, its own existing sentence, and the notes store is still locked', () => {
  const body = between(code('app/msg/page.tsx'), 'const handleUnlock = async', '};');
  assert.ok(body.includes('lockSession();') && body.includes('lockNotesStore();'));
  assert.match(body, /classifyUnlockFailure\(e, \(\) => readKeyRecordForm\(fingerprint\)\)/);
  assert.ok(body.includes("'Unlock failed — check passphrase.'"), 'its own existing sentence');
  assert.ok(/unlockFailureLineFor\(/.test(body) && !/unlockFailureLine\(e,/.test(body));
});

test('D3 joiner peer unlock: classifies, keeps its existing sentence, still locks; and the sheet is drawn only AFTER the two unlock steps', () => {
  const j = code('src/components/JoinerCeremony.tsx');
  const body = between(j, 'const submitUnlock = useCallback', '[ownerFp, unlockPass, unlockBusy, drawSheet]');
  assert.match(body, /classifyUnlockFailure\(e, \(\) => readKeyRecordForm\(ownerFp\)\)/);
  assert.ok(body.includes(`'${JOINER_WRONG}'`), 'its own existing sentence');
  assert.ok(body.includes('lockSession();'));
  assert.ok(!/unlockFailureLine\(e,/.test(body));
  // The second unlock step is the store's one rule (proveUnlockFor), not loadKey: a plaintext key never throws, so "loadKey did not throw" proved nothing on it.
  assert.ok(!body.includes('await loadKey(ownerFp)'), 'loadKey is not the proof');
  assert.ok(body.indexOf('await initSessionKey(unlockPass)') >= 0 && body.indexOf('await initSessionKey(unlockPass)') < body.indexOf('await proveUnlockFor(ownerFp)') && body.indexOf('await proveUnlockFor(ownerFp)') < body.indexOf('await drawSheet()'), 'the unlock steps come first');
});

test('D4 NEG (joiner): a fault INSIDE the sheet (drawing it, Accept, the blocked giver\'s Continue) after a good unlock shows the joiner\'s own failure line; none of them classifies or shows the unlock-fault sentence', () => {
  const j = code('src/components/JoinerCeremony.tsx');
  for (const [from, to] of [['const drawSheet = useCallback', 'const knownChecks = useCallback'], ['const acceptPick = useCallback', 'const finishBlocked = useCallback'], ['const finishBlocked = useCallback', 'const notNow = ']]) {
    const body = between(j, from, to);
    assert.ok(body.includes("joinerFailureMessage(err, 'accept')"), `${from}: its own catch keeps its own line`);
    assert.ok(!/classifyUnlockFailure|unlockFailureLineFor|UNLOCK_FAULT_COPY/.test(body), `${from}: no classification inside`);
  }
});

test('D5 SEAM: the shard-keep catch is UNCHANGED (a fault is "couldn\'t be saved", never a wrong passphrase) and does not call the classifier', () => {
  const body = between(code('src/components/JoinerCeremony.tsx'), 'const submitShardKeepUnlock = useCallback', '[ownerFp, unlockPass, unlockBusy, keepShard]');
  assert.ok(body.includes('unlockFailureLine(e, JOINER_FAILURE_MESSAGES.keepPiece)'));
  assert.ok(!/classifyUnlockFailure|unlockFailureLineFor|readKeyRecordForm/.test(body));
});

test('D6 the biometric catch on the main screen is untouched', () => {
  const m = code('app/page.tsx').match(/Device unlock failed\. Enter your passphrase\./g) ?? [];
  assert.equal(m.length, 1);
});

test('D7 the screens carry no sentence of their own for the fault case: the two new sentences live in key-epoch-copy.ts only', () => {
  const screens = ['app/page.tsx', 'app/msg/page.tsx', 'src/components/JoinerCeremony.tsx', 'src/components/export/ExportAuthGate.tsx', 'src/components/export/verifyUnlock.ts', 'src/lib/identity/unlock-failure.ts'];
  for (const f of screens) {
    const c = code(f);
    assert.ok(!/couldn't unlock\. That doesn't mean/.test(c) && !/couldn't check your passphrase/.test(c), `${f} has no copy of the fault sentences`);
  }
  const copy = code('src/lib/identity/key-epoch-copy.ts');
  assert.ok(/couldn't unlock\. That doesn't mean your passphrase is wrong\. Try again\./.test(copy));
  assert.ok(/couldn't check your passphrase\. That doesn't mean it's wrong\. Your session was locked, so unlock again to continue\./.test(copy));
});

test('D8 the classifier module is pure: it imports no store and no React', () => {
  const c = code('src/lib/identity/unlock-failure.ts');
  assert.ok(!/client-store|from 'react'|from "react"/.test(c));
});
