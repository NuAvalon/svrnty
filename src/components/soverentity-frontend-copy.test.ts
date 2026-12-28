// Run: npx tsx --test src/components/soverentity-frontend-copy.test.ts
// The main screen shows a sentence chosen by the SITE or by the refusal's code, never an error's own text (copy ledger row 229). The sentences are pinned byte for byte here,
// apart from the module that holds them; the component is checked as source (the repo has no component renderer).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { errorTag } from '@/lib/contacts/contact-io-errors';
import { DB_UPGRADE_BLOCKED_MESSAGE, DbUpgradeBlocked } from '@/lib/db-upgrade-blocked';
import { FRONTEND_FAILURE_MESSAGES, frontendFailureMessage, commitFailureMessage, SIGNUP_CHANGED } from './soverentity-frontend-copy';

const HERE = dirname(fileURLToPath(import.meta.url));
const code = (rel: string): string => readFileSync(join(HERE, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const HOSTILE = 'x"\n\u202E<b>Failed to store key';

test('SF1 the two sentences are the copy owner\'s words, byte for byte (ledger row 229b, 229d), and are all there are', () => {
  assert.equal(FRONTEND_FAILURE_MESSAGES.createIdentity, "Creating your identity didn't finish. Reload the page before you try again.");
  assert.equal(FRONTEND_FAILURE_MESSAGES.sendUpdate, "Sending your update didn't finish. Some contacts may already have it. You can send it again.");
  assert.deepEqual(Object.keys(FRONTEND_FAILURE_MESSAGES).sort(), ['createIdentity', 'sendUpdate']);
  assert.ok(Object.isFrozen(FRONTEND_FAILURE_MESSAGES));
});

test('SF2 any error shows the site\'s fixed sentence and none of the thrower\'s text; it is logged by class name and code only', () => {
  const calls: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { calls.push(a); };
  try {
    for (const site of ['createIdentity', 'sendUpdate'] as const) {
      const m = frontendFailureMessage(new TypeError(HOSTILE), site);
      assert.equal(m, FRONTEND_FAILURE_MESSAGES[site]);
      assert.ok(!m.includes('\u202E') && !m.includes('<b>') && !m.includes('Failed to store key'));
      assert.equal(frontendFailureMessage(HOSTILE, site), FRONTEND_FAILURE_MESSAGES[site]);
    }
    assert.deepEqual(calls[0], ['createIdentity failed:', 'TypeError']);
    assert.ok(!JSON.stringify(calls).includes('Failed to store key'), 'no thrower text in the log');
    const named = Object.assign(new Error(HOSTILE), { name: 'Evil\u202E\n"name', code: 'c\nx' });
    frontendFailureMessage(named, 'sendUpdate');
    assert.deepEqual(calls.at(-1), ['sendUpdate failed:', errorTag(named)]);
  } finally { console.error = real; }
});

test('SF3 THE COMPONENT: no error text is read, the three restore refusals use the constants, the share path reuses the contact book\'s typed refusal and sentence, and the old fallbacks are gone', () => {
  const sf = code('SoverentityFrontend.tsx');
  assert.ok(!/\.message\b/.test(sf.replace(/\b(result|failure|view|status)\.message\b/g, '')), 'no error .message left in the main screen');
  assert.ok(!/Restore refused\./.test(sf), 'the unreachable fallback is dropped');
  assert.equal((sf.match(/setRestoreError\(restoreDomainRefusalMessage\(err\)\)/g) ?? []).length, 3, 'the three restore-domain refusal sites show the constants');
  assert.equal((sf.match(/isRestoreDomainRefusal\(err\)/g) ?? []).length >= 4, true, 'the refusal is still recognised BEFORE the failure is classified (the existing guards pin each handler)');
  assert.equal(sf.split("setError(frontendFailureMessage(err, 'createIdentity'))").length - 1, 1);
  assert.equal(sf.split("message: frontendFailureMessage(e, 'sendUpdate')").length - 1, 3, 'a failed deposit, a contact book that can\'t be read before a send, and (off today) a failed read of the PQ half: the same sentence, never a retyped one');
  assert.equal(sf.split("setShareError(contactFailureMessage(e, 'share'))").length - 1, 1, 'the share failure is the contact book\'s sentence, not a retyped one');
  assert.equal(sf.split("throw new ContactInputError('share-no-key')").length - 1, 1, 'the locked-key refusal is the contact book\'s typed one');
  assert.ok(!/throw new Error\('Unlock your identity first to share a signed card\.'\)/.test(sf));
  assert.match(sf, /from '\.\/contact-management-copy'/, 'imported from area one\'s module');
});

test('SF4 a blocked database upgrade shows THE one sentence at both sites, is not logged as an unknown failure, and the old plain text is just a failure', () => {
  const calls: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { calls.push(a); };
  try {
    for (const site of Object.keys(FRONTEND_FAILURE_MESSAGES) as Array<keyof typeof FRONTEND_FAILURE_MESSAGES>) {
      assert.equal(frontendFailureMessage(new DbUpgradeBlocked(), site), DB_UPGRADE_BLOCKED_MESSAGE, site);
      assert.equal(frontendFailureMessage({ code: 'db-upgrade-blocked' }, site), DB_UPGRADE_BLOCKED_MESSAGE, `${site} by code`);
      assert.notEqual(DB_UPGRADE_BLOCKED_MESSAGE, FRONTEND_FAILURE_MESSAGES[site]);
    }
    assert.equal(calls.length, 0, 'an expected stop is not logged');
    assert.equal(frontendFailureMessage(new Error('svrnty database is upgrading — close other svrnty tabs and reload'), 'createIdentity'), FRONTEND_FAILURE_MESSAGES.createIdentity);
  } finally { console.error = real; }
});

// ── an unusable device key_epoch row: creating an identity is refused before anything is written, and the screen says so (not "reload", which cannot help) ──
const CREATE_UNUSABLE_LINE = 'svrnty can\'t create an identity on this device because some of its stored data isn\'t in a form it can use. This isn\'t about the passphrase you chose, and nothing was changed.';
const typedRefusal = () => Object.assign(new Error('internal text that must never be shown'), { code: 'key-epoch-unreadable' });

test('SF5 the typed refusal shows the create-specific sentence at the create site only; every other failure, and the other site, keep their own sentence', () => {
  const calls: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { calls.push(a); };
  try {
    assert.equal(frontendFailureMessage(typedRefusal(), 'createIdentity'), CREATE_UNUSABLE_LINE, 'the typed refusal at the create site');
    assert.equal(calls.length, 0, 'an expected stop is not logged as an unknown failure (the store already logged the refusal once)');
    assert.equal(frontendFailureMessage(typedRefusal(), 'sendUpdate'), FRONTEND_FAILURE_MESSAGES.sendUpdate, 'NEG: at the send site it is just a failure');
    assert.equal(frontendFailureMessage(new TypeError(HOSTILE), 'createIdentity'), FRONTEND_FAILURE_MESSAGES.createIdentity, 'NEG: any other create failure keeps its sentence');
    assert.equal(frontendFailureMessage(Object.assign(new Error('x'), { code: 'key-epoch-moved' }), 'createIdentity'), FRONTEND_FAILURE_MESSAGES.createIdentity, 'NEG: another typed error is not this one');
    assert.ok(!CREATE_UNUSABLE_LINE.includes('Reload') && !CREATE_UNUSABLE_LINE.toLowerCase().includes('try again'), 'no advice that cannot help');
  } finally { console.error = real; }
});

test('SF6 pin: the create-specific sentence is exported from the one copy module for this refusal, byte for byte, and is not one of the two site sentences', () => {
  const copy = code('../lib/identity/key-epoch-copy.ts');
  assert.ok(copy.includes(`export const KEY_EPOCH_UNREADABLE_CREATE_COPY =\n  "${CREATE_UNUSABLE_LINE}";`) || copy.includes(`"${CREATE_UNUSABLE_LINE}"`), 'the exported constant holds the sentence byte for byte');
  const m = code('soverentity-frontend-copy.ts');
  assert.match(m, /site === 'createIdentity' && isKeyEpochUnreadable\(err\)/, 'only the create site, only the typed refusal');
  assert.ok(!(Object.values(FRONTEND_FAILURE_MESSAGES) as string[]).includes(CREATE_UNUSABLE_LINE), 'it is not one of the two site sentences');
});

test('confirm words: UI distinguishes a sign-up in another tab', () => {
  assert.match(code('SoverentityFrontend.tsx'), /setError\(err instanceof ActiveIdentityChanged \? SIGNUP_CHANGED :/);
  assert.match(SIGNUP_CHANGED, /another identity was created in another tab/i);
});

test('confirm words: T4a the sign-up screen installs the page watcher and returns its cleanup', () => {
  assert.match(code('SoverentityFrontend.tsx'), /useEffect\(\(\) => watchRecoveryPage\(window, discardRecovery\), \[discardRecovery\]\)/);
});

test('confirm words: T4b late preparation is discarded before showing the words', () => {
  assert.match(code('SoverentityFrontend.tsx'), /await bi\.prepareIdentity\(formData\);\s*if \(signup\.current !== attempt\) return bi\.discardIdentity\(pending\);\s*attempt\.pending = pending;\s*setPendingRecovery\(pending\)/);
});

test('confirm words: T4c confirmation passes only typed inputs through to commit', () => {
  const reveal = code('recovery/SoulSeedReveal.tsx');
  const form = reveal.slice(reveal.indexOf('<form'), reveal.indexOf('</form>'));
  assert.match(form, /word: inputs\[i\]\.value/);
  assert.match(form, /await onContinue\(typed\)/);
  assert.doesNotMatch(form, /seedPhrase/);
  const sf = code('SoverentityFrontend.tsx');
  const confirm = sf.slice(sf.indexOf('const confirmRecoveryReveal'), sf.indexOf('const handleFileSelect'));
  assert.match(confirm, /commitIdentity\(pendingRecovery, typed, unlockPassphrase\)/);
  assert.doesNotMatch(confirm, /seedPhrase/);
  assert.match(confirm, /if \(err instanceof WordMismatch\) return wordMismatchMessage\(pendingRecovery\.positions\)/);
  assert.match(sf, /onContinue=\{confirmRecoveryReveal\}/);
});

test('confirm words: clear both passphrase fields on Back, leaving, failed commit and success', () => {
  const sf = code('SoverentityFrontend.tsx');
  const clear = /setUnlockPassphrase\(''\);\s*setUnlockConfirm\(''\);/;
  const discard = sf.slice(sf.indexOf('const discardRecovery'), sf.indexOf('useEffect(() => watchRecoveryPage'));
  assert.match(discard.slice(0, discard.indexOf('return')), clear);
  assert.match(sf, /onBack=\{discardRecovery\}/);
  assert.match(sf, /discardRecovery\(\); setGateMode\('choose'\)/);
  assert.match(sf, /discardRecovery\(\);\s*setError\(err instanceof ActiveIdentityChanged/);
  assert.match(sf.slice(sf.indexOf('const confirmRecoveryReveal'), sf.indexOf('setIdentity(result.identity)')), clear);
});

test('confirm words: commit copy is exact for each state and logs only the error tag', t => {
  const log = t.mock.method(console, 'error', () => {});
  const err = new TypeError(HOSTILE);
  assert.equal(commitFailureMessage(err, 'no'), "Creating your identity didn't finish, so the words you wrote down don't open anything. Reload the page to start again. You'll get new words.");
  assert.equal(commitFailureMessage(err, 'maybe'), "Creating your identity didn't finish, but it may have been saved. Keep the words you wrote down. Reload the page before you try again.");
  assert.equal(commitFailureMessage(err, 'open'), "Your identity was saved. Keep the words you wrote down. Reload the page to open it.");
  for (const call of log.mock.calls) assert.deepEqual(call.arguments, ['createIdentity failed:', 'TypeError']);
  assert.equal(log.mock.callCount(), 3);
  assert.match(code('SoverentityFrontend.tsx'), /commitFailureMessage\(err, pendingRecovery\.saved\)/);
});

test('confirm words: no copy advises discarding words', () => {
  assert.doesNotMatch(code('soverentity-frontend-copy.ts'), /throw[^.?!]*away/i);
});

test('confirm words: blocked database and unreadable key epoch keep their own sentences', t => {
  const log = t.mock.method(console, 'error', () => {});
  for (const saved of ['no', 'maybe', 'open'] as const) {
    assert.equal(commitFailureMessage(new DbUpgradeBlocked(), saved), DB_UPGRADE_BLOCKED_MESSAGE);
    assert.equal(commitFailureMessage(typedRefusal(), saved), CREATE_UNUSABLE_LINE);
  }
  assert.equal(log.mock.callCount(), 0);
});
