// src/components/identity/owner-data-wiring.test.ts
// Pinned from the source (the store rules themselves are pinned in src/lib/identity/owner-data.test.ts):
//  W1 the revise dialog refuses BEFORE it saves or sends when the sealed rows it writes are not open (no half-done send whose record of who was told is lost);
//  W2 "Saved ... and locked" is said only for the sealed drafts (signal / site), never for the email (the identity record is plaintext at rest), and only AFTER the sealed write commits;
//  W3 the card studio shows no editor until its sealed card is open (an editor on an empty card could save it over the real one);
//  W4 every screen that reads the owner's data follows the owner-data version, so it re-reads when the sealed rows land after unlock;
//  W5 the history row offers "Forget who I told" only for a revision that told someone, behind a confirm, and says "forgotten" after; nobody told = nothing said;
//  W6 the card studio says the M7 line when a card write resolves false (another window saved first), never silently;
//  W7 the words are the copy owner's final lines, and a refusal picks its line by state (opening vs can't open).
// Run: npx tsx --test src/components/identity/owner-data-wiring.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const REPO = join(__dirname, '..', '..', '..');
const src = (p: string): string => readFileSync(join(REPO, p), 'utf8');
const body = (text: string, start: string): string => {
  const a = text.indexOf(start);
  assert.ok(a >= 0, `found: ${start}`);
  const b = text.indexOf('\n  };\n', a);
  assert.ok(b > a, `end of: ${start}`);
  return text.slice(a, b);
};

test('W1 the revise dialog checks the sealed rows are open before it saves or sends', () => {
  const d = src('src/components/identity/ContactMethodReviseDialog.tsx');
  for (const h of ['const handleSaveLocal = async () => {', 'const handleSend = async () => {']) {
    const fn = body(d, h);
    const guard = fn.indexOf('if (blocked !== null) {');
    const asked = fn.indexOf(h.includes('handleSend') ? 'const blocked = ownerDataBlock(true);' : 'const blocked = ownerDataBlock();');
    assert.ok(asked >= 0 && asked < guard, `${h} has the guard`);
    assert.ok(guard < fn.indexOf('onLocalSave('), `${h}: the guard comes before the save`);
    if (h.includes('handleSend')) assert.ok(guard < fn.indexOf('sendFn('), 'and before the send');
    const refusal = fn.slice(guard, fn.indexOf('}', guard));
    assert.match(refusal, /setLocalNote\(refusedSaveLine\(blocked\)\);\s*return;/, `${h}: refused with the line for its state`);
    assert.doesNotMatch(refusal, /setValue\(/, `${h}: a refusal never clears the typed text`);
  }
  const block = body(d, 'const ownerDataBlock = (sending = false): OwnerRowState | null => {');
  assert.match(block, /readOwnerRow\(METHOD_HISTORY_ROW, ownerFingerprint\)\.state;\s*if \(history !== 'ok' && !\(sending && historyForSend\(history\) === 'skip'\)\) return history;/, 'the history must be open; only a send may go on, and only when it cannot be opened');
  const send = body(d, 'const handleSend = async () => {');
  assert.match(send, /setStatus\(null\);[^\n]*\s*const history = ownerFingerprint \? historyForSend\(readOwnerRow\(METHOD_HISTORY_ROW, ownerFingerprint\)\.state\) : 'record';\s*if \(history === 'wait'\) \{\s*setLocalNote\(OWNER_DATA_COPY\.sendNotOpen\);\s*return;\s*\}\s*const blocked = ownerDataBlock\(true\);/, 'a history that is not open yet refuses the send in its own words, before anything else');
  assert.match(send, /const skipRecord = history === 'skip';\s*setNoRecord\(skipRecord\);/, 'a send without its record knows it');
  assert.match(send, /const kept = skipRecord \? Promise\.resolve\(true\) : recordHistory\(recipients, cleaned\);/, 'the entry is skipped, never started fresh');
  assert.match(send, /if \(result\.ok\) \{\s*setStatus\(result\);[^\n]*\s*setBusy\(false\);\s*if \(!\(await kept\) && thisSend === sendCount\.current\) setNoRecord\(true\);/, 'the result shows first; then an entry the disk refused brings the line, for this send only');
  assert.match(send, /const thisSend = \+\+sendCount\.current;/, 'each send has its own number');
  const record = body(d, 'const recordHistory = (recipients: string[], next: string): Promise<boolean> => {');
  assert.match(record, /if \(!ownerFingerprint\) return Promise\.resolve\(true\);[\s\S]*if \(!next \|\| next === prev\) return Promise\.resolve\(true\);/, 'nothing to record is never called a lost record');
  assert.match(record, /const kept = recordMethodRevision\(ownerFingerprint, \{[\s\S]*return kept;/, 'and an entry answers with what the disk said');
  assert.equal((send.match(/await sendFn\(/g) ?? []).length, 1, 'and the update is sent once');
  assert.match(d, /\{noRecord && status\?\.ok && status\.status === 'sent' \? \(\s*<span data-testid=\"record-not-kept\"[^>]*>\s*\{OWNER_DATA_COPY\.recordNotKept\}/, 'said under the result, and only when something was really sent');
  assert.match(block, /if \(kind === 'signal' \|\| kind === 'site'\) \{\s*const drafts = readOwnerRow\(LOCAL_METHODS_ROW, ownerFingerprint\)\.state;\s*if \(drafts !== 'ok'\) return drafts;/, 'and the drafts, for a signal or site');
});

test('W2 the locked line is only for the sealed drafts, and only after their sealed write commits; the email keeps the plain line', () => {
  const d = src('src/components/identity/ContactMethodReviseDialog.tsx');
  const fn = body(d, 'const handleSaveLocal = async () => {');
  assert.match(
    fn,
    /if \(kind === 'signal' \|\| kind === 'site'\) \{[\s\S]*?const sealed = ownerFingerprint \? await whenOwnerRowWritten\(LOCAL_METHODS_ROW, ownerFingerprint\) : false;\s*setLocalNote\(sealed \? OWNER_DATA_COPY\.savedLocked : METHOD_SAVE_FAILED\);\s*\} else \{[\s\S]*?setLocalNote\('Saved on this device\.'\);/,
    'locked only when the sealed write committed; otherwise the save-failed line; the email the plain line',
  );
  assert.equal((d.match(/OWNER_DATA_COPY\.savedLocked/g) || []).length, 1, 'said in one place only');
});

test('W3 the card studio returns the status line, not the editor, until the card is open', () => {
  const s = src('src/components/identity/OwnerCardStudio.tsx');
  const gate = s.indexOf("if (cardState !== 'ok') {");
  assert.ok(gate >= 0, 'the gate exists');
  const editor = s.indexOf('data-testid="owner-card-add-field"');
  assert.ok(editor > gate, 'the editor is after the gate');
  assert.match(s.slice(gate, s.indexOf('\n  }\n', gate)), /return \([\s\S]*OWNER_DATA_COPY\.opening : OWNER_DATA_COPY\.cantOpen/, 'the gate returns the status line');
  assert.match(s, /const cardState = readOwnerRow\(OWNER_CARD_ROW, fingerprint\)\.state;/);
});

test('W4 every reader of the owner data follows the owner-data version', () => {
  const readers: Array<[string, RegExp]> = [
    ['app/page.tsx', /\}, \[identity, methodHistoryTick, ownerDataV\]\);/],
    ['src/components/SoverentityFrontend.tsx', /\}, \[identity, ownerDataV\]\);/],
    ['src/components/identity/OwnerCardStudio.tsx', /\}, \[fingerprint, email, selectedLensId, ownerDataV\]\);/],
    ['src/components/GrowSheet.tsx', /\}, \[open, identity, ownerDataV\]\);/],
    ['src/components/ContactShareDialog.tsx', /\}, \[open, fingerprint, ownerDataV\]\);/],
    ['src/components/TrustMap.tsx', /\n  useOwnerDataVersion\(\);/],
  ];
  for (const [file, re] of readers) {
    const s = src(file);
    assert.match(s, re, `${file} re-reads when the version moves`);
    assert.match(s, /import \{ useOwnerDataVersion \} from '@\/lib\/identity\/use-owner-data';/, `${file} imports the hook`);
  }
});

test('W5 forget: offered only for a revision that told someone and was not forgotten, behind a confirm; the row then says forgotten', () => {
  const p = src('src/components/identity/MethodHistoryPanel.tsx');
  assert.match(p, /\{!r\.recipientsForgotten && r\.recipientFingerprints\.length > 0 && confirmForgetId !== r\.id && \(/, 'the action shows only for a told, unforgotten revision');
  assert.match(p, /\{confirmForgetId === r\.id && \([\s\S]{0,400}OWNER_DATA_COPY\.forgetConfirm/, 'a confirm with the words first');
  assert.match(p, /onClick=\{\(\) => forget\(r\.id\)\}/, 'the confirm button forgets');
  assert.match(p, /r\.recipientsForgotten\s*\? ` · \$\{OWNER_DATA_COPY\.forgotten\}`/, 'the row says forgotten');
  assert.match(p, /\$\{OWNER_DATA_COPY\.told\(r\.recipientFingerprints\.length\)\}`\s*: null/, 'nobody told: nothing is said');
  assert.doesNotMatch(p, /no audience/, 'the old "no audience" line is gone');
  assert.match(p, /setStatus\(refusedSaveLine\(readOwnerRow\(METHOD_HISTORY_ROW, ownerFingerprint\)\.state\)\);/, 'a refused forget says why, by state');
});

test('W6 the card studio says a card was not saved, and names another window only for the M7 refusal', () => {
  const s = src('src/components/identity/OwnerCardStudio.tsx');
  const fn = body(s, 'const persist = (next: OwnerCardBag) => {');
  assert.match(fn, /void saveOwnerCard\(fingerprint, next\)\.then\(\(end\) => \{\s*if \(end !== 'written'\) setCardNote\(end === 'changed-elsewhere' \? OWNER_DATA_COPY\.cardChangedElsewhere : OWNER_DATA_COPY\.cardNotSaved\);/, 'every write that did not land sets its line');
  assert.match(s, /\{cardNote && \(\s*<p data-testid="owner-card-note" role="alert"/, 'and the line is shown');
});

test('W7 the words are the final lines, and a refusal picks its line by state', async () => {
  const { OWNER_DATA_COPY, historyClosedLine, refusedSaveLine, restoreClosedLine } = await import('./owner-data-copy');
  assert.equal(OWNER_DATA_COPY.opening, 'Opening your card…');
  assert.equal(OWNER_DATA_COPY.cantOpen, "Your card can't be opened on this device right now. Nothing has been changed or lost.");
  assert.equal(OWNER_DATA_COPY.savedLocked, 'Saved on this device and locked. It opens only when you unlock svrnty.');
  assert.doesNotMatch(OWNER_DATA_COPY.savedLocked, /passphrase/, 'device unlock also opens it: never "passphrase"');
  assert.equal(OWNER_DATA_COPY.cardChangedElsewhere, 'Not saved: your card changed in another window. Reload to see the latest, then make your change again.');
  assert.equal(refusedSaveLine('not-loaded'), "Not saved yet. Your card isn't open right now, so your changes are kept here.");
  for (const st of ['unreadable', 'unverified'] as const) {
    assert.equal(refusedSaveLine(st), "Not saved. Your card can't be opened on this device right now, so nothing was written. Your changes are still here.");
  }
  assert.equal(OWNER_DATA_COPY.cardNotSaved, "Not saved. Your stored card wasn't changed.");
  assert.equal(historyClosedLine('not-loaded'), "Your change history isn't open right now.");
  assert.equal(restoreClosedLine('not-loaded'), "Not restored. Your change history isn't open right now, so nothing was changed.");
  for (const st of ['unreadable', 'unverified'] as const) {
    assert.equal(historyClosedLine(st), "Your change history can't be opened on this device right now.");
    assert.equal(restoreClosedLine(st), "Not restored. Your change history can't be opened on this device right now, so nothing was changed.");
  }
  assert.equal(OWNER_DATA_COPY.recordNotKept, "svrnty couldn't keep the record of who was told.");
  assert.equal(OWNER_DATA_COPY.sendNotOpen, "Not sent. Your change history isn't open right now.");
  assert.equal(OWNER_DATA_COPY.told(1), 'told 1 person');
  assert.equal(OWNER_DATA_COPY.told(3), 'told 3 people');
  for (const v of Object.values(OWNER_DATA_COPY)) if (typeof v === 'string') assert.doesNotMatch(v, /Saved on this device\.$/, 'never the bare unsealed line from this module');
});
