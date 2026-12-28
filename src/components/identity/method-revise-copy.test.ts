// Run: npx tsx --test src/components/identity/method-revise-copy.test.ts
// The "revise a contact method" dialog shows a fixed sentence when saving or sending does not finish (copy ledger rows 232d and 255), never an error's own text. The sentences are pinned byte
// for byte here, apart from the module that holds them; the dialog and the production sender are checked as source (the repo has no component renderer).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DB_UPGRADE_BLOCKED_MESSAGE, DbUpgradeBlocked } from '@/lib/db-upgrade-blocked';
import { METHOD_SAVE_FAILED, METHOD_SEND_FAILED, METHOD_VALUE_TOO_LONG, methodSaveFailureMessage, methodSendFailureMessage, owedAnswerFailureLine } from './method-revise-copy';
import { cleanMethodValue } from '@/lib/contacts/method-send-delta';

const HERE = dirname(fileURLToPath(import.meta.url));
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const dialog = (): string => stripComments(readFileSync(join(HERE, 'ContactMethodReviseDialog.tsx'), 'utf8'));
const frontend = (): string => stripComments(readFileSync(join(HERE, '..', 'SoverentityFrontend.tsx'), 'utf8'));
const quiet = <T,>(fn: () => T): { out: T; logged: unknown[][] } => {
  const logged: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { logged.push(a); };
  try { return { out: fn(), logged }; } finally { console.error = real; }
};
const HELPERS = [
  ['save', methodSaveFailureMessage, METHOD_SAVE_FAILED, 'Method save failed:'],
  ['send', methodSendFailureMessage, METHOD_SEND_FAILED, 'Method send failed:'],
] as const;

test('MR1 the two sentences are the copy owner\'s words byte for byte (rows 232d and 255), plain ASCII, and the send one has the frozen hash', () => {
  assert.equal(METHOD_SAVE_FAILED, "Saving your change didn't finish. Try again.");
  assert.equal(METHOD_SEND_FAILED, "Your update wasn't sent. Try again.");
  for (const s of [METHOD_SAVE_FAILED, METHOD_SEND_FAILED]) assert.ok(/^[\x20-\x7e]+$/.test(s));
  assert.equal(METHOD_SEND_FAILED.length, 35);
  assert.equal(createHash('sha256').update(METHOD_SEND_FAILED).digest('hex').slice(0, 16), '25a93d600721a055');
});

test('MR2 any other failure shows the fixed sentence and never the error\'s own text; it is logged ONCE, by class and code only (the exact arguments), for each helper', () => {
  class Coded extends Error { code = 'x-code'; }
  for (const [, fn, sentence, label] of HELPERS) {
    for (const [err, tag] of [[new Error('SECRET-4242 quota exceeded'), 'Error'], [new TypeError('SECRET-4242'), 'TypeError'], [new Coded('SECRET-4242'), 'Error:x-code'], ['SECRET-4242', 'string']] as const) {
      const { out, logged } = quiet(() => fn(err));
      assert.equal(out, sentence);
      assert.deepEqual(logged, [[label, tag]]);
    }
    for (const v of [null, undefined, { message: 'x' }]) assert.equal(quiet(() => fn(v)).out, sentence);
  }
});

test('MR3 a blocked database upgrade keeps its own sentence in both places, by CODE (a look-alike message is not it), and is not logged as an unknown failure', () => {
  for (const [, fn, sentence] of HELPERS) {
    const real = quiet(() => fn(new DbUpgradeBlocked()));
    assert.equal(real.out, DB_UPGRADE_BLOCKED_MESSAGE);
    assert.deepEqual(real.logged, []);
    assert.equal(quiet(() => fn(new Error(DB_UPGRADE_BLOCKED_MESSAGE))).out, sentence);
  }
});

test('MR4 THE DIALOG imports both helpers once, uses the save sentence at the Save button and the send sentence at the Send catch, reads no caught error\'s text, and the old fallbacks are gone', () => {
  const c = dialog();
  const once = (needle: string): void => assert.equal(c.split(needle).length - 1, 1, `exactly once in the dialog: ${needle}`);
  once("import { methodSaveFailureMessage, methodSendFailureMessage, owedAnswerFailureLine, type OwedAnswerFailureCopy } from './method-revise-copy';");
  once('setLocalNote(methodSaveFailureMessage(e));');
  once("message: methodSendFailureMessage(e) });");
  assert.equal((c.match(/methodSaveFailureMessage\(/g) ?? []).length, 1);
  assert.equal((c.match(/methodSendFailureMessage\(/g) ?? []).length, 1);
  assert.ok(!c.includes('frontendFailureMessage'), 'the main screen\'s send sentence (row 229d) is not used here: it would claim a contact may already have the update');
  assert.ok(!/\b(?:e|err)\??\.message\b/.test(c) && !c.includes('instanceof Error'), 'no caught error\'s own text is read');
  assert.ok(!c.includes('Could not save locally.') && !c.includes('Send failed.'), 'the old fallbacks are gone');
  assert.ok(!c.includes("didn't finish") && !c.includes("wasn't sent"), 'the sentences live in the copy module only');
});

test('MR5 THE SEND IS ONE TRY (row 255a): the draft save and sendFn sit inside it, the history write follows the relay answer, and its ONE catch shows the send sentence', () => {
  const c = dialog();
  const body = c.slice(c.indexOf('const handleSend = async'), c.indexOf('const label = '));
  const iTry = body.indexOf('try {');
  const iSave = body.indexOf('await onLocalSave(');
  const iSend = body.indexOf('await sendFn(');
  const iHist = body.indexOf('recordHistory(recipients, cleaned);');
  const iCatch = body.indexOf('} catch (e) {');
  const iMsg = body.indexOf('methodSendFailureMessage(e)');
  for (const [n, i] of [['try', iTry], ['save', iSave], ['send', iSend], ['history', iHist], ['catch', iCatch], ['message', iMsg]] as const) assert.ok(i >= 0, `${n} found`);
  assert.ok(iTry < iSave && iSave < iSend && iSend < iHist && iHist < iCatch && iCatch < iMsg, 'order: try, save, send, answered history, then the one catch');
  assert.equal((body.match(/\btry \{/g) ?? []).length, 1, 'one try');
  assert.equal((body.match(/catch \(e\)/g) ?? []).length, 1, 'one catch');
});

test('MR6 THE PREMISE of "wasn\'t sent": the production sender does its throwing steps BEFORE its deposit and the deposit sits in its own try whose catch returns (it never throws)', () => {
  const f = frontend();
  const start = f.indexOf('const handleContactMethodSend: ContactMethodSendFn = async');
  const end = f.indexOf('if (!identity) return null;', start);
  assert.ok(start >= 0 && end > start, 'the sender is found');
  const body = f.slice(start, end);
  const once = (needle: string): number => { assert.equal(body.split(needle).length - 1, 1, `exactly once in the sender: ${needle}`); return body.indexOf(needle); };
  const iKey = once('await loadKey(fp)');
  const iPrepare = once('await prepareOwedSend(');
  const iVersion = once('await nextCardVersionLocked(fp)');
  const iDeposit = once('await sendContactUpdate(');
  const iTry = body.lastIndexOf('try {', iDeposit);
  const iCatch = body.indexOf('} catch (e) {', iDeposit);
  assert.ok(iKey < iPrepare && iPrepare < iVersion && iVersion < iTry && iTry < iDeposit && iDeposit < iCatch, 'order: the key, durable row and locked version steps, then the try, then the deposit, then its catch');
  const caught = body.slice(iCatch);
  assert.ok(/return \{ ok: false, reason: 'error'/.test(caught), 'its catch returns a failure');
  assert.ok(!/\bthrow\b/.test(caught), 'its catch never throws');
  assert.ok(!/\bthrow\b/.test(body), 'the sender has no throw of its own');
});

test('the too-long sentence is exact, plain ASCII, and names no limit and no field (the dialog already shows which field)', () => {
  assert.equal(METHOD_VALUE_TOO_LONG, 'This is too long to send. Shorten it and try again.');
  assert.ok(/^[\x20-\x7e]+$/.test(METHOD_VALUE_TOO_LONG));
  assert.ok(!/\d/.test(METHOD_VALUE_TOO_LONG), 'no limit number');
  assert.ok(!/phone|email|site|handle|url|display_name|note|signal/i.test(METHOD_VALUE_TOO_LONG), 'no field id');
});


test('R4 owed-answer refusals use the exact visible lines, with the writer limit and never a later-send promise', () => {
  assert.equal(
    owedAnswerFailureLine({ reason: 'too-long', limit: 128, unit: 'characters' }, 'answer again'),
    'Not sent: this is longer than 128 characters. Shorten it on your card, then answer again.',
  );
  assert.equal(
    owedAnswerFailureLine({ reason: 'locked' }, 'answer again'),
    'Not sent: the app locked. Unlock it and answer again.',
  );
  assert.equal(
    owedAnswerFailureLine({ reason: 'other' }, 'answer again'),
    'Not sent. Nothing was changed; your answer is still here, so you can try again.',
  );
  assert.equal(
    owedAnswerFailureLine({ reason: 'too-long', limit: 512, unit: 'characters' }, 'try again'),
    'Not sent: this is longer than 512 characters. Shorten it on your card, then try again.',
    "Don\'t send to the rest says try again rather than answer again",
  );
  assert.equal(
    owedAnswerFailureLine({ reason: 'locked' }, 'try again'),
    'Not sent: the app locked. Unlock it and try again.',
  );
  const restOther = owedAnswerFailureLine({ reason: 'other' }, 'try again');
  assert.equal(restOther, 'Not sent. Nothing was changed, so you can try again.');
  assert.equal(restOther.includes('answer'), false, "Don't send to the rest is not an answer, so its ordinary refusal names none");
  for (const line of [
    owedAnswerFailureLine({ reason: 'too-long', limit: 128, unit: 'characters' }, 'answer again'),
    owedAnswerFailureLine({ reason: 'locked' }, 'answer again'),
    owedAnswerFailureLine({ reason: 'other' }, 'answer again'),
  ]) assert.equal(line.includes('will send later'), false);
});

test('MR7 THE VALUE CHECK COMES FIRST: in both handlers the value is cleaned and checked, and a problem returns, before anything is saved or sent', () => {
  const c = dialog();
  for (const [start, end] of [['const handleSaveLocal = async', 'const handleSend = async'], ['const handleSend = async', 'const label = ']] as const) {
    const body = c.slice(c.indexOf(start), c.indexOf(end));
    assert.ok(body.length > 0, `${start} found`);
    const iClean = body.indexOf('cleanMethodValue(kind, value)');
    const iEmpty = body.indexOf('if (!cleaned) { setBusy(false); return; }');
    const iCheck = body.indexOf('methodValueProblem(kind, cleaned)');
    const iReturn = body.indexOf('return;', iCheck);
    const iSave = body.indexOf('await onLocalSave(kind, cleaned)');
    for (const [n, i] of [['clean', iClean], ['empty', iEmpty], ['check', iCheck], ['return', iReturn], ['save', iSave]] as const) assert.ok(i >= 0, `${start}: ${n} found`);
    assert.ok(iClean < iEmpty && iEmpty < iCheck && iCheck < iReturn && iReturn < iSave, `${start}: clean, refuse a value that cleaned to nothing (it would be a clear), check, return, then save`);
    assert.ok(!body.includes('value.trim()'), `${start}: the raw value is never saved or sent`);
  }
});

test('MR8 A FIELD OF ONLY INVISIBLE MARKS IS EMPTY: the buttons judge the cleaned value, never the raw trim', () => {
  const c = dialog();
  assert.ok(!c.includes('value.trim()'), 'no raw trim decides anything in the dialog');
  assert.equal((c.match(/\bnothingToSave\b/g) ?? []).length, 5, 'declared once, used by both buttons (disabled + opacity)');
  assert.ok(c.includes('const nothingToSave = !cleanMethodValue(kind, value);'));
  for (const k of ['phone', 'email', 'site', 'signal']) assert.equal(cleanMethodValue(k, '\u200e\u202a \u2066\u200f'), '', `${k}: marks only -> empty`);
});
