// Run: npx tsx --test src/components/joiner-key-gate.test.ts
// No Gate entry and no reply to the giver without this device's private key for the open identity (copy ledger row 405). The decision is a function with its reads handed in, so its
// branches are tested here; the repo has no component renderer, so the screen is checked as source: where the reads sit, in what order, and what the stop view does not contain.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { JOIN_KEY_READ_FAILED, JOIN_NO_KEY, JOIN_ADDED_NOT_SENT, joinStopLine, keyGateAtWrite, keyForDeposit, keyGateBeforePrompt, replyNoteFor, retryKeyRead, stopHasRetry, JOIN_RETRY_LABEL, type DepositOutcome, type JoinStop } from './joiner-key-gate';
import { KEY_REFUSAL_LINES } from '@/lib/identity/key-epoch-copy';

const HERE = dirname(fileURLToPath(import.meta.url));
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const jc = stripComments(readFileSync(join(HERE, 'JoinerCeremony.tsx'), 'utf8'));
const gateSrc = stripComments(readFileSync(join(HERE, 'joiner-key-gate.ts'), 'utf8'));
const pin = (s: string): [number, string] => [Buffer.byteLength(s), createHash('sha256').update(s).digest('hex').slice(0, 12)];
const refusal = (reason?: unknown): Error => Object.assign(new Error('x'), { code: 'key-record-does-not-bind', reason });
const KEY = { privateKey: '-----BEGIN-----', passphrase: 'p' };
type Form = 'encrypted' | 'legacy' | 'malformed' | 'missing';

test('JK1 the four sentences are row 405 byte for byte: length, sha256[:12], pure ASCII; no restore promise, no "in a moment", none says "unlock"', () => {
  assert.deepEqual(pin(JOIN_NO_KEY), [120, '84d147c0dd56']);
  assert.deepEqual(pin(JOIN_KEY_READ_FAILED), [81, '33b124b083bb']);
  assert.deepEqual(pin(KEY_REFUSAL_LINES.join.proven), [153, '2a104ee47e5f']);
  assert.deepEqual(pin(KEY_REFUSAL_LINES.join.unchecked), [149, '85666d48fe08']);
  for (const s of [JOIN_NO_KEY, JOIN_KEY_READ_FAILED, KEY_REFUSAL_LINES.join.proven, KEY_REFUSAL_LINES.join.unchecked]) {
    assert.ok(/^[\x20-\x7e]+$/.test(s), 'pure ASCII, no smart quotes or dashes');
    assert.doesNotMatch(s, /unlock|in a moment|restore your key to this one/i);
  }
  assert.ok(KEY_REFUSAL_LINES.join.proven.startsWith('Nothing was added or sent:') && KEY_REFUSAL_LINES.join.unchecked.startsWith('Nothing was added or sent:'), 'the lead is true on both roads');
  assert.ok(JOIN_NO_KEY.includes("doesn't hold the private key") && !JOIN_KEY_READ_FAILED.includes('missing') && !JOIN_KEY_READ_FAILED.includes('passphrase'), 'the read-failed line claims only the failed read');
});

test('JK2 BEFORE THE PROMPT (no session): no key row stops; a failed read stops; any row that is there goes on', async () => {
  const form = (f: Form | Error) => ({ readKeyRecordForm: async () => { if (f instanceof Error) throw f; return f; } });
  assert.equal(await keyGateBeforePrompt('fp', form('missing')), 'no-key');
  for (const f of ['encrypted', 'legacy', 'malformed'] as Form[]) assert.equal(await keyGateBeforePrompt('fp', form(f)), null, f);
  assert.equal(await keyGateBeforePrompt('fp', form(new Error('IDB closed'))), 'read-failed');
  assert.equal(await keyGateBeforePrompt('fp', { readKeyRecordForm: async () => { throw 'a string'; } }), 'read-failed');
  assert.equal(await keyGateBeforePrompt('fp', { readKeyRecordForm: async () => { throw undefined; } }), 'read-failed');
  const seen: string[] = [];
  await keyGateBeforePrompt('the-owner', { readKeyRecordForm: async (o) => { seen.push(o); return 'encrypted'; } });
  assert.deepEqual(seen, ['the-owner'], 'it asks about the open identity');
});

test('JK3 AT THE WRITE (open session): a key goes on; no row, a refused row (by its reason), or any other failure stops, and a "key" without private key text is not a key', async () => {
  const load = (v: unknown) => ({ loadKey: async () => { if (v instanceof Error || (typeof v === 'object' && v !== null && 'code' in v && 'message' in v)) throw v; return v as never; } });
  assert.equal(await keyGateAtWrite('fp', load(KEY)), null);
  assert.equal(await keyGateAtWrite('fp', load(null)), 'no-key');
  assert.equal(await keyGateAtWrite('fp', load(undefined)), 'no-key');
  for (const reason of ['other-identity', 'secret-mismatch']) assert.equal(await keyGateAtWrite('fp', load(refusal(reason))), 'refused-proven', reason);
  for (const reason of ['unreadable', 'a-reason-nobody-named-yet', undefined]) assert.equal(await keyGateAtWrite('fp', load(refusal(reason))), 'refused-unchecked', String(reason));
  assert.equal(await keyGateAtWrite('fp', load(Object.assign(new Error('x'), { code: 'key-record-not-yet-checkable' }))), 'read-failed', 'not checkable YET is not a proven refusal and not "no key"');
  assert.equal(await keyGateAtWrite('fp', load(new Error('Session locked'))), 'read-failed');
  for (const thrown of ['a string', undefined, null, 42]) assert.equal(await keyGateAtWrite('fp', { loadKey: async () => { throw thrown; } }), 'read-failed', String(thrown));
  for (const odd of [{}, { privateKey: '' }, { privateKey: 5 }, { passphrase: 'p' }]) assert.equal(await keyGateAtWrite('fp', load(odd)), 'read-failed', JSON.stringify(odd));
});

test('JK4 THE LATER READ DECIDES: a row that is there at the prompt and gone at the write stops with no key; one that is gone at the prompt stops there, whatever the write read would say', async () => {
  assert.equal(await keyGateBeforePrompt('fp', { readKeyRecordForm: async () => 'encrypted' }), null);
  assert.equal(await keyGateAtWrite('fp', { loadKey: async () => null }), 'no-key', 'present, then gone');
  assert.equal(await keyGateBeforePrompt('fp', { readKeyRecordForm: async () => 'missing' }), 'no-key');
  assert.equal(await keyGateAtWrite('fp', { loadKey: async () => KEY }), null, 'gone, then back: the prompt read alone stopped it, the screen returns there (JK7)');
  assert.equal(await keyGateBeforePrompt('fp', { readKeyRecordForm: async () => 'encrypted' }), null, 'a row that is there but does not open passes the prompt read');
  assert.equal(await keyGateAtWrite('fp', { loadKey: async () => { throw refusal('secret-mismatch'); } }), 'refused-proven', 'and stops at the write');
});

test('JK5 each stop shows its own sentence, and a refused row never shows the unlock sentences or the "try again" one', () => {
  const want: Array<[JoinStop, string]> = [
    ['no-key', "This device doesn't hold the private key for this identity, so it can't join. To join, use a device that holds your key."],
    ['read-failed', "This device couldn't read its stored keys, so it can't join right now. Try again."],
    ['refused-proven', "Nothing was added or sent: something this device stores for this identity doesn't belong to it, so svrnty won't use it. If you have a backup, restore it."],
    ['refused-unchecked', "Nothing was added or sent: something this device stores for this identity can't be checked, so svrnty won't use it. If you have a backup, restore it."],
  ];
  for (const [stop, line] of want) assert.equal(joinStopLine(stop), line, stop);
  assert.notEqual(joinStopLine('refused-proven'), KEY_REFUSAL_LINES.unlock.proven);
  assert.notEqual(joinStopLine('refused-unchecked'), KEY_REFUSAL_LINES.unlock.unchecked);
  assert.doesNotMatch(joinStopLine('refused-proven') + joinStopLine('refused-unchecked'), /try again/i);
  assert.ok(!/KEY_REFUSAL_LINES\.unlock/.test(gateSrc), 'the module never reads the unlock lines');
});

test('JK6 THE SCREEN asks before the prompt (at mount, at the top of drawSheet, and before a typed passphrase is used) and at the write (Accept, and the blocked giver\'s Continue), BEFORE the contact lookup and before any commit or reply, and returns on a stop', () => {
  assert.equal(jc.split("from './joiner-key-gate'").length - 1, 1);
  assert.equal(jc.split('keyGateBeforePrompt(').length - 1, 3, 'mount + top of drawSheet + the passphrase submit');
  const submit = jc.slice(jc.indexOf('const submitUnlock = useCallback'), jc.indexOf('const keepShard = useCallback'));
  assert.ok(/const early = await keyGateBeforePrompt\(ownerFp, \{ readKeyRecordForm \}\);\s*if \(early\) \{ setUnlockPass\(''\); setJoinStop\(early\); return; \}\s*await initSessionKey\(unlockPass\);/.test(submit), 'the typed passphrase is never used on a device that turned out to hold no key');
  assert.equal(jc.split('keyGateAtWrite(').length - 1, 2, 'Accept + the blocked giver\'s Continue');
  assert.ok(!jc.includes('enqueueGateArrival('), 'the joiner writes nothing at the Gate any more: Accept is the Admit');
  const mount = jc.slice(jc.indexOf('const fp = await getActiveFingerprint()'), jc.indexOf('const decrypted = await resolveRelay('));
  assert.ok(mount.includes('keyGateBeforePrompt(fp, { readKeyRecordForm })') && mount.includes('setJoinStop(stop)'), 'read at mount, before the link is even opened');
  const draw = jc.slice(jc.indexOf('const drawSheet = useCallback'), jc.indexOf('const knownChecks = useCallback'));
  const d = (s: string): number => { const i = draw.indexOf(s); assert.ok(i >= 0, `${s} is in drawSheet`); return i; };
  assert.ok(d('keyGateBeforePrompt(ownerFp, { readKeyRecordForm })') < d("setRow('unknown')"), 'before the passphrase prompt (row unknown = the prompt)');
  assert.ok(/const early = await keyGateBeforePrompt[\s\S]*?if \(early\) \{ setJoinStop\(early\); return; \}/.test(draw), 'a stop at the prompt read returns');
  for (const [from, to, writes] of [['const acceptPick = useCallback', 'const finishBlocked = useCallback', ['getGateArrival(', 'knownChecks(', 'acceptSheet(', 'depositJoinerResponse(']], ['const finishBlocked = useCallback', 'const notNow = ', ['knownChecks(', 'runKnownGiverTail(']]] as const) {
    const body = jc.slice(jc.indexOf(from), jc.indexOf(to));
    const at = (s: string): number => { const i = body.indexOf(s); assert.ok(i >= 0, `${s} is in ${from}`); return i; };
    assert.ok(at('setAdding(true)') < at('keyGateAtWrite(ownerFp, { loadKey })'), `${from}: in the open session, after the busy flag`);
    for (const w of writes) assert.ok(at('keyGateAtWrite(ownerFp, { loadKey })') < at(w), `${from}: before ${w}`);
    assert.ok(/const atWrite = await keyGateAtWrite[\s\S]*?if \(atWrite\) \{ setJoinStop\(atWrite\); return; \}/.test(body), `${from}: a stop at the write returns`);
  }
});

test('JK7 THE STOP VIEW is the line, plus ONE button that exists only for a failed read (row 415a): no sheet button, no passphrase box; the button runs the retry and nothing else', () => {
  const stop = jc.slice(jc.indexOf('{joinStop ? ('), jc.indexOf(") : row !== 'unknown' ? ("));
  assert.ok(stop.length > 0 && stop.includes('{joinStopLine(joinStop)}'));
  assert.doesNotMatch(stop, /join-sheet-|join-add-to-gate|Your passphrase|<input|Add to my Gate/);
  assert.equal(stop.split('<button').length - 1, 1, 'exactly one button in the stop view');
  assert.ok(/\{stopHasRetry\(joinStop\) && ownerFp && \(\s*<button/.test(stop), 'the button is guarded by stopHasRetry');
  assert.ok(stop.includes('data-testid="join-key-retry"') && stop.includes('{JOIN_RETRY_LABEL}'), 'its label is the frozen one');
  assert.ok(/onClick=\{\(\) => void retryKeyRead\(joinStop, ownerFp, \{ readKeyRecordForm \}\)\.then\(setJoinStop\)\}/.test(stop), 'the click runs the retry and sets the stop: nothing else');
  assert.doesNotMatch(stop, /keyGateAtWrite|acceptPick|drawSheet|finishBlocked|loadKey|submitUnlock|unlock/i, 'the retry never touches the write-time gate, the unlock, the sheet or a commit');
  assert.equal(jc.split('{joinStop ? (').length - 1, 1, 'one stop view');
  assert.ok(jc.includes(") : row !== 'unknown' ? ("), 'the sheet and the prompt chain follow it');
});

test('JK8 THE REPLY\'S LOG LINE no longer says "identity locked" (it named a cause nobody knew)', () => {
  assert.doesNotMatch(jc, /identity locked/);
  assert.ok(jc.includes("console.warn('[joiner-response] no key was loaded, so no reply was sent')"));
});


// ── the reply that could not be signed AFTER the Gate write (copy ledger row 415): the screen must not stay silent ───────────────────────────────────────────────────────────
test('JK9 THE OUTCOME TABLE: only "no-key" gives a note; every other outcome gives none (a missed deposit is still console-only, as before this task)', () => {
  const table: Array<[DepositOutcome, string | null]> = [['sent', null], ['no-key', JOIN_ADDED_NOT_SENT], ['not-delivered', null], ['skipped', null]];
  for (const [o, want] of table) assert.equal(replyNoteFor(o), want, o);
  assert.equal(replyNoteFor('anything else' as DepositOutcome), null, 'an unknown outcome gives no note and never throws');
});

test('JK10 THE REPLY NOTE\'S SENTENCE is row 415 byte for byte (165 B, 28e5ec7ef14f), pure ASCII; it does not open "Nothing was added" (something WAS added: the person waits at the Gate); no "unlock", no "try again"', () => {
  assert.deepEqual(pin(JOIN_ADDED_NOT_SENT), [165, '28e5ec7ef14f']);
  assert.doesNotMatch(JOIN_ADDED_NOT_SENT, /WORDS PENDING|<<|>>/, 'never a placeholder');
  assert.doesNotMatch(JOIN_ADDED_NOT_SENT, /^\s*Nothing was added/i);
  assert.ok(/^[\x20-\x7e]+$/.test(JOIN_ADDED_NOT_SENT), 'pure ASCII');
  assert.doesNotMatch(JOIN_ADDED_NOT_SENT, /unlock|try again/i);
  assert.ok(JOIN_ADDED_NOT_SENT.startsWith('Added to your Gate'), 'says what WAS done first');
  assert.ok(JOIN_ADDED_NOT_SENT.includes('nothing was sent'), 'and that the giver got nothing');
});

test('JK11 THE SCREEN: the deposit returns its outcome; ONLY the new-contact road hands it to replyNoteFor (the known-giver road adds nothing to the Gate, so it shows no note) and nothing else sets the note; the done screen shows it once, before the link, and the stop view never does', () => {
  const dep = jc.slice(jc.indexOf('async function depositJoinerResponse('), jc.indexOf('export function JoinerCeremony('));
  assert.ok(dep.includes('Promise<DepositOutcome>'), 'it returns an outcome');
  for (const o of ["return 'skipped'", "return 'no-key'", "return 'not-delivered'", "return 'sent'"]) assert.ok(dep.includes(o), o);
  assert.equal(dep.split("return 'no-key'").length - 1, 1, 'exactly one path says no-key: the loadKey null');
  assert.ok(/const got = await keyForDeposit\(ownerFp, \{ loadKey \}\);\s*if \(got\.stop === 'no-key'\) \{[\s\S]*?return 'no-key';/.test(dep), 'no-key comes only from the helper, which gives it only for a null from loadKey');
  assert.ok(/if \(got\.stop === 'not-delivered'\) \{[\s\S]*?return 'not-delivered';/.test(dep), 'a throw at the key read is not-delivered, never the no-key line');
  assert.ok(!/await loadKey\(/.test(dep), 'the deposit does not call loadKey directly any more');
  assert.doesNotMatch(dep, /return;/, 'no bare return left: every path reports');
  assert.equal(jc.split('replyNoteFor(').length - 1, 1, 'ONE handler: the new-contact road');
  assert.equal(jc.split('setReplyNote(').length - 1, 1, 'one call, in that handler (the state declaration is a destructuring, not a call)');
  // The new-contact road awaits the outcome now: the done line says whether the answer was sent (joiner-sheet doneLinesNew), so it needs it. The deposit never throws.
  assert.match(jc, /if \(row === 'new'\) \{\s*const outcome = await answerWithin\(depositJoinerResponse\(ownerFp, peer, code, carried\)\);[\s\S]{0,300}?setReplyNote\(replyNoteFor\(outcome\)\);/, 'the new-contact road only, with the set its commit stored');
  const doneAt = jc.indexOf("{phase === 'done' && (");
  assert.ok(doneAt > 0, 'the done block is there');
  const done = jc.slice(doneAt, jc.indexOf('{error && <ErrorLine', doneAt));
  assert.ok(done.length > 0, 'the end marker comes AFTER the start (an earlier ErrorLine once made this slice empty)');
  assert.equal(done.split('data-testid="join-reply-note"').length - 1, 1, 'shown once on the done screen');
  assert.ok(done.indexOf('join-reply-note') < done.indexOf('Open SVRNTY'), 'before the link');
  const stop = jc.slice(jc.indexOf('{joinStop ? ('), jc.indexOf(") : row !== 'unknown' ? ("));
  assert.doesNotMatch(stop, /replyNote/, 'the stop view shows the stop line alone');
  assert.doesNotMatch(jc, /removeGateArrival|deleteGateArrival/, 'no auto-removal of the Gate entry on this race');
});

test('JK12 THE KEY AT THE DEPOSIT: ONLY a null/undefined from loadKey is "no-key" (the one case where "no longer holds the private key" is true); a throw of ANY kind is "not-delivered" and never gives the note; a key goes on', async () => {
  const k = { privateKey: 'p', passphrase: 'q' };
  assert.deepEqual(await keyForDeposit('o', { loadKey: async () => k }), { stop: null, key: k });
  assert.deepEqual(await keyForDeposit('o', { loadKey: async () => null }), { stop: 'no-key' });
  assert.deepEqual(await keyForDeposit('o', { loadKey: async () => undefined as unknown as null }), { stop: 'no-key' });
  for (const err of [new Error('read fault'), refusal('foreign'), refusal(undefined), 'a string', null, undefined]) {
    const r = await keyForDeposit('o', { loadKey: async () => { throw err; } });
    assert.deepEqual(r, { stop: 'not-delivered' }, `a throw (${String(err)}) is not-delivered`);
    assert.equal(replyNoteFor(r.stop as DepositOutcome), null, 'and gives no note');
  }
  assert.equal(replyNoteFor('no-key'), JOIN_ADDED_NOT_SENT, 'only the null path reaches the sentence');
});

test('JK13 A KNOWN GIVER GETS NO "ADDED TO YOUR GATE": the note is never wired to that road (nor to the blocked giver\'s), and the sentence is not in the screen source at all', () => {
  const from = jc.indexOf('const sending: { outcome?: Promise<DepositOutcome> } = {};');
  assert.ok(from > 0, 'the known-giver road is there');
  const road = jc.slice(from, jc.indexOf('const notNow = ', from));
  assert.ok(road.includes('runKnownGiverTail('), 'the slice holds both tails');
  assert.doesNotMatch(road, /replyNote|ReplyNote|JOIN_ADDED_NOT_SENT|Added to your Gate/, 'no note on the known-giver roads');
  assert.ok(!jc.includes('Added to your Gate'), 'the sentence is never written into the screen: it only comes through replyNoteFor');
  assert.ok(!/JOIN_ADDED_NOT_SENT/.test(jc), 'the screen does not read the constant directly either');
  assert.ok(jc.indexOf('setReplyNote(replyNoteFor(outcome))') < from, 'the note is on the new-contact road, before the known road');
});

test('JK14 THE BUTTON EXISTS ONLY FOR A FAILED READ (row 415a, 9 B d8b8392e2c54 "Try again"): true for read-failed alone; no-key and both refusals have none, because a retry cannot help them', () => {
  assert.deepEqual(pin(JOIN_RETRY_LABEL), [9, 'd8b8392e2c54']);
  const table: Array<[JoinStop | null, boolean]> = [['read-failed', true], ['no-key', false], ['refused-proven', false], ['refused-unchecked', false], [null, false]];
  for (const [stop, want] of table) assert.equal(stopHasRetry(stop), want, String(stop));
});

test('JK15 THE RETRY reads ONCE and only the read before the prompt; a stop without a retry is returned as it is, unread; a failed read stays the same stop; a missing row becomes "no-key"; a row that is there goes back to the normal flow', async () => {
  const calls: string[] = [];
  const dep = (v: Form | 'throw') => ({ readKeyRecordForm: async (o: string) => { calls.push(o); if (v === 'throw') throw new Error('read fault'); return v; } });
  for (const form of ['encrypted', 'legacy', 'malformed'] as Form[]) { calls.length = 0; assert.equal(await retryKeyRead('read-failed', 'o', dep(form)), null, form); assert.equal(calls.length, 1, 'one read'); }
  calls.length = 0; assert.equal(await retryKeyRead('read-failed', 'o', dep('missing')), 'no-key'); assert.equal(calls.length, 1);
  calls.length = 0; assert.equal(await retryKeyRead('read-failed', 'o', dep('throw')), 'read-failed', 'still failing: the same line stays'); assert.equal(calls.length, 1);
  for (const stop of ['no-key', 'refused-proven', 'refused-unchecked'] as JoinStop[]) { calls.length = 0; assert.equal(await retryKeyRead(stop, 'o', dep('encrypted')), stop, stop); assert.equal(calls.length, 0, `${stop}: no read, no retry`); }
});

test('JK16 THE WRITE-TIME GATE IS NOT REMEMBERED: a failed read AT THE WRITE, then "Try again", then Add: both gates run again and nothing is written until the second one passes', async () => {
  const calls = { before: 0, atWrite: 0, writes: 0 };
  const deps = { readKeyRecordForm: async () => { calls.before++; return 'encrypted' as Form; }, loadKey: async () => { calls.atWrite++; return { privateKey: '', passphrase: 'p' }; } };
  // what the screen does on "Add": the read before the prompt, then (unlocked) the read at the write, and only then any write.
  const add = async (): Promise<JoinStop | null> => {
    const early = await keyGateBeforePrompt('o', deps); if (early) return early;
    const atWrite = await keyGateAtWrite('o', deps); if (atWrite) return atWrite;
    calls.writes++; return null;
  };
  assert.equal(await add(), 'read-failed', 'a key with no private text fails AT THE WRITE');
  assert.equal(await retryKeyRead('read-failed', 'o', deps), null, 'the retry reruns only the before-prompt read, which passes (the row is there): back to the normal flow');
  assert.deepEqual(calls, { before: 2, atWrite: 1, writes: 0 }, 'the retry did not run the write-time gate and did not write');
  assert.equal(await add(), 'read-failed', 'the next Add runs BOTH gates again and stops at the same place');
  assert.deepEqual(calls, { before: 3, atWrite: 2, writes: 0 }, 'zero writes: nothing is written until the write-time gate passes');
  const good = { ...deps, loadKey: async () => { calls.atWrite++; return { privateKey: 'k', passphrase: 'p' }; } };
  const addGood = async (): Promise<JoinStop | null> => { const early = await keyGateBeforePrompt('o', good); if (early) return early; const aw = await keyGateAtWrite('o', good); if (aw) return aw; calls.writes++; return null; };
  assert.equal(await addGood(), null, 'when the key opens, the write happens');
  assert.equal(calls.writes, 1);
});

test('JK17 THE SCREEN does not remember that a gate passed: the write-time gate is the first, UNCONDITIONAL statement of each writer\'s try; no state, ref or flag set by the retry can skip it', () => {
  for (const [from, to] of [['const acceptPick = useCallback', 'const finishBlocked = useCallback'], ['const finishBlocked = useCallback', 'const notNow = ']]) {
    const add = jc.slice(jc.indexOf(from), jc.indexOf(to));
    const tryAt = add.indexOf('try {'); const gateAt = add.indexOf('const atWrite = await keyGateAtWrite(ownerFp, { loadKey });');
    assert.ok(tryAt > 0 && gateAt > tryAt, `${from}: the gate call is inside the try`);
    assert.doesNotMatch(add.slice(tryAt, gateAt), /\bif\b|\?|&&|\|\||\bwhile\b|\bfor\b/, `${from}: nothing conditional sits between the try and the write-time gate`);
    assert.equal(add.split('keyGateAtWrite(').length - 1, 1, `${from}: one write-time gate`);
  }
  assert.doesNotMatch(jc, /gatePassed|keyChecked|gateOk|readOk|skipGate|retried|\b(gate|key|retry)[A-Za-z]*Ref\b/, 'no state or ref named for a remembered pass (startedRef, the mount guard, is unrelated)');
  const retry = jc.slice(jc.indexOf('data-testid="join-key-retry"') - 200, jc.indexOf('data-testid="join-key-retry"') + 260);
  assert.doesNotMatch(retry, /setRow|setAdding|setError|keyGateAtWrite/, 'the click sets the stop and nothing else');
});
