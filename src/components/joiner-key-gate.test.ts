// Run: npx tsx --test src/components/joiner-key-gate.test.ts
// No Gate entry and no reply to the giver without this device's private key for the open identity (copy ledger row 405). The decision is a function with its reads handed in, so its
// branches are tested here; the repo has no component renderer, so the screen is checked as source: where the reads sit, in what order, and what the stop view does not contain.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { JOIN_KEY_READ_FAILED, JOIN_NO_KEY, JOIN_ADDED_NOT_SENT, joinStopLine, keyGateAtWrite, keyForDeposit, keyGateBeforePrompt, replyNoteFor, type DepositOutcome, type JoinStop } from './joiner-key-gate';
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

test('JK6 THE SCREEN asks before the prompt (twice: at mount and at the top of addToGate) and at the write, BEFORE the contact lookup and before the only Gate write, and returns on a stop', () => {
  assert.equal(jc.split("from './joiner-key-gate'").length - 1, 1);
  assert.equal(jc.split('keyGateBeforePrompt(').length - 1, 2, 'mount + top of addToGate');
  assert.equal(jc.split('keyGateAtWrite(').length - 1, 1);
  assert.equal(jc.split('enqueueGateArrival(').length - 1, 1, 'one joiner-side Gate writer');
  const mount = jc.slice(jc.indexOf('const fp = await getActiveFingerprint()'), jc.indexOf('const decrypted = await resolveRelay('));
  assert.ok(mount.includes('keyGateBeforePrompt(fp, { readKeyRecordForm })') && mount.includes('setJoinStop(stop)'), 'read at mount, before the link is even opened');
  const add = jc.slice(jc.indexOf('const addToGate = useCallback'), jc.indexOf('const submitUnlock = useCallback'));
  const at = (s: string): number => { const i = add.indexOf(s); assert.ok(i >= 0, `${s} is in addToGate`); return i; };
  assert.ok(at('keyGateBeforePrompt(ownerFp, { readKeyRecordForm })') < at('setNeedsUnlock(true)'), 'before the passphrase prompt');
  assert.ok(/const early = await keyGateBeforePrompt[\s\S]*?if \(early\) \{\s*setJoinStop\(early\);\s*return;\s*\}/.test(add), 'a stop at the prompt read returns');
  assert.ok(at('setAdding(true)') < at('keyGateAtWrite(ownerFp, { loadKey })'), 'in the open session, after the unlock check');
  assert.ok(at('keyGateAtWrite(ownerFp, { loadKey })') < at('getContactByFingerprint('), 'BEFORE the contact lookup (the known-giver road writes a contact and sends a reply too)');
  assert.ok(at('keyGateAtWrite(ownerFp, { loadKey })') < at('enqueueGateArrival('), 'before the Gate write');
  assert.ok(/const atWrite = await keyGateAtWrite[\s\S]*?if \(atWrite\) \{\s*setJoinStop\(atWrite\);\s*return;\s*\}/.test(add), 'a stop at the write returns');
  assert.ok(at('keyGateAtWrite(ownerFp, { loadKey })') < at('depositJoinerResponse('), 'before any reply');
});

test('JK7 THE STOP VIEW is the line alone: no "Add to my Gate" button, no passphrase box, no click handler; the line comes from joinStopLine', () => {
  const stop = jc.slice(jc.indexOf('{joinStop ? ('), jc.indexOf(') : !needsUnlock ? ('));
  assert.ok(stop.length > 0 && stop.includes('{joinStopLine(joinStop)}'));
  assert.doesNotMatch(stop, /join-add-to-gate|Your passphrase|<input|<button|onClick|Add to my Gate/);
  assert.equal(jc.split('{joinStop ? (').length - 1, 1, 'one stop view');
  assert.ok(jc.includes(') : !needsUnlock ? ('), 'the old button and prompt chain follows it, unchanged');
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
  assert.equal(jc.split('depositJoinerResponse(ownerFp, peer, code).then((o) => setReplyNote(replyNoteFor(o)))').length - 1, 1, 'the new-contact road only, still not awaited (done advances whether or not the deposit lands)');
  const doneAt = jc.indexOf("{phase === 'done' && (");
  assert.ok(doneAt > 0, 'the done block is there');
  const done = jc.slice(doneAt, jc.indexOf('{error && <ErrorLine', doneAt));
  assert.ok(done.length > 0, 'the end marker comes AFTER the start (an earlier ErrorLine once made this slice empty)');
  assert.equal(done.split('data-testid="join-reply-note"').length - 1, 1, 'shown once on the done screen');
  assert.ok(done.indexOf('join-reply-note') < done.indexOf('Open SVRNTY'), 'before the link');
  const stop = jc.slice(jc.indexOf('{joinStop ? ('), jc.indexOf(') : !needsUnlock ? ('));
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

test('JK13 A KNOWN GIVER GETS NO "ADDED TO YOUR GATE": nothing was added on that road, so the note is never wired to it and the sentence is not in the screen source at all', () => {
  const from = jc.indexOf('runKnownGiverTail(');
  assert.ok(from > 0, 'the known-giver road is there');
  const road = jc.slice(from, jc.indexOf('} else {', from));
  assert.doesNotMatch(road, /replyNote|ReplyNote|JOIN_ADDED_NOT_SENT|Added to your Gate/, 'no note on the known-giver road');
  assert.ok(!jc.includes('Added to your Gate'), 'the sentence is never written into the screen: it only comes through replyNoteFor');
  assert.ok(!/JOIN_ADDED_NOT_SENT/.test(jc), 'the screen does not read the constant directly either');
  assert.ok(/enqueueGateArrival\(/.test(jc.slice(jc.indexOf('} else {', from))), 'the Gate write is on the other road: the only place the note can be true');
});
