// Run: npx tsx --test src/components/joiner-key-gate.test.ts
// No Gate entry and no reply to the giver without this device's private key for the open identity (copy ledger row 405). The decision is a function with its reads handed in, so its
// branches are tested here; the repo has no component renderer, so the screen is checked as source: where the reads sit, in what order, and what the stop view does not contain.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { JOIN_KEY_READ_FAILED, JOIN_NO_KEY, joinStopLine, keyGateAtWrite, keyGateBeforePrompt, type JoinStop } from './joiner-key-gate';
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
