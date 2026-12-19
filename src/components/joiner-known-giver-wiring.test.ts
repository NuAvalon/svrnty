// Run: npx tsx --test src/components/joiner-known-giver-wiring.test.ts
// Source pins on the joiner screen: the blocked state is read through the helper, is three-valued, and is never tested by truthiness.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..');
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const screen = stripComments(readFileSync(join(ROOT, 'src/components/JoinerCeremony.tsx'), 'utf8'));
const at = screen.indexOf('const addToGate = useCallback(');
const addToGate = screen.slice(at, screen.indexOf('}, [', at));

test('W1 the screen imports the helper and the state type from joiner-known-giver', () => {
  assert.ok(/import \{[^}]*\brunKnownGiverTail\b[^}]*\} from '\.\/joiner-known-giver';/.test(screen));
});

test('W2 the old one-expression read (admission over getAllContacts, no catch) is gone from addToGate', () => {
  assert.ok(at > 0);
  assert.ok(!/admitsPersonOfRow\(await getAllContacts\(/.test(addToGate), 'the blocked read must go through the helper');
});

test('W3 the boolean giverBlocked state no longer exists anywhere in the screen', () => {
  assert.ok(!/\bgiverBlocked\b/.test(screen) && !/\bsetGiverBlocked\b/.test(screen));
});

test('W4 the state is three-valued and starts at "unknown" (fail closed before any read)', () => {
  assert.ok(/const \[giverState, setGiverState\] = useState<GiverBlockedState>\('unknown'\)/.test(screen));
});

test('W5 NO truthiness on the state anywhere: every use of giverState is the declaration, the setter, or the copy call', () => {
  const uses = screen.match(/\bgiverState\b/g) ?? [];
  assert.ok(uses.length >= 3, 'the state exists: declaration, setter use and the copy call');
  const allowed = (screen.match(/const \[giverState, setGiverState\]/g) ?? []).length + (screen.match(/alreadyKnownCopy\(peer\?\.name, giverState\)/g) ?? []).length;
  assert.equal(uses.length, allowed, 'a use of giverState that is not the declaration or the copy call');
  assert.ok(!/(!|\bif \(|&&|\|\||\?)\s*giverState\b/.test(screen));
});

test('W6 on the known-giver road the deposit goes only through the tail\'s deposit callback', () => {
  const from = addToGate.indexOf('runKnownGiverTail(');
  assert.ok(from > 0, 'the known road calls the tail');
  const road = addToGate.slice(from, addToGate.indexOf('} else {', from));
  const calls = road.match(/depositJoinerResponse\(/g) ?? [];
  assert.equal(calls.length, 1);
  assert.ok(/deposit:\s*\(\)\s*=>\s*(void\s+)?depositJoinerResponse\(/.test(road));
  assert.doesNotMatch(road, /deposit:\s*async|deposit:[^,]*\bawait\b/, 'the known-giver tail does not wait for the reply either');
  // The known-giver road adds nothing to the Gate (it updates the contact and ends at the tail), so it hands its reply outcome to NOBODY: no note on that road.
  assert.ok(/deposit:\s*\(\)\s*=>\s*void\s+depositJoinerResponse\(ownerFp, peer, code\),/.test(road), 'the tail\'s deposit lambda is exactly the unconditional, un-awaited call');
  assert.doesNotMatch(road, /\.then\(|replyNote|ReplyNote/, 'the known-giver road does not touch the reply note');
});

test('W7 the known-giver road ENDS at the tail: the call is followed by a return, so the shared deposit below it can never run for a known giver', () => {
  const from = addToGate.indexOf('runKnownGiverTail(');
  assert.ok(from > 0);
  const road = addToGate.slice(from, addToGate.indexOf('} else {', from));
  assert.ok(/runKnownGiverTail\(\{[\s\S]*?\}\);\s*return;\s*$/.test(road.trimEnd()), 'a return directly after the tail call, nothing else before the else branch');
});

test('W8 the NEW-contact road keeps today\'s deposit and finish (it never sets the state): one unconditional deposit call and the done phase after the if/else', () => {
  const after = addToGate.slice(addToGate.indexOf('} else {'));
  // The call is still unconditional and not awaited (done advances whether or not the deposit lands); it now hands its outcome to the reply note.
  assert.equal((after.match(/void depositJoinerResponse\(ownerFp, peer, code\)\.then\(\(o\) => setReplyNote\(replyNoteFor\(o\)\)\);/g) ?? []).length, 1);
  assert.ok(/void depositJoinerResponse\(ownerFp, peer, code\)\.then\(\(o\) => setReplyNote\(replyNoteFor\(o\)\)\);\s*setPhase\('done'\);/.test(after));
  assert.ok(!/setGiverState/.test(after), 'the new-contact road never sets the known-giver state');
  // THE GUARANTEE, not just the text: the screen never waits for the reply. No await before the call, the handler only sets the note (no await, no phase change), and the finish stays after the statement.
  assert.doesNotMatch(after, /await\s+(void\s+)?depositJoinerResponse/, 'the deposit is not awaited on the new-contact road');
  const handler = (after.match(/depositJoinerResponse\(ownerFp, peer, code\)\.then\(([^;]*)\);/) ?? [])[1] ?? '';
  assert.ok(handler.includes('setReplyNote(replyNoteFor('), 'the handler hands the outcome to the reply note');
  assert.doesNotMatch(handler, /await|setPhase|setError|setAdding/, 'the handler sets the note and nothing else: done never waits on the reply, and a failed reply sets no error');
});
