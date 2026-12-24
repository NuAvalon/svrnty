// Run: npx tsx --test src/components/joiner-known-giver-wiring.test.ts
// Source pins on the joiner screen: the blocked state is read through the helper, is three-valued, and is never tested by truthiness.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..');
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const screen = stripComments(readFileSync(join(ROOT, 'src/components/JoinerCeremony.tsx'), 'utf8'));
// The writers: Accept (the sheet's ONE commit, then the answer) and the blocked giver's Continue (the old known-giver road, nothing committed).
const at = screen.indexOf('const acceptPick = useCallback(');
const accept = screen.slice(at, screen.indexOf('const finishBlocked = useCallback(', at));
const blocked = screen.slice(screen.indexOf('const finishBlocked = useCallback('), screen.indexOf('const notNow = '));
const knownRoad = accept.slice(accept.indexOf('const sending: { outcome?: Promise<DepositOutcome> } = {};'));
const newRoad = accept.slice(accept.indexOf('const lensName = lens ? '), accept.indexOf('const sending: { outcome?: Promise<DepositOutcome> } = {};'));

test('W1 the screen imports the helper and the state type from joiner-known-giver', () => {
  assert.ok(/import \{[^}]*\brunKnownGiverTail\b[^}]*\} from '\.\/joiner-known-giver';/.test(screen));
});

test('W2 the old one-expression read (admission over getAllContacts, no catch) is gone: the sheet and both writers read the Block through the helper', () => {
  assert.ok(at > 0 && blocked.length > 0);
  assert.ok(!/admitsPersonOfRow\(await getAllContacts\(/.test(screen), 'the blocked read must go through the helper');
  assert.ok(/giverBlockedState\(\(\) => getAllContacts\(ownerFp\), admitsPersonOfRow, existing\)/.test(screen), 'the sheet draws the row from the helper too');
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

test('W6 on both known-giver roads the deposit goes only through the tail\'s deposit callback (a fresh not-blocked read), carrying only the set Accept committed', () => {
  for (const [name, road, call] of [['Accept', knownRoad, 'depositJoinerResponse(ownerFp, peer, code, carried)'], ['Continue', blocked, 'depositJoinerResponse(ownerFp, peer, code, null)']] as const) {
    assert.ok(road.includes('runKnownGiverTail('), `${name}: the known road calls the tail`);
    assert.equal((road.match(/depositJoinerResponse\(/g) ?? []).length, 1, `${name}: one deposit`);
    const lambda = (road.match(/deposit:\s*\(\)\s*=>\s*([^\n]*),\n/) ?? [])[1] ?? '';
    assert.ok(lambda.includes(call), `${name}: the deposit is inside the tail's callback`);
    assert.doesNotMatch(lambda, /\bawait\b|\.then\(/, `${name}: the callback itself never waits`);
    assert.doesNotMatch(road, /replyNote|ReplyNote/, `${name}: the known-giver road does not touch the reply note`);
  }
  assert.doesNotMatch(blocked, /carried|acceptSheet\(|sheetCommit\(/, 'the blocked giver\'s road commits nothing and carries no set');
});

test('W7 the known-giver road is the LAST road of Accept: the new-contact road returns before it, so the new road\'s deposit can never run for a known giver, nor the tail for a new one', () => {
  assert.ok(newRoad.length > 0 && knownRoad.length > 0);
  assert.match(newRoad, /setPhase\('done'\);\s*return;\s*\}\s*(\/\/[^\n]*\n\s*)*$/, 'the new-contact road ends in a return');
  assert.doesNotMatch(newRoad, /runKnownGiverTail|setGiverState/, 'the new-contact road never runs the tail or sets the known-giver state');
});

test('W8 the NEW-contact road: one deposit, with the set its commit stored, its wait bounded by answerWithin, then the done lines and the phase', () => {
  assert.equal((newRoad.match(/depositJoinerResponse\(/g) ?? []).length, 1);
  assert.match(newRoad, /const outcome = await answerWithin\(depositJoinerResponse\(ownerFp, peer, code, carried\)\);/, 'never an unbounded wait: the person is a contact already');
  assert.match(newRoad, /setReplyNote\(replyNoteFor\(outcome\)\);\s*setDoneText\(doneLinesNew\(peer\.name, outcome, lensOutcome\)\);\s*setPhase\('done'\);/);
  assert.match(knownRoad, /const outcome = await answerWithin\(sending\.outcome\);/, 'the known road bounds its wait the same way');
  assert.doesNotMatch(accept, /await\s+(void\s+)?depositJoinerResponse/, 'no deposit is awaited bare');
});
