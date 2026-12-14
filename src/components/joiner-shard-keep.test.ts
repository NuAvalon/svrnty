// Run: npx tsx --test src/components/joiner-shard-keep.test.ts
// Keeping someone's recovery piece on the link-landing screen. The piece is sealed at rest under the session key, so a locked device asks for the OPEN identity's
// passphrase first and writes nothing before then. Copy ledger row 375 (its NEGs N1-N5).
// The repo has no component renderer, so the screen is checked as source (as joiner-ceremony-copy.test.ts does).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SHARD_KEEP_COPY } from './joiner-ceremony-copy';

const HERE = dirname(fileURLToPath(import.meta.url));
const code = (rel: string): string => readFileSync(join(HERE, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const jc = code('JoinerCeremony.tsx');
const between = (s: string, a: string, b: string): string => {
  const i = s.indexOf(a);
  assert.ok(i >= 0, `${a} found`);
  const j = s.indexOf(b, i + a.length);
  assert.ok(j > i, `${b} found after ${a}`);
  return s.slice(i, j);
};
const WRONG = 'That passphrase didn’t unlock your identity. Please try again.';

test('SK1 the three lines are the copy owner\'s words, byte for byte, frozen; none names anyone, shows a fingerprint, or calls the piece safe', () => {
  assert.equal(SHARD_KEEP_COPY.prompt, 'Enter your passphrase to keep this piece on this device.');
  assert.equal(SHARD_KEEP_COPY.notKeptYet, "This piece isn't kept yet. Unlock to keep it. If you close this page first, it isn't kept.");
  assert.equal(SHARD_KEEP_COPY.otherIdentity, "That passphrase is for a different identity than the one that's open, so this piece wasn't kept. Enter the open identity's passphrase to keep it.");
  assert.deepEqual(Object.keys(SHARD_KEEP_COPY).sort(), ['notKeptYet', 'otherIdentity', 'prompt']);
  assert.ok(Object.isFrozen(SHARD_KEEP_COPY));
  for (const s of Object.values(SHARD_KEEP_COPY)) assert.doesNotMatch(s, /\$\{|safe|secure|encrypt|sent to/i);
});

test('N1 locked Accept: the prompt opens and NOTHING is stored; the prompt view has 375a and 375b and no heading or sub line', () => {
  const accept = between(jc, 'const acceptShard = useCallback', '[ownerFp, keepShard]');
  const lockedAt = accept.indexOf('if (!isSessionUnlocked())');
  assert.ok(lockedAt >= 0 && accept.indexOf('setShardNeedsUnlock(true);', lockedAt) > lockedAt, 'locked -> prompt');
  assert.ok(accept.indexOf('return;', lockedAt) < accept.indexOf('keepShard('), 'and returns before anything is kept');
  assert.doesNotMatch(accept, /storeHeldShard/, 'acceptShard never stores by itself');
  const prompt = between(jc, "shardState !== 'accepted' && shardNeedsUnlock ? (", ") : shardState !== 'accepted' ? (");
  assert.ok(prompt.includes('{SHARD_KEEP_COPY.prompt}') && prompt.includes('{SHARD_KEEP_COPY.notKeptYet}'), '375a and 375b');
  assert.ok(!prompt.includes('shardFrom') && !prompt.includes('<h2') && !prompt.includes('They entrusted'), 'no name, no heading, no sub line');
});

test('N2 an unlock that keeps the session open + a storage fault: keepPiece ALONE (the prompt, and with it 375b, closes)', () => {
  const keep = between(jc, 'const keepShard = useCallback', '[ownerFp]);');
  const fault = keep.indexOf("setShardMsg(joinerFailureMessage(err, 'keepPiece'))");
  assert.ok(fault > 0);
  assert.ok(keep.lastIndexOf('setShardNeedsUnlock(false);', fault) > keep.indexOf('} catch (err'), 'the prompt closes before keepPiece shows');
  assert.equal(jc.split('{SHARD_KEEP_COPY.notKeptYet}').length - 1, 1, '375b exists only inside the prompt view');
});

test('N3/N4 after a TYPED passphrase, a holder refusal says which: another identity opened (375c v2) or none did (the existing wrong line); the session is locked again', () => {
  const keep = between(jc, 'const keepShard = useCallback', '[ownerFp]);');
  const refusal = between(keep, 'if (afterTypedUnlock && err instanceof HeldShardHolderNotOpen) {', 'setShardNeedsUnlock(true);');
  assert.ok(refusal.includes('lockSession();'));
  assert.ok(refusal.includes(`setUnlockError(err.anyOpen ? SHARD_KEEP_COPY.otherIdentity : '${WRONG}');`));
  assert.ok(/if \(err instanceof HeldShardLocked \|\| err instanceof HeldShardHolderNotOpen\) \{/.test(keep), 'both refusals bring the prompt back, never keepPiece');
  const submit = between(jc, 'const submitShardKeepUnlock = useCallback', '[ownerFp, unlockPass, unlockBusy, keepShard]');
  assert.ok(submit.includes('setUnlockError(unlockFailureLine(e, JOINER_FAILURE_MESSAGES.keepPiece));'), 'an unlock that throws: the epoch row gets its neutral line, a fault gets keepPiece');
  assert.ok(!submit.includes(WRONG), 'a wrong passphrase never throws in initSessionKey, so the wrong line is never this catch\'s fallback');
  const unlockCatch = between(submit, '} catch (e) {', 'return;');
  const relock = unlockCatch.indexOf('lockSession();');
  assert.ok(relock >= 0 && relock < unlockCatch.indexOf('setUnlockError('), 'a failed unlock locks the session again BEFORE it says anything (375b under the prompt stays true)');
  assert.ok(submit.indexOf('await initSessionKey(unlockPass)') < submit.indexOf('await keepShard(true)'), 'the store decides after the unlock');
  assert.doesNotMatch(submit, /loadKey\(/, 'not the peer check: loadKey(open identity) would turn another identity\'s passphrase into the wrong line');
});

test('N5 before Accept: the heading with the name, as today', () => {
  const view = between(jc, ") : shardState !== 'accepted' ? (", "{shardState === 'accepting' ? 'Accepting…' : 'Accept the piece'}");
  assert.ok(view.includes('<h2 style={headingStyle}>{shardFrom} tore off a piece</h2>'));
});
