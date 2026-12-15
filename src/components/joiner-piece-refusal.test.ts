// src/components/joiner-piece-refusal.test.ts: which line the recovery-piece prompt shows after the store REFUSED a piece the person typed a passphrase for.
// The decision is a function (not inline in the screen) so its ORDER and its branches are tested: the repo has no component renderer.
// States, in this order: (1) legacy-only: its own road, never "cannot check"; (2) a READ error while asking why: the screen's own "couldn't be saved"; (3) nothing the unlock check could try
// exists (F0): the one "cannot check" sentence, for ANY passphrase (real, wrong, another identity's); (4) a sealed record opens now: "couldn't be saved" (a new try verifies); (5) sealed
// records exist and none opens: today's lines (another identity's, or the wrong-passphrase line). The session is locked on EVERY branch, after the ask and before the line is shown.
// Run: npx tsx --test src/components/joiner-piece-refusal.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { SHARD_KEEP_COPY, JOINER_FAILURE_MESSAGES } from './joiner-ceremony-copy';
import * as mod from './joiner-piece-refusal';

const WRONG = 'That passphrase didn’t unlock your identity. Please try again.';
type Cause = 'nothing-to-check' | 'a-record-opens' | 'none-opens';
type Deps = { deviceKeyState: (o: string) => Promise<string>; pieceRefusalCause: (o: string) => Promise<Cause>; lockSession: () => void };
const run = (anyOpen: boolean, d: Partial<Deps> & { log?: string[] }): Promise<{ line: string; cannotCheck: boolean }> => {
  const log = d.log ?? [];
  const deps: Deps = {
    deviceKeyState: async (o) => { log.push('deviceKeyState'); return d.deviceKeyState ? d.deviceKeyState(o) : 'none'; },
    pieceRefusalCause: async (o) => { log.push('cause'); return d.pieceRefusalCause ? d.pieceRefusalCause(o) : 'none-opens'; },
    lockSession: () => { log.push('lock'); d.lockSession?.(); },
  };
  return (mod as unknown as { pieceRefusalFor: (a: { owner: string; anyOpen: boolean; deps: Deps }) => Promise<{ line: string; cannotCheck: boolean }> }).pieceRefusalFor({ owner: 'o'.repeat(64), anyOpen, deps });
};

test('PR1 the sentence is the frozen one: 76 bytes, sha256[:12] bb079dc0d78e, ASCII only (today\'s wrong-passphrase line uses a curly apostrophe; this one must not)', () => {
  const s = (SHARD_KEEP_COPY as unknown as Record<string, string>).cannotCheck;
  assert.equal(s, "svrnty can't check your passphrase on this device, so this piece isn't kept.");
  assert.equal(Buffer.byteLength(s, 'utf8'), 76);
  assert.equal(createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 12), 'bb079dc0d78e');
  assert.ok(/^[\x20-\x7e]+$/.test(s), 'ASCII only');
  assert.doesNotMatch(s, /\$\{|safe|secure|encrypt|sent to|yet|try again|unlock/i, 'no yet, no try again, no blame');
});

test('PR2 F0: the sentence for the REAL passphrase, a WRONG one and ANOTHER identity\'s (anyOpen) alike: the same line, and it is flagged so the screen drops "isn\'t kept yet"', async () => {
  for (const anyOpen of [false, true]) {
    const r = await run(anyOpen, { pieceRefusalCause: async () => 'nothing-to-check' });
    assert.equal(r.line, (SHARD_KEEP_COPY as unknown as Record<string, string>).cannotCheck, `anyOpen=${anyOpen}`);
    assert.equal(r.cannotCheck, true);
  }
});

test('PR3 legacy-only is decided FIRST and keeps its own road: never the cannot-check sentence, today\'s lines instead', async () => {
  const log: string[] = [];
  const r = await run(false, { log, deviceKeyState: async () => 'legacy-only', pieceRefusalCause: async () => 'nothing-to-check' });
  assert.notEqual(r.line, (SHARD_KEEP_COPY as unknown as Record<string, string>).cannotCheck);
  assert.equal(r.cannotCheck, false);
  assert.equal(r.line, WRONG);
  assert.equal((await run(true, { deviceKeyState: async () => 'legacy-only', pieceRefusalCause: async () => 'nothing-to-check' })).line, SHARD_KEEP_COPY.otherIdentity);
});

test('PR4 a READ ERROR while asking why: the screen\'s own "couldn\'t be saved" line, never the cannot-check sentence and never "didn\'t unlock"; the same when the device-state read throws', async () => {
  for (const d of [
    { pieceRefusalCause: async () => { throw new Error('read fault'); } },
    { deviceKeyState: async () => { throw new Error('read fault'); } },
  ] as Array<Partial<Deps>>) {
    const r = await run(false, d);
    assert.equal(r.line, JOINER_FAILURE_MESSAGES.keepPiece);
    assert.equal(r.cannotCheck, false);
    assert.notEqual(r.line, WRONG);
  }
});

test('PR5 a sealed record OPENS now (the unlock\'s own check had failed): "couldn\'t be saved", not "didn\'t unlock your identity" (the person typed the right passphrase)', async () => {
  const r = await run(false, { pieceRefusalCause: async () => 'a-record-opens' });
  assert.equal(r.line, JOINER_FAILURE_MESSAGES.keepPiece);
  assert.equal(r.cannotCheck, false);
});

test('PR6 sealed records exist and none opens: today\'s lines, unchanged: the wrong-passphrase line, or the other-identity line when another identity\'s passphrase opened', async () => {
  assert.equal((await run(false, { pieceRefusalCause: async () => 'none-opens' })).line, WRONG);
  assert.equal((await run(true, { pieceRefusalCause: async () => 'none-opens' })).line, SHARD_KEEP_COPY.otherIdentity);
});

test('PR7 ORDER and LOCK: the session is locked on EVERY branch, AFTER the questions are asked (they need the open session) and before the line is returned; a question that throws still ends locked', async () => {
  const cases: Array<[string, Partial<Deps>]> = [
    ['F0', { pieceRefusalCause: async () => 'nothing-to-check' }],
    ['legacy-only', { deviceKeyState: async () => 'legacy-only' }],
    ['a record opens', { pieceRefusalCause: async () => 'a-record-opens' }],
    ['none opens', { pieceRefusalCause: async () => 'none-opens' }],
    ['the cause read throws', { pieceRefusalCause: async () => { throw new Error('fault'); } }],
    ['the device-state read throws', { deviceKeyState: async () => { throw new Error('fault'); } }],
  ];
  for (const [name, d] of cases) {
    const log: string[] = [];
    await run(false, { ...d, log });
    assert.equal(log[log.length - 1], 'lock', `${name}: lock is the LAST step`);
    assert.equal(log.filter((x) => x === 'lock').length, 1, `${name}: locked exactly once`);
    assert.ok(log.indexOf('lock') > log.indexOf('deviceKeyState'), `${name}: the device state is read before the lock`);
  }
  const log: string[] = [];
  await run(false, { log, pieceRefusalCause: async () => 'none-opens' });
  assert.deepEqual(log, ['deviceKeyState', 'cause', 'lock'], 'the full order: device state, why, lock');
});
