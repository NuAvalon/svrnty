// Run: npx tsx --test src/lib/invite/meeting-copy.test.ts
// The frozen words of the meeting road and the seams that make them true.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  INVITE_EXPIRED,
  INVITE_FRESH_LINK,
  MEET_ANSWER_WAITING,
  meetAnswerDoneLines,
  meetAnswerFailedLine,
  meetAnswerSentLine,
  OTHER_SERVER,
} from './meeting-copy';

test('the frozen sentences are exact and never claim receipt or connection', () => {
  assert.equal(OTHER_SERVER, 'This invite is from a different svrnty server. For now this app can only join invites from its own server.');
  assert.equal(meetAnswerSentLine('Ada'), "Your answer to Ada was sent. You'll be connected if they accept it.");
  assert.equal(MEET_ANSWER_WAITING, 'Not sent yet. The app will try again each time you unlock it, until the invite expires.');
  assert.equal(INVITE_EXPIRED, 'This link has expired.');
  assert.equal(INVITE_FRESH_LINK, 'This invite could not be read. Ask for a fresh link.');
  assert.equal(meetAnswerFailedLine('Ada'), "Not sent: your answer to Ada didn't go, and the app won't try again.");
  for (const line of [OTHER_SERVER, meetAnswerSentLine('Ada'), MEET_ANSWER_WAITING, INVITE_EXPIRED, INVITE_FRESH_LINK]) {
    assert.equal(line.includes('received'), false);
  }
});

test('the waiting line is impossible without the waiting record bit', () => {
  assert.deepEqual(meetAnswerDoneLines('sent', 'Ada'), ["Your answer to Ada was sent. You'll be connected if they accept it."]);
  assert.deepEqual(meetAnswerDoneLines('waiting', 'Ada', true), [MEET_ANSWER_WAITING]);
  assert.deepEqual(meetAnswerDoneLines('waiting', 'Ada', false), ["Not sent: your answer to Ada didn't go, and the app won't try again."]);
  assert.deepEqual(meetAnswerDoneLines('waiting', 'Ada'), ["Not sent: your answer to Ada didn't go, and the app won't try again."]);
  assert.deepEqual(meetAnswerDoneLines('expired', 'Ada'), ['This invite expired before your answer could be sent. Ask Ada for a new one.']);
  assert.deepEqual(meetAnswerDoneLines('withheld', 'Ada', true), ["Not sent: your answer to Ada didn't go, and the app won't try again."]);
  assert.deepEqual(meetAnswerDoneLines('failed', 'Ada', true), ["Not sent: your answer to Ada didn't go, and the app won't try again."]);
});

test('the ceremony and app shell wire the same gated retry seam', () => {
  const ceremony = readFileSync(new URL('../../components/JoinerCeremony.tsx', import.meta.url), 'utf8');
  const page = readFileSync(new URL('../../../app/page.tsx', import.meta.url), 'utf8');
  for (const [name, src] of [['ceremony', ceremony], ['page', page]] as const) {
    assert.ok(src.includes('sendMeetAnswersOnEvent'), name);
  }
  assert.ok(ceremony.includes('verifyInvitePackage'));
  assert.ok(ceremony.includes('OTHER_SERVER'));
  assert.ok(ceremony.includes('INVITE_EXPIRED'));
  assert.ok(ceremony.includes('meetAnswerDoneLines'));
  assert.equal(ceremony.includes("You'll be connected if they accept it."), false, 'the sentence lives only in the named constant');
});
