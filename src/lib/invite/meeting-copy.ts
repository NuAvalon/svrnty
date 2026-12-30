// src/lib/invite/meeting-copy.ts
// The exact user-facing sentences of the one-time meeting invite's joiner side. They are constants because each is a claim:
// the waiting sentence is true only while the sealed waiting record exists; the sent sentence never says the answer was received.

export const OTHER_SERVER = 'This invite is from a different svrnty server. For now this app can only join invites from its own server.';
export const INVITE_FRESH_LINK = 'This invite could not be read. Ask for a fresh link.';
export const INVITE_EXPIRED = 'This link has expired.';

export const meetAnswerSentLine = (name: string): string =>
  `Your answer to ${name} was sent. You'll be connected if they accept it.`;

export const MEET_ANSWER_WAITING = 'Not sent yet. The app will try again each time you unlock it, until the invite expires.';

export const meetAnswerExpiredLine = (name: string): string =>
  `This invite expired before your answer could be sent. Ask ${name} for a new one.`;

export const meetAnswerFailedLine = (name: string): string =>
  `Not sent: your answer to ${name} didn't go, and the app won't try again.`;

/** The honest line when the readback faulted: the app can say neither that the answer went nor that it will retry. A contact without a name gets the line without one. */
export const meetAnswerUnknownLine = (name: string): string =>
  name.trim()
    ? `The app can't tell whether your answer to ${name} was sent, or whether it will try again.`
    : `The app can't tell whether your answer was sent, or whether it will try again.`;

export type MeetAnswerDoneState = 'sent' | 'waiting' | 'expired' | 'withheld' | 'failed';

/**
 * The done line for a meeting answer. `waiting` exists ONLY with the record that makes it true: pass `recordKept` false
 * (or omit it) and the waiting sentence can never be returned. A blocked/removed giver deletes that record, so the screen
 * cannot go on saying the app will retry. Every other end has no record and no retry, so it uses the one fixed failure sentence.
 * `'unknown'` is the third result, for a readback that faulted: the app cannot say whether the answer went or whether it will
 * try again, and it says exactly that instead of guessing either way.
 */
export function meetAnswerDoneLines(state: MeetAnswerDoneState, name: string, recordKept: boolean | 'unknown' = false): string[] {
  if (state === 'sent') return [meetAnswerSentLine(name)];
  if (recordKept === 'unknown') return [meetAnswerUnknownLine(name)];
  if (state === 'waiting' && recordKept) return [MEET_ANSWER_WAITING];
  if (state === 'expired') return [meetAnswerExpiredLine(name)];
  return [meetAnswerFailedLine(name)];
}
