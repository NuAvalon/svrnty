// The ask-once question for contacts from before the visibility setting existed: the part that touches the stores. The decisions are in ask-once.ts (pure); this file draws the question,
// writes the answer (every person or none, ONE commit: updateContactsWithin), reads the answer back, tells the server's allowed list, and keeps "Not now".
//   - Draw: reads only. Saved choices that cannot be opened => nobody is drawn (a saved No could be among them).
//   - Answer: what is written is decided on the rows of THAT attempt. With saved choices that cannot be opened, nothing that would SHOW a person is written (a Yes, or the exceptions of a No).
//   - The result is judged from what is STORED afterwards. A read-back that fails is ASK_CHECK_ERROR, never SAVED.
//   - The server's allowed list follows the STORED record of every person whose rows were written; best effort, never awaited, a blocked person never opens.
//   - "Not now" writes ONE plain settings row (a time) and nothing else.
import { updateContactsWithin, readAskOnceNotNow, writeAskOnceNotNow, type BulkRead } from '../identity/client-store';
import { reconcileAllowedOnConsentChange } from '../sync/reconcile-allowed-hook';
import { readVisibility } from './contact-visibility';
import { consentFromRecord, NO_CONSENT } from './share-settings-patch';
import { askOnceDue, answerAskOnce, drawAskOnce, judgeAskOnce, type AskOnceAnswer, type AskOnceResult, type AskOnceSet } from './ask-once';

type Consent = ReturnType<typeof consentFromRecord>;

/** What the question draws. 'ASK_UNREADABLE' = the saved choices (or the book) could not be read: nobody is asked now, and that is not "nobody to ask". */
export type AskOnceDrawn =
  | { kind: 'ASK'; set: AskOnceSet }
  | { kind: 'NOBODY' }
  | { kind: 'ASK_UNREADABLE' };

/** What the owner is told after an answer. ASK_SAVE_ERROR: nothing was changed. ASK_REFUSED: the answer would show somebody while the saved choices cannot be read; nothing was changed. */
export type AskOnceOutcome = AskOnceResult | { kind: 'ASK_SAVE_ERROR' } | { kind: 'ASK_REFUSED' };

export interface AskOnceStoreDeps {
  bulk(owner: string, decide: (read: BulkRead) => Map<string, unknown> | Promise<Map<string, unknown>>): Promise<{ written: string[]; attempts: number }>;
  reconcile(args: { ownerFp: string; senderFp: string; consent: Consent }): unknown;
  readNotNow(owner: string): Promise<number | null | 'unreadable'>;
  writeNotNow(owner: string, at: number): Promise<void>;
}

export const realAskOnceDeps: AskOnceStoreDeps = {
  bulk: updateContactsWithin,
  reconcile: reconcileAllowedOnConsentChange,
  readNotNow: readAskOnceNotNow,
  writeNotNow: writeAskOnceNotNow,
};

class WouldShowUnread extends Error {}

/** Who is asked now. Reads only: an empty patch writes nothing. */
export async function drawAskOnceNow(owner: string, deps: AskOnceStoreDeps = realAskOnceDeps): Promise<AskOnceDrawn> {
  let drawn: AskOnceDrawn = { kind: 'ASK_UNREADABLE' };
  try {
    await deps.bulk(owner, (read) => {
      if (read.savedUnreadable) { drawn = { kind: 'ASK_UNREADABLE' }; return new Map(); }
      const set = drawAskOnce(read.rows, read.savedNo);
      drawn = set.length > 0 ? { kind: 'ASK', set } : { kind: 'NOBODY' };
      return new Map();
    });
  } catch {
    return { kind: 'ASK_UNREADABLE' };
  }
  return drawn;
}

/** Yes or No for the whole set, the exceptions getting the opposite. Resolves with what is STORED afterwards; never rejects. */
export async function answerAskOnceNow(
  owner: string,
  set: AskOnceSet,
  answer: AskOnceAnswer,
  exceptions: readonly string[],
  deps: AskOnceStoreDeps = realAskOnceDeps,
): Promise<AskOnceOutcome> {
  // What the last attempt read and wrote: the senders of the rows that changed, and whether each was meant to be shown.
  let before: BulkRead['rows'] = [];
  let intended = new Map<string, unknown>();
  let written: string[];
  try {
    const out = await deps.bulk(owner, (read) => {
      const { patches } = answerAskOnce(read.rows, set, answer, exceptions, read.savedNo);
      if (read.savedUnreadable) for (const md of patches.values()) if (readVisibility(md) === 'visible') throw new WouldShowUnread();
      before = read.rows; intended = patches;
      return patches;
    });
    written = out.written;
  } catch (e) {
    return e instanceof WouldShowUnread ? { kind: 'ASK_REFUSED' } : { kind: 'ASK_SAVE_ERROR' };
  }

  // The answer is what is STORED.
  const back: { rows: BulkRead['rows'] | null; hasNo: BulkRead['savedNo'] } = { rows: null, hasNo: () => false };
  try {
    await deps.bulk(owner, (read) => { back.rows = read.rows; back.hasNo = read.savedNo; return new Map(); });
  } catch {
    back.rows = null;
  }

  const mirror = (senderFp: string, consent: Consent): void => {
    void (async () => { await deps.reconcile({ ownerFp: owner, senderFp, consent }); })().catch(() => undefined);
  };
  const now = back.rows;
  if (now === null) {
    // Private allows no row on the server whatever else the record says, so that half does not wait for a good read. "Show" opens nothing here.
    for (const id of written) {
      const row = before.find((r) => r.id === id);
      if (row && typeof row.fingerprint === 'string' && row.fingerprint && readVisibility(intended.get(id)) !== 'visible') mirror(row.fingerprint, NO_CONSENT);
    }
    return { kind: 'ASK_CHECK_ERROR' };
  }
  for (const id of written) {
    const row = now.find((r) => r.id === id);
    if (row && typeof row.fingerprint === 'string' && row.fingerprint) mirror(row.fingerprint, consentFromRecord(row));
  }
  return judgeAskOnce(now, set, answer, exceptions, back.hasNo);
}

/** "Not now": the time, and nothing else. A failed write is said, so the owner is not told the question was put off when it will come back at once. */
export async function notNowAskOnce(owner: string, now: number = Date.now(), deps: AskOnceStoreDeps = realAskOnceDeps): Promise<{ kind: 'NOT_NOW_SAVED' } | { kind: 'ASK_SAVE_ERROR' }> {
  try {
    await deps.writeNotNow(owner, now);
    return { kind: 'NOT_NOW_SAVED' };
  } catch {
    return { kind: 'ASK_SAVE_ERROR' };
  }
}

/** Whether the question is asked now. A time that cannot be read means ask. */
export async function askOnceDueNow(owner: string, now: number = Date.now(), deps: AskOnceStoreDeps = realAskOnceDeps): Promise<boolean> {
  return askOnceDue(await deps.readNotNow(owner), now);
}
