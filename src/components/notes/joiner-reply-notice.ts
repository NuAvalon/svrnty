// src/components/notes/joiner-reply-notice.ts
// What the owner is told when someone used their link and the reply opened but failed a check (the FAILED class: the link was outstanding with room). Copy of record, by value. "So they weren't added" is true only because that path writes
// nothing but the counts and the once-per-code flag (pinned in joiner-notice-flag.test.ts, N5). Pure: the pending notices and the expired count in, lines out. One line for everything: ONE link names its issue day (or, when it is back after a dismissal, says it
// got a reply that failed a check AGAIN, never claiming the reply is new: a retried delivery counts again), TWO OR MORE say how many, and notices that expired unseen are added as one sentence, or stand alone when nothing is pending. No fingerprint, no name and no
// code text ever appears. NOTHING CALLS THIS YET.

import type { PendingJoinerNotice } from '@/lib/identity/client-store';

const ADVICE = 'If you were expecting someone, check with them another way you trust.';

/** The day a link was issued, short month and day, in the device's own locale. */
export function formatNoticeDay(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export const joinerNoticeForOneLink = (day: string): string => `Someone used your link from ${day}, but their reply failed a check, so they weren't added. ${ADVICE}`;
export const joinerNoticeForOneLinkAgain = (day: string): string => `Your link from ${day} got a reply that failed a check again, so no one was added. ${ADVICE}`;
export const joinerNoticeForManyLinks = (n: number): string => `Replies to ${n} of your links failed a check, so they weren't added. ${ADVICE}`;
/** Appended after the advice, as its own sentence, when notices expired unseen. */
export const expiredNoticeSentence = (n: number): string => (n === 1 ? 'One older notice like this expired before you saw it.' : `${n} older notices like this expired before you saw them.`);
/** The line by itself when nothing is pending but notices expired unseen. */
export const expiredOnlyNotice = (n: number): string =>
  `${n === 1 ? 'A notice about a failed reply to one of your links expired before you saw it.' : `${n} notices about failed replies to your links expired before you saw them.`} ${ADVICE}`;

/**
 * `pending` = listPendingJoinerNotices, `expired` = countExpiredJoinerNotices. An entry whose date is not a finite number is not shown (a stored row cannot produce one: the window end is validated when the row is read), and an expired count that is not a
 * positive whole number is ignored.
 */
export function composeJoinerReplyNotices(pending: ReadonlyArray<PendingJoinerNotice>, expired: number = 0, formatDay: (ms: number) => string = formatNoticeDay): string[] {
  const shown = (Array.isArray(pending) ? pending : []).filter((p) => p && Number.isFinite(p.issuedAt));
  const n = Number.isSafeInteger(expired) && expired > 0 ? expired : 0;
  if (shown.length === 0) return n > 0 ? [expiredOnlyNotice(n)] : [];
  const head =
    shown.length === 1
      ? shown[0].again === true
        ? joinerNoticeForOneLinkAgain(formatDay(shown[0].issuedAt))
        : joinerNoticeForOneLink(formatDay(shown[0].issuedAt))
      : joinerNoticeForManyLinks(shown.length);
  return [n > 0 ? `${head} ${expiredNoticeSentence(n)}` : head];
}
