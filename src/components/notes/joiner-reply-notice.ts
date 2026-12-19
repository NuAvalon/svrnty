// src/components/notes/joiner-reply-notice.ts
// What the owner is told when someone used their link and the reply could not be added. Two classes: the FAILED class (the reply opened but failed a check) and the SPENT class (a signed reply to a link that was full or had expired).
// Copy of record, by value. "So they weren't added" is true only because those paths write nothing but the counts and the once-per-code flags (pinned in joiner-notice-flag.test.ts). Pure: the pending notices, the expired
// count and the time in, lines out. A link is named by its EXPIRY day, never by a guessed issue day. The expiry decides the tense, when the notice is drawn: still ahead = "expires", passed = "expired". The failed class is ONE
// line (one link names its day, or, when it is back after a dismissal, says so; two or more say how many; notices that expired before they were dismissed are added as one sentence). The spent class is one line PER LINK, or one line for several links that expire on the same day with the same tense, once, for good (nothing
// re-arms it). No fingerprint, no name, no code text and no number of replies ever appears, and no sentence points to a count or a list the owner cannot see.

import type { PendingJoinerNotice } from '@/lib/identity/client-store';

const ADVICE = 'If you were expecting someone, check with them another way you trust.';
const SPENT_ADVICE = 'If you were expecting someone, send them a new link.';

/** The day a link expires, short month and day, in the device's own locale. */
export function formatNoticeDay(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export type ExpiryTense = 'expires' | 'expired';
/** "expires" while the link's expiry is still ahead of `now`, "expired" once it has passed: judged when the notice is drawn. */
export const expiryTense = (expiresAt: number, now: number): ExpiryTense => (expiresAt > now ? 'expires' : 'expired');

export const joinerNoticeForOneLink = (day: string, tense: ExpiryTense): string => `Someone used your link that ${tense} ${day}, but their reply failed a check, so they weren't added. ${ADVICE}`;
export const joinerNoticeForOneLinkAgain = (day: string, tense: ExpiryTense): string => `Your link that ${tense} ${day} got a reply that failed a check again, so no one was added. ${ADVICE}`;
export const joinerNoticeForManyLinks = (n: number): string => `Replies to ${n} of your links failed a check, so they weren't added. ${ADVICE}`;
/** Appended after the advice, as its own sentence, when notices expired before they were dismissed. */
export const expiredNoticeSentence = (n: number): string => (n === 1 ? 'One older notice like this expired before you dismissed it.' : `${n} older notices like this expired before you dismissed them.`);
/** The line by itself when nothing is pending but notices expired before they were dismissed. */
export const expiredOnlyNotice = (n: number): string =>
  `${n === 1 ? 'A notice about a failed reply to one of your links expired before you dismissed it.' : `${n} notices about failed replies to your links expired before you dismissed them.`} ${ADVICE}`;

/** The spent class, the link's expiry still ahead: the reply was read before it, so the link must have been full. */
export const spentNoticeLinkOpen = (day: string): string => `Someone replied to your link that expires ${day}, but the link was already used up, so they weren't added. ${SPENT_ADVICE}`;
/** The spent class, the expiry passed: full or expired cannot be told apart, and the line says only what is true. */
export const spentNoticeLinkPast = (day: string): string => `Someone replied to your link that expired ${day}, but when their reply was read, the link was used up or had expired, so they weren't added. ${SPENT_ADVICE}`;

/** The spent class's own line when spent notices expired before they were dismissed: its own words (the failed-check sentence's advice would be wrong here), no link, no person, no day. */
export const expiredSpentNotice = (n: number): string =>
  n === 1
    ? `A notice about a reply to one of your earlier links expired before you dismissed it. ${SPENT_ADVICE}`
    : `${n} notices about replies to your earlier links expired before you dismissed them. ${SPENT_ADVICE}`;

/** The spent class for SEVERAL links that expire on the same day (n >= 2, the expiry still ahead): the verb is plural, {n} counts links and never replies. */
export const spentNoticeLinksOpen = (n: number, day: string): string => `${n} of your links that expire ${day} got replies, but they were already used up, so no one was added. ${SPENT_ADVICE}`;
/** The same for links whose expiry has passed: full or expired cannot be told apart, and the line says only what is true. */
export const spentNoticeLinksPast = (n: number, day: string): string => `${n} of your links that expired ${day} got replies, but when the replies were read, those links were used up or had expired, so no one was added. ${SPENT_ADVICE}`;

/**
 * `pending` = listPendingJoinerNotices, `expired` = countExpiredJoinerNotices, `now` = the time the notice is drawn (it decides the tense). An entry whose date is not a finite number is not shown (a stored row cannot produce one: the
 * window end is validated when the row is read), and an expired count that is not a positive whole number is ignored. The failed class comes first, as one line; then the spent class, one line per GROUP of links (the same formatted expiry day AND the same tense; one link keeps its own form, two or more use the several-form),
 * groups in the order of their first link, soonest expiry first; then,
 * when spent notices expired before they were dismissed (`expiredSpent` = countExpiredSpentNotices), their own line. It is never folded into the failed-check sentence: the two classes give different advice.
 */
export function composeJoinerReplyNotices(pending: ReadonlyArray<PendingJoinerNotice>, expired: number = 0, formatDay: (ms: number) => string = formatNoticeDay, now: number = Date.now(), expiredSpent: number = 0): string[] {
  const shown = (Array.isArray(pending) ? pending : []).filter((p) => p && Number.isFinite(p.expiresAt));
  const failed = shown.filter((p) => p.kind === 'failed');
  const spent = shown.filter((p) => p.kind === 'spent');
  const n = Number.isSafeInteger(expired) && expired > 0 ? expired : 0;
  const lines: string[] = [];
  if (failed.length === 0) {
    if (n > 0) lines.push(expiredOnlyNotice(n));
  } else {
    const head =
      failed.length === 1
        ? failed[0].again === true
          ? joinerNoticeForOneLinkAgain(formatDay(failed[0].expiresAt), expiryTense(failed[0].expiresAt, now))
          : joinerNoticeForOneLink(formatDay(failed[0].expiresAt), expiryTense(failed[0].expiresAt, now))
        : joinerNoticeForManyLinks(failed.length);
    lines.push(n > 0 ? `${head} ${expiredNoticeSentence(n)}` : head);
  }
  const groups = new Map<string, { open: boolean; day: string; n: number }>();
  for (const p of spent) {
    const open = p.expiresAt > now;
    const day = formatDay(p.expiresAt);
    const key = `${open ? 'o' : 'p'}|${day}`; // the formatted day AND the tense: two links that expire on one day can be "expires" and "expired" at noon, and those stay two lines
    const g = groups.get(key);
    if (g) g.n++;
    else groups.set(key, { open, day, n: 1 });
  }
  for (const g of groups.values()) lines.push(g.n === 1 ? (g.open ? spentNoticeLinkOpen(g.day) : spentNoticeLinkPast(g.day)) : g.open ? spentNoticeLinksOpen(g.n, g.day) : spentNoticeLinksPast(g.n, g.day));
  const ns = Number.isSafeInteger(expiredSpent) && expiredSpent > 0 ? expiredSpent : 0;
  if (ns > 0) lines.push(expiredSpentNotice(ns));
  return lines;
}
