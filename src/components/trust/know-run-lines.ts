// src/components/trust/know-run-lines.ts
// The sentences for what Know's run reports, and when each one is said. Pure: no store, no carrier. No report = no sentence.
import { visibilitySwitchFill } from '@/components/contacts/visibility-switch-copy';
import type { KnowReport } from '@/lib/trust/carrier-reports';

export const KNOW_RUN_COPY = Object.freeze({
  /** Above the trust map. The second sentence is the point: "hidden" isn't true at the other end yet. */
  BOOK_UNREADABLE: "Your lines can't be sent right now: this phone can't read your contact list. Until it can, nobody gets updates from you, and anyone you just hid can still see your old lines. The app keeps trying.",
  /** Above the trust map, while the stored lists are read after an unlock. */
  READING: "Reading your contacts' lines…",
  /** On the map: a number, never who. */
  LEFT_OUT: "{N} of your contacts don't show for some of the people who see your lines: there are more than one list can hold.",
  LEFT_OUT_ONE: "1 of your contacts doesn't show for some of the people who see your lines: there are more than one list can hold.",
  /** On the person's card. No advice: the switch can't be used while the choice can't be read. */
  CHOICE_UNREADABLE: "Your choice for {name} can't be read, so {name} counts as private.",
  /** On the person's card. No advice: it isn't shown that linking again brings the lines back. */
  LINES_STOPPED: "Lines with {name} have stopped and won't come back by themselves.",
  /** A status line in the contact list, not on the map. No number, no cause, and never about one person alone. */
  UNCONFIRMED: "Updates to several people haven't been confirmed for days.",
});

/** READING is said only when the reading takes longer than this, so a small book doesn't flash it. */
export const KNOW_READING_AFTER_MS = 1_000;
/** How long until READING is said: 0 = now, null = not at all. Never beside a sentence that says the list or the lines can't be read: `withheld` is the map's own. */
export function knowReadingIn(since: number | null, now: number, r: KnowReport | null, withheld: boolean): number | null {
  if (since === null || withheld || r?.bookUnreadable) return null;
  return Math.min(KNOW_READING_AFTER_MS, Math.max(0, since + KNOW_READING_AFTER_MS - now));
}

export function knowMapLines(r: KnowReport | null): string[] {
  if (!r) return [];
  const out: string[] = [];
  if (r.bookUnreadable) out.push(KNOW_RUN_COPY.BOOK_UNREADABLE);
  if (r.leftOut > 0) out.push(r.leftOut === 1 ? KNOW_RUN_COPY.LEFT_OUT_ONE : KNOW_RUN_COPY.LEFT_OUT.replace('{N}', String(r.leftOut)));
  return out;
}

export const knowStatusLine = (r: KnowReport | null): string | null => (r?.noAnswers ? KNOW_RUN_COPY.UNCONFIRMED : null);

/** `choiceUnreadable` = the card's own read of the stored choice. The sentence needs both: the run counts them as private, and the card can't read the choice now either. */
export function knowCardLines(r: KnowReport | null, p: { contactFp: string; name: unknown; choiceUnreadable: boolean; linkAgain: boolean }): string[] {
  if (!r) return [];
  const out: string[] = [];
  if (p.choiceUnreadable && r.unclear.includes(p.contactFp.toLowerCase())) out.push(visibilitySwitchFill(KNOW_RUN_COPY.CHOICE_UNREADABLE, p.name));
  if (p.linkAgain) out.push(visibilitySwitchFill(KNOW_RUN_COPY.LINES_STOPPED, p.name));
  return out;
}
