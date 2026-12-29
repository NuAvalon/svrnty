// src/lib/trust/card-version.ts
// The number on a contact update. A receiver drops every update whose number is not above the last one it applied. As a plain counter it goes back
// when an older backup is restored on a new phone, and then every contact ignores every update until the count has caught up. So the clock lifts it:
// whole seconds, always above the last number, and bounded, because a number once taken can't be taken back.
import { FUTURE_SLACK_SECONDS, GENERATION_FLOOR } from '@/lib/crypto/beacon-generation';

/** No honest clock is earlier than this build. */
export const CARD_VERSION_FLOOR = GENERATION_FLOOR; // 2026-11-01
/** Five years on (2031-11-01): a clock beyond it is not believed. A number from the far future would stop every later update at receivers that have no bound. */
export const CARD_VERSION_CEILING = 1951257600;

const seconds = (nowMs: number): number => Math.floor(nowMs / 1000);

/** The next number for a sender: at least one above the stored one, and the clock's second when the clock can be believed. Never refuses: a dead clock counts on. */
export function nextCardVersion(stored: unknown, nowMs: number): number {
  const next = (typeof stored === 'number' && Number.isSafeInteger(stored) && stored >= 0 ? stored : 0) + 1;
  const now = seconds(nowMs);
  return now >= CARD_VERSION_FLOOR && now <= CARD_VERSION_CEILING ? Math.max(next, now) : next;
}

/** Is this number more than a day ahead of the receiver's clock? A receiver whose own clock is before the build can't judge, and says no. */
export function isFutureCardVersion(version: number, nowMs: number): boolean {
  const now = seconds(nowMs);
  return now >= CARD_VERSION_FLOOR && version > now + FUTURE_SLACK_SECONDS;
}
