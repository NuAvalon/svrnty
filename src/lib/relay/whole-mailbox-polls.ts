// src/lib/relay/whole-mailbox-polls.ts
// How many owners still ask for their whole mailbox at once instead of page by page (the queue route without `after`). A mailbox may only become much bigger
// once nobody does: such a client would download all of it on every poll. One number an hour for the whole relay: no mailbox, no address, nothing kept.
//
// The line is written when the number is 0 too, so a missing line means "not counted" (the relay was down or has just started), never "nobody".

export const REPORT_EVERY_MS = 60 * 60_000;

declare global {
  // Shared like the lists in forget-expired.ts: Next.js bundles the route and the start hook separately.
  // eslint-disable-next-line no-var
  var __wholeMailboxPolls: { count: number; since: number | null } | undefined;
}

const state = () => (globalThis.__wholeMailboxPolls ??= { count: 0, since: null });

export function countWholeMailboxPoll(): void {
  state().count++;
}

/** Called once a minute (forget-expired.ts). The first call starts the hour; what was asked before it counts too. */
export function reportWholeMailboxPolls(now: number): void {
  const s = state();
  if (s.since === null) { s.since = now; return; }
  if (now - s.since < REPORT_EVERY_MS) return;
  console.info(`relay whole-mailbox polls: ${s.count} in ${Math.round((now - s.since) / 60_000)} minutes`);
  s.count = 0;
  s.since = now;
}

/** Test seam. */
export function resetWholeMailboxPolls(): void {
  globalThis.__wholeMailboxPolls = undefined;
}
