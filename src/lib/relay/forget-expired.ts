// src/lib/relay/forget-expired.ts
// To limit uploads and requests, the relay counts them per address and per network, in memory. Each of those lists drops what has expired only when
// it's asked about that address, or is full. Without this, an address that never comes back would stay there until a restart.
// Once a minute, also when nobody comes, every list drops what has expired. Only that: a running minute and a live link go on counting, or this would
// reopen the limits.
//
// A new list that is kept by address or network belongs in LISTS. forget-expired.test.ts fails for a file that handles addresses and isn't known there.
// Each list is cleaned in one go, which is fine because every one of them is capped. A list without a cap would have to be cleaned in steps.

import { forgetExpiredDeposits } from './deposit-budget';
import { forgetExpiredGrowCounts } from './grow-limits';
import { forgetExpiredMailboxRates } from './mailbox-rate-limit';
import { forgetExpiredOwnerRates } from './owner-route-budget';
import { reportWholeMailboxPolls } from './whole-mailbox-polls';

const EVERY_MS = 60_000;

const LISTS: ReadonlyArray<readonly [name: string, forget: (now: number) => void]> = [
  ['share links', forgetExpiredGrowCounts],
  ['messages per address', forgetExpiredMailboxRates],
  ['owner requests', forgetExpiredOwnerRates],
  ['message bytes per network', forgetExpiredDeposits],
  ['whole-mailbox polls', reportWholeMailboxPolls], // not a list: one number for the whole relay, written to the log once an hour and started again
];

declare global {
  // One timer for every copy of this module: Next.js bundles the routes and the start hook separately. The lists are shared the same way.
  var __relayForgetting: ReturnType<typeof setInterval> | undefined;
}

/** Called once when the relay starts. The timer never keeps the process alive, and a list that fails stops neither the others nor the timer. */
export function startForgetting(): void {
  if (globalThis.__relayForgetting) return;
  globalThis.__relayForgetting = setInterval(() => {
    for (const [name, forget] of LISTS) {
      try {
        forget(Date.now());
      } catch (e) {
        // The kind of error only: these lists hold addresses, and no address is ever logged.
        console.error(`relay: the clean-up of the counts for ${name} failed, will try again: ${e instanceof Error ? e.name : 'unknown error'}`);
      }
    }
  }, EVERY_MS);
  globalThis.__relayForgetting.unref();
}
