// src/lib/trust/know-live.ts
/**
 * THE ONE SWITCH FOR KNOW. The gated mailbox, the pass exchange and the Know lines each keep their own function, and all three return this value, so no part of Know can be on while another is off:
 * a pass made without the gated mailbox, or lines drawn without the letters behind them.
 *
 * FALSE in every shipped app. TRUE only in a TEST BUILD, when BOTH hold: a DEV build (isDevBuild on the domain, the predicate the beacon uses; an unset or unknown
 * domain is prod) AND an explicit opt-in, NEXT_PUBLIC_KNOW_TEST === 'true'. Both are fixed when the app is BUILT: next.config.ts inlines the result below as
 * NEXT_PUBLIC_KNOW_TEST_BUILD ('true' or '', always defined), so nothing a running app reads (an address, storage, a message) can turn Know on.
 *
 * Turning Know on for people is its own reviewed change, here and nowhere else.
 *
 * Pure: imports nothing that reaches the store, so the chord code and next.config.ts can read it.
 */
import { isDevBuild } from '../satellite/satellite-base-url';

export function knowTestBuildFlag(env: Record<string, string | undefined>): 'true' | '' {
  return isDevBuild(env.NEXT_PUBLIC_SVRNTY_DOMAIN) && env.NEXT_PUBLIC_KNOW_TEST === 'true' ? 'true' : '';
}

/** A test build, fixed when the app was built. What only a test build may use (its epoch) asks this and never isKnowLive, which is true for people one day. */
export function isKnowTestBuild(): boolean {
  return process.env.NEXT_PUBLIC_KNOW_TEST_BUILD === 'true';
}

export function isKnowLive(): boolean {
  return isKnowTestBuild();
}
