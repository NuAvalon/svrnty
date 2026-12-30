// src/lib/sync/live-gate.ts
// The ONE source of the mailbox gate's two times for the app: the poll and every sender get them here, so the two ends can't differ.
//
// DARK: while the live flag is false, or the epoch isn't decided, there is no gate, and the callers leave the option out: their call is then the same call as without this file.
// A sender that forgets it breaks nothing and turns nothing red: it takes the old road, to the mailbox computed from the person's fingerprint. live-gate.test.ts is the alarm for that.
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { isKnowTestBuild } from '@/lib/trust/know-live';
import { checkConfig, isMailboxV2Live, type V2GateConfig } from './mailbox-v2-transport';

/** How long one epoch lasts. null = not decided, and then there is no gate, whatever the live flag says. Both ends must use the same number, so it is hard to change once it's in use. */
export const GATE_EPOCH_MS: number | null = null;
/** The epoch of a TEST BUILD only (trust/know-live.ts), so test phones can write to each other before the real number is decided. It binds no shipped app. */
export const TEST_BUILD_EPOCH_MS = 7 * 24 * 60 * 60 * 1000;
const epochNow = (): number | null => GATE_EPOCH_MS ?? (isKnowTestBuild() ? TEST_BUILD_EPOCH_MS : null);

export type GateSource = () => V2GateConfig | undefined;

/** A letter lives as long as the relay holds it: the relay's own constant, never a second number. The arguments are a test seam. */
export function liveGate(live: boolean = isMailboxV2Live(), epochMs: number | null = epochNow()): V2GateConfig | undefined {
  if (!live || epochMs === null) return undefined;
  return checkConfig({ epochMs, envelopeTtlMs: RELAY_ENVELOPE_HOLD_MS });
}

/** For a letter or a card change: spread into the call. No gate = no `v2` key at all (an empty one would call the route helper). */
export function sendGate(source: GateSource = liveGate): { v2?: { gate: V2GateConfig } } {
  const gate = source();
  return gate ? { v2: { gate } } : {};
}

/** For a "delivered" receipt, which also names whose passes to use. */
export function receiptGate(owner: string, source: GateSource = liveGate): { v2?: { owner: string; gate: V2GateConfig } } {
  const gate = source();
  return gate ? { v2: { owner, gate } } : {};
}

/** For the poll. What it has taken is remembered in the sealed store, so a reload doesn't forget it. */
export function pollGate(source: GateSource = liveGate): { v2?: { gate: V2GateConfig; persisted: true } } {
  const gate = source();
  return gate ? { v2: { gate, persisted: true } } : {};
}
