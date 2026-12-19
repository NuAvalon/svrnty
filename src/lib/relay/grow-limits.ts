// src/lib/relay/grow-limits.ts
// Who may create how many share links: a rate (per minute) and a number of live links, both per address. In memory only: the link
// table has no address column and gets none, so after a restart both start from zero. The live links are counted apart for the two kinds (kept in
// the file or not), so 50 Grow links from a network don't stop somebody there from handing over a recovery piece, nor the other way round.
// An IPv6 address counts by its /64 (budgetKeyOf), like the mailbox limits. The address is never logged.

import { growConfig, mailboxConfig } from './mailbox-config';
import { budgetKeyOf } from './client-ip';

interface Bucket { count: number; resetAt: number }
const OVERFLOW = '\u0000overflow';
const SWEEP_EVERY_MS = 1_000;

interface GrowLimits {
  rate: Map<string, Bucket>;
  rateSweptAt: number;
  /** kind and address -> when each of these live links expires, oldest first. */
  live: Map<string, number[]>;
}

declare global {
  // Shared by every copy of this module: Next.js may bundle routes separately.
  // eslint-disable-next-line no-var
  var __growLimits: GrowLimits | undefined;
}

function state(): GrowLimits {
  return (globalThis.__growLimits ??= { rate: new Map(), rateSweptAt: 0, live: new Map() });
}

/** True if this address may make another request to create a link now. The map is bounded: past the address cap, new addresses share one bucket. */
export function growRateAllows(ip: string, now: number): boolean {
  const { createRateMax, createRateWindowMs } = growConfig();
  const cap = mailboxConfig().rateLimitIpCap;
  const s = state();
  let key = budgetKeyOf(ip);
  if (!s.rate.has(key) && s.rate.size >= cap) {
    if (now - s.rateSweptAt >= SWEEP_EVERY_MS) {
      s.rateSweptAt = now;
      for (const [k, v] of s.rate) if (now > v.resetAt) s.rate.delete(k);
    }
    if (s.rate.size >= cap) key = OVERFLOW;
  }
  const b = s.rate.get(key);
  if (!b || now > b.resetAt) {
    s.rate.set(key, { count: 1, resetAt: now + createRateWindowMs });
    return true;
  }
  if (b.count >= createRateMax) return false;
  b.count++;
  return true;
}

function liveOf(key: string, now: number): number[] {
  const s = state();
  const left = (s.live.get(key) ?? []).filter((t) => t > now);
  if (left.length > 0) s.live.set(key, left);
  else s.live.delete(key);
  return left;
}

const liveKey = (ip: string, keep: boolean) => `${keep ? 'file' : 'memory'} ${budgetKeyOf(ip)}`;

/** True if this address holds fewer live links of this kind than it may. */
export function growLinksAllow(ip: string, keep: boolean, now: number): boolean {
  return liveOf(liveKey(ip, keep), now).length < growConfig().maxLinksPerIp;
}

/** Count a link that was just created. */
export function noteGrowLink(ip: string, keep: boolean, expiresAt: number, now: number): void {
  const s = state();
  const key = liveKey(ip, keep);
  // Every entry stands for a link in the file or in memory, so after dropping the expired ones the map can't be larger than both may be.
  if (!s.live.has(key) && s.live.size >= 2 * growConfig().maxLinks) for (const k of [...s.live.keys()]) liveOf(k, now);
  s.live.set(key, [...liveOf(key, now), expiresAt]);
}

/** Tests only. */
export function growLimitSizes(): { rate: number; live: number } {
  return { rate: state().rate.size, live: state().live.size };
}
export function resetGrowLimits(): void {
  globalThis.__growLimits = undefined;
}
