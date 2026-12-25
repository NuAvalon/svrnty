// src/lib/relay/grow-limits.ts
// Who may create how many share links. A rate (per minute) per address, always. And a share, per address and per network, but only once a place
// (the file or memory) is more than half full: while there is room, nobody is refused because others behind the same address made links too, as in a
// cafe or at a mobile provider. So one network can take half of a place at most, and the other half takes many networks to fill.
// In memory only: the link table has no address column and gets none, so after a restart everything here starts from zero. The two places are
// counted apart, so Grow links from a network don't stop somebody there from handing over a recovery piece, nor the other way round.
// An IPv6 address counts by its /64 (budgetKeyOf), like the mailbox limits; a network is an IPv4 /24 or an IPv6 /48 (networkKeyOf). Neither is ever logged.

import { growConfig, mailboxConfig } from './mailbox-config';
import { budgetKeyOf, networkKeyOf } from './client-ip';

interface Bucket { count: number; resetAt: number }
const OVERFLOW = '\u0000overflow';
const SWEEP_EVERY_MS = 1_000;

/** The links of one address or network that end in the same hour, as one count. Never one entry per link: a link's exact end and size also stand in its
 *  row in the table, and its place in a list tells the order, so one entry per link would say which address made which link. A total that covers a
 *  single link still gives its hour and its size to 256 bytes. */
interface LiveLinks { expiresAt: number; links: number; bytes: number }
const HOUR_MS = 3_600_000;
const SIZE_STEP = 256; // small enough that no default share holds fewer of the largest links than before (grow-store.test.ts)
const upTo = (n: number, step: number) => Math.ceil(n / step) * step;
interface GrowLimits {
  rate: Map<string, Bucket>;
  rateSweptAt: number;
  /** place and address, and place and network -> the live links created from there, counted by the hour they end in. */
  live: Map<string, LiveLinks[]>;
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

function liveOf(key: string, now: number): LiveLinks[] {
  const s = state();
  const left = (s.live.get(key) ?? []).filter((l) => l.expiresAt > now);
  if (left.length > 0) s.live.set(key, left);
  else s.live.delete(key);
  return left;
}

const place = (keep: boolean) => (keep ? 'file' : 'memory');
const addressKey = (ip: string, keep: boolean) => `${place(keep)} address ${budgetKeyOf(ip)}`;
const networkKey = (ip: string, keep: boolean) => `${place(keep)} network ${networkKeyOf(ip)}`;

/** For a place that is more than half full: true if this address and its network stay within their shares of it with one more link of this size. */
export function growShareAllows(ip: string, keep: boolean, bytes: number, now: number): boolean {
  const c = growConfig();
  const fits = (key: string, maxLinks: number, maxBytes: number) => {
    const held = liveOf(key, now);
    return held.reduce((sum, l) => sum + l.links, 0) < maxLinks && held.reduce((sum, l) => sum + l.bytes, upTo(bytes, SIZE_STEP)) <= maxBytes;
  };
  return fits(addressKey(ip, keep), c.maxLinksPerIp, keep ? c.maxBytesPerIp : c.maxMemoryBytesPerIp)
    && fits(networkKey(ip, keep), c.maxLinksPerNetwork, keep ? c.maxBytesPerNetwork : c.maxMemoryBytesPerNetwork);
}

/** Count a link that was just created. Always, also while there is room: the shares are asked about what was created before, too. */
export function noteGrowLink(ip: string, keep: boolean, bytes: number, expiresAt: number, now: number): void {
  const s = state();
  for (const key of [addressKey(ip, keep), networkKey(ip, keep)]) {
    // Every link in the file or in memory stands under two keys, so after dropping the expired ones the map can't be larger than that.
    if (!s.live.has(key) && s.live.size >= 4 * growConfig().maxLinks) for (const k of [...s.live.keys()]) liveOf(k, now);
    const held = liveOf(key, now);
    const end = upTo(expiresAt, HOUR_MS);
    const same = held.find((l) => l.expiresAt === end);
    if (same) {
      same.links++;
      same.bytes += upTo(bytes, SIZE_STEP);
    } else held.push({ expiresAt: end, links: 1, bytes: upTo(bytes, SIZE_STEP) });
    s.live.set(key, held);
  }
}

/** Drop the minutes and the links that are over, for every address and network (forget-expired.ts, once a minute). */
export function forgetExpiredGrowCounts(now: number): void {
  const s = state();
  for (const [k, v] of s.rate) if (now > v.resetAt) s.rate.delete(k);
  for (const k of [...s.live.keys()]) liveOf(k, now);
}

/** Tests only. */
export function growLimitSizes(): { rate: number; live: number } {
  return { rate: state().rate.size, live: state().live.size };
}
export function resetGrowLimits(): void {
  globalThis.__growLimits = undefined;
}
