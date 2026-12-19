// src/lib/relay/deposit-budget.ts
// One byte budget for all deposits, per rate-limit window. Mailboxes are created on first deposit, so without this nothing bounds total storage
// except the disk watermark, which then refuses everyone until the TTLs expire.
// One network can't use it up: up to half of a window's budget only the rate per address counts, and from there on a network (networkKeyOf) that has
// its share can't add more until the next window, everybody else can. The exception is a nearly full disk: with less than about 0.7 GB of room left
// (default settings) the whole budget is one full-size message, and one network can use that up. Several networks acting together can always use it up,
// and honest deposits are refused for as long as that lasts; the point is that the outage ends when the attack ends, instead of outlasting it by the
// whole retention.
// Charged only for bytes actually accepted. Per process, like the limiter. Networks are kept in memory until the window is over
// and the next clean-up has run (forget-expired.ts), and never logged.
//
// Default: room left before the disk watermark, divided by the windows in one retention, so a flood lasting the whole retention can't reach the
// watermark on this disk, large or small. Clamped: the ceiling bounds a big disk's exposure, the floor keeps a nearly full one able to take a little mail.
import { statfsSync } from 'node:fs';
import { mailboxConfig } from './mailbox-config';
import { dbPath } from './mailbox-store';
import { networkKeyOf } from './client-ip';
import { roomToWatermarkBytes, type StatfsLike } from './disk-watermark';

export const DERIVED_BUDGET_MAX = 24 * 1024 * 1024;
export const DERIVED_BUDGET_MIN = 64 * 1024; // one full-size message, so a nearly full disk can still take a note
const CHECK_MS = 30_000;
/** Once more than half of a window's budget is used: what one network may have of it in all, as a part of the budget, but never less than one full-size message. */
const NETWORK_SHARE = 1 / 16;

/** byNetwork: only networks whose deposits were accepted, and each deposit is charged at least 512 bytes, so the budget bounds it too. */
interface BudgetWindow { windowStart: number; used: number; byNetwork: Map<string, number> }

declare global {
  // eslint-disable-next-line no-var
  var __depositBudget: BudgetWindow | undefined;
  // eslint-disable-next-line no-var
  var __depositBudgetDerived: { path: string; at: number; bytes: number } | undefined;
  // eslint-disable-next-line no-var
  var __depositBudgetLogged: boolean | undefined;
}

/** How many bytes one window may accept: the explicit setting, or derived from this disk (re-read at most every 30 s). An unreadable disk gets the ceiling, like the watermark's fail-open. */
export function depositBudgetBytes(path: string, now: number, statfs: (p: string) => StatfsLike = statfsSync): number {
  const cfg = mailboxConfig();
  if (cfg.globalDepositBytesPerWindow > 0) return cfg.globalDepositBytesPerWindow;
  const hit = globalThis.__depositBudgetDerived;
  if (hit && hit.path === path && now - hit.at < CHECK_MS) return hit.bytes;
  const room = path === ':memory:' ? null : roomToWatermarkBytes(path, statfs);
  const windows = Math.max(1, cfg.envelopeTtlMs / cfg.rateLimitWindowMs);
  const bytes = room === null ? DERIVED_BUDGET_MAX : Math.min(DERIVED_BUDGET_MAX, Math.max(DERIVED_BUDGET_MIN, Math.floor(room / windows)));
  if (!globalThis.__depositBudgetLogged && path !== ':memory:') {
    globalThis.__depositBudgetLogged = true;
    console.info(`[relay] deposit budget: ${bytes} bytes per window (derived from this disk${room === null ? ', unreadable: using the fixed default' : ''})`);
  }
  globalThis.__depositBudgetDerived = { path, at: now, bytes };
  return bytes;
}

function current(now: number, windowMs: number): BudgetWindow {
  const s = globalThis.__depositBudget;
  if (s && now < s.windowStart + windowMs) return s;
  return (globalThis.__depositBudget = { windowStart: now, used: 0, byNetwork: new Map() });
}

/** What a deposit spends: its blob, or a floor, since a row costs more to store than a tiny blob does. */
export function depositCharge(blobBytes: number): number {
  return Math.max(blobBytes, 512);
}

/** Why this deposit can't be taken in this window, or null if it can. The two reasons are for the operator's log only; the sender gets one answer. */
export function depositBudgetRefusal(bytes: number, ip: string, now: number): 'global_budget' | 'network_budget' | null {
  const cfg = mailboxConfig();
  const s = current(now, cfg.rateLimitWindowMs);
  const budget = depositBudgetBytes(dbPath(), now);
  if (s.used + bytes > budget) return 'global_budget';
  if ((s.used + bytes) * 2 <= budget) return null;
  const share = Math.max(budget * NETWORK_SHARE, cfg.maxPayloadBytes);
  return (s.byNetwork.get(networkKeyOf(ip)) ?? 0) + bytes > share ? 'network_budget' : null;
}

export function chargeDepositBudget(bytes: number, ip: string, now: number): void {
  const s = current(now, mailboxConfig().rateLimitWindowMs);
  const network = networkKeyOf(ip);
  s.used += bytes;
  s.byNetwork.set(network, (s.byNetwork.get(network) ?? 0) + bytes);
}

/** Drop the window with its networks once it's over (forget-expired.ts, once a minute). The next deposit starts a new one, as it would anyway. */
export function forgetExpiredDeposits(now: number): void {
  const s = globalThis.__depositBudget;
  if (s && now >= s.windowStart + mailboxConfig().rateLimitWindowMs) globalThis.__depositBudget = undefined;
}

/** Test seam. */
export function resetDepositBudget(): void {
  globalThis.__depositBudget = undefined;
  globalThis.__depositBudgetDerived = undefined;
  globalThis.__depositBudgetLogged = undefined;
}
