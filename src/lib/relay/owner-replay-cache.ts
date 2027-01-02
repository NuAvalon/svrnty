// src/lib/relay/owner-replay-cache.ts
// One-time use of a signed owner request (poll / ack / claim), v1 and v2 (mailbox-auth.ts, mailbox-auth-v2.ts). Freshness alone let a captured or self-made request be
// re-sent for the whole window, each copy costing the relay a full signature verify. Every owner bundle carries a random nonce;
// this remembers (mailbox_id, nonce) through the LAST millisecond at which the request is still fresh, and KEEP_LONGER_MS beyond it, so a
// second copy is refused like a non-owner. Every place that reads or drops an entry uses one comparison (expired() below).
//
// Only a request whose signature already checked out is recorded (after the full check), so a
// stranger cannot fill the cache with nonces of mailboxes they don't own. Bounded: at replayCacheMax live entries a sweep runs; if it
// is still full, the one-time check is SKIPPED for that request (fail OPEN, counted and logged), never an eviction (that would re-open
// a recorded replay) and never a refusal (anyone can mint an identity and sign validly, so failing closed would hand any requester a
// cheap global outage). Skipping is never worse than before this cache: a replay costs CPU, and polls are read-only.
//
// Environment-neutral (plain Map on globalThis): mailbox-auth.ts is also loaded by the browser, which never calls this.

import { mailboxConfig } from './mailbox-config';
import { logDeposit429 } from './deposit-429-log';

/** The one form our clients make: 16 random bytes as lowercase hex (v1: randomNonce; v2: the 16 wire bytes). */
const NONCE_FORM = /^[0-9a-f]{32}$/;
const SWEEP_EVERY_MS = 1_000; // at most one O(n) sweep per second, however many verified requests arrive while the cache is full

declare global {
  var __ownerReplayCache: Map<string, number> | undefined; // key -> expiresAt (ms)
  var __ownerReplaySweptAt: number | undefined;
}

function cache(): Map<string, number> {
  if (!globalThis.__ownerReplayCache) globalThis.__ownerReplayCache = new Map();
  return globalThis.__ownerReplayCache;
}

const keyOf = (mailboxId: string, nonce: string) => `${mailboxId}\n${nonce}`;

/**
 * `expiresAt` is the last millisecond at which the request is still fresh. An entry is kept a little longer: a verifier reads its clock when
 * it starts, so requests in progress don't all carry the same time. Refuses nobody: a request that old is refused by its age anyway.
 */
const KEEP_LONGER_MS = 5_000;
const expired = (expiresAt: number, now: number) => now > expiresAt + KEEP_LONGER_MS;

function sweep(c: Map<string, number>, now: number): void {
  for (const [k, exp] of c) if (expired(exp, now)) c.delete(k);
}

/** Drop a few of the oldest entries if expired (bounded work per call, so the map tracks its live size in steady state). */
function trimOldest(c: Map<string, number>, now: number): void {
  let n = 0;
  for (const [k, exp] of c) {
    if (n++ >= 4) break;
    if (expired(exp, now)) c.delete(k);
  }
}

/** True if this (mailbox_id, nonce) was already used and its entry is still kept. A nonce in any other form than ours reads as used. */
export function isOwnerNonceSeen(mailboxId: string, nonce: string, now: number): boolean {
  if (typeof nonce !== 'string' || !NONCE_FORM.test(nonce)) return true;
  const exp = cache().get(keyOf(mailboxId, nonce));
  return exp !== undefined && !expired(exp, now);
}

/**
 * Record a verified request's nonce; `expiresAt` is its ts + the freshness window (the entry is kept KEEP_LONGER_MS beyond it). True = proceed (first use, or the cache is full
 * and the check is skipped: fail open, logged). False = a replay or a malformed nonce. Synchronous, so check-and-insert is atomic.
 */
export function claimOwnerNonce(mailboxId: string, nonce: string, expiresAt: number, now: number): boolean {
  if (isOwnerNonceSeen(mailboxId, nonce, now)) return false;
  const c = cache();
  trimOldest(c, now);
  if (c.size >= mailboxConfig().replayCacheMax) {
    if (now - (globalThis.__ownerReplaySweptAt ?? 0) >= SWEEP_EVERY_MS) {
      sweep(c, now);
      globalThis.__ownerReplaySweptAt = now;
    }
    if (c.size >= mailboxConfig().replayCacheMax) {
      logDeposit429('replay_cache_full', now);
      return true;
    }
  }
  c.set(keyOf(mailboxId, nonce), expiresAt);
  return true;
}

/** Live entries after a sweep (test + metrics seam). */
export function ownerReplayCacheSize(now: number): number {
  const c = cache();
  sweep(c, now);
  return c.size;
}

/** Test seam: forget every nonce. */
export function resetOwnerReplayCache(): void {
  globalThis.__ownerReplayCache = new Map();
  globalThis.__ownerReplaySweptAt = undefined;
}
