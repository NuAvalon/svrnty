// src/lib/relay/mailbox-share.ts
// One network can't fill somebody's mailbox alone. While a mailbox is over half full, one network (networkKeyOf) may get at most 1/16 of its size accepted there in 24 hours, and never less
// than one full-size letter. Accepted, not held: nothing here can tie a letter that was fetched back to where it came from. Several networks together can still fill it.
//
// Only deposits into a mailbox that is ALREADY over half full are counted, so made-up mailboxes can't fill this table. One such mailbox of the sender's own and very many networks can. So a full
// table never costs anybody else's mailbox its share: whoever is new there shares one entry PER MAILBOX, at most one more for each that is over half full.
// The price: one network can take a mailbox to half and then its share.
//
// In memory only, per process, never on disk and never in a log. The key is a keyed hash with a random key made at start, so the table names no mailbox and no network, and a restart forgets it.
import { createHmac, randomBytes } from 'node:crypto';
import { networkKeyOf } from './client-ip';
import { mailboxConfig } from './mailbox-config';

const DAY_MS = 24 * 60 * 60 * 1000;
const SHARE = 1 / 16;
const OVERFLOW = 'overflow';
const SWEEP_EVERY_MS = 1_000; // at most one walk through the table per second, however many new entries arrive while it is full

interface Accepted { bytes: number; until: number }
interface Shares { key: Buffer; accepted: Map<string, Accepted>; sweptAt: number }

declare global {
  // One table for every copy of this module: Next.js bundles the routes separately.
  // eslint-disable-next-line no-var
  var __mailboxShares: Shares | undefined;
}

const shares = (): Shares => (globalThis.__mailboxShares ??= { key: randomBytes(32), accepted: new Map(), sweptAt: 0 });

function forget(s: Shares, now: number): void {
  for (const [k, v] of s.accepted) if (now >= v.until) s.accepted.delete(k);
}

/** The entry this deposit belongs to. A full table is swept first; if it is still full, everybody new in this mailbox shares one entry. */
function entryKey(s: Shares, mailboxId: string, ip: string, now: number): string {
  const key = createHmac('sha256', s.key).update(JSON.stringify([mailboxId, networkKeyOf(ip)])).digest('base64');
  const cap = mailboxConfig().rateLimitIpCap;
  if (s.accepted.has(key) || s.accepted.size < cap) return key;
  if (now - s.sweptAt >= SWEEP_EVERY_MS) {
    s.sweptAt = now;
    forget(s, now);
  }
  return s.accepted.size < cap ? key : OVERFLOW + createHmac('sha256', s.key).update(mailboxId).digest('base64');
}

const overHalf = (held: number): boolean => held * 2 > mailboxConfig().mailboxBytesCap;

/** Has this network had its share of this mailbox? `held` = what the mailbox holds before this deposit, `charge` = what the deposit counts for. The sender gets the same refusal as for any other reason. */
export function mailboxShareUsedUp(mailboxId: string, held: number, charge: number, ip: string, now: number): boolean {
  if (!overHalf(held)) return false;
  const cfg = mailboxConfig();
  const s = shares();
  const had = s.accepted.get(entryKey(s, mailboxId, ip, now));
  const bytes = had && now < had.until ? had.bytes : 0;
  return bytes + charge > Math.max(cfg.mailboxBytesCap * SHARE, cfg.maxPayloadBytes);
}

/** After a deposit was accepted, with the same `held` as above. */
export function chargeMailboxShare(mailboxId: string, held: number, charge: number, ip: string, now: number): void {
  if (!overHalf(held)) return;
  const s = shares();
  const key = entryKey(s, mailboxId, ip, now);
  const had = s.accepted.get(key);
  if (had && now < had.until) had.bytes += charge;
  else s.accepted.set(key, { bytes: charge, until: now + DAY_MS });
}

/** Drop what is older than a day (forget-expired.ts, once a minute). */
export function forgetExpiredShares(now: number): void {
  if (globalThis.__mailboxShares) forget(globalThis.__mailboxShares, now);
}

/** Test seams. */
export function mailboxShareSize(): number {
  return globalThis.__mailboxShares?.accepted.size ?? 0;
}
export function resetMailboxShares(): void {
  globalThis.__mailboxShares = undefined;
}
