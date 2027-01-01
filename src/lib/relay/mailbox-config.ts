// src/lib/relay/mailbox-config.ts
// Per-operator POLICY for the return-channel mailbox — read from env, NEVER hardcoded literals.
//
// Joint design §5.1 + Invariant 8 (no protocol fork
// managed-vs-self-host): the numbers below are the svrnty.is DEFAULT profile, NOT protocol
// constants. A family relay runs the SAME image with different env (door-wide-open); a community
// relay gates to members. Hardcoding svrnty.is's profile would fork the image in practice.
//
// Read per-call (cheap env lookups) so tooling — e.g. an on-demand TTL hook — can shorten a
// value for one run without a rebuild.

import { RELAY_ENVELOPE_HOLD_MS } from './relay-hold';

function intEnv(name: string, def: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return def;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : def;
}

function boolEnv(name: string, def: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return def;
  return raw === 'true' || raw === '1';
}

export interface MailboxConfig {
  /** Most envelopes one mailbox may hold → 429 at-cap. 0, the default = no count: the bytes below are the limit, and every envelope is charged at least LETTER_MIN_BYTES of them (mailbox-store.ts). */
  cap: number;
  /** Per-envelope TTL backstop GC in ms (ack-delete is primary; an on-demand hook shortens this). */
  envelopeTtlMs: number;
  /** Opaque blob size cap in bytes. */
  maxPayloadBytes: number;
  /** Per-IP deposit rate ceiling within the window. */
  rateLimitMax: number;
  /** Bytes one IP may hand in within the same window, asked per deposit: one that no longer fits is refused, a smaller one still goes. Never less than one deposit of the largest size. */
  rateLimitBytes: number;
  rateLimitWindowMs: number;
  /** Owner-auth (signed poll/ack) freshness window in ms — bounds replay of a captured request. */
  ownerAuthWindowMs: number;
  /**
   * Per-IP ceiling on the OWNER routes (queue / ack / claim) within ownerRateLimitWindowMs, checked before any decode or verify.
   * NOT the deposit budget: a browser polls every 1.5 s when active and every 0.35 s in a burst (live-book-poll.ts), and several
   * clients can share one IP (a household NAT, the fleet host), so 10/min would lock real owners out. 300/min (5/s) covers an
   * active tab in burst plus a few idle clients behind one address.
   */
  ownerRateLimitMax: number;
  ownerRateLimitWindowMs: number;
  /** Most distinct IPs the owner-route limiter tracks; past it (after a sweep) new IPs share one overflow bucket. */
  ownerRateLimitIpCap: number;
  /** Most live (mailbox_id, nonce) entries in the owner replay cache; when full (after a sweep) the one-time check is skipped and logged. */
  replayCacheMax: number;
  /**
   * Whether the owner routes (queue / ack) accept v2 (mbx2_) mailboxes. Default false: no client signs v2 yet, and a v2 owner verify
   * is the costliest request an attacker can send, so until clients move to it these routes refuse v2 with the uniform non-owner 401,
   * before any decode or signature check. Deposits to a v2 id are unaffected. A v2 request that verifies is used up, as in v1 (owner-replay-cache.ts).
   */
  ownerV2Enabled: boolean;
  /** Open connections to a mailbox (live-streams.ts). Default false. Also off while either wait below is unset: that wait is a choice, not a default. */
  liveEnabled: boolean;
  /** The random wait between a stored letter and the "look" it causes, in ms. Shorter = livelier, longer = harder to match a letter to an address. 0 = not chosen. */
  liveWaitMinMs: number;
  liveWaitMaxMs: number;
  /** Most connections this process holds at once, over everybody: a mailbox costs a stranger nothing, so the limits per mailbox and address don't protect the memory. */
  liveMax: number;
  /**
   * §5.1 LAUNCH seam: when true (svrnty.is nursery profile), mailbox CREATION is gated behind an
   * explicit owner-claim carrying an invite_token+chain. That claim machinery lands WITH the invite
   * system (launch hardening) and is deliberately NOT retrofitted into the 9/10 build.
   * Default false = door-open lazy-create-on-deposit (demo/family profile).
   */
  inviteRequired: boolean;
  /** L4: refuse NEW deposits (429) once the relay's data filesystem is at least this % used. Polls/acks never refused. */
  diskWatermarkPct: number;
  /** Bytes one mailbox may hold. Same 429 as the count cap. */
  mailboxBytesCap: number;
  /** Most deposit addresses tracked at once. Past it, expired ones are swept, then new ones share one overflow bucket. */
  rateLimitIpCap: number;
  /** Accepted deposit bytes per rate-limit window, across every address and mailbox. 0 = derive it from this disk (deposit-budget.ts). */
  globalDepositBytesPerWindow: number;
}

export function mailboxConfig(): MailboxConfig {
  return {
    cap: intEnv('RELAY_MAILBOX_CAP', 0),
    envelopeTtlMs: intEnv('RELAY_ENVELOPE_TTL_MS', RELAY_ENVELOPE_HOLD_MS),
    maxPayloadBytes: intEnv('RELAY_MAX_PAYLOAD_BYTES', 64 * 1024),
    rateLimitMax: intEnv('RELAY_RATE_LIMIT_MAX', 120),
    rateLimitBytes: Math.max(intEnv('RELAY_RATE_LIMIT_BYTES', 640 * 1024), intEnv('RELAY_MAX_PAYLOAD_BYTES', 64 * 1024)),
    rateLimitWindowMs: intEnv('RELAY_RATE_LIMIT_WINDOW_MS', 60_000),
    ownerAuthWindowMs: intEnv('RELAY_OWNER_AUTH_WINDOW_MS', 60_000),
    ownerRateLimitMax: intEnv('RELAY_OWNER_RATE_LIMIT_MAX', 300),
    ownerRateLimitWindowMs: intEnv('RELAY_OWNER_RATE_LIMIT_WINDOW_MS', 60_000),
    ownerRateLimitIpCap: intEnv('RELAY_OWNER_RATE_LIMIT_IP_CAP', 50_000),
    replayCacheMax: intEnv('RELAY_REPLAY_CACHE_MAX', 100_000),
    ownerV2Enabled: boolEnv('RELAY_OWNER_V2_ENABLED', false),
    liveEnabled: boolEnv('RELAY_LIVE_ENABLED', false),
    liveWaitMinMs: intEnv('RELAY_LIVE_WAIT_MIN_MS', 0),
    liveWaitMaxMs: intEnv('RELAY_LIVE_WAIT_MAX_MS', 0),
    liveMax: intEnv('RELAY_LIVE_MAX', 2_000),
    inviteRequired: boolEnv('INVITE_REQUIRED', false),
    diskWatermarkPct: Math.min(intEnv('RELAY_DISK_WATERMARK_PCT', 80), 100),
    mailboxBytesCap: intEnv('RELAY_MAILBOX_BYTES_CAP', 128 * 1024 * 1024),
    rateLimitIpCap: intEnv('RELAY_RATE_LIMIT_IP_CAP', 50_000),
    globalDepositBytesPerWindow: intEnv('RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW', 0),
  };
}

/** Share links (grow-store.ts, grow-limits.ts): how many this relay holds, and what one address or network may hold once a place is more than half full. How long one lives is NOT a setting. */
export interface GrowConfig {
  /** Most links held at once, in the file and in memory each. Past it new ones are refused (429); none is removed. */
  maxLinks: number;
  /** Most bytes of encrypted cards in the file. Same refusal. */
  maxBytes: number;
  /** Most bytes in memory, for the links that are not kept. Same refusal. */
  maxMemoryBytes: number;
  /** The shares. They count only while a place is more than half full, and only links created since this process started. A network is an IPv4 /24 or an IPv6 /48. */
  maxLinksPerIp: number;
  maxLinksPerNetwork: number;
  maxBytesPerIp: number;
  maxBytesPerNetwork: number;
  maxMemoryBytesPerIp: number;
  maxMemoryBytesPerNetwork: number;
  createRateMax: number;
  createRateWindowMs: number;
}

export function growConfig(): GrowConfig {
  return {
    maxLinks: intEnv('GROW_MAX_LINKS', 20_000),
    maxBytes: intEnv('GROW_MAX_BYTES', 512 * 1024 * 1024),
    maxMemoryBytes: intEnv('GROW_MAX_MEMORY_BYTES', 64 * 1024 * 1024),
    maxLinksPerIp: intEnv('GROW_MAX_LINKS_PER_IP', 50),
    maxLinksPerNetwork: intEnv('GROW_MAX_LINKS_PER_NETWORK', 200),
    maxBytesPerIp: intEnv('GROW_MAX_BYTES_PER_IP', 2 * 1024 * 1024),
    maxBytesPerNetwork: intEnv('GROW_MAX_BYTES_PER_NETWORK', 8 * 1024 * 1024),
    maxMemoryBytesPerIp: intEnv('GROW_MAX_MEMORY_BYTES_PER_IP', 512 * 1024),
    maxMemoryBytesPerNetwork: intEnv('GROW_MAX_MEMORY_BYTES_PER_NETWORK', 2 * 1024 * 1024),
    createRateMax: intEnv('GROW_CREATE_RATE_MAX', 10),
    createRateWindowMs: intEnv('GROW_CREATE_RATE_WINDOW_MS', 60_000),
  };
}
