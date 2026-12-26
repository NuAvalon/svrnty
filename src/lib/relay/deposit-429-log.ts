// src/lib/relay/deposit-429-log.ts
// Refused deposits (429) leave a log line naming WHY, so the operator can tell a per-IP rate-limit refusal from a
// mailbox-at-cap one (the depositor gets the SAME response, status, body and headers, for every reason on purpose: route.ts refuseDeposit). The line carries no IP, mailbox id or blob.
//
// VOLUME IS BOUNDED: the first refusal of a reason logs at once, then at most ONE line per reason per LOG_EVERY_MS, however
// many refusals arrive (a flood of the cheapest 429 path must not become a flood of log writes). `count` is the running total
// for that reason, `since_last` the refusals folded into this line. Both are per process and start at 0 on restart.

export type Deposit429Reason = 'rate_limit' | 'mailbox_cap' | 'mailbox_share' | 'disk_full' | 'global_budget' | 'network_budget' | 'owner_rate_limit' | 'replay_cache_full'
  | 'grow_rate_limit' | 'grow_ip_links' | 'grow_full';
// The line names what happened, per reason: the deposit lines are unchanged; the owner routes (queue/ack/claim) say so.
const LINE_PREFIX: Record<Deposit429Reason, string> = {
  rate_limit: 'relay deposit 429',
  mailbox_cap: 'relay deposit 429',
  mailbox_share: 'relay deposit 429',
  disk_full: 'relay deposit 429',
  global_budget: 'relay deposit 429',
  network_budget: 'relay deposit 429',
  owner_rate_limit: 'relay owner 429',
  replay_cache_full: 'relay owner replay-cache full (one-time check skipped)',
  grow_rate_limit: 'relay grow link 429',
  grow_ip_links: 'relay grow link 429',
  grow_full: 'relay grow link 429',
};

export const LOG_EVERY_MS = 60_000;

interface ReasonState {
  count: number;
  sinceLast: number;
  lastLogAt: number | null;
}

declare global {
  // eslint-disable-next-line no-var
  var __deposit429State: Record<Deposit429Reason, ReasonState> | undefined;
}

function state(): Record<Deposit429Reason, ReasonState> {
  if (!globalThis.__deposit429State) globalThis.__deposit429State = {} as Record<Deposit429Reason, ReasonState>;
  return globalThis.__deposit429State;
}
// Lazily per reason, so adding a reason is one line in the union and a state left by an older module version can't crash on it.
function reasonState(reason: Deposit429Reason): ReasonState {
  const all = state();
  return (all[reason] ??= { count: 0, sinceLast: 0, lastLogAt: null });
}

export function logDeposit429(reason: Deposit429Reason, now: number = Date.now()): void {
  const s = reasonState(reason);
  s.count++;
  s.sinceLast++;
  if (s.lastLogAt !== null && now - s.lastLogAt < LOG_EVERY_MS) return;
  console.warn(`${LINE_PREFIX[reason]} reason=${reason} count=${s.count} since_last=${s.sinceLast}`);
  s.sinceLast = 0;
  s.lastLogAt = now;
}

export function resetDeposit429Counts(): void {
  globalThis.__deposit429State = undefined;
}
