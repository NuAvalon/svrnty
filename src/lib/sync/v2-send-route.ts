// src/lib/sync/v2-send-route.ts
// The SITE-FACING v2 route helper, DARK: the ONE place a send site asks "which way does this message go", and the ONLY caller of planV2Send (pinned). It owns every rule a site must not get
// wrong, so no site can:
//   - dark: no gate config, or the live flag false (it is a constant false) -> v1 with ZERO reads (no store read, no latch query, the real ports are not even loaded);
//   - a classical owner or a keyless / legacy peer (not a durable id at all) -> v1: they have no v2 and cannot be latched, and this is an explicit, tested decision made here once;
//   - a TYPO of a canonical id (it trims and lower-cases to 64 hex but is not that) THROWS: a caller bug, never v1, so a typo of a blocked person's id cannot slip past the latch;
//   - the planner's routes map 1:1 (v2 -> v2, v1-no-pass -> v1, none-latched -> blocked, hold -> hold);
//   - ANY planner THROW (a locked store, bad arguments, a frame builder failing, the real ports failing to load) -> hold 'planner-threw', NEVER v1.
// A note send asks twice (a pre-flight before the ratchet, then with the signed bytes); sameRouteClass says whether the two answers are the same class, and a site HOLDS when they are not:
// the path is chosen once per message, never switched mid-message. The clock arrives as `now`; nothing here reads one, sends a request or logs.
import { isMailboxV2Live, type V2GateConfig } from './mailbox-v2-transport';
import { planV2Send, isCanonicalPeerId, type V2SendDeps } from './v2-send-plan';

export type RoutePorts = V2SendDeps;
export type RouteGate = V2GateConfig;

export interface RouteArgs {
  owner: string;
  peer: string;
  body: Uint8Array;
  now: number;
  /** The explicit gate config. Absent = dark. There is no default. */
  gate: V2GateConfig | undefined;
  /** The store, latch and nonce ports. Absent = the real ones (loaded lazily, and only when a v2 route is really being decided). */
  ports?: RoutePorts;
}

export type SiteRoute =
  | { kind: 'v2'; mailboxId: string; plaintext: Uint8Array }
  | { kind: 'v1' }
  | { kind: 'blocked' }
  | { kind: 'hold'; reason: 'latch-unknown' | 'store-unreadable' | 'bad-config' | 'planner-threw' };

const looksCanonical = (x: unknown): boolean => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x.trim().toLowerCase());

/** The real ports. The store is imported LAZILY: a dark or headless send never loads it. */
async function realPorts(owner: string): Promise<RoutePorts> {
  const store = await import('@/lib/identity/client-store');
  return { readOutbound: (o) => store.readOutboundGatePasses(o), isLatched: (p) => store.isPeerLatched(owner, p) };
}

async function routeWith(a: RouteArgs, live: boolean): Promise<SiteRoute> {
  if (!live || !a.gate) return { kind: 'v1' };
  const { owner, peer } = a;
  for (const [what, id] of [['owner', owner], ['peer', peer]] as const) {
    if (!isCanonicalPeerId(id) && looksCanonical(id)) throw new Error(`the ${what} is a typo of a canonical durable id (not 64 lower-case hex as given): a caller bug, never v1`);
  }
  if (!isCanonicalPeerId(owner) || !isCanonicalPeerId(peer)) return { kind: 'v1' };
  try {
    const ports = a.ports ?? (await realPorts(owner));
    const r = await planV2Send({ owner, peer, body: a.body, now: a.now, config: a.gate, deps: ports });
    if (r.route === 'v2') return { kind: 'v2', mailboxId: r.mailboxId, plaintext: r.plaintext };
    if (r.route === 'v1-no-pass') return { kind: 'v1' };
    if (r.route === 'none-latched') return { kind: 'blocked' };
    return { kind: 'hold', reason: r.reason };
  } catch {
    return { kind: 'hold', reason: 'planner-threw' };
  }
}

export function routeV2Send(a: RouteArgs): Promise<SiteRoute> {
  return routeWith(a, isMailboxV2Live());
}

/** TESTS ONLY: the route helper with the live flag forced, so a test can reach the v2 paths (the production flag is a constant false). No shipped file references this. */
export function _routeV2SendWithLiveForTests(a: RouteArgs, live: boolean): Promise<SiteRoute> {
  return routeWith(a, live);
}

/**
 * Are the pre-flight and the real call the SAME route class? v1 and v1, or v2 and v2 with the same mailbox id. Anything else (v2 then v1, v1 then v2, a changed id, blocked, hold) is NOT
 * the same, and the site HOLDS: it never switches path mid-message.
 */
export function sameRouteClass(a: SiteRoute, b: SiteRoute): boolean {
  if (a.kind === 'v1' && b.kind === 'v1') return true;
  if (a.kind === 'v2' && b.kind === 'v2') return a.mailboxId === b.mailboxId;
  return false;
}

/** The `frame` a seal is handed for a v2 plan: it checks that it receives EXACTLY the bytes the plan was built from, then returns the plan's plaintext. */
export function frameFromPlan(plan: { plaintext: Uint8Array }, plannedBody: Uint8Array): (body: Uint8Array) => Uint8Array {
  return (body) => {
    if (body.length !== plannedBody.length || !body.every((x, i) => x === plannedBody[i])) throw new Error('the bytes to seal are not the bytes the v2 plan was built from');
    return plan.plaintext;
  };
}
