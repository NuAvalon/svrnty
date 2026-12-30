// src/lib/carrier/carrier-binding.ts
// The carrier's way out for ONE owner: the ports createCarrierTransport needs, and the size the relay stores for each cell.
//
//  • ONLY THE v2 ROAD. routeFor passes the planner's class through; the transport sends nothing but v2 and counts the rest. No gate config = dark = v1.
//  • THE ROUTE IS ASKED TWICE. routeFor plans an empty body only to learn the box (the planner reads, it writes nothing). At the seal the letter itself is
//    planned again, and it is sealed only if that answer is v2 for the very box the transport handed. Never a route remembered from the first ask.
//  • THE LETTER BEHIND THE GATE FRAME, SEALED FOR A v2 BOX: the letter of the cell, framed by the plan built for exactly those bytes, then sealForV2Box.
//    HYBRID ONLY: no ML-KEM key = nothing sealed, never a classical seal.
//  • THEIR KEYS AT EVERY SEAL: the hold is asked first, for every DID on the person's contact rows. Unsettled, a throw or a wrong answer = nothing leaves.
//    NO DID on any row = settled, as Know reads it, but only when the person's four stored keys give exactly the cell's person id (without a DID that id IS
//    the hash of those keys, so there is nothing newer to wait for). Keys that give another id = nothing leaves. The port must throw when it could not read
//    the book or its identity list: an unread list would look like "no DID" for everybody, including a person whose key change waits.
//  • THE SIZE: one fixed envelope length per class, measured over real seals; any other length throws. A seal longer than its class's size is not sent, so a
//    changed seal is a refused send, never a silent undercount of the relay's budget.
//  • Every refusal is a throw: the transport counts it ('seal-error', 'latch-error', 'route-error') and the cell waits. No throw carries a key or a letter.
//
// NOT WIRED: nothing outside tests builds a transport from this yet.

import { sealForV2Box } from '../crypto/living-book-sleeve';
import { routeV2Send, frameFromPlan, type RouteGate, type RoutePorts } from '../sync/v2-send-route';
import type { CarrierTransportDeps } from './carrier-transport';
import { encodeCarrierLetter } from './carrier-letter';
import { derivedIdIfKeyMatches } from '../identity/fingerprint';

/** The person as the owner's book holds them now: their keys and every DID on their contact rows. */
export interface CarrierRecipient {
  publicKeyArmored: string;
  /** ML-KEM-1024 public key (base64). Absent or empty = nothing is sealed. */
  pqKemPublicKey?: string;
  /** ML-DSA-87 public key (base64). With no DID it is one of the four keys that must give the person's id. */
  pqSigPublicKey?: string;
  dids: readonly string[];
}

export interface CarrierBindingPorts {
  /** The person read now, or null when they are not in the book. Throws when the book or its identity list can't be read (never an empty dids for that). */
  recipient(peer: string): Promise<CarrierRecipient | null>;
  /** The store's latch; a throw is passed on (the transport counts latch-error and holds). */
  isLatched(peer: string): Promise<boolean>;
  /** The identity hold: one answer per DID, true = unsettled. */
  keysUnsettled(dids: readonly string[]): Promise<boolean[]>;
  /** The v2 road's gate config. Undefined = dark: every route is v1, which the transport never sends. No default. */
  gate: RouteGate | undefined;
  ports?: RoutePorts;
  /** Test seam: the route helper. */
  route?: (a: Parameters<typeof routeV2Send>[0]) => ReturnType<typeof routeV2Send>;
  /** Test seam: the size table (the real one is CARRIER_ENVELOPE_SIZE). */
  envelopeSizes?: Readonly<Record<number, number>>;
  fetch: CarrierTransportDeps['fetch'];
  relayBase: string;
  now(): number;
  count: CarrierTransportDeps['count'];
  maxPerWindow: number;
  /** How many small cells every window keeps room for (the transport's smallReserveCells). At least 1. No default. */
  smallReserveCells: number;
  /** The relay's byte limit per window. Must hold the largest body plus the reserve (carrierMinBytesPerWindow), else nothing is built. */
  maxBytesPerWindow: number;
  windowMs: number;
  postTimeoutMs: number;
  callBudgetMs: number;
  restMs: number;
  holdMs: number;
}

/**
 * The envelope the relay stores, per sealed cell length: a letter of the cell behind a gate frame, sealed for a v2 box. For the base64 letter each answer was
 * measured on one real seal per class (one recipient); a test pins each answer against a real seal. That the length is fixed per class (min = max over fresh
 * passes, ids and nonces) was measured for the earlier hex letter (3 recipients x 20 seals), not again for this one.
 */
export const CARRIER_ENVELOPE_SIZE: Readonly<Record<number, number>> = Object.freeze({ 348: 3050, 1180: 4530, 8348: 17274 });

/**
 * An upper bound on the largest request body this binding can post: its largest envelope as the blob inside {mailbox_id, blob}. The envelope is JSON text, so
 * writing it as a JSON string at most doubles it (a quote or a backslash gains one backslash; it holds no raw control characters). A test checks it holds a real one.
 */
export function carrierLargestBody(sizes: Readonly<Record<number, number>> = CARRIER_ENVELOPE_SIZE): number {
  const wrapper = new TextEncoder().encode(JSON.stringify({ mailbox_id: 'mbx2_' + '0'.repeat(64), blob: '' })).length;
  return wrapper + 2 * Math.max(...Object.values(sizes));
}

/** The sealed length up to which a cell is small: the letter class. */
export const CARRIER_SMALL_SEALED_MAX = 1180;
/** The same upper bound for the largest SMALL cell's body. */
export function carrierSmallBody(sizes: Readonly<Record<number, number>> = CARRIER_ENVELOPE_SIZE): number {
  return carrierLargestBody(Object.fromEntries(Object.entries(sizes).filter(([n]) => Number(n) <= CARRIER_SMALL_SEALED_MAX)));
}
/** The smallest byte limit this binding accepts: its largest body and, after it, the reserved small bodies. */
export function carrierMinBytesPerWindow(reserve: number, sizes: Readonly<Record<number, number>> = CARRIER_ENVELOPE_SIZE): number {
  return carrierLargestBody(sizes) + reserve * carrierSmallBody(sizes);
}

export function carrierTransportDepsFor(owner: string, p: CarrierBindingPorts): CarrierTransportDeps {
  const route = p.route ?? routeV2Send;
  const sizes = p.envelopeSizes ?? CARRIER_ENVELOPE_SIZE;
  // A limit smaller than the largest body would put that cell off every window, unheard of: refused here, at the start.
  if (!Number.isInteger(p.smallReserveCells) || p.smallReserveCells < 1) throw new Error('the reserve must be at least one small cell');
  if (!Number.isInteger(p.maxBytesPerWindow) || p.maxBytesPerWindow < carrierMinBytesPerWindow(p.smallReserveCells, sizes)) throw new Error('the byte limit cannot hold the largest body and the reserve');
  const storedSize = (sealedLength: number): number => {
    const size = Object.prototype.hasOwnProperty.call(sizes, sealedLength) ? sizes[sealedLength] : undefined;
    if (typeof size !== 'number' || !Number.isInteger(size) || size < sealedLength) throw new Error('no envelope size for this cell length');
    return size;
  };
  return {
    async routeFor(peer) {
      const r = await route({ owner, peer, body: new Uint8Array(0), now: p.now(), gate: p.gate, ports: p.ports });
      return r.kind === 'v2' ? { route: 'v2', mailboxId: r.mailboxId } : { route: r.kind };
    },
    isLatched: (peer) => p.isLatched(peer),
    async sealForBox(cell, box) {
      const to = await p.recipient(cell.peer);
      if (!to) throw new Error('not in the book');
      if (to.dids.length === 0) {
        const id = await derivedIdIfKeyMatches(cell.peer, to.publicKeyArmored, { kem_public_key: to.pqKemPublicKey, sig_public_key: to.pqSigPublicKey });
        if (id !== cell.peer) throw new Error('the keys do not give this person');
      } else {
        const unsettled = await p.keysUnsettled(to.dids);
        if (unsettled.length !== to.dids.length || unsettled.some((u) => u !== false)) throw new Error('keys not settled');
      }
      if (typeof to.pqKemPublicKey !== 'string' || to.pqKemPublicKey.length === 0) throw new Error('no ML-KEM key');
      const letter = encodeCarrierLetter(cell.sealed);
      const plan = await route({ owner, peer: cell.peer, body: letter, now: p.now(), gate: p.gate, ports: p.ports });
      if (plan.kind !== 'v2' || plan.mailboxId !== box) throw new Error('the route changed before the seal');
      const blob = await sealForV2Box(frameFromPlan(plan, letter)(letter), to.publicKeyArmored, to.pqKemPublicKey);
      const bytes = new TextEncoder().encode(blob);
      if (bytes.length > storedSize(cell.sealed.length)) throw new Error('the envelope is longer than its class');
      return bytes;
    },
    fetch: p.fetch,
    relayBase: p.relayBase,
    now: p.now,
    count: p.count,
    maxPerWindow: p.maxPerWindow,
    smallSealedMax: CARRIER_SMALL_SEALED_MAX,
    smallBodyMaxBytes: carrierSmallBody(sizes),
    smallReserveCells: p.smallReserveCells,
    maxBytesPerWindow: p.maxBytesPerWindow,
    windowMs: p.windowMs,
    postTimeoutMs: p.postTimeoutMs,
    callBudgetMs: p.callBudgetMs,
    restMs: p.restMs,
    holdMs: p.holdMs,
    storedSize,
  };
}
