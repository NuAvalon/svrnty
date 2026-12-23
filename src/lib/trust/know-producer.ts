// src/lib/trust/know-producer.ts
// The Know PRODUCER: the ONE place that decides what the Know region of a roll frame carries toward one contact in one roll. It returns exactly
// KNOW_REGION_BYTES built by psi-section's encoders (an initiate, a respond or cover), or NO region for a contact who is latched (blocked or
// removed) or whose latch cannot be read: no frame goes to them at all (KN3), so there is nothing to fill.
//
// WHAT DECIDES, in this order, read at BUILD time (nothing is queued from an earlier read):
//   1. the latch (first, before any other port; unknown = no region);
//   2. MUTUAL = a live pass I issued to them AND their outbound row (I can reach their v2 mailbox). Never the pass-exchange display state;
//   3. the reveal set, through inKnowRevealSet only (one shared answer for every Know reveal);
//   4. the candidate set fits in PSI_N; the session port says the pair is not cooling down;
//   5. RESPOND to an initiate of theirs accepted in an EARLIER roll and not past its expiry; else INITIATE when due, or RE-ISSUE an initiate for an
//      open session nobody has answered yet, while it is at most EXPIRY_MAX_AHEAD_ROLLS old (the relay keeps only recent rolls, so an offline peer
//      would miss an initiate that was sent once);
//   6. anything else, any port that fails or answers "unknown", and any build that cannot be stored: COVER, through one code path.
//
// POINTS (TR3): the element for a candidate X is the existing hash-to-point construction (HKDF-SHA256 with the PSI salt and info) over a tagged,
// length-prefixed input that binds the pair (sorted) and the roll: LP(tag) || LP(min fp) || LP(max fp) || u64 roll || LP(X). It never equals the
// old hashFingerprintToPoint(X), and both sides of a pair compute the same element for a shared X. A respond blinds with the INITIATE's roll, so
// both sides hash the same roll. A fresh 32-byte exponent per build; within one roll the SAME bytes are returned through the session port
// (getBuilt before building, putBuilt before returning), and a store that cannot be read or written gives cover for that roll, never a second
// exponent. The exponent goes to the session port (S1c keeps it at rest under its own rules) and never into the region.
//
// Caller bugs THROW (a non-canonical owner, peer or candidate, a roll outside u32 range); everything that depends on state is a region or none.
// PURE apart from the ports: no clock, no network, no storage of its own. Nothing ships that calls it yet.
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { lpStr, u64be } from '../crypto/lp-tlv';
import {
  encodeInitiate,
  encodeRespond,
  encodeCover,
  padToN,
  dummyPoint,
  isAcceptablePoint,
  EXPIRY_MAX_AHEAD_ROLLS,
  KNOW_REGION_BYTES,
  PSI_N,
  SESSION_ID_BYTES,
  SHARE_FIELD_BYTES,
  type Rng,
} from './psi-section';
import { inKnowRevealSet, type RevealSetEdge } from './know-reveal-set';

export const KNOW_ELEMENT_TAG = 'svrnty:know-element:v1';
// The same HKDF salt and info as hashFingerprintToPoint (mutual-trust-sync.ts:67-68). The tag inside the input keeps the two point sets apart.
const PSI_SALT = 'svrnty-psi-v1';
const PSI_POINT_INFO = 'svrnty-psi-point-derivation';
const CANONICAL = /^[0-9a-f]{64}$/;
const SCALAR_BYTES = 32;
const ROLL_MAX = 0xffffffff - EXPIRY_MAX_AHEAD_ROLLS;

/** The production source of randomness for exponents, session ids and cover: the platform CSPRNG. */
export const knowProducerRng: Rng = (n) => crypto.getRandomValues(new Uint8Array(n));

/** What the session store (S1c) says about the pair. `open` = an initiate of mine is out and unanswered since `openedRoll`. */
export type KnowSessionView = { kind: 'none' } | { kind: 'open'; sessionId: Uint8Array; openedRoll: number } | { kind: 'cooling' };

/** An initiate of THEIRS that the receive side accepted: built in roll `roll`, valid through `expiryRoll`. */
export interface PendingInitiate {
  sessionId: Uint8Array;
  roll: number;
  expiryRoll: number;
  points: Uint8Array[];
}

/** What a real build hands to the session store before it is returned. `scalar` is key material: S1c's rules hold it at rest. */
export interface BuiltRegion {
  kind: 'initiate' | 'respond';
  sessionId: Uint8Array;
  roll: number;
  scalar: Uint8Array;
  region: Uint8Array;
  /** The deduped candidate fingerprints this build blinded, in the order blinded. Completion maps a match back through THIS list, never the current reveal set. */
  candidates: string[];
}

export interface KnowSessionPort {
  view: (peer: string) => Promise<KnowSessionView>;
  pendingInitiate: (peer: string) => Promise<PendingInitiate | null>;
  /** The region already built for (peer, roll), or null. A throw = unreadable: cover for this roll. */
  getBuilt: (peer: string, roll: number) => Promise<Uint8Array | null>;
  /** Store a real build. A throw = the build is not used: cover for this roll. */
  putBuilt: (peer: string, rec: BuiltRegion) => Promise<void>;
}

/** Every port is required: there are no defaults. */
export interface KnowProducerPorts {
  /** true = latched, false = not, null (or a throw) = unknown. */
  isLatched: (peer: string) => Promise<boolean | null>;
  /** A live pass I issued to this peer. Anything but true is "no". */
  hasIssuedPass: (peer: string) => Promise<boolean | null>;
  /** Their outbound row (their pass + v2 mailbox) in my store. Anything but true is "no". */
  hasOutboundRow: (peer: string) => Promise<boolean | null>;
  session: KnowSessionPort;
  rng: Rng;
}

export interface KnowBuildInput {
  owner: string;
  peer: string;
  roll: number;
  /** The peer's edge (contactRecordToEdge), read for the reveal set only. */
  peerEdge: RevealSetEdge;
  /** The fingerprints this owner may reveal through Know this roll (the caller's reveal-set list). */
  candidates: readonly string[];
  /** The pair is due for a new exchange (the schedule is the caller's). */
  due: boolean;
}

export type KnowBuild = { kind: 'none'; reason: 'latched' | 'latch-unknown' } | { kind: 'region'; region: Uint8Array };

type Plan = { kind: 'cover' } | { kind: 'initiate'; sessionId: Uint8Array | null } | { kind: 'respond'; pending: PendingInitiate };
const COVER: Plan = { kind: 'cover' };

/** The element's input: LP(tag) || LP(min fp) || LP(max fp) || u64 roll || LP(X). Exported for the tests that pin its shape. */
export function knowElementInput(fpA: string, fpB: string, roll: number, x: string): Uint8Array {
  const [lo, hi] = fpA < fpB ? [fpA, fpB] : [fpB, fpA];
  return concatBytes(lpStr(KNOW_ELEMENT_TAG), lpStr(lo), lpStr(hi), u64be(roll), lpStr(x));
}

/** The Know element for candidate X between the pair (fpA, fpB) in `roll`: a raw 32-byte u-coordinate, no clamp (as hashFingerprintToPoint). */
export function knowElement(fpA: string, fpB: string, roll: number, x: string): Uint8Array {
  return hkdf(sha256, knowElementInput(fpA, fpB, roll, x), utf8ToBytes(PSI_SALT), utf8ToBytes(PSI_POINT_INFO), 32);
}

function blind(scalar: Uint8Array, point: Uint8Array): Uint8Array {
  const out = x25519.getSharedSecret(scalar, point);
  if (!isAcceptablePoint(out)) throw new Error('know-producer: a refused point');
  return out;
}

function checkInput(a: KnowBuildInput): void {
  if (!a || typeof a !== 'object') throw new Error('know-producer: no input');
  if (typeof a.owner !== 'string' || !CANONICAL.test(a.owner)) throw new Error('know-producer: the owner is not a canonical durable id');
  if (typeof a.peer !== 'string' || !CANONICAL.test(a.peer)) throw new Error('know-producer: the peer is not a canonical durable id');
  if (!Number.isInteger(a.roll) || a.roll < 0 || a.roll > ROLL_MAX) throw new Error('know-producer: the roll is not a u32 with room for the expiry');
  if (!Array.isArray(a.candidates) || a.candidates.some((c) => typeof c !== 'string' || !CANONICAL.test(c))) throw new Error('know-producer: a candidate is not a canonical durable id');
  if (typeof a.due !== 'boolean') throw new Error('know-producer: due must be a boolean');
}

function checkPorts(p: KnowProducerPorts): void {
  const s = p?.session;
  if (!p || typeof p.isLatched !== 'function' || typeof p.hasIssuedPass !== 'function' || typeof p.hasOutboundRow !== 'function' || typeof p.rng !== 'function'
    || !s || typeof s.view !== 'function' || typeof s.pendingInitiate !== 'function' || typeof s.getBuilt !== 'function' || typeof s.putBuilt !== 'function') {
    throw new Error('know-producer: every port is required; there are no defaults');
  }
}

async function choose(a: KnowBuildInput, p: KnowProducerPorts): Promise<Plan> {
  try {
    if ((await p.hasIssuedPass(a.peer)) !== true) return COVER;
    if ((await p.hasOutboundRow(a.peer)) !== true) return COVER;
    if (!inKnowRevealSet(a.peerEdge)) return COVER;
    if (new Set(a.candidates).size > PSI_N) return COVER;
    const view = await p.session.view(a.peer);
    if (view.kind === 'cooling') return COVER;
    const pending = await p.session.pendingInitiate(a.peer);
    // The age bound is checked HERE, not left to the port's expiryRoll: an initiate older than EXPIRY_MAX_AHEAD_ROLLS is never answered.
    const pendingAge = pending ? a.roll - pending.roll : -1;
    if (pending && pendingAge > 0 && pendingAge <= EXPIRY_MAX_AHEAD_ROLLS && a.roll <= pending.expiryRoll) return { kind: 'respond', pending };
    if (view.kind === 'open') {
      const age = a.roll - view.openedRoll;
      return age >= 0 && age <= EXPIRY_MAX_AHEAD_ROLLS ? { kind: 'initiate', sessionId: view.sessionId } : COVER;
    }
    return a.due ? { kind: 'initiate', sessionId: null } : COVER;
  } catch {
    return COVER;
  }
}

/** Build (or reuse) a real region. null = use cover for this roll. */
async function realRegion(a: KnowBuildInput, p: KnowProducerPorts, plan: Exclude<Plan, { kind: 'cover' }>): Promise<Uint8Array | null> {
  let cached: Uint8Array | null;
  try {
    cached = await p.session.getBuilt(a.peer, a.roll);
  } catch {
    return null;
  }
  if (cached) return cached instanceof Uint8Array && cached.length === KNOW_REGION_BYTES ? cached.slice() : null;
  const scalar = p.rng(SCALAR_BYTES);
  try {
    const candidates = [...new Set(a.candidates)];
    const shareField = p.rng(SHARE_FIELD_BYTES);
    const expiryRoll = a.roll + EXPIRY_MAX_AHEAD_ROLLS;
    let rec: BuiltRegion;
    if (plan.kind === 'respond') {
      const { pending } = plan;
      if (!Array.isArray(pending.points) || pending.points.length !== PSI_N) return null;
      const own = padToN(candidates.map((x) => blind(scalar, knowElement(a.owner, a.peer, pending.roll, x))), p.rng);
      const reblinded = pending.points.map((pt) => {
        if (!isAcceptablePoint(pt)) throw new Error('know-producer: a refused point from the peer');
        return blind(scalar, pt);
      });
      const region = encodeRespond({ sessionId: pending.sessionId, expiryRoll, shareField, own, reblinded });
      rec = { kind: 'respond', sessionId: pending.sessionId.slice(), roll: a.roll, scalar: scalar.slice(), region, candidates: [...candidates] };
    } else {
      const own = padToN(candidates.map((x) => blind(scalar, knowElement(a.owner, a.peer, a.roll, x))), p.rng);
      const filler = Array.from({ length: PSI_N }, () => dummyPoint(p.rng));
      const sessionId = plan.sessionId ?? p.rng(SESSION_ID_BYTES);
      const region = encodeInitiate({ sessionId, expiryRoll, shareField, own, filler });
      rec = { kind: 'initiate', sessionId: sessionId.slice(), roll: a.roll, scalar: scalar.slice(), region, candidates: [...candidates] };
    }
    await p.session.putBuilt(a.peer, rec);
    return rec.region.slice();
  } catch {
    return null;
  } finally {
    scalar.fill(0);
  }
}

function coverRegion(roll: number, rng: Rng): Uint8Array {
  return encodeCover({
    sessionId: rng(SESSION_ID_BYTES),
    expiryRoll: roll + EXPIRY_MAX_AHEAD_ROLLS,
    shareField: rng(SHARE_FIELD_BYTES),
    filler: Array.from({ length: 2 * PSI_N }, () => dummyPoint(rng)),
  });
}

/** The Know region toward `peer` in `roll`, or no region at all for a latched (or latch-unknown) peer. */
export async function buildKnowRegion(a: KnowBuildInput, p: KnowProducerPorts): Promise<KnowBuild> {
  checkInput(a);
  checkPorts(p);
  let latched: boolean | null;
  try {
    latched = await p.isLatched(a.peer);
  } catch {
    latched = null;
  }
  if (latched === true) return { kind: 'none', reason: 'latched' };
  if (latched !== false) return { kind: 'none', reason: 'latch-unknown' };
  const plan = await choose(a, p);
  const real = plan.kind === 'cover' ? null : await realRegion(a, p, plan);
  return { kind: 'region', region: real ?? coverRegion(a.roll, p.rng) };
}
