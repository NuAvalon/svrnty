// src/lib/messaging/ring/ring-reducer.ts
// Tier-1 ring membership reducer — the LOCAL view of a ring, built exclusively from witnessed
// ring_delta_v1 claims (spec §3.3), review #836 ROUND-2.
//
// ROUND-2 ARCHITECTURE — validity and effect are SEPARATE, and neither can pull the other down:
//
//   VALIDITY is a property of the delta plus its named parents only: form and signature check
//   out, every parent digest is itself held as a valid delta, the epoch follows from the
//   parents (0 parentless, else 1 + max), the ack/genesis bindings hold, and — round 7 — the
//   issuer is causally introduced in the valid history BELOW the delta. Introduction is evidence
//   carried by the ancestry itself: the creator root introduces the creator, a creator-signed
//   grant is appointment evidence, and an invite by the creator or somebody with that
//   appointment evidence below it introduces its subject. Power itself is effect, never validity. A parent counts as held once ITS form and
//   signature check out — even if its issuer is not my contact: ADMISSION DECIDES EFFECT, NEVER VALIDITY. Because validity never looks at
//   what else the receiver holds, honest concurrent issuance at one epoch cannot wedge anyone —
//   the round-1 failure the review measured.
//
//   EFFECT is a deterministic function of the whole SET of valid deltas (locally admission-
//   filtered, per §3.3's admitted-edge authorization) — NEVER of arrival order and never of the
//   issuer's references alone. The whole set is re-reduced from scratch whenever it changes:
//   order-independence is the construction, not a property to be defended case by case. The
//   rules (the review's two halves and Peter's admin rule):
//     • exactly one genesis — the parentless join_ack — binds the creator; zero is pending,
//       two is a fork, and neither admits anyone.
//     • admins invite and remove members; the creator is the first admin and grants more;
//       ordinary members only leave. Removal OF an admin is one seam (mayRemoveAdmin) that
//       refuses everything until Peter rules — the acyclic rule is separate from the void rule
//       (Archie+Flint round-2 correction: voiding either side of a mutual admin-removal gives a
//       different group, so correctness needs the separate acyclic guarantee, not just voiding).
//     • a removal CONCURRENT with an invite/join_ack (neither references the other) WINS.
//       Only a fresh invite that references the removal, from a live member, brings someone back.
//     • THE VOID RULE: everything a removed member signs has no effect unless the removal names
//       it as already seen (it sits in the removal's ancestry) — kicks and grants included —
//       or unless a re-introduction that itself references the removal shields it. An honest
//       last act the remover had not seen is void too; the scan reports it as not-applied.
//     • nobody removes the creator.

import {
  RingDeltaV1,
  RingDeltaVerifier,
  RING_LABEL_MAX_BYTES,
  RING_RANDOM_HEX_RE,
  deriveRingIdLocal,
  ringDeltaDigestHex,
  verifyRingDelta,
} from './ring-delta';

/** The waiting shelf is bounded — a valid signature is cheap to mint. Caps are per-issuer and
 *  total; overflow is REPORTED AS DROPPED so the caller can refetch (review #836 round-2 N4). */
export const WAITING_CAP_PER_ISSUER = 64;
export const WAITING_CAP_TOTAL = 256;
/** Cost C first bound: valid deltas per issuer are capped, so one contact cannot push unlimited
 *  recompute cost. Incremental ancestry is the real answer; this holds the phone line until then.
 *  NAMED LIMIT: below this cap the ring is order-independent. At the cap the trilemma is explicit:
 *  monotone no-eviction, a finite per-issuer share, and identical cap occupancy under every arrival
 *  order cannot all hold. This implementation keeps monotone no-eviction and bounds the divergence
 *  to the flooding issuer's otherwise-unnamed ordinary changes; a change named by somebody else can
 *  still be rescued at the namer's cost, so a removal cannot be wedged merely because the target
 *  flooded their own share first. */
export const VALID_CAP_PER_ISSUER = 1024;
/** Inert over-cap retention is bounded separately; validity cost remains capped by attribution. */
export const CAP_DEFERRED_PER_ISSUER = 64;
export const DROPPED_REPORT_CAP = 256;

const FP_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^[0-9a-f]{64}$/;
const VALID_OPS = new Set(['invite', 'join_ack', 'leave', 'kick', 'meta', 'grant_admin', 'revoke_admin']);
const VALID_EDGES = new Set(['mutual', 'vouched']);

function isWellFormed(delta: RingDeltaV1): { ok: boolean; malformedSelfInvite: boolean } {
  if (!VALID_OPS.has(delta.op)) return { ok: false, malformedSelfInvite: false };
  if (!VALID_EDGES.has(delta.witness?.edge)) return { ok: false, malformedSelfInvite: false };
  if (!FP_RE.test(delta.subject_fp) || !FP_RE.test(delta.issuer_fp)) return { ok: false, malformedSelfInvite: false };
  if (delta.witness?.voucher_fp !== undefined && !FP_RE.test(delta.witness.voucher_fp)) return { ok: false, malformedSelfInvite: false };
  if (!Number.isInteger(delta.epoch) || delta.epoch < 0) return { ok: false, malformedSelfInvite: false };
  if (!Array.isArray(delta.parents) || delta.parents.some((p) => typeof p !== 'string' || !HEX_RE.test(p))) return { ok: false, malformedSelfInvite: false };
  if (delta.witness?.invite_digest !== undefined && !HEX_RE.test(delta.witness.invite_digest)) return { ok: false, malformedSelfInvite: false };
  if (delta.witness?.ring_random !== undefined && !RING_RANDOM_HEX_RE.test(delta.witness.ring_random)) return { ok: false, malformedSelfInvite: false };
  if (delta.witness?.ring_label !== undefined) {
    const label = delta.witness.ring_label;
    if (typeof label !== 'string' || label.length === 0 || new TextEncoder().encode(label).length > RING_LABEL_MAX_BYTES) {
      return { ok: false, malformedSelfInvite: false };
    }
  }
  // kicking yourself is 'leave'; granting/revoking yourself admin is meaningless noise.
  if ((delta.op === 'kick' || delta.op === 'grant_admin' || delta.op === 'revoke_admin') && delta.subject_fp === delta.issuer_fp) return { ok: false, malformedSelfInvite: false };
  if ((delta.op === 'leave' || delta.op === 'join_ack' || delta.op === 'meta') && delta.subject_fp !== delta.issuer_fp) return { ok: false, malformedSelfInvite: false };
  // review #836 round-2 N1: an invite whose subject IS the issuer is malformed — nobody introduces themselves.
  if (delta.op === 'invite' && delta.subject_fp === delta.issuer_fp) return { ok: false, malformedSelfInvite: true };
  return { ok: true, malformedSelfInvite: false };
}

export interface RingMemberState {
  fp: string;
  admit_edge: 'mutual' | 'vouched';
  card_epoch: number;
  voucher_fp?: string;
  since_digest: string;
  removed?: { by: 'leave' | 'kick'; issuer_fp: string; digest: string };
}

export interface RingView {
  ring_id_local: string;
  /** S1: the genesis digest, pinned forever the first time the owner's introduction has effect.
   *  A different genesis is a different ring whatever id it claims; a valid delta whose ancestry
   *  holds any parentless join_ack OTHER than the pinned one has no effect, even alongside it. */
  genesis_digest: string | null;
  /** every form-and-signature-valid delta held, by digest — the validity pool. Includes deltas
   *  whose issuers are not admitted locally: admission decides effect, never validity. */
  pool: Map<string, RingDeltaV1>;
  /** digests whose parents are all in the pool (transitively valid) — recomputed as the pool grows. */
  valid_digests: Set<string>;
  /** digests held but still missing parents — the waiting set. */
  waiting: Map<string, { delta: RingDeltaV1; missing: string[] }>;
  /** over-cap arrivals, bounded per issuer. They stay inert until somebody else's delta names
   *  them as a parent — round-4 cap rule (b): once named, they count against the namer. The mark
   *  remains after activation so the attribution survives later recomputes. */
  cap_deferred: Set<string>;
  /** Who pays for themselves (shareOf). The ring's members; before my own answer, the members an observer would see. Never shown, never spoken to. */
  payers: Map<string, RingMemberState>;
  /** deterministic cost attribution for the currently valid set, including adopted deferred
   *  deltas charged to their namer. Intake uses this, not the issuer field alone, so adoption
   *  really consumes the namer's future share. */
  cost_shares: Map<string, number>;
  /** waiting deltas dropped because the shelf was full — reported so the caller can refetch (N4).
   *  Bounded; dropped_count is the total ever reported. */
  dropped: Array<{ digest: string; op: string; issuer_fp: string }>;
  dropped_count: number;
  /** count only, never content — a forged or malformed delta is not even held. */
  rejected_count: number;
  /** the effect cache — recomputed from the whole valid set whenever it changes. */
  effect: EffectState;
}

export interface EffectState {
  /** MY local list after contact/blocking subtraction. Never use this to decide whether a delta
   *  belongs to the ring: blocking a stranger-admin must not make their later removals undeliverable. */
  members: Map<string, RingMemberState>;
  /** the contact-independent ring list before step-2 local subtraction, including removal
   *  tombstones. Intake uses THIS for the 'in the ring' holding test. */
  ring_members: Map<string, RingMemberState>;
  admins: Set<string>;
  creator_fp: string | null;
  /** the genesis this effect settled on — the view pins it the first time the owner's
   *  introduction has effect, and nothing ever moves it again (round-3 S1). */
  genesis_digest: string | null;
  /** whether the ring counts the local viewer as a current member; being kicked remains a local
   *  view exception, but leaving or never validly joining does not. */
  self_in: boolean;
  /** digests that actually DID something — intake distinguishes applied from valid-no-effect
   *  honestly (round-3 Q3). */
  effective: Set<string>;
  /** S4: the void fixed-point always settles on honest sets. False means the cap was hit — a bug,
   *  not an outcome; members are emptied (send to nobody) and the state must be shown. */
  settled: boolean;
  /** 'pending' = no genesis yet; 'fork' = competing geneses — surfaced, never auto-resolved. */
  genesis_state: 'ok' | 'pending' | 'fork';
  /** how an unpinned genesis was chosen. Only an own-ack choice may become the permanent pin;
   *  observer mode is a read-only repair view and must not fossilize into participation state. */
  genesis_binding: 'own-ack' | 'observer' | 'none';
  /** valid deltas the void rule silenced — issuer removed and the removal did not name them.
   *  Reported honestly (N4 surface): an honest last act the remover had not seen shows here,
   *  so a kick that therefore did not apply is visible to the remaining admins. */
  voided: Array<{ digest: string; op: string; issuer_fp: string; subject_fp: string }>;
  /** highest epoch among valid deltas — display/consistency use only, never a validity input. */
  epoch: number;
}

export interface RingReducerPorts {
  verify: RingDeltaVerifier;
  /** the LOCAL admission oracle — is this fingerprint admitted in my own address book right now?
   *  Round-4: this NEVER decides ring validity or power; it only shortens my local list. */
  isAdmitted: (fp: string) => boolean;
  /** local block oracle — blocking subtracts from my list, never adds or changes ring power. */
  isBlocked?: (fp: string) => boolean;
  /** my own fingerprint — self-claims are locally authoritative. */
  selfFp: string;
}

type DroppedEntry = { digest: string; op: string; issuer_fp: string };

function reportDropped(view: RingView, entries: DroppedEntry[]): Pick<RingView, 'dropped' | 'dropped_count'> {
  const dropped_count = view.dropped_count + entries.length;
  const dropped = [...view.dropped, ...entries].slice(-DROPPED_REPORT_CAP);
  return { dropped, dropped_count };
}

export function emptyRingView(ringIdLocal: string): RingView {
  return {
    ring_id_local: ringIdLocal,
    genesis_digest: null,
    pool: new Map(),
    valid_digests: new Set(),
    waiting: new Map(),
    cap_deferred: new Set(),
    payers: new Map(),
    cost_shares: new Map(),
    dropped: [],
    dropped_count: 0,
    rejected_count: 0,
    effect: {
      members: new Map(),
      ring_members: new Map(),
      admins: new Set(),
      creator_fp: null,
      genesis_digest: null,
      self_in: false,
      effective: new Set(),
      settled: true,
      genesis_state: 'pending',
      genesis_binding: 'none',
      voided: [],
      epoch: 0,
    },
  };
}

export type ReduceOutcome =
  | { kind: 'applied'; delta: RingDeltaV1 }
  | { kind: 'valid-no-effect'; delta: RingDeltaV1 }
  | { kind: 'duplicate'; delta: RingDeltaV1 }
  | { kind: 'waiting'; delta: RingDeltaV1; missing: string[] }
  | { kind: 'dropped'; delta: RingDeltaV1; missing: string[] }
  | { kind: 'rejected'; reason: 'bad-signature' | 'wrong-ring' | 'malformed' };

// ---------------------------------------------------------------------------------------------
// validity
// ---------------------------------------------------------------------------------------------

/** The epoch-consistency half of validity: epoch follows from the parents exactly. */
function epochFollows(delta: RingDeltaV1, pool: Map<string, RingDeltaV1>): boolean {
  if (delta.parents.length === 0) return delta.epoch === 0;
  let maxParent = -1;
  for (const p of delta.parents) {
    const parent = pool.get(p);
    if (!parent) return false; // missing parents are the waiting case, never validity
    maxParent = Math.max(maxParent, parent.epoch);
  }
  return delta.epoch === maxParent + 1;
}

/** The join_ack binding: a non-genesis ack answers exactly one invite — digest-carried, present
 *  in parents, and actually an invite of the ack's subject. The genesis shape (parentless,
 *  digestless) is the ONLY exception. */
function ackBindingHolds(delta: RingDeltaV1, pool: Map<string, RingDeltaV1>): boolean {
  if (delta.op !== 'join_ack') return true;
  if (delta.witness.invite_digest === undefined) return delta.parents.length === 0;
  if (!delta.parents.includes(delta.witness.invite_digest)) return false;
  const invite = pool.get(delta.witness.invite_digest);
  return !!invite && invite.op === 'invite' && invite.subject_fp === delta.subject_fp;
}

/** round-4 item 1(a): a parentless join_ack is a beginning only when the ring id really commits
 *  to its signer. The check is self-contained: the first change carries the label and random value,
 *  and validity refuses a forged beginning even before effect computation. */
function genesisBindingHolds(delta: RingDeltaV1): boolean {
  if (delta.op !== 'join_ack' || delta.parents.length !== 0) return true;
  const label = delta.witness.ring_label;
  const random = delta.witness.ring_random;
  if (
    typeof label !== 'string' ||
    label.length === 0 ||
    new TextEncoder().encode(label).length > RING_LABEL_MAX_BYTES ||
    typeof random !== 'string' ||
    !RING_RANDOM_HEX_RE.test(random)
  ) return false;
  return deriveRingIdLocal(label, delta.issuer_fp, random) === delta.ring_id_local;
}

/** Who the history BELOW a change introduced as evidence: the creator, whoever the creator
 * appointed, and whoever an invitation introduced while that appointment evidence was below the
 * invitation. This is deliberately a causal evidence relation, not the whole-set effect relation:
 * validity must never be stricter than effect, or effect can admit somebody whose own answer
 * cannot validate. Later revocation/removal decides effect and voiding, never this evidence test. */

interface Introduced { people: Set<string> }
const introducedCache = new WeakMap<RingDeltaV1, Introduced>();
const ancestryCache = new WeakMap<RingDeltaV1, Set<string>>();
/** Transitive parent digests of one pooled delta. Parents are immutable digest references, so this
 *  is cacheable by object identity; validity is asked only after the relevant parents are valid. */
function ancestryWalk(d: RingDeltaV1, pool: Map<string, RingDeltaV1>): { set: Set<string>; complete: boolean } {
  const hit = ancestryCache.get(d); if (hit) return { set: hit, complete: true };
  const out = new Set<string>(); let complete = true; const todo = [...d.parents];
  while (todo.length > 0) {
    const p = todo.pop()!; if (out.has(p)) continue; out.add(p);
    const q = pool.get(p); if (!q) { complete = false; continue; }
    const known = ancestryCache.get(q); if (known) { for (const x of known) out.add(x); } else todo.push(...q.parents);
  }
  if (complete) ancestryCache.set(d, out);
  return { set: out, complete };
}
function ancestryDigests(d: RingDeltaV1, pool: Map<string, RingDeltaV1>): Set<string> {
  return ancestryWalk(d, pool).set;
}
/** Appointment evidence below one invitation. This is deliberately NOT current power: validity
 *  must never be stricter than effect, or effect can admit somebody whose own answer cannot
 *  validate (round-8 G1). Revocation/leave consequences belong to effect and voiding. An inviter
 *  who omits the revocation can therefore still introduce evidence; bounding that resource cost is
 *  the separate open G4 budget question. */
function causalAdminPowerBelow(fp: string, act: RingDeltaV1, pool: Map<string, RingDeltaV1>): boolean {
  const anc = ancestryDigests(act, pool);
  let creator: string | null = null;
  for (const hex of [...anc].sort()) {
    const q = pool.get(hex);
    if (q?.parents.length === 0 && q.op === 'join_ack') { creator = q.issuer_fp; break; }
  }
  if (!creator) return false;
  if (fp === creator) return true;
  for (const hex of anc) {
    const q = pool.get(hex);
    if (q?.op === 'grant_admin' && q.subject_fp === fp && q.issuer_fp === creator) return true;
  }
  return false;
}
const payerOf = (c: RingDeltaV1) => (c.op === 'kick' || c.op === 'leave' ? 'removal:' : '') + c.issuer_fp;
const introducerCache = new WeakMap<RingDeltaV1, string | null>();
/** Whose invitation introduced the signer of this change: the creator's or an appointed admin's, the lowest digest among several. One step, so no circle and no chain. */
function introducerOf(d: RingDeltaV1, pool: Map<string, RingDeltaV1>): string | null {
  const hit = introducerCache.get(d); if (hit !== undefined) return hit;
  const walk = ancestryWalk(d, pool); let best: string | null = null;
  for (const hex of walk.set) { const q = pool.get(hex); if (q?.op === 'invite' && q.subject_fp === d.issuer_fp && (best === null || hex < best) && causalAdminPowerBelow(q.issuer_fp, q, pool)) best = hex; }
  const who = best === null ? null : pool.get(best)!.issuer_fp; if (walk.complete) introducerCache.set(d, who); return who;
}
function shareOf(d: RingDeltaV1, pool: Map<string, RingDeltaV1>, ring: { size: number; has(k: string): boolean }, self: string): { key: string; guest: boolean } {
  if (ring.size === 0 || d.issuer_fp === self || ring.has(d.issuer_fp)) return { key: d.issuer_fp, guest: false };
  const who = introducerOf(d, pool); return who === null ? { key: d.issuer_fp, guest: false } : { key: 'guests:' + who, guest: true };
}
function introducedAfter(d: RingDeltaV1, pool: Map<string, RingDeltaV1>): Introduced {
  const hit = introducedCache.get(d); if (hit) return hit;
  const below = introducedBelow(d, pool); const out: Introduced = { people: new Set(below.people) };
  if (d.parents.length === 0) out.people.add(d.issuer_fp);
  if (d.op === 'invite' && causalAdminPowerBelow(d.issuer_fp, d, pool)) out.people.add(d.subject_fp);
  introducedCache.set(d, out); return out;
}
function introducedBelow(d: RingDeltaV1, pool: Map<string, RingDeltaV1>): Introduced {
  const out: Introduced = { people: new Set() };
  for (const p of d.parents) { const q = pool.get(p); if (!q) continue; const a = introducedAfter(q, pool); for (const f of a.people) out.people.add(f); }
  return out;
}
/** Asked only when every parent is valid, so the answer can never change later. */
function introducedHolds(d: RingDeltaV1, pool: Map<string, RingDeltaV1>): boolean {
  // The only parentless introduction is the creator genesis itself. A parentless meta/leave/kick
  // is not ring-bound evidence: the ring id commits to the creator's join_ack, not to every
  // zero-parent shape a stranger can mint.
  if (d.parents.length === 0) return d.op === 'join_ack';
  return introducedBelow(d, pool).people.has(d.issuer_fp);
}

// ---------------------------------------------------------------------------------------------
// effect — the deterministic function of the whole valid set
// ---------------------------------------------------------------------------------------------

interface ScanDelta {
  d: RingDeltaV1;
  digest: string;
  anc: Set<string>; // transitive parent digests, excluding self
}

const ancestorSetCache = new WeakMap<RingDeltaV1, Set<string>>();

/** Ancestor closure. Deltas are immutable content-addressed objects, so the closure is cached on
 *  the object across the many whole-set recomputes one insertion sequence performs. */
function ancestorMap(valid: RingDeltaV1[]): Map<string, ScanDelta> {
  const byDigest = new Map<string, RingDeltaV1>();
  for (const d of valid) byDigest.set(ringDeltaDigestHex(d), d);
  const out = new Map<string, ScanDelta>();
  const visiting = new Set<string>();
  const ancOf = (digest: string): Set<string> => {
    const memo = out.get(digest);
    if (memo) return memo.anc;
    const d = byDigest.get(digest);
    if (!d) return new Set();
    const cached = ancestorSetCache.get(d);
    if (cached) {
      out.set(digest, { d, digest, anc: cached });
      return cached;
    }
    if (visiting.has(digest)) return new Set(); // a cycle is malformed DAG input — contribute nothing
    visiting.add(digest);
    const anc = new Set<string>();
    for (const p of d.parents) {
      anc.add(p);
      for (const q of ancOf(p)) anc.add(q);
    }
    visiting.delete(digest);
    ancestorSetCache.set(d, anc);
    out.set(digest, { d, digest, anc });
    return anc;
  };
  for (const d of valid) ancOf(ringDeltaDigestHex(d));
  // fill any delta never memoized above (all are, but the map must be total)
  for (const d of valid) {
    const hex = ringDeltaDigestHex(d);
    if (!out.has(hex)) out.set(hex, { d, digest: hex, anc: new Set(d.parents) });
  }
  return out;
}

/** Who pays for themselves before my own answer: whoever is a member under ANY founding I hold, each founding judged on its own. A second founding
 *  can only be signed by the founder, and it must not switch the limit off. At most four foundings, lowest digests first, so it stays cheap. */
function payersBeforeMyAnswer(valid: RingDeltaV1[], ports: RingReducerPorts): Map<string, RingMemberState> {
  const out = new Map<string, RingMemberState>();
  const foundings = valid.filter((d) => d.parents.length === 0 && d.op === 'join_ack').map(ringDeltaDigestHex).sort().slice(0, 4);
  for (const f of foundings) for (const [who, m] of computeEffect(valid, { ...ports, selfFp: '' }, f).ring_members) if (!out.has(who)) out.set(who, m);
  return out;
}

/** Is `maybeRemoval` a removal of `fp` concurrent-with-or-after `introDigest`? Concurrent means
 *  neither references the other — and a concurrent removal WINS (the review's rule). */
function removalCovers(anc: Map<string, ScanDelta>, removalDigest: string, introDigest: string): boolean {
  if (removalDigest === introDigest) return false;
  const r = anc.get(removalDigest);
  if (!r) return false;
  // the introduction is in the removal's causal past ⇒ the removal is strictly later ⇒ covers.
  if (r.anc.has(introDigest)) return true;
  // the removal is in the introduction's causal past ⇒ the introduction is a re-entry that
  // references the removal ⇒ does NOT cover.
  const i = anc.get(introDigest);
  if (i && i.anc.has(removalDigest)) return false;
  // neither references the other: concurrent — the removal wins.
  return true;
}

/** Compute the effect state. Pure, deterministic, a function of the valid set and the local
 *  admission oracle only. Re-run from scratch whenever either changes — order never enters. */
/** WHO MAY REMOVE AN ADMIN — the one decision point (Archie+Flint round-2 correction, 2026-12-18).
 *  The void rule alone does not settle two admins who remove each other without naming the other's
 *  removal: voiding the first gives one group and voiding the second another, so two correct
 *  implementations could disagree. The acyclic rule is therefore SEPARATE from the void rule:
 *  no two people may ever be able to remove each other. Until Peter rules on the exact shape
 *  (his examples were: only the creator removes admins, or someone on every grant chain), this
 *  refuses EVERY removal of an admin. The answer, when it comes, goes in this one place — and if
 *  admin standing ever depends on grants, it must hold on EVERY chain of grants, not on any one. */
export function mayRemoveAdmin(_removerFp: string, _targetFp: string, _creatorFp: string): boolean {
  return false;
}

export function computeEffect(valid: RingDeltaV1[], ports: RingReducerPorts, pinnedGenesis?: string | null): EffectState {
  const anc = ancestorMap(valid);
  // deterministic topological order: parents always sort before children because epoch strictly
  // increases along every parent edge; ties break on the digest, which is total.
  const order = [...anc.values()].sort((a, b) => a.d.epoch - b.d.epoch || (a.digest < b.digest ? -1 : 1));

  // Round-4 step 1: THE RING is computed from the pinned beginning without asking my contacts
  // at all. Contacts enter only in step 2 below, where they may subtract from MY list but can
  // never add anybody, remove a removal, or change anybody's power. Validity was never filtered;
  // now authority isn't either — an unknown admin's power still leads back to the creator.
  const eligible = new Map<string, ScanDelta>();
  for (const sd of order) eligible.set(sd.digest, sd);

  // ---- S1: genesis, pinned forever once the owner's first introduction has effect. ----
  // Unpinned: derived from the viewer's own introduction chain as in round 2. Pinned: the pin
  // IS the genesis — anything else claiming the shape is a different ring whatever id it claims.
  const isGenesisShape = (sd: ScanDelta) => sd.d.parents.length === 0 && sd.d.op === 'join_ack' && eligible.has(sd.digest);
  const referenced = new Set<string>();
  for (const sd of order) for (const a of sd.anc) referenced.add(a);
  let chosen: ScanDelta | undefined;
  if (pinnedGenesis) {
    const pin = anc.get(pinnedGenesis);
    if (pin && eligible.has(pin.digest) && isGenesisShape(pin)) chosen = pin;
  }
  let ownAckConflict = false;
  // Round-4 S1b/c: the pin comes only from the owner's OWN SIGNED join_ack. An invite of me is
  // just an invitation — it neither pins anything nor gives the ring members. For the creator,
  // their parentless first change is itself that signature. Two own acks leading to different
  // beginnings are a conflict, never first-arrival-wins; before the signature the speak set is empty.
  // This scan must run even after view.genesis_digest has been pinned: the pin may not become a
  // first-arrival fossil that hides a later conflicting signature by the owner.
  const ownAcks = order.filter(
    (sd) => sd.d.op === 'join_ack' && sd.d.issuer_fp === ports.selfFp && sd.d.subject_fp === ports.selfFp && eligible.has(sd.digest),
  );
  const beginnings = new Set<string>();
  for (const ack of ownAcks) {
    if (isGenesisShape(ack)) {
      beginnings.add(ack.digest);
      continue;
    }
    const leadsTo = order.filter((sd) => isGenesisShape(sd) && ack.anc.has(sd.digest));
    if (leadsTo.length === 1) beginnings.add(leadsTo[0].digest);
    else if (leadsTo.length > 1) ownAckConflict = true;
  }
  if (pinnedGenesis) {
    if (beginnings.size > 1 || (beginnings.size === 1 && !beginnings.has(pinnedGenesis))) {
      ownAckConflict = true;
      chosen = undefined;
    }
  } else if (!chosen) {
    if (beginnings.size === 1) chosen = anc.get([...beginnings][0]);
    if (beginnings.size > 1) ownAckConflict = true;
    // Observer mode: a viewer named by NO invite or ack at all is not being asked to join and
    // may reduce a witnessed set for consistency/repair tooling. The moment an invitation names
    // them, this fallback is gone: only their own signed ack can pin or admit anything.
    const selfMentioned = order.some((sd) => (sd.d.op === 'invite' || sd.d.op === 'join_ack') && sd.d.subject_fp === ports.selfFp);
    if (!chosen && ownAcks.length === 0 && !selfMentioned) {
      const shapes = order.filter((sd) => isGenesisShape(sd) && referenced.has(sd.digest));
      if (shapes.length === 1) chosen = shapes[0];
    }
  }
  const genesisShapes = order.filter(isGenesisShape);
  const noGenesisAtAll = genesisShapes.length === 0;
  const base: EffectState = {
    members: new Map(),
    ring_members: new Map(),
    admins: new Set(),
    creator_fp: null,
    genesis_digest: chosen ? chosen.digest : null,
    self_in: false,
    effective: new Set(),
    settled: true,
    genesis_state: chosen ? 'ok' : ownAckConflict || genesisShapes.length > 1 ? 'fork' : 'pending',
    genesis_binding: chosen ? (pinnedGenesis || ownAcks.length > 0 ? 'own-ack' : 'observer') : 'none',
    voided: [],
    epoch: order.length === 0 ? 0 : Math.max(...order.map((sd) => sd.d.epoch)),
  };
  if (base.genesis_state !== 'ok' || !chosen) return { ...base, epoch: base.epoch };
  const genesis = chosen;
  const creator = genesis.d.issuer_fp;
  base.creator_fp = creator;

  // S1 taint: a valid delta whose ancestry holds ANY parentless join_ack other than the chosen
  // genesis has no effect — even if it holds the chosen one as well. Validity is untouched:
  // the foreign chain validates fine; it simply never effects anything in THIS ring's view.
  const foreignGeneses = new Set(
    order.filter((sd) => sd.d.parents.length === 0 && sd.d.op === 'join_ack' && sd.digest !== genesis.digest).map((sd) => sd.digest),
  );
  const tainted = new Set<string>();
  for (const sd of order) {
    if (foreignGeneses.has(sd.digest)) { tainted.add(sd.digest); continue; }
    for (const a of sd.anc) if (foreignGeneses.has(a)) { tainted.add(sd.digest); break; }
  }

  // fixed-point void computation. Leaves are NEVER voided (S4: a leave is never undone), which
  // kills the oscillation class Flint measured; the cap remains a backstop and hitting it is a
  // bug outcome: members emptied — send to nobody — and the state shown, never a silent answer.
  let voidSet = new Set<string>();
  let finalScan: ReturnType<typeof scan> | null = null;
  let settled = true;

  const scan = (voids: Set<string>) => {
    const members = new Map<string, RingMemberState>();
    const liveIntroductions = new Map<string, string[]>();
    const removals = new Map<string, string[]>();
    const demotions = new Map<string, string[]>(); // effective revokes per fp — void-driving too (S2)
    const effectiveDeltas = new Set<string>();
    const grantsApplied: string[] = []; // effective grant digests, scan order
    const revokesApplied: string[] = [];

    const skip = (sd: ScanDelta) => voids.has(sd.digest) || !eligible.has(sd.digest) || tainted.has(sd.digest);

    // Causal evidence of introduction, separate from WHOLE-SET liveness. A later removal covers
    // an introduction in the ring's present state, but must not erase the fact that the signer
    // was introduced inside an earlier act's own causal past (round-4 item 2). Voided, tainted,
    // or inadmissible claims never count; coverage is judged only inside the act's ancestry below.
    const introductionClaims = new Map<string, string[]>();
    for (const sd of order) {
      if ((sd.d.op === 'invite' || sd.d.op === 'join_ack') && !skip(sd)) {
        introductionClaims.set(sd.d.subject_fp, [...(introductionClaims.get(sd.d.subject_fp) ?? []), sd.digest]);
      }
    }

    const isLive = (fp: string): boolean => {
      const intros = liveIntroductions.get(fp) ?? [];
      if (intros.length === 0) return false;
      const rems = removals.get(fp) ?? [];
      if (rems.length === 0) return true;
      return intros.some((intro) => !rems.some((r) => removalCovers(anc, r, intro)));
    };

    /** CAUSAL liveness: was fp live at the act's own signing moment? An introduction in the act's
     *  ancestry, not covered by any removal the act causally follows. A LATER removal must never
     *  reach back — the same causality lesson as issuer authority (the demotion trap). Concurrent
     *  removals are the void rule's jurisdiction, not this check's. */
    const causalLive = (fp: string, sd: ScanDelta): boolean => {
      const intros = introductionClaims.get(fp) ?? [];
      const rems = removals.get(fp) ?? [];
      return intros.some((intro) => {
        if (!sd.anc.has(intro) && intro !== sd.digest) return false;
        return !rems.some((r) => sd.anc.has(r) && removalCovers(anc, r, intro));
      });
    };

    const recordRemoval = (d: RingDeltaV1, digest: string, by: 'leave' | 'kick') => {
      const existing = members.get(d.subject_fp);
      removals.set(d.subject_fp, [...(removals.get(d.subject_fp) ?? []), digest]);
      effectiveDeltas.add(digest);
      const rec = { by, issuer_fp: d.issuer_fp, digest } as const;
      if (existing) members.set(d.subject_fp, { ...existing, removed: rec });
      else members.set(d.subject_fp, { fp: d.subject_fp, admit_edge: d.witness.edge, card_epoch: d.witness.card_epoch, since_digest: digest, removed: rec });
    };

    const introduce = (d: RingDeltaV1, digest: string) => {
      members.set(d.subject_fp, {
        fp: d.subject_fp,
        admit_edge: d.witness.edge,
        card_epoch: d.witness.card_epoch,
        voucher_fp: d.witness.voucher_fp,
        since_digest: digest,
      });
      liveIntroductions.set(d.subject_fp, [...(liveIntroductions.get(d.subject_fp) ?? []), digest]);
      effectiveDeltas.add(digest);
    };

    /** A holder's own leave ends grant power for acts causally below that leave. A grant that
     *  itself follows the leave is new power; a concurrent leave fails closed against power. */
    // A grant ends when an effectual removal of the holder — their own leave OR a kick — is
    // causally below the act and covers the grant. The removal must itself be effectual (it is
    // in `removals` only then), and the causal shape keeps this monotone: a grant signed after
    // the removal is new power, and a removal the act does not name cannot reach back. Round-8
    // G2/G2b/G3: own leave alone is not enough — a kicked-and-rejoined member rejoins as a plain
    // member, and the old grant must not come back with them.
    const coveredByOwnLeave = (fp: string, sd: ScanDelta, grantDigest: string): boolean =>
      (removals.get(fp) ?? []).some((r) => sd.anc.has(r) && removalCovers(anc, r, grantDigest));
    /** Causal admin power at one act's signing moment, using grants already settled in scan
     *  order. Used when a later grant asks whether a removal it names was itself effectual —
     *  round-4 H6: a plain member's kick is evidence, never a removal that blocks a grant. */
    const causalAdminPower = (fp: string, sd: ScanDelta): boolean => {
      if (fp === creator) return true;
      return grantsApplied.some((gd) => {
        const g = anc.get(gd)!;
        if (g.d.subject_fp !== fp) return false;
        if (!sd.anc.has(gd)) return false;
        return !revokesApplied.some((r) => {
          const rd = anc.get(r)!;
          return rd.d.subject_fp === fp && sd.anc.has(r) && removalCovers(anc, r, gd);
        }) && !coveredByOwnLeave(fp, sd, gd);
      });
    };

    // ---- PASS 1: the creator's changes and people's own leaves settle first (round-3 order). ----
    for (const sd of order) {
      const { d, digest } = sd;
      if (skip(sd)) continue;
      if (digest === genesis.digest) {
        members.set(creator, { fp: creator, admit_edge: d.witness.edge, card_epoch: d.witness.card_epoch, since_digest: digest });
        liveIntroductions.set(creator, [digest]);
        effectiveDeltas.add(digest);
        continue;
      }
      if (d.op === 'leave' && d.subject_fp === d.issuer_fp) {
        // self-service, always effective, NEVER voided — a leave is never undone (S4). Even a
        // non-member's leave is recorded as harmless evidence of intent, as before.
        recordRemoval(d, digest, 'leave');
        continue;
      }
      if (d.op === 'grant_admin' && d.issuer_fp === creator && causalLive(creator, sd)) {
        // S5: for a grant, "live subject" is judged ONLY against removals the grant names, the
        // subject's own leaves, and the creator's own kicks — never another admin's kick.
        // ANCESTRY-BASED, not scan-based (round-3 rebuild): the introduction must sit in the
        // grant's own causal ancestry — the creator demonstrably knew the subject was in when
        // signing. Causal truth is fixed per-delta, so this never depends on pass ordering and
        // the pass-1/pass-3 circularity dissolves. The removals counted are shape-based for the
        // same reason: any self-leave of the subject, any creator-signed kick of the subject,
        // plus whatever removals the grant itself names.
        const grantAnc = sd.anc;
        const introsInAnc = order.filter(
          (cand) =>
            (cand.d.op === 'invite' || cand.d.op === 'join_ack') &&
            cand.d.subject_fp === d.subject_fp &&
            (grantAnc.has(cand.digest) || cand.digest === digest) &&
            eligible.has(cand.digest) &&
            !tainted.has(cand.digest) &&
            !voids.has(cand.digest),
        );
        if (introsInAnc.length === 0) continue;
        // a removal counts when causally PRIOR — in the grant's own ancestry. Liveness is
        // judged as of the signing moment; anything later cannot rewrite what the creator
        // demonstrably knew. One exception, the reviewers' W4 correction (round-4 §7a): the
        // CREATOR'S OWN concurrent kick of the subject beats the creator's own concurrent
        // grant — when the two don't name each other, the kick wins. A non-creator admin's
        // concurrent kick still does NOT count: the grant wins that meeting case.
        const countingRemovals = order.filter((cand) => {
          if ((cand.d.op !== 'leave' && cand.d.op !== 'kick') || cand.d.subject_fp !== d.subject_fp) return false;
          if (!eligible.has(cand.digest) || tainted.has(cand.digest)) return false;
          // H6: count only removals that had effect in the grant's own causal past. A plain
          // member's kick never had removing power, so it cannot block the subject's grant.
          if (cand.d.op === 'kick' && cand.d.issuer_fp !== creator && !causalAdminPower(cand.d.issuer_fp, cand)) return false;
          if (grantAnc.has(cand.digest)) return true; // causally prior — always counts
          // concurrent (neither names the other): counts only when the creator signed both.
          const concurrent = !cand.anc.has(digest);
          return concurrent && cand.d.op === 'kick' && cand.d.issuer_fp === creator;
        });
        const liveForGrant = introsInAnc.some(
          (intro) => !countingRemovals.some((r) => removalCovers(anc, r.digest, intro.digest)),
        );
        if (liveForGrant) {
          grantsApplied.push(digest);
          effectiveDeltas.add(digest);
        }
        continue;
      }
      if (d.op === 'revoke_admin' && d.issuer_fp === creator && causalLive(creator, sd) && d.subject_fp !== creator) {
        // S6: the revoke gets the same issuer-live check the grant has.
        revokesApplied.push(digest);
        demotions.set(d.subject_fp, [...(demotions.get(d.subject_fp) ?? []), digest]);
        effectiveDeltas.add(digest);
        continue;
      }
    }

    // ---- PASS 2: who is an admin — asked of the WHOLE SET, never at a sort position (S3). ----
    // standing = an effective grant not covered by an effective revoke (concurrent revoke wins,
    // S6) and not covered by an effective removal of the subject (removal ends admin, S5 —
    // re-entry comes back ordinary). The creator is admin while live.
    const standing = new Set<string>();
    // the creator is the first admin (Peter's Signal logic) — standing holds while the creator
    // is live, i.e. until their own leave: nobody else can remove them, and the seam refuses
    // every demotion path but their own.
    if (!(removals.get(creator) ?? []).length) standing.add(creator);
    for (const gDigest of grantsApplied) {
      const g = anc.get(gDigest)!;
      const subject = g.d.subject_fp;
      const coveredByRevoke = revokesApplied.some((r) => {
        const rd = anc.get(r)!;
        if (rd.d.subject_fp !== subject) return false;
        return removalCovers(anc, r, gDigest); // concurrent-or-later revoke wins
      });
      if (coveredByRevoke) continue;
      const coveredByRemoval = (removals.get(subject) ?? []).some((r) => removalCovers(anc, r, gDigest));
      if (coveredByRemoval) continue;
      standing.add(subject);
    }

    // ---- PASS 3: what the admins did — invites, acks, kicks, metas in topo order. ----
    const applyScan = (sd: ScanDelta) => {
      const { d, digest } = sd;
      if (skip(sd)) return;
      if (digest === genesis.digest) return; // applied in pass 1
      if (d.op === 'leave' || d.op === 'grant_admin' || d.op === 'revoke_admin') return; // pass 1
      const issuerLive = causalLive(d.issuer_fp, sd);
      // ISSUER authority is CAUSAL, not whole-set (the demotion-trap lesson): the act is
      // authorized when a grant of the issuer sits in the act's OWN causal past — the issuer
      // demonstrably knew their power when signing — with no covering revoke causally prior.
      // Whole-set erasure would retroactively kill acts that were legitimate when signed: a
      // later leave covers the grant, but must not reach back. Post-demotion abuse is the void
      // rule's job, not the authority check's — the two stay separate (the round-2 correction).
      const issuerPower =
        d.issuer_fp === creator ||
        grantsApplied.some((gd) => {
          const g = anc.get(gd)!;
          if (g.d.subject_fp !== d.issuer_fp) return false;
          if (!sd.anc.has(gd)) return false;
          return !revokesApplied.some((r) => {
            const rd = anc.get(r)!;
            return rd.d.subject_fp === d.issuer_fp && sd.anc.has(r) && removalCovers(anc, r, gd);
          }) && !coveredByOwnLeave(d.issuer_fp, sd, gd);
        });
      switch (d.op) {
        case 'join_ack': {
          const inv = d.witness.invite_digest ? anc.get(d.witness.invite_digest) : undefined;
          if (!inv || !effectiveDeltas.has(inv.digest)) return;
          if (isLive(d.subject_fp)) return;
          const rems = removals.get(d.subject_fp) ?? [];
          if (rems.some((r) => removalCovers(anc, r, digest))) return;
          introduce(d, digest);
          return;
        }
        case 'invite': {
          if (!issuerLive || !issuerPower) return;
          if (isLive(d.subject_fp)) return;
          const rems = removals.get(d.subject_fp) ?? [];
          if (rems.some((r) => removalCovers(anc, r, digest))) return;
          introduce(d, digest);
          return;
        }
        case 'kick': {
          if (!issuerLive || !issuerPower) return;
          if (d.subject_fp === creator) return;
          // S3: the subject's standing is the WHOLE-SET standing — a kick that names an older
          // parent cannot sort before the grant any more; the grant is already settled.
          if (standing.has(d.subject_fp) && !mayRemoveAdmin(d.issuer_fp, d.subject_fp, creator)) return;
          recordRemoval(d, digest, 'kick');
          return;
        }
        case 'meta': {
          if (issuerLive) effectiveDeltas.add(digest);
          return;
        }
      }
    };
    for (const sd of order) applyScan(sd);

    return { members, admins: standing, liveIntroductions, removals, demotions, effectiveDeltas, grantsApplied, revokesApplied };
  };

  const computeVoids = (scanResult: ReturnType<typeof scan>): Set<string> => {
    const out = new Set<string>();
    // effective removals AND demotions both void (S2): whatever the removed/demoted person signed
    // that the removal/demotion doesn't name has no effect. THE TRAP FIX (S4): an act named by
    // ANY effective removal or demotion of the same issuer stays valid against ALL of them —
    // otherwise a leave that leaves out an earlier named kick would void it and resurrect the kicked.
    type Driver = { fp: string; digest: string; kind: 'removal' | 'demotion' };
    const drivers: Driver[] = [];
    for (const [fp, rems] of scanResult.removals) {
      for (const r of rems) if (scanResult.effectiveDeltas.has(r)) drivers.push({ fp, digest: r, kind: 'removal' });
    }
    for (const [fp, dems] of scanResult.demotions) {
      for (const r of dems) if (scanResult.effectiveDeltas.has(r)) drivers.push({ fp, digest: r, kind: 'demotion' });
    }

    /** A re-entry shields acts after a removal; a re-grant shields acts after a demotion (H7).
     *  The shield must causally follow the driver, and the act must causally follow the shield. */
    const shieldedAgainst = (driver: Driver, act: ScanDelta, scope?: Set<string>): boolean => {
      for (const sd of order) {
        if (scope && !scope.has(sd.digest)) continue;
        if (!scanResult.effectiveDeltas.has(sd.digest)) continue;
        if (!sd.anc.has(driver.digest) || !act.anc.has(sd.digest)) continue;
        if (driver.kind === 'removal' && (sd.d.op === 'invite' || sd.d.op === 'join_ack') && sd.d.subject_fp === driver.fp) return true;
        if (driver.kind === 'demotion' && sd.d.op === 'grant_admin' && sd.d.subject_fp === driver.fp) return true;
      }
      return false;
    };

    /** Round-4 trap refinement: naming protects an act only when it was still in effect in the
     *  remover's own causal past. If an earlier effective removal/demotion already voided it —
     *  with no shielding re-entry/re-grant also in that past — a later removal that names it is
     *  evidence of the attack, not a resurrection. */
    const alreadyVoidInDriverPast = (driver: Driver, act: ScanDelta): boolean => {
      if (act.d.op === 'leave') return false;
      const driverPast = anc.get(driver.digest)?.anc ?? new Set<string>();
      for (const prior of drivers) {
        if (prior.digest === driver.digest || prior.fp !== driver.fp) continue;
        if (!driverPast.has(prior.digest)) continue;
        const priorSd = anc.get(prior.digest);
        if (!priorSd) continue;
        if (priorSd.anc.has(act.digest)) continue; // the earlier driver itself named it
        if (shieldedAgainst(prior, act, driverPast)) continue;
        return true;
      }
      return false;
    };
    // protection set: acts named by ANY effective driver of the same issuer.
    const protectedActs = new Set<string>();
    for (const driver of drivers) {
      const dAnc = anc.get(driver.digest)?.anc ?? new Set<string>();
      for (const a of dAnc) {
        const ad = anc.get(a);
        if (ad && ad.d.issuer_fp === driver.fp && !alreadyVoidInDriverPast(driver, ad)) protectedActs.add(a);
      }
    }
    for (const { fp, digest: rDigest } of drivers) {
      const rAnc = anc.get(rDigest)?.anc ?? new Set<string>();
      for (const sd of order) {
        if (sd.d.issuer_fp !== fp) continue;
        if (sd.digest === rDigest) continue;
        // Naming is not protection by itself (the round-4 trap): it protects only when the act
        // was still in effect in the remover's causal past — exactly the protectedActs test.
        if (protectedActs.has(sd.digest)) continue; // named by SOME effective driver — stays valid
        if (sd.d.op === 'leave') continue; // a leave is never undone (S4)
        const driver = drivers.find((x) => x.digest === rDigest && x.fp === fp);
        const shielded = driver ? shieldedAgainst(driver, sd) : false;
        if (!shielded) out.add(sd.digest);
      }
    }
    return out;
  };

  let failClosedVoiding = false;
  const voidKey = (set: Set<string>) => [...set].sort().join(',');
  const seenVoidStates = new Set([voidKey(voidSet)]);
  for (let pass = 0; pass <= order.length + 2; pass++) {
    const scanResult = scan(voidSet);
    const newVoids = computeVoids(scanResult);
    let changed = false;
    for (const v of newVoids) if (!voidSet.has(v)) changed = true;
    for (const v of voidSet) if (!newVoids.has(v)) changed = true;
    if (!changed) {
      voidSet = newVoids;
      finalScan = scanResult;
      break;
    }
    // A shrink by itself is not a cycle: mutually dependent removals/demotions can have a stable
    // answer that only appears after retraction (round-5 K7). Escalate only when the operator
    // returns to a void state it has already produced — positive proof of a cycle.
    if (seenVoidStates.has(voidKey(newVoids))) failClosedVoiding = true;
    if (failClosedVoiding) {
      // STOPGAP, until epochs replace voiding: resolve the proved cycle by union escalation.
      // This is deterministic and terminating, but it is NOT always fail-closed on membership:
      // keeping a voided REMOVAL void can bring its subject back. No test through round 6 has
      // produced a real repeated void-state cycle, and the current mayRemoveAdmin=false seam
      // prevents the dangerous mutual-admin-removal shape; if the future seam admits one, this
      // code path is the danger. That danger is inherent to the stopgap and must be shown as
      // such, never treated as the epoch design.
      const union = new Set(voidSet);
      for (const v of newVoids) union.add(v);
      const grew = union.size !== voidSet.size;
      voidSet = union;
      finalScan = scan(voidSet);
      if (!grew) break;
    } else {
      seenVoidStates.add(voidKey(newVoids));
      voidSet = newVoids;
      finalScan = scanResult;
    }
    if (pass === order.length + 2) settled = false;
  }

  // a kick naming ME, not issued by me, never removes me from my own view — membership is always
  // a local view (§3.2). The claim stays in the valid set as evidence of what was asserted.
  if (finalScan) {
    const mine = finalScan.members.get(ports.selfFp);
    if (mine?.removed && mine.removed.by === 'kick' && mine.removed.issuer_fp !== ports.selfFp) {
      const restored = { ...mine };
      delete restored.removed;
      finalScan.members.set(ports.selfFp, restored);
    }
    base.settled = settled;
    base.ring_members = settled ? new Map(finalScan.members) : new Map();
    const selfMember = base.ring_members.get(ports.selfFp);
    base.self_in = selfMember !== undefined && !selfMember.removed;
    if (!settled) {
      // S4: the loop did not settle — a bug, not an outcome. Send to NOBODY and show it.
      base.members = new Map();
      base.admins = new Set();
    } else {
      // Round-4 step 2: MY LIST. Step 1 above is the contact-independent ring; here contacts only
      // shorten it. A member stays visible when at least one currently-live way in was signed by
      // me or by somebody admitted now (and not blocked). If every way in came through somebody
      // I dropped or blocked, the person leaves MY list — but the ring computation, removals, and
      // authority above are untouched, so dropping or blocking can never add anybody.
      const blocked = (fp: string) => ports.isBlocked?.(fp) === true;
      const visibleMembers = new Map<string, RingMemberState>();
      for (const [fp, member] of finalScan.members) {
        if (fp === ports.selfFp) {
          visibleMembers.set(fp, member);
          continue;
        }
        if (blocked(fp)) continue;
        // Tombstones are ring evidence, not list membership: a removal must remain visible as a
        // removal even when there is no live way in left. speakSet already excludes them; dropping
        // the tombstone here would make a fail-closed empty group indistinguishable from the void
        // loop's bug outcome (H12 uses exactly that surface).
        if (member.removed) {
          visibleMembers.set(fp, member);
          continue;
        }
        const intros = finalScan.liveIntroductions.get(fp) ?? [];
        const rems = finalScan.removals.get(fp) ?? [];
        // An INVITE is a way in through somebody; the creator's genesis is the ring root.
        // The invitee's own join_ack is consent evidence for the ring, not an introduction path:
        // if it counted here, dropping the inviter could never subtract the invitee.
        const liveWays = intros.filter((intro) => {
          const sd = anc.get(intro);
          return (sd?.d.op === 'invite' || sd?.digest === genesis.digest) && !rems.some((r) => removalCovers(anc, r, intro));
        });
        const visible = liveWays.some((intro) => {
          const sd = anc.get(intro);
          if (!sd) return false;
          const introducer = sd.d.issuer_fp;
          return introducer === ports.selfFp || (ports.isAdmitted(introducer) && !blocked(introducer));
        });
        if (visible) visibleMembers.set(fp, member);
      }
      base.members = visibleMembers;
      base.admins = new Set([...finalScan.admins].filter((fp) => visibleMembers.has(fp) && !visibleMembers.get(fp)?.removed));
    }
    for (const d of finalScan.effectiveDeltas) base.effective.add(d);
  }

  base.voided = order
    .filter((sd) => voidSet.has(sd.digest))
    .map((sd) => ({ digest: sd.digest, op: sd.d.op, issuer_fp: sd.d.issuer_fp, subject_fp: sd.d.subject_fp }));
  return base;
}

// ---------------------------------------------------------------------------------------------
// the incremental reducer — validity intake, then one whole-set effect recompute
// ---------------------------------------------------------------------------------------------

function recompute(view: RingView, ports: RingReducerPorts, forceEffect = false): RingView {
  // validity closure: a pooled delta is valid when every parent is pooled-and-valid, transitively,
  // and its epoch follows and its ack-binding holds. Iterate to a fixed point — one completion
  // can unlock a cascade.
  // Round-4 cap attribution: an over-cap delta is inert until a delta by somebody ELSE names it
  // as a parent; then it counts against the namer and may validate. The reference itself is the
  // transfer of cost, so activation cannot wait on the child's own validity (that would circularly
  // strand exactly the rescue case H15 measures).
  const poolEntries = [...view.pool.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
  // Validity is monotone: once valid, a delta cannot become invalid as the pool grows.
  // Seed the closure with the still-held previously valid set instead of re-proving the whole DAG
  // on every arrival; the loop below only has to judge waiting/new deltas.
  const valid = new Set<string>([...view.valid_digests].filter((hex) => view.pool.has(hex)));
  // Cost attribution is set-deterministic: entries are considered in digest order, never arrival
  // order. A deferred delta becomes valid only when some other issuer's delta names it AND that
  // namer still has cost share left; the adoption is charged immediately, before the child's own
  // validity is known, because the reference itself is the cost transfer (the H15 rescue case).
  const costByFp = new Map<string, number>();
  const charge = (fp: string) => costByFp.set(fp, (costByFp.get(fp) ?? 0) + 1);
  // Index the naming relation once per recompute. The trials around cap adoption otherwise ask
  // "who names this parent?" once per deferred candidate per pass, which is quadratic in exactly
  // the flood shape the cap exists to bound. poolEntries is already digest-ordered, so the lists
  // built here inherit the deterministic namer order the round-4 rule requires.
  const namersByParent = new Map<string, string[]>();
  if (view.cap_deferred.size > 0) {
    for (const [childHex, child] of poolEntries) {
      // Duplicate parent mentions need no deduplication here: they only repeat the same child in
      // the namer list, and adoption still chooses that child once because cost is charged once.
      for (const parentHex of child.parents) {
        const list = namersByParent.get(parentHex);
        if (list) list.push(childHex);
        else namersByParent.set(parentHex, [childHex]);
      }
    }
  }
  const adoptionFor = (hex: string, issuer: string): string | null => {
    for (const childHex of namersByParent.get(hex) ?? []) {
      const child = view.pool.get(childHex);
      if (!child || child.issuer_fp === issuer) continue;
      const payer = payerOf(child); if ((costByFp.get(payer) ?? 0) < VALID_CAP_PER_ISSUER) return payer;
    }
    return null;
  };
  // Charge the seeded valid set exactly once. Ordinary deltas charge their issuer; an already
  // activated deferred delta re-derives its deterministic adopter against those initial costs.
  for (const hex of valid) {
    const d = view.pool.get(hex)!;
    if (!view.cap_deferred.has(hex)) charge(d.issuer_fp);
  }
  for (const hex of [...valid].sort()) {
    const d = view.pool.get(hex)!;
    if (view.cap_deferred.has(hex)) charge(adoptionFor(hex, d.issuer_fp) ?? d.issuer_fp);
  }
  for (;;) {
    let grew = false;
    for (const [hex, d] of poolEntries) {
      if (valid.has(hex)) continue;
      let adopter: string | null = null;
      if (view.cap_deferred.has(hex)) {
        adopter = adoptionFor(hex, d.issuer_fp);
        if (!adopter) continue;
      }
      if (!d.parents.every((p) => valid.has(p))) {
        if (d.parents.length !== 0) continue;
      }
      if (!epochFollows(d, view.pool)) continue;
      if (!ackBindingHolds(d, view.pool)) continue;
      if (!genesisBindingHolds(d)) continue;
      if (!introducedHolds(d, view.pool)) continue;
      valid.add(hex);
      charge(adopter ?? d.issuer_fp);
      grew = true;
    }
    if (!grew) break;
  }
  const validDeltas = [...valid].map((hex) => view.pool.get(hex)!);
  // Arrival order must never change the answer, and most out-of-order arrivals change only the
  // waiting report. If the valid SET is exactly what it was, effect is byte-for-byte the same pure
  // function output; skipping that recompute is the difference between quadratic bookkeeping and
  // quadratic membership logic. promoteEvidence passes forceEffect because the ports may have moved
  // even when the set did not.
  const sameValidSet = valid.size === view.valid_digests.size && [...valid].every((hex) => view.valid_digests.has(hex));
  const effect = !forceEffect && sameValidSet ? view.effect : computeEffect(validDeltas, ports, view.genesis_digest);
  // Who pays changes only with a change that can make or end a membership. A new message can't: a change is valid only after all its parents, so a new message is never below a change that was valid
  // already. The work is still done over the WHOLE valid set, because the paths between those changes run through messages.
  const sameChain = [...view.valid_digests].every((hex) => valid.has(hex)) && [...valid].every((hex) => view.valid_digests.has(hex) || view.pool.get(hex)!.op === 'meta');
  const payers = effect.ring_members.size > 0 ? effect.ring_members : sameChain ? view.payers : payersBeforeMyAnswer(validDeltas, ports);
  // S1: pin the genesis forever the first time the owner's introduction has effect — for the
  // creator, when they make it. After this nothing moves it; a different genesis is a different ring.
  let genesis_digest = view.genesis_digest;
  if (!genesis_digest && effect.genesis_digest && effect.genesis_binding === 'own-ack') {
    // Round-4: the permanent pin comes only from the owner's own signed ack (the creator's first
    // change included). Observer mode may display a consistent witnessed ring, but never fossilizes
    // it into participation state — otherwise the pin itself becomes arrival-order-dependent.
    genesis_digest = effect.genesis_digest;
  }
  // Q4: a pooled delta whose parents are ALL valid yet which still fails (bad epoch, bad binding)
  // is terminal — it can never validate, so nothing behind it can either; it and its dependents
  // leave the pool, reported in dropped[], instead of waiting forever.
  let poolOut = view.pool;
  const droppedQ4: Array<{ digest: string; op: string; issuer_fp: string }> = [];
  {
    const poisoned = new Set<string>();
    for (;;) {
      let grew = false;
      for (const [hex, d] of poolOut) {
        if (valid.has(hex) || poisoned.has(hex)) continue;
        const parentsTerminal = d.parents.some((pp) => poisoned.has(pp));
        // H10: a PARENTLESS delta is terminal-judged intrinsically — vacuously all its parents
        // are valid — because nothing that arrives later can ever change its epoch or binding.
        // A parentless wrong-epoch change (or an ack naming an invite it cannot carry) can never
        // validate and must be dropped+reported, not held forever outside every waiting cap.
        // The true genesis shape (epoch 0, no invite_digest) passes both checks, untouched.
        const allParentsValid = d.parents.every((pp) => valid.has(pp));
        const terminalHere = allParentsValid && (!epochFollows(d, poolOut) || !ackBindingHolds(d, poolOut) || !genesisBindingHolds(d) || !introducedHolds(d, poolOut));
        if (parentsTerminal || terminalHere) {
          poisoned.add(hex);
          grew = true;
        }
      }
      if (!grew) break;
    }
    if (poisoned.size > 0) {
      poolOut = new Map(poolOut);
      for (const hex of poisoned) {
        const d = poolOut.get(hex)!;
        poolOut.delete(hex);
        droppedQ4.push({ digest: hex, op: d.op, issuer_fp: d.issuer_fp });
      }
    }
  }
  // refresh the waiting report. Q1: "missing" means not VALID — a parent held-but-invalid counts
  // as missing exactly like a parent never delivered, so chains behind one bad parent can't skip caps.
  const waiting = new Map<string, { delta: RingDeltaV1; missing: string[] }>();
  for (const [hex, d] of poolOut) {
    if (valid.has(hex)) continue;
    const missing = d.parents.filter((p) => !valid.has(p));
    if (missing.length > 0) waiting.set(hex, { delta: d, missing });
  }
  const cap_deferred = new Set(
    [...view.cap_deferred].filter((hex) => poolOut.has(hex)),
  );
  const dropReport = droppedQ4.length > 0 ? reportDropped(view, droppedQ4) : { dropped: view.dropped, dropped_count: view.dropped_count };
  const next: RingView = { ...view, pool: poolOut, genesis_digest, valid_digests: valid, waiting, effect, cap_deferred, payers, cost_shares: costByFp, ...dropReport };
  if (cap_deferred.size > 0) {
    const used = new Map<string, number>(); const keyOf = (hex: string) => shareOf(poolOut.get(hex)!, poolOut, payers, ports.selfFp).key;
    for (const hex of valid) { const k = keyOf(hex); used.set(k, (used.get(k) ?? 0) + 1); }
    const still = new Set(cap_deferred);
    for (const hex of [...cap_deferred].sort()) { if (valid.has(hex)) continue; const k = keyOf(hex), n = Math.max(used.get(k) ?? 0, costByFp.get(k) ?? 0); if (n < VALID_CAP_PER_ISSUER) { still.delete(hex); used.set(k, n + 1); } }
    if (still.size < cap_deferred.size) return recompute({ ...next, cap_deferred: still }, ports, forceEffect);
  }
  return next;
}

export function reduceRingDelta(view: RingView, delta: RingDeltaV1, ports: RingReducerPorts): { view: RingView; outcome: ReduceOutcome } {
  if (delta.ring_id_local !== view.ring_id_local) {
    return { view, outcome: { kind: 'rejected', reason: 'wrong-ring' } };
  }
  const form = isWellFormed(delta);
  if (!form.ok) {
    return { view: { ...view, rejected_count: view.rejected_count + 1 }, outcome: { kind: 'rejected', reason: 'malformed' } };
  }
  // N5: verify once, on arrival — the pool entry IS the verification cache; nothing re-verifies.
  if (!verifyRingDelta(delta, ports.verify)) {
    return { view: { ...view, rejected_count: view.rejected_count + 1 }, outcome: { kind: 'rejected', reason: 'bad-signature' } };
  }
  const digest = ringDeltaDigestHex(delta);
  if (view.pool.has(digest)) return { view, outcome: { kind: 'duplicate', delta } };

  // KEY SOURCE + stranger-holding (round-7): the 64-hex issuer id is the hash of the member's
  // public keys, so keys may travel with the ring and nobody can forge an existing member — but
  // new ids are free to mint, so a stranger's flood is unbounded unless holding is earned. A
  // stranger who is not already a ring member is held only when the change can be judged at once:
  // either it is the ring-bound creator beginning, or every parent is already valid and those
  // parents causally introduce the issuer. Otherwise the change is reported as not held and must
  // be fetched again after its parents arrive. Contact knowledge never substitutes for causal
  // introduction; it only shortens MY local list in effect computation.
  if (delta.issuer_fp !== ports.selfFp && !ports.isAdmitted(delta.issuer_fp)) {
    if (!view.effect.ring_members.has(delta.issuer_fp)) {
      const beginning = delta.parents.length === 0 && delta.op === 'join_ack' && epochFollows(delta, view.pool) && ackBindingHolds(delta, view.pool) && genesisBindingHolds(delta);
      const ready = delta.parents.length > 0 && delta.parents.every((q) => view.valid_digests.has(q)) && introducedHolds(delta, view.pool);
      if (!beginning && !ready) {
        const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
        return { view: { ...view, ...reportDropped(view, [entry]) }, outcome: { kind: 'dropped', delta, missing: [] } };
      }
    }
  }

  // cost C, round-4 shape: a removal is never refused because of the signer's OTHER changes —
  // only the signer's own removals fill the removal share. Other over-cap changes are retained
  // INERT and bounded; if somebody else later names one as a parent it validates against the
  // namer's share instead of the issuer's (rule b). Never evict a held valid change (rule c).
  const incoming = shareOf(delta, view.pool, view.payers, ports.selfFp);
  const incomingRemoval = !incoming.guest && (delta.op === 'kick' || delta.op === 'leave');
  {
    const incomingSponsor = incoming.key;
    const sponsorOfHeld = (hex: string): string => shareOf(view.pool.get(hex)!, view.pool, view.payers, ports.selfFp).key;
    let issuerValid = 0;
    let issuerValidRemovals = 0;
    for (const hex of view.valid_digests) {
      if (sponsorOfHeld(hex) !== incomingSponsor) continue;
      const held = view.pool.get(hex)!;
      issuerValid++;
      if (held.op === 'kick' || held.op === 'leave') issuerValidRemovals++;
    }
    const removalFull = incomingRemoval && issuerValidRemovals >= VALID_CAP_PER_ISSUER;
    const issuerCostShare = Math.max(issuerValid, view.cost_shares.get(incomingSponsor) ?? 0);
    const ordinaryFull = !incomingRemoval && issuerCostShare >= VALID_CAP_PER_ISSUER;
    if (removalFull) {
      const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
      return { view: { ...view, ...reportDropped(view, [entry]) }, outcome: { kind: 'dropped', delta, missing: [] } };
    }
    if (ordinaryFull) {
      const deferredCount = [...view.cap_deferred].filter((hex) => view.pool.has(hex) && sponsorOfHeld(hex) === incomingSponsor).length;
      // a change that somebody ELSE's held change names is kept past this limit, at the namer's cost: otherwise their change waits for ever on the phones that got the flood in another order
      const held = [...view.pool.values()];
      const payers = new Set(held.filter((c) => c.issuer_fp !== delta.issuer_fp && c.parents.includes(digest)).map(payerOf));
      const load = (who: string) => new Set(
        held
          .filter((c) => payerOf(c) === who)
          .flatMap((c) => c.parents.filter((q) => view.cap_deferred.has(q) && view.pool.get(q)?.issuer_fp !== c.issuer_fp)),
      ).size;
      const namedAndPaid = [...payers].some((who) => load(who) < VALID_CAP_PER_ISSUER);
      if (deferredCount >= CAP_DEFERRED_PER_ISSUER && !namedAndPaid) {
        const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
        return { view: { ...view, ...reportDropped(view, [entry]) }, outcome: { kind: 'dropped', delta, missing: [] } };
      }
      const pool = new Map(view.pool);
      pool.set(digest, delta);
      const cap_deferred = new Set(view.cap_deferred);
      cap_deferred.add(digest);
      const next = recompute({ ...view, pool, cap_deferred }, ports);
      return { view: next, outcome: { kind: 'waiting', delta, missing: [] } };
    }
  }

  // the supply-the-parents clause: missing parents mean WAITING — reported with the digests,
  // never silent. The shelf is bounded; overflow is REPORTED AS DROPPED so the caller refetches,
  // and a waiting REMOVAL is never crowded out by other kinds (review round-2 N4).
  // Q1: missing means not VALID — a pooled-but-invalid parent is missing exactly like an absent one.
  const missing = delta.parents.filter((p) => !view.valid_digests.has(p));
  if (missing.length > 0) {
    const isRemoval = delta.op === 'kick' || delta.op === 'leave';
    // Q2: priority belongs only to an ADMITTED issuer's removal — a stranger's flood buys nothing.
    const prioritized = isRemoval && (ports.isAdmitted(delta.issuer_fp) || delta.issuer_fp === ports.selfFp || view.effect.ring_members.has(delta.issuer_fp));
    // a removal is refused only when its OWN issuer already fills their share with waiting
    // removals; non-removals count against the issuer's whole share.
    const mine = [...view.waiting.values()].filter((w) => w.delta.issuer_fp === delta.issuer_fp);
    const perIssuer = prioritized ? mine.filter((w) => w.delta.op === 'kick' || w.delta.op === 'leave').length : mine.length;
    if (perIssuer >= WAITING_CAP_PER_ISSUER) {
      const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
      return { view: { ...view, ...reportDropped(view, [entry]) }, outcome: { kind: 'dropped', delta, missing } };
    }
    if (view.waiting.size >= WAITING_CAP_TOTAL) {
      // N4: a full shelf loses removals only over the review's dead body. A waiting REMOVAL evicts
      // the oldest non-removal tenant; the eviction is reported in dropped[] so the caller can
      // refetch what left. A non-removal arriving at a full shelf is itself dropped-and-reported.
      if (!prioritized) {
        const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
        return { view: { ...view, ...reportDropped(view, [entry]) }, outcome: { kind: 'dropped', delta, missing } };
      }
      // eviction takes from whoever holds the most places, starting with their non-removals —
      // nobody's flood costs another person's removal.
      const holderCount = new Map<string, number>();
      for (const w of view.waiting.values()) holderCount.set(w.delta.issuer_fp, (holderCount.get(w.delta.issuer_fp) ?? 0) + 1);
      const biggestFp = [...holderCount.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
      const victimEntry = [...view.waiting.entries()].find(([, w]) => w.delta.issuer_fp === biggestFp && w.delta.op !== 'kick' && w.delta.op !== 'leave')
        ?? [...view.waiting.entries()].find(([, w]) => w.delta.issuer_fp === biggestFp);
      if (victimEntry) {
        const [victimHex, victim] = victimEntry;
        // the victim leaves the POOL entirely — nothing valid can depend on it (validity requires
        // valid parents), so eviction is safe; a redelivery re-admits it. Reported for refetch.
        const pool = new Map(view.pool);
        pool.delete(victimHex);
        const rebased = recompute({ ...view, pool }, ports);
        view = {
          ...rebased,
          ...reportDropped(rebased, [{ digest: victimHex, op: victim.delta.op, issuer_fp: victim.delta.issuer_fp }]),
        };
      } else {
        // a shelf full of nothing-but-removals: genuinely full.
        const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
        return { view: { ...view, ...reportDropped(view, [entry]) }, outcome: { kind: 'dropped', delta, missing } };
      }
    }
  }

  const before = view.valid_digests.size;
  const pool = new Map(view.pool);
  pool.set(digest, delta);
  const next = recompute({ ...view, pool }, ports);
  const applied = next.valid_digests.size > before && next.valid_digests.has(digest);
  if (!applied) {
    if (!next.pool.has(digest)) {
      // Q4: terminal-invalid — pruned and reported in dropped[], never held.
      return { view: next, outcome: { kind: 'rejected', reason: 'malformed' } };
    }
    const missingNow = next.waiting.get(digest)?.missing ?? missing;
    return { view: next, outcome: { kind: 'waiting', delta, missing: missingNow } };
  }
  // Q3: "applied" means something actually changed because of it — a plain member's kick of the
  // creator validates fine and does nothing, and the answer says so.
  if (!next.effect.effective.has(digest)) {
    return { view: next, outcome: { kind: 'valid-no-effect', delta } };
  }
  return { view: next, outcome: { kind: 'applied', delta } };
}

/** Local admission changed for some fingerprint — effect is admission-relative, so recompute.
 *  One call, the admit path's exactly-one hook. */
export function promoteEvidence(view: RingView, ports: RingReducerPorts): RingView {
  return recompute(view, ports, true);
}

/** The local member list for observation/repair tooling: members not removed, whether or not
 *  the viewer has consented to participate. This is NOT a fan-out authorization surface. */
export function observeSet(view: RingView): string[] {
  return [...view.effect.members.values()].filter((m) => !m.removed).map((m) => m.fp);
}

/** The speak-set: the ONLY set fan-out may encrypt to (§3.4). Witnessing ring traffic as an
 *  observer is never enough: until the viewer's own signed ack pins the ring there is nobody
 *  they may encrypt to. */
export function speakSet(view: RingView): string[] {
  if (view.effect.genesis_binding !== 'own-ack' || !view.effect.self_in) return [];
  return observeSet(view);
}

/** §3.2/§5.5 guardrail 1 as a pure fact: has this ring witnessed a removal at its current epoch? */
export function removalAtCurrentEpoch(view: RingView): boolean {
  return [...view.valid_digests].some((hex) => {
    const d = view.pool.get(hex)!;
    return (d.op === 'leave' || d.op === 'kick') && d.epoch === view.effect.epoch;
  });
}

/** Consistency detection between two members comparing notes (§3.3): hash each side's valid set.
 *  Equal ⇒ same witnessed set. Unequal ⇒ surfaced, never auto-resolved. */
export function viewSetHashAtEpoch(view: RingView, epoch: number): string {
  const digests = [...view.valid_digests]
    .filter((hex) => view.pool.get(hex)!.epoch <= epoch)
    .sort();
  // simple deterministic fold — the comparison only needs equality, not structure.
  return digests.join('|') + '@' + epoch;
}

export interface ViewDivergence {
  kind: 'diverged' | 'converged';
  onlyInA?: string[];
  onlyInB?: string[];
}

export function compareViews(a: RingView, b: RingView): ViewDivergence {
  const sharedEpoch = Math.min(a.effect.epoch, b.effect.epoch);
  const convergedChain = viewSetHashAtEpoch(a, sharedEpoch) === viewSetHashAtEpoch(b, sharedEpoch);
  if (convergedChain && a.effect.epoch === b.effect.epoch) return { kind: 'converged' };
  const aset = new Set(observeSet(a));
  const bset = new Set(observeSet(b));
  return {
    kind: 'diverged',
    onlyInA: [...aset].filter((f) => !bset.has(f)),
    onlyInB: [...bset].filter((f) => !aset.has(f)),
  };
}
