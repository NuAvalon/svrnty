// src/lib/messaging/ring/ring-reducer.ts
// Tier-1 ring membership reducer — the LOCAL view of a ring, built exclusively from witnessed
// ring_delta_v1 claims (spec §3.3). Nothing here is a global roster: a member's view is its own
// admitted set, forks merge by set-union at the member-view level, and divergence between two
// members' chains SURFACES — it is never silently canonicalized (that would be inferred graph
// state). Pure module: no store, no transport, no crypto beyond the injected verifier port.
//
// CONVERGENCE MODEL (§3.1 "converge by union", §3.3): deltas arrive out of order — pairwise
// fan-out has no global ordering, by design. The reducer is therefore order-INDEPENDENT per
// subject: the highest-epoch witnessed claim about a member decides their state, however the
// deltas interleave in delivery. Racing claims at the SAME epoch are the spec's "fork" case:
// both enter the chain, the removal-wins tie-break below keeps application deterministic, and
// members who witnessed only one side diverge — which compareViews surfaces honestly, never
// auto-resolves.

import {
  RingDeltaV1,
  RingDeltaVerifier,
  epochSetHash,
  ringDeltaDigestHex,
  verifyRingDelta,
} from './ring-delta';

/** review #836 fix 5: the evidence shelf is bounded — a valid signature is cheap to mint,
 *  so an unbounded shelf is a memory-exhaustion surface. Caps are per-issuer and total;
 *  overflow is dropped and COUNTED (honesty: the drop is visible, never silent). */
export const EVIDENCE_CAP_PER_ISSUER = 64;
export const EVIDENCE_CAP_TOTAL = 256;

/** review #836 fix 3: fingerprints are canonical lowercase 64-hex or the delta is malformed —
 *  a second spelling of one person must never enter the view. */
const FP_RE = /^[0-9a-f]{64}$/;
const VALID_OPS = new Set(['invite', 'join_ack', 'leave', 'kick', 'meta']);
const VALID_EDGES = new Set(['mutual', 'vouched']);

function isWellFormed(delta: RingDeltaV1): boolean {
  if (!VALID_OPS.has(delta.op)) return false;
  if (!VALID_EDGES.has(delta.witness?.edge)) return false;
  if (!FP_RE.test(delta.subject_fp) || !FP_RE.test(delta.issuer_fp)) return false;
  if (delta.witness?.voucher_fp !== undefined && !FP_RE.test(delta.witness.voucher_fp)) return false;
  // review #836 fix 1b (shape half): negative epochs are never legitimate; fractional/NaN are
  // refused by canonicalize at verify time, but shape-checking here keeps the reject reason honest.
  if (!Number.isInteger(delta.epoch) || delta.epoch < 0) return false;
  return true;
}

export interface RingMemberState {
  fp: string;
  admit_edge: 'mutual' | 'vouched';
  card_epoch: number;
  voucher_fp?: string;
  /** epoch of the delta that introduced (or last re-introduced) this member into the view. */
  since_epoch: number;
  /** the highest-epoch removal witnessed for this member. Present-but-never-introduced entries
   *  are tombstones: evidence that a removal was claimed, never speak-set members. */
  removed?: { epoch: number; by: 'leave' | 'kick'; issuer_fp: string };
}

export interface RingView {
  ring_id_local: string;
  /** highest epoch witnessed on this ring's accepted chain. */
  epoch: number;
  members: Map<string, RingMemberState>;
  /** accepted deltas in application order — the witnessed set the epoch hashes chain over. */
  accepted: RingDeltaV1[];
  /** review #836 fix 2: digests of the accepted set — redelivery of an already-held delta is a
   *  no-op, so pairwise fan-out retries cannot grow the chain or fake a divergence. */
  accepted_digests: Set<string>;
  /** signature-valid deltas that cannot take effect yet — the issuer is not admitted locally, or
   *  the subject has not completed LOCAL admission. Evidence, never speak-set (§3.3); re-evaluated
   *  by promoteEvidence when local admission completes. */
  evidence: RingDeltaV1[];
  /** count only, never content — a forged or malformed delta is not even evidence. */
  rejected_count: number;
  /** evidence dropped because the bounded shelf was full (review #836 fix 5) — counted, never silent. */
  evidence_dropped: number;
}

export interface RingReducerPorts {
  verify: RingDeltaVerifier;
  /** the LOCAL admission oracle — is this fingerprint admitted in my own address book right now?
   *  Injected so the reducer never imports the contacts store (same seam style as acceptInboundNote). */
  isAdmitted: (fp: string) => boolean;
  /** my own fingerprint — self-claims are locally authoritative. */
  selfFp: string;
}

export function emptyRingView(ringIdLocal: string): RingView {
  return {
    ring_id_local: ringIdLocal,
    epoch: 0,
    members: new Map(),
    accepted: [],
    accepted_digests: new Set(),
    evidence: [],
    rejected_count: 0,
    evidence_dropped: 0,
  };
}

export type ReduceOutcome =
  | { kind: 'applied'; delta: RingDeltaV1 }
  | { kind: 'duplicate'; delta: RingDeltaV1 }
  | { kind: 'evidence'; delta: RingDeltaV1; reason: 'issuer-unadmitted' | 'subject-unadmitted' | 'epoch-too-far' | 'invite-unbound' | 'chain-diverged' }
  | { kind: 'rejected'; reason: 'bad-signature' | 'wrong-ring' | 'malformed' };

function isSelfClaimOnly(op: RingDeltaV1['op']): boolean {
  return op === 'leave' || op === 'join_ack' || op === 'meta';
}

/** Shelve a delta as evidence under the bounded-shelf caps (review #836 fix 5). Overflow is
 *  dropped and counted — the shelf existing at all is a honesty surface, never a memory sink. */
function shelve(view: RingView, delta: RingDeltaV1): { view: RingView; shelved: boolean } {
  // redelivery of an already-shelved delta is a no-op — the shelf is a SET, not a log.
  if (view.evidence.some((d) => ringDeltaDigestHex(d) === ringDeltaDigestHex(delta))) {
    return { view, shelved: false };
  }
  const perIssuer = view.evidence.filter((d) => d.issuer_fp === delta.issuer_fp).length;
  if (view.evidence.length >= EVIDENCE_CAP_TOTAL || perIssuer >= EVIDENCE_CAP_PER_ISSUER) {
    return { view: { ...view, evidence_dropped: view.evidence_dropped + 1 }, shelved: false };
  }
  return { view: { ...view, evidence: [...view.evidence, delta] }, shelved: true };
}

/** Core single-delta reduction — no evidence re-evaluation (the public wrapper owns that loop). */
function reduceOne(view: RingView, delta: RingDeltaV1, ports: RingReducerPorts): { view: RingView; outcome: ReduceOutcome } {
  const reject = (reason: 'bad-signature' | 'wrong-ring' | 'malformed'): { view: RingView; outcome: ReduceOutcome } => ({
    view: reason === 'wrong-ring' ? view : { ...view, rejected_count: view.rejected_count + 1 },
    outcome: { kind: 'rejected', reason },
  });

  if (delta.ring_id_local !== view.ring_id_local) return reject('wrong-ring');
  // review #836 fix 3: shape before signature — a non-canonical fingerprint or a negative
  // epoch is malformed regardless of how well it signs.
  if (!isWellFormed(delta)) return reject('malformed');
  if (!verifyRingDelta(delta, ports.verify)) return reject('bad-signature');
  if (delta.op === 'kick' && delta.subject_fp === delta.issuer_fp) return reject('malformed'); // kicking yourself is 'leave'
  if (isSelfClaimOnly(delta.op) && delta.subject_fp !== delta.issuer_fp) return reject('malformed');

  // review #836 fix 2: redelivery of an already-accepted delta is a no-op — fan-out retries
  // cannot grow the chain, fake divergence in compareViews, or double-apply anything.
  const digest = ringDeltaDigestHex(delta);
  if (view.accepted_digests.has(digest)) {
    return { view, outcome: { kind: 'duplicate', delta } };
  }

  const issuerAdmitted = ports.isAdmitted(delta.issuer_fp) || delta.issuer_fp === ports.selfFp;
  if (!issuerAdmitted) {
    // §3.3: member-authorization = admitted-edge. A claim from an issuer I have not admitted is
    // evidence only — never effective, however well-signed.
    const s = shelve(view, delta);
    return { view: s.view, outcome: { kind: 'evidence', delta, reason: 'issuer-unadmitted' } };
  }

  const subjectAdmitted = ports.isAdmitted(delta.subject_fp) || delta.subject_fp === ports.selfFp;
  const needsSubjectAdmission = delta.op === 'invite' || delta.op === 'join_ack';
  if (needsSubjectAdmission && !subjectAdmitted) {
    const s = shelve(view, delta);
    return { view: s.view, outcome: { kind: 'evidence', delta, reason: 'subject-unadmitted' } };
  }

  // review #836 fix 1b (leap half): an epoch is legitimate only one ahead of what I have
  // already witnessed — epoch E requires the chain through E-1. A jump (the measured
  // MAX_SAFE_INTEGER kick) shelves as evidence forever; honest out-of-order delivery shelves
  // only until the gap fills, because every accept re-evaluates the shelf. Empty views
  // witness only epoch 0 — a ring's chain always begins at genesis.
  const epochCeiling = (view.accepted.length === 0 ? -1 : view.epoch) + 1;
  if (delta.epoch > epochCeiling) {
    const s = shelve(view, delta);
    return { view: s.view, outcome: { kind: 'evidence', delta, reason: 'epoch-too-far' } };
  }

  // review #836 fix 1b (chain half): the delta's prev_epoch_hash must match MY witnessed set at
  // epochs strictly below its own. This is what makes membership verdicts order-independent:
  // a delta whose authority depends on the chain state (the join_ack invite-binding below)
  // cannot be judged early, because the verdict premise — what the chain holds at lower epochs —
  // is verified complete before the verdict is ever made. Mismatch shelves honestly: out-of-order
  // delivery converges as the chain fills (every accept re-evaluates the shelf), and a permanent
  // mismatch IS the spec's fork — the issuer's witnessed set diverges from mine, which is
  // surfaced by the shelving itself, never silently canonicalized.
  const myPriorSet = view.accepted.filter((d) => d.epoch < delta.epoch);
  if (epochSetHash(myPriorSet) !== delta.prev_epoch_hash) {
    const s = shelve(view, delta);
    return { view: s.view, outcome: { kind: 'evidence', delta, reason: 'chain-diverged' } };
  }

  // review #836 fix 1a: a join_ack takes effect only as the creator's genesis self-claim or
  // bound to a LIVE invite — one my accepted chain holds, at a lower epoch, not negated by any
  // later removal of the subject. The binding travels in the witness as the invite's digest,
  // so a kick kills the invite and the ack with it: re-entry requires a NEW invite.
  if (delta.op === 'join_ack') {
    if (delta.witness.invite_digest !== undefined) {
      // digest-bound ack: the referenced invite must be held, at no-later epoch, and LIVE —
      // any removal of the subject after the invite's epoch kills it (review #836 1a: "an old
      // invite can't be reused after a kick" — re-entry requires a NEW invite).
      const boundDigest = delta.witness.invite_digest;
      const invite = view.accepted.find(
        (d) => d.op === 'invite'
          && d.subject_fp === delta.subject_fp
          && ringDeltaDigestHex(d) === boundDigest
          && d.epoch <= delta.epoch,
      );
      // the invite is dead only if a removal landed BETWEEN it and this ack — removal.epoch in
      // (invite.epoch, ack.epoch] (equal-epoch removal fails closed, the spec's fork posture).
      // A removal AFTER the ack negates nothing: the member joined honestly and what followed
      // is ordinary membership traffic. Epoch-windowed, so the predicate is a pure function of
      // the witnessed SET — order of arrival cannot change the verdict.
      const negated = invite
        ? view.accepted.some(
            (d) => (d.op === 'kick' || d.op === 'leave')
              && d.subject_fp === delta.subject_fp
              && d.epoch > invite.epoch
              && d.epoch <= delta.epoch,
          )
        : false;
      if (!invite || negated) {
        // shelving is correct even for the honest case: the ack may arrive BEFORE the invite
        // it answers — the shelf re-evaluates when the invite lands. A forged ack never leaves.
        const s = shelve(view, delta);
        return { view: s.view, outcome: { kind: 'evidence', delta, reason: 'invite-unbound' } };
      }
    } else {
      // digestless self-claim — the genesis shape. Legitimate ONLY for a member nobody ever
      // invited and nobody ever removed: if an invite for the subject is held, the digest was
      // required; if a removal is held, the self-claim is the measured re-entry attack
      // (review #836 1a) and never takes effect. Residual: the creator-binding of a true
      // genesis is the open argon question (RING-IMPL-NOTES) — out-of-order arrival means the
      // invite-check is only as strong as the witnessed set, which compareViews surfaces.
      const inviteHeld = view.accepted.some(
        (d) => d.op === 'invite' && d.subject_fp === delta.subject_fp && d.epoch <= delta.epoch,
      );
      const removalHeld = view.accepted.some(
        (d) => (d.op === 'kick' || d.op === 'leave')
          && d.subject_fp === delta.subject_fp
          && d.epoch <= delta.epoch,
      );
      if (inviteHeld || removalHeld) {
        const s = shelve(view, delta);
        return { view: s.view, outcome: { kind: 'evidence', delta, reason: 'invite-unbound' } };
      }
    }
  }

  const members = new Map(view.members);
  const accepted = [...view.accepted, delta];
  const accepted_digests = new Set(view.accepted_digests);
  accepted_digests.add(digest);

  switch (delta.op) {
    case 'invite':
    case 'join_ack': {
      const existing = members.get(delta.subject_fp);
      const introduced: RingMemberState = {
        fp: delta.subject_fp,
        admit_edge: delta.witness.edge,
        card_epoch: delta.witness.card_epoch,
        voucher_fp: delta.witness.voucher_fp,
        since_epoch: delta.epoch,
      };
      if (!existing) {
        members.set(delta.subject_fp, introduced);
      } else if (existing.removed) {
        // re-introduction wins only over STRICTLY older removals — highest epoch decides, so
        // delivery order cannot change the outcome. Equal epoch = the spec's fork case: removal
        // stands (fail-closed on membership), divergence surfaces in compareViews.
        if (delta.epoch > existing.removed.epoch) members.set(delta.subject_fp, introduced);
      } else if (delta.epoch > existing.since_epoch) {
        // review #836 fix 4 (their measured one-branch fix): a re-introduction at a HIGHER epoch
        // raises since_epoch even while the member is present — otherwise a removal between the
        // two introductions wins-or-loses depending on delivery order (117/3000 random sets were
        // order-dependent; with this branch all six orders of the measured case agree and the
        // random test finds 0/3000). Attributes pin to the highest-epoch introduction too
        // (review #836 fix 5) — one rule, one place.
        members.set(delta.subject_fp, introduced);
      }
      // present & not removed at equal-or-lower epoch: idempotent — union semantics absorb
      // redelivery for free; equal-epoch divergent content is the fork case and surfaces.
      break;
    }
    case 'leave':
    case 'kick': {
      // a kick naming ME, not issued by me, never removes me from my own view — membership is
      // always a local view (§3.2). The claim still enters the chain as evidence of what the
      // issuer asserted; it is a no-op for my membership state.
      if (delta.op === 'kick' && delta.subject_fp === ports.selfFp && delta.issuer_fp !== ports.selfFp) break;
      const removal = { epoch: delta.epoch, by: delta.op, issuer_fp: delta.issuer_fp };
      const existing = members.get(delta.subject_fp);
      if (!existing) {
        // tombstone: the removal must survive an invite that is OLDER but arrives LATER.
        members.set(delta.subject_fp, {
          fp: delta.subject_fp,
          admit_edge: delta.witness.edge,
          card_epoch: delta.witness.card_epoch,
          voucher_fp: delta.witness.voucher_fp,
          since_epoch: delta.epoch,
          removed: removal,
        });
      } else if (existing.removed) {
        if (delta.epoch > existing.removed.epoch) {
          members.set(delta.subject_fp, { ...existing, removed: removal });
        }
      } else if (delta.epoch >= existing.since_epoch) {
        // a removal only reaches back as far as the introduction it negates — a stale removal
        // (epoch below since_epoch) cannot erase a newer re-introduction.
        members.set(delta.subject_fp, { ...existing, removed: removal });
      }
      break;
    }
    case 'meta':
      break; // no membership mutation — chain evidence only.
  }

  const next: RingView = {
    ...view,
    epoch: Math.max(view.epoch, delta.epoch),
    members,
    accepted,
    accepted_digests,
  };
  return { view: next, outcome: { kind: 'applied', delta } };
}

/** Drain the evidence shelf through reduceOne until no further delta promotes. Shelving is
 *  order-independent in effect: a stalled delta re-shelves, a rejected one is counted and gone.
 *  Loops because one promotion can unlock the next (the gap-fill cascade of the epoch-leap rule). */
function drainEvidence(view: RingView, ports: RingReducerPorts): RingView {
  let out = view;
  for (;;) {
    const before = out.evidence.length;
    const shelf = out.evidence;
    out = { ...out, evidence: [] };
    for (const d of shelf) {
      out = reduceOne(out, d, ports).view;
    }
    // fixed point: either the shelf is empty or a full pass promoted nothing new.
    if (out.evidence.length === 0 || out.evidence.length >= before) return out;
  }
}

/** Apply one witnessed delta to the view. Pure — returns a NEW view; the input is not mutated.
 *  Every accept re-evaluates the evidence shelf: out-of-order delivery shelves honestly and
 *  converges as the gaps fill (review #836 — the shelf is part of the convergence machine). */
export function reduceRingDelta(view: RingView, delta: RingDeltaV1, ports: RingReducerPorts): { view: RingView; outcome: ReduceOutcome } {
  const r = reduceOne(view, delta, ports);
  if (r.outcome.kind !== 'applied') return r;
  return { view: drainEvidence(r.view, ports), outcome: r.outcome };
}

/** Local admission completed for some fingerprint — re-evaluate the evidence shelf. Exposed as
 *  one call so the admit-path wiring has exactly one hook (§3.3: "until local admission completes"). */
export function promoteEvidence(view: RingView, ports: RingReducerPorts): RingView {
  return drainEvidence(view, ports);
}

/** The speak-set: members I admitted into this ring who are not removed. This is the ONLY set
 *  fan-out may encrypt to — evidence members and tombstones are never in it (§3.4 display
 *  honesty: absence is ambiguous, never rendered with a reason). */
export function speakSet(view: RingView): string[] {
  return [...view.members.values()].filter((m) => !m.removed).map((m) => m.fp);
}

/** §3.2/§5.5 guardrail 1 as a pure fact: has this ring witnessed a removal at its current epoch?
 *  The send side uses it to force the epoch bump NOW rather than at the next timer boundary —
 *  revocation never waits for the timer. */
export function removalAtCurrentEpoch(view: RingView): boolean {
  return view.accepted.some(
    (d) => (d.op === 'leave' || d.op === 'kick') && d.epoch === view.epoch,
  );
}

/** Consistency detection between two members comparing notes (§3.3): hash each side's accepted
 *  delta set up to a given epoch. Equal ⇒ same witnessed set (order-independent — the union
 *  converged). Unequal ⇒ "your view ≠ mine", surfaced honestly; nothing here auto-resolves it,
 *  because picking a winner silently would be a hidden roster. */
export function viewSetHashAtEpoch(view: RingView, epoch: number): string {
  return epochSetHash(view.accepted.filter((d) => d.epoch <= epoch));
}

export interface ViewDivergence {
  kind: 'diverged' | 'converged';
  /** when diverged: the symmetric difference of the two speak-sets — surfaced, never resolved. */
  onlyInA?: string[];
  onlyInB?: string[];
}

export function compareViews(a: RingView, b: RingView): ViewDivergence {
  const sharedEpoch = Math.min(a.epoch, b.epoch);
  const convergedChain = viewSetHashAtEpoch(a, sharedEpoch) === viewSetHashAtEpoch(b, sharedEpoch);
  if (convergedChain && a.epoch === b.epoch) return { kind: 'converged' };
  const aset = new Set(speakSet(a));
  const bset = new Set(speakSet(b));
  return {
    kind: 'diverged',
    onlyInA: [...aset].filter((f) => !bset.has(f)),
    onlyInB: [...bset].filter((f) => !aset.has(f)),
  };
}
