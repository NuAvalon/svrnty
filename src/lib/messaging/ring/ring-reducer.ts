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
  verifyRingDelta,
} from './ring-delta';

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
  /** signature-valid deltas that cannot take effect yet — the issuer is not admitted locally, or
   *  the subject has not completed LOCAL admission. Evidence, never speak-set (§3.3); re-evaluated
   *  by promoteEvidence when local admission completes. */
  evidence: RingDeltaV1[];
  /** count only, never content — a forged or malformed delta is not even evidence. */
  rejected_count: number;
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
    evidence: [],
    rejected_count: 0,
  };
}

export type ReduceOutcome =
  | { kind: 'applied'; delta: RingDeltaV1 }
  | { kind: 'evidence'; delta: RingDeltaV1; reason: 'issuer-unadmitted' | 'subject-unadmitted' }
  | { kind: 'rejected'; reason: 'bad-signature' | 'wrong-ring' | 'malformed' };

function isSelfClaimOnly(op: RingDeltaV1['op']): boolean {
  return op === 'leave' || op === 'join_ack' || op === 'meta';
}

/** Apply one witnessed delta to the view. Pure — returns a NEW view; the input is not mutated. */
export function reduceRingDelta(view: RingView, delta: RingDeltaV1, ports: RingReducerPorts): { view: RingView; outcome: ReduceOutcome } {
  const reject = (reason: 'bad-signature' | 'wrong-ring' | 'malformed'): { view: RingView; outcome: ReduceOutcome } => ({
    view: reason === 'wrong-ring' ? view : { ...view, rejected_count: view.rejected_count + 1 },
    outcome: { kind: 'rejected', reason },
  });

  if (delta.ring_id_local !== view.ring_id_local) return reject('wrong-ring');
  if (!verifyRingDelta(delta, ports.verify)) return reject('bad-signature');
  if (delta.op === 'kick' && delta.subject_fp === delta.issuer_fp) return reject('malformed'); // kicking yourself is 'leave'
  if (isSelfClaimOnly(delta.op) && delta.subject_fp !== delta.issuer_fp) return reject('malformed');
  const issuerAdmitted = ports.isAdmitted(delta.issuer_fp) || delta.issuer_fp === ports.selfFp;
  if (!issuerAdmitted) {
    // §3.3: member-authorization = admitted-edge. A claim from an issuer I have not admitted is
    // evidence only — never effective, however well-signed.
    const evidence = [...view.evidence, delta];
    return { view: { ...view, evidence }, outcome: { kind: 'evidence', delta, reason: 'issuer-unadmitted' } };
  }

  const subjectAdmitted = ports.isAdmitted(delta.subject_fp) || delta.subject_fp === ports.selfFp;
  const needsSubjectAdmission = delta.op === 'invite' || delta.op === 'join_ack';
  if (needsSubjectAdmission && !subjectAdmitted) {
    const evidence = [...view.evidence, delta];
    return { view: { ...view, evidence }, outcome: { kind: 'evidence', delta, reason: 'subject-unadmitted' } };
  }

  const members = new Map(view.members);
  const accepted = [...view.accepted, delta];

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
      }
      // present & not removed: idempotent — union semantics absorb redelivery for free.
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
  };
  return { view: next, outcome: { kind: 'applied', delta } };
}

/** Local admission completed for some fingerprint — re-evaluate the evidence shelf. Exposed as
 *  one call so the admit-path wiring has exactly one hook (§3.3: "until local admission completes"). */
export function promoteEvidence(view: RingView, ports: RingReducerPorts): RingView {
  // Single pass: applicability consults only the ports admission oracle (the local address book),
  // never ring state — so no delta in the shelf can unlock another within one call. reduceRingDelta
  // re-shelves whatever is still stalled; whatever it rejects is counted and gone.
  let out: RingView = { ...view, evidence: [] };
  for (const d of view.evidence) {
    out = reduceRingDelta(out, d, ports).view;
  }
  return out;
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
