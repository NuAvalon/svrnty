// src/lib/messaging/ring/ring-reducer.ts
// Tier-1 ring membership reducer — the LOCAL view of a ring, built exclusively from witnessed
// ring_delta_v1 claims (spec §3.3), review #836 ROUND-2.
//
// ROUND-2 ARCHITECTURE — validity and effect are SEPARATE, and neither can pull the other down:
//
//   VALIDITY is a property of the delta plus its named parents only: form and signature check
//   out, every parent digest is itself held as a valid delta, and the epoch follows from the
//   parents (0 parentless, else 1 + max). A parent counts as held once ITS form and signature
//   check out — even if its issuer is not my contact: ADMISSION DECIDES EFFECT, NEVER VALIDITY.
//   Because validity never looks at what else the receiver holds, honest concurrent issuance at
//   one epoch cannot wedge anyone — the round-1 failure the review measured.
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
  ringDeltaDigestHex,
  verifyRingDelta,
} from './ring-delta';

/** The waiting shelf is bounded — a valid signature is cheap to mint. Caps are per-issuer and
 *  total; overflow is REPORTED AS DROPPED so the caller can refetch (review #836 round-2 N4). */
export const WAITING_CAP_PER_ISSUER = 64;
export const WAITING_CAP_TOTAL = 256;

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
  /** every form-and-signature-valid delta held, by digest — the validity pool. Includes deltas
   *  whose issuers are not admitted locally: admission decides effect, never validity. */
  pool: Map<string, RingDeltaV1>;
  /** digests whose parents are all in the pool (transitively valid) — recomputed as the pool grows. */
  valid_digests: Set<string>;
  /** digests held but still missing parents — the waiting set. */
  waiting: Map<string, { delta: RingDeltaV1; missing: string[] }>;
  /** waiting deltas dropped because the shelf was full — reported so the caller can refetch (N4). */
  dropped: Array<{ digest: string; op: string; issuer_fp: string }>;
  /** count only, never content — a forged or malformed delta is not even held. */
  rejected_count: number;
  /** the effect cache — recomputed from the whole valid set whenever it changes. */
  effect: EffectState;
}

export interface EffectState {
  members: Map<string, RingMemberState>;
  admins: Set<string>;
  creator_fp: string | null;
  /** 'pending' = no genesis yet; 'fork' = competing geneses — surfaced, never auto-resolved. */
  genesis_state: 'ok' | 'pending' | 'fork';
  /** valid deltas the void rule silenced — issuer removed and the removal did not name them.
   *  Reported honestly (N4 surface): an honest last act the remover had not seen shows here,
   *  so a kick that therefore did not apply is visible to the remaining admins. */
  voided: Array<{ digest: string; op: string; issuer_fp: string; subject_fp: string }>;
  /** highest epoch among valid deltas — display/consistency use only, never a validity input. */
  epoch: number;
}

export interface RingReducerPorts {
  verify: RingDeltaVerifier;
  /** the LOCAL admission oracle — is this fingerprint admitted in my own address book right now? */
  isAdmitted: (fp: string) => boolean;
  /** my own fingerprint — self-claims are locally authoritative. */
  selfFp: string;
}

export function emptyRingView(ringIdLocal: string): RingView {
  return {
    ring_id_local: ringIdLocal,
    pool: new Map(),
    valid_digests: new Set(),
    waiting: new Map(),
    dropped: [],
    rejected_count: 0,
    effect: {
      members: new Map(),
      admins: new Set(),
      creator_fp: null,
      genesis_state: 'pending',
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

// ---------------------------------------------------------------------------------------------
// effect — the deterministic function of the whole valid set
// ---------------------------------------------------------------------------------------------

interface ScanDelta {
  d: RingDeltaV1;
  digest: string;
  anc: Set<string>; // transitive parent digests, excluding self
}

/** Ancestor closure, memoized per computation. */
function ancestorMap(valid: RingDeltaV1[]): Map<string, ScanDelta> {
  const byDigest = new Map<string, RingDeltaV1>();
  for (const d of valid) byDigest.set(ringDeltaDigestHex(d), d);
  const out = new Map<string, ScanDelta>();
  const visiting = new Set<string>();
  const ancOf = (digest: string): Set<string> => {
    const memo = out.get(digest);
    if (memo) return memo.anc;
    if (visiting.has(digest)) return new Set(); // a cycle is malformed DAG input — contribute nothing
    const d = byDigest.get(digest);
    if (!d) return new Set();
    visiting.add(digest);
    const anc = new Set<string>();
    for (const p of d.parents) {
      anc.add(p);
      for (const q of ancOf(p)) anc.add(q);
    }
    visiting.delete(digest);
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

export function computeEffect(valid: RingDeltaV1[], ports: RingReducerPorts): EffectState {
  const anc = ancestorMap(valid);
  // deterministic topological order: parents always sort before children because epoch strictly
  // increases along every parent edge; ties break on the digest, which is total.
  const order = [...anc.values()].sort((a, b) => a.d.epoch - b.d.epoch || (a.digest < b.digest ? -1 : 1));

  // admission decides effect: the effect-eligible set is the valid set filtered to locally
  // admitted issuers (self always counts). Validity itself never filtered.
  const eligible = new Map<string, ScanDelta>();
  for (const sd of order) {
    if (ports.isAdmitted(sd.d.issuer_fp) || sd.d.issuer_fp === ports.selfFp) eligible.set(sd.digest, sd);
  }

  // genesis, review round-2 N2 — exactly one, bound to a creator the member LEARNS FROM THEIR
  // INVITE. A bare parentless join_ack is NOT a genesis claim that can fork anything: the
  // candidate set is parentless join_acks actually REFERENCED (in the ancestry of some other
  // valid delta) — an unreferenced one is noise and ignored. The canonical genesis is the one
  // in the ancestry of the VIEWER'S OWN introduction chain when the viewer has one (the view is
  // a local view, §3.2 — my invite tells me who the creator is); otherwise the unique referenced
  // candidate. Two referenced candidates with no self-chain to pick between them IS the fork —
  // surfaced, never auto-resolved.
  const isGenesisShape = (sd: ScanDelta) => sd.d.parents.length === 0 && sd.d.op === 'join_ack' && eligible.has(sd.digest);
  const referenced = new Set<string>();
  for (const sd of order) for (const a of sd.anc) referenced.add(a);
  const candidates = order.filter((sd) => isGenesisShape(sd) && referenced.has(sd.digest));
  const selfIntros = order.filter(
    (sd) => (sd.d.op === 'invite' || sd.d.op === 'join_ack') && sd.d.subject_fp === ports.selfFp && eligible.has(sd.digest),
  );
  let chosen: ScanDelta | undefined;
  if (selfIntros.length > 0) {
    // the viewer's own chain decides, latest introduction first — anything else claiming genesis
    // beside it is a fork someone ELSE may see; compareViews surfaces it between members.
    const latest = selfIntros[selfIntros.length - 1];
    chosen = order.find((sd) => isGenesisShape(sd) && (latest.anc.has(sd.digest) || sd.digest === latest.digest));
  }
  if (!chosen && candidates.length === 1) chosen = candidates[0];
  const base: EffectState = {
    members: new Map(),
    admins: new Set(),
    creator_fp: null,
    genesis_state: chosen ? 'ok' : candidates.length === 0 && !order.some(isGenesisShape) ? 'pending' : candidates.length === 0 ? 'pending' : 'fork',
    voided: [],
    epoch: order.length === 0 ? 0 : Math.max(...order.map((sd) => sd.d.epoch)),
  };
  if (base.genesis_state !== 'ok' || !chosen) return { ...base, epoch: base.epoch };
  const genesis = chosen;
  const creator = genesis.d.issuer_fp;
  base.creator_fp = creator;

  // fixed-point void computation: scan with the void set of the previous pass; removals that
  // effectively land in a pass expand the voids of the next. Converges quickly on honest sets;
  // the cap is a fail-closed backstop against pathological oscillation.
  let voidSet = new Set<string>();
  let finalScan: { members: Map<string, RingMemberState>; admins: Set<string> } | null = null;

  const scan = (voids: Set<string>) => {
    const members = new Map<string, RingMemberState>();
    const admins = new Set<string>([creator]);
    const liveIntroductions = new Map<string, string[]>(); // fp → effective introduction digests, scan order
    const removals = new Map<string, string[]>(); // fp → effective removal digests, scan order
    const effectiveDeltas = new Set<string>(); // every delta that had effect — authority chains check against it

    const isLive = (fp: string): boolean => {
      const intros = liveIntroductions.get(fp) ?? [];
      if (intros.length === 0) return false;
      const rems = removals.get(fp) ?? [];
      if (rems.length === 0) return true;
      // live iff some introduction is not covered by any removal.
      return intros.some((intro) => !rems.some((r) => removalCovers(anc, r, intro)));
    };

    const applyScan = (sd: ScanDelta) => {
      const { d, digest } = sd;
      if (voids.has(digest)) return;
      if (!eligible.has(digest)) return;
      const issuerLive = isLive(d.issuer_fp);
      switch (d.op) {
        case 'join_ack': {
          if (digest === genesis.digest) {
            members.set(creator, {
              fp: creator,
              admit_edge: d.witness.edge,
              card_epoch: d.witness.card_epoch,
              since_digest: digest,
            });
            liveIntroductions.set(creator, [digest]);
            effectiveDeltas.add(digest);
            return;
          }
          // a non-genesis ack introduces only when its issuer is not alive yet (it IS the
          // introduction — a live member's re-ack is idempotent noise) and the invite it
          // answers is held in the valid eligible set.
          const inv = d.witness.invite_digest ? anc.get(d.witness.invite_digest) : undefined;
          // the invite must itself have had EFFECT — an ack cannot resurrect a broken authority
          // chain (inviter not live, not admin, or the invite voided). parents scan before children,
          // so effectiveness is already decided here.
          if (!inv || !effectiveDeltas.has(inv.digest)) return;
          if (isLive(d.subject_fp)) return; // already in — nothing to re-introduce
          const rems = removals.get(d.subject_fp) ?? [];
          if (rems.some((r) => removalCovers(anc, r, digest))) return; // concurrent/earlier removal wins
          members.set(d.subject_fp, {
            fp: d.subject_fp,
            admit_edge: d.witness.edge,
            card_epoch: d.witness.card_epoch,
            voucher_fp: d.witness.voucher_fp,
            since_digest: digest,
          });
          liveIntroductions.set(d.subject_fp, [...(liveIntroductions.get(d.subject_fp) ?? []), digest]);
          effectiveDeltas.add(digest);
          return;
        }
        case 'invite': {
          // only a live ADMIN introduces (interim rule: who-may-add is open with Peter; admins-only
          // is the fail-closed reading — re-seam when his answer lands).
          if (!issuerLive || !admins.has(d.issuer_fp)) return;
          if (isLive(d.subject_fp)) return; // a live member is already introduced
          const rems = removals.get(d.subject_fp) ?? [];
          if (rems.some((r) => removalCovers(anc, r, digest))) return;
          members.set(d.subject_fp, {
            fp: d.subject_fp,
            admit_edge: d.witness.edge,
            card_epoch: d.witness.card_epoch,
            voucher_fp: d.witness.voucher_fp,
            since_digest: digest,
          });
          liveIntroductions.set(d.subject_fp, [...(liveIntroductions.get(d.subject_fp) ?? []), digest]);
          effectiveDeltas.add(digest);
          return;
        }
        case 'leave': {
          // leaving is self-service: any live member may leave; even a non-live member's leave
          // is recorded as a tombstone (honest evidence of their intent, harmless).
          const existing = members.get(d.subject_fp);
          removals.set(d.subject_fp, [...(removals.get(d.subject_fp) ?? []), digest]);
          effectiveDeltas.add(digest);
          if (existing) {
            members.set(d.subject_fp, { ...existing, removed: { by: 'leave', issuer_fp: d.issuer_fp, digest } });
          } else {
            members.set(d.subject_fp, {
              fp: d.subject_fp,
              admit_edge: d.witness.edge,
              card_epoch: d.witness.card_epoch,
              since_digest: digest,
              removed: { by: 'leave', issuer_fp: d.issuer_fp, digest },
            });
          }
          return;
        }
        case 'kick': {
          // admins remove members; only the creator removes an admin; nobody removes the creator.
          if (!issuerLive || !admins.has(d.issuer_fp)) return;
          if (d.subject_fp === creator) return;
          if (admins.has(d.subject_fp) && !mayRemoveAdmin(d.issuer_fp, d.subject_fp, creator)) return;
          const existing = members.get(d.subject_fp);
          removals.set(d.subject_fp, [...(removals.get(d.subject_fp) ?? []), digest]);
          effectiveDeltas.add(digest);
          if (existing) {
            members.set(d.subject_fp, { ...existing, removed: { by: 'kick', issuer_fp: d.issuer_fp, digest } });
          } else {
            members.set(d.subject_fp, {
              fp: d.subject_fp,
              admit_edge: d.witness.edge,
              card_epoch: d.witness.card_epoch,
              since_digest: digest,
              removed: { by: 'kick', issuer_fp: d.issuer_fp, digest },
            });
          }
          return;
        }
        case 'grant_admin': {
          // the creator grants admin (Peter's Signal logic); the grant is a delta like any other —
          // the void rule can silence it, and only a live creator grants.
          if (d.issuer_fp !== creator || !issuerLive) return;
          if (members.has(d.subject_fp)) admins.add(d.subject_fp);
          return;
        }
        case 'revoke_admin': {
          // creator-only demotion, acyclic by construction; demotion never touches membership.
          if (d.issuer_fp !== creator) return;
          if (d.subject_fp !== creator) admins.delete(d.subject_fp);
          return;
        }
        case 'meta':
          return;
      }
    };

    for (const sd of order) applyScan(sd);
    return { members, admins, liveIntroductions, removals, effectiveDeltas };
  };

  const computeVoids = (scanResult: ReturnType<typeof scan>): Set<string> => {
    const out = new Set<string>();
    // every effective removal R of member M voids every M-signed delta D unless R names it
    // (D ∈ ancestors(R)) or a re-introduction I2 shields it (R ∈ ancestors(I2) ∧ I2 ∈ ancestors(D)).
    const effectiveRemovals: Array<{ fp: string; digest: string }> = [];
    for (const [fp, rems] of scanResult.removals) {
      for (const r of rems) {
        // only removals that actually had effect void — a kick from a dead authority chain
        // silences nobody.
        if (scanResult.effectiveDeltas.has(r)) effectiveRemovals.push({ fp, digest: r });
      }
    }
    for (const { fp, digest: rDigest } of effectiveRemovals) {
      const rAnc = anc.get(rDigest)?.anc ?? new Set<string>();
      for (const sd of order) {
        if (sd.d.issuer_fp !== fp) continue;
        if (sd.digest === rDigest) continue; // the removal itself never voids itself
        if (rAnc.has(sd.digest)) continue; // named as already seen — effect preserved
        // shielded by a re-introduction referencing the removal?
        const intros = scanResult.liveIntroductions.get(fp) ?? [];
        const shielded = intros.some((intro) => {
          const iAnc = anc.get(intro)?.anc;
          return iAnc && iAnc.has(rDigest) && sd.anc.has(intro);
        });
        if (!shielded) out.add(sd.digest);
      }
    }
    return out;
  };

  for (let pass = 0; pass <= order.length + 2; pass++) {
    const scanResult = scan(voidSet);
    const newVoids = computeVoids(scanResult);
    let changed = false;
    for (const v of newVoids) if (!voidSet.has(v)) changed = true;
    for (const v of voidSet) if (!newVoids.has(v)) changed = true;
    voidSet = newVoids;
    finalScan = scanResult;
    if (!changed) break;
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
    base.members = finalScan.members;
    base.admins = finalScan.admins;
  }

  base.voided = order
    .filter((sd) => voidSet.has(sd.digest))
    .map((sd) => ({ digest: sd.digest, op: sd.d.op, issuer_fp: sd.d.issuer_fp, subject_fp: sd.d.subject_fp }));
  return base;
}

// ---------------------------------------------------------------------------------------------
// the incremental reducer — validity intake, then one whole-set effect recompute
// ---------------------------------------------------------------------------------------------

function recompute(view: RingView, ports: RingReducerPorts): RingView {
  // validity closure: a pooled delta is valid when every parent is pooled-and-valid, transitively,
  // and its epoch follows and its ack-binding holds. Iterate to a fixed point — one completion
  // can unlock a cascade.
  const valid = new Set<string>();
  for (;;) {
    let grew = false;
    for (const [hex, d] of view.pool) {
      if (valid.has(hex)) continue;
      if (!d.parents.every((p) => valid.has(p))) {
        if (d.parents.length !== 0) continue;
      }
      if (!epochFollows(d, view.pool)) continue;
      if (!ackBindingHolds(d, view.pool)) continue;
      valid.add(hex);
      grew = true;
    }
    if (!grew) break;
  }
  const validDeltas = [...valid].map((hex) => view.pool.get(hex)!);
  const effect = computeEffect(validDeltas, ports);
  // refresh the waiting report: pooled but not valid, with the digests still missing.
  const waiting = new Map<string, { delta: RingDeltaV1; missing: string[] }>();
  for (const [hex, d] of view.pool) {
    if (valid.has(hex)) continue;
    const missing = d.parents.filter((p) => !valid.has(p));
    if (missing.length > 0) waiting.set(hex, { delta: d, missing });
    // a pooled delta with no missing parents that is still invalid (bad epoch, bad binding)
    // is malformed in effect — it never enters effect; it does not wait either.
  }
  return { ...view, valid_digests: valid, waiting, effect };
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

  // the supply-the-parents clause: missing parents mean WAITING — reported with the digests,
  // never silent. The shelf is bounded; overflow is REPORTED AS DROPPED so the caller refetches,
  // and a waiting REMOVAL is never crowded out by other kinds (review round-2 N4).
  const missing = delta.parents.filter((p) => !view.pool.has(p));
  if (missing.length > 0) {
    const isRemoval = delta.op === 'kick' || delta.op === 'leave';
    const perIssuer = [...view.waiting.values()].filter((w) => w.delta.issuer_fp === delta.issuer_fp).length;
    if (perIssuer >= WAITING_CAP_PER_ISSUER) {
      const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
      return { view: { ...view, dropped: [...view.dropped, entry] }, outcome: { kind: 'dropped', delta, missing } };
    }
    if (view.waiting.size >= WAITING_CAP_TOTAL) {
      // N4: a full shelf loses removals only over the review's dead body. A waiting REMOVAL evicts
      // the oldest non-removal tenant; the eviction is reported in dropped[] so the caller can
      // refetch what left. A non-removal arriving at a full shelf is itself dropped-and-reported.
      if (!isRemoval) {
        const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
        return { view: { ...view, dropped: [...view.dropped, entry] }, outcome: { kind: 'dropped', delta, missing } };
      }
      const victimEntry = [...view.waiting.entries()].find(([, w]) => w.delta.op !== 'kick' && w.delta.op !== 'leave');
      if (victimEntry) {
        const [victimHex, victim] = victimEntry;
        // the victim leaves the POOL entirely — nothing valid can depend on it (validity requires
        // valid parents), so eviction is safe; a redelivery re-admits it. Reported for refetch.
        const pool = new Map(view.pool);
        pool.delete(victimHex);
        const rebased = recompute({ ...view, pool }, ports);
        view = {
          ...rebased,
          dropped: [...rebased.dropped, { digest: victimHex, op: victim.delta.op, issuer_fp: victim.delta.issuer_fp }],
        };
      } else {
        // a shelf full of nothing-but-removals: genuinely full.
        const entry = { digest, op: delta.op, issuer_fp: delta.issuer_fp };
        return { view: { ...view, dropped: [...view.dropped, entry] }, outcome: { kind: 'dropped', delta, missing } };
      }
    }
  }

  const before = view.valid_digests.size;
  const pool = new Map(view.pool);
  pool.set(digest, delta);
  const next = recompute({ ...view, pool }, ports);
  const applied = next.valid_digests.size > before && next.valid_digests.has(digest);
  if (!applied) {
    const missingNow = next.waiting.get(digest)?.missing ?? missing;
    return { view: next, outcome: { kind: 'waiting', delta, missing: missingNow } };
  }
  return { view: next, outcome: { kind: 'applied', delta } };
}

/** Local admission changed for some fingerprint — effect is admission-relative, so recompute.
 *  One call, the admit path's exactly-one hook. */
export function promoteEvidence(view: RingView, ports: RingReducerPorts): RingView {
  return recompute(view, ports);
}

/** The speak-set: members not removed. The ONLY set fan-out may encrypt to (§3.4). */
export function speakSet(view: RingView): string[] {
  return [...view.effect.members.values()].filter((m) => !m.removed).map((m) => m.fp);
}

/** §3.2/§5.5 guardrail 1 as a pure fact: has this ring witnessed a removal at its current epoch? */
export function removalAtCurrentEpoch(view: RingView): boolean {
  return view.effect.voided.length >= 0 && [...view.valid_digests].some((hex) => {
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
  const aset = new Set(speakSet(a));
  const bset = new Set(speakSet(b));
  return {
    kind: 'diverged',
    onlyInA: [...aset].filter((f) => !bset.has(f)),
    onlyInB: [...bset].filter((f) => !aset.has(f)),
  };
}
