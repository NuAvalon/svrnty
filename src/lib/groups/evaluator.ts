// Groups v8 core evaluator — deterministic, pure, no crypto of its own.
//
// Model notes (deterministic readings of PAPER v7 + the v8 rulings, where the paper leaves a mechanism unnamed):
//  - seen(x) is the stamp time of the earliest VALID witness note for x, or x.stamp.t when Rule 7 (no witness-eligible
//    stays) or Rule 6 (leave) applies. Everything is computed in one ascending chronological pass, so a value used
//    "strictly before t" is always final by the time it is read.
//  - A stamped change whose stamp is invalid (bad key, forged old key after a switch, or a new key not naming the
//    switch) is void. A change failing its kind-specific validity rules at its settlement moment is void.
//  - Unstamped (Section 5 offline) remove/demote/pause never settle — they cannot be witnessed without a stamp — but
//    they act locally at once: they sit in unsettledTakingAway and their targets are out of sealRecipients. Their
//    authorisation is read against the settled state at evaluation time (an offline act can never outrun the group).
//  - Checkpoint voiding is applied in the final fold: voided changes keep their seen times for labelling but their
//    effects are excluded from activeStays / sealRecipients / pendingInvites.

import type {
  ChangeId,
  CheckpointStatus,
  SignedTimeStamp,
  EvaluatedGroupState,
  GroupChange,
  GroupGenesis,
  GroupPolicy,
  MemberFp,
  StayId,
  WitnessNote,
} from './types';

const TAKING_AWAY = new Set(['remove', 'demote', 'pause']);
const KIND_ORDER: Record<string, number> = { remove: 0, demote: 1, pause: 2, invite: 3, promote: 3 };

function isHex64(s: string): boolean {
  return typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
}

/** Rule 6 v9: a leave is KNOWN once another member's non-void stamped change names it in knownParents. */
export function leaveKnownT(leave: GroupChange, allChanges: readonly GroupChange[]): number {
  let knownT = Infinity;
  for (const c of allChanges) {
    if (!c.stamp) continue;
    if (c.authorFp === leave.authorFp) continue;
    if (!c.knownParents.includes(leave.id)) continue;
    knownT = Math.min(knownT, c.stamp.t);
  }
  return knownT;
}

/** Rule 6 + v8 Q8 #1, bounded by v9: the leave time used for WITNESS VALIDITY. While the leave is still hidden, the
 *  leaver's own later signed material outranks it, so what they sign cannot be retroactively voided by that leave.
 *  Once another member names the leave in knownParents (leaveKnownT), nothing the leaver signs at or after that
 *  moment extends it any further — a leave already acted upon can never be hidden again. */
export function effectiveLeaveForWitness(
  stayId: StayId,
  leaves: readonly GroupChange[],
  signed: ReadonlyArray<{ stampT: number }>,
  allChanges: readonly GroupChange[],
): number | null {
  const mine = leaves.filter((l) => l.kind === 'leave' && l.authorStayId === stayId);
  if (mine.length === 0) return null;
  let best: number | null = null;
  for (const l of mine) {
    const leaveT = l.stamp ? l.stamp.t : 0;
    const knownT = leaveKnownT(l, allChanges);
    let post = -1;
    for (const s of signed) {
      if (s.stampT > leaveT && s.stampT < knownT) post = Math.max(post, s.stampT); // only what they signed while the leave was hidden
    }
    const eff = post >= 0 ? Math.max(leaveT, post + 1) : leaveT;
    best = best === null ? eff : Math.min(best, eff);
  }
  return best;
}

export function evaluateGroupState(input: {
  genesis: GroupGenesis;
  changes: readonly GroupChange[];
  witnessNotes: readonly WitnessNote[];
  banishedFps?: ReadonlySet<MemberFp>;
  policy: GroupPolicy;
  nowT: number;
  verifyTimeStamp: import('./types').VerifyTimeStamp;
  verifyAuthorSignature: import('./types').VerifyAuthorSignature;
}): EvaluatedGroupState {
  const { genesis, policy, nowT } = input;
  if (policy.checkpointCutoffLag < 2 * policy.L) {
    throw new Error('checkpointCutoffLag must be at least 2 * L');
  }
  const banished = input.banishedFps ?? new Set<MemberFp>();

  // ---- Section 9: anything a banished person signs is dropped locally, whatever the group state says. ----
  const sigOk = (c: GroupChange): boolean =>
    input.verifyAuthorSignature(c.authorFp, c.id, c.authorSignature) === true;
  const filtered = input.changes.filter((c) => !banished.has(c.authorFp) && sigOk(c) && isHex64(c.nonceHex) && c.stamp !== undefined);
  const changes = new Map<ChangeId, GroupChange>();
  for (const c of filtered) if (!changes.has(c.id)) changes.set(c.id, c);
  const notes = input.witnessNotes.filter((n) =>
    !banished.has(n.witnessFp)
    && changes.has(n.changeId)
    && input.verifyAuthorSignature(n.witnessFp, n.id, n.signature) === true);
  const voidIds = new Set<ChangeId>();
  for (const c of input.changes) if (!changes.has(c.id)) voidIds.add(c.id);
  // Structural stamp rules: only remove/demote/pause may go unstamped (Section 5 offline taking-away).
  const unstampedTakingAway: GroupChange[] = [];
  const stamped: GroupChange[] = [];
  for (const c of changes.values()) {
    if (c.stamp === null) {
      if (TAKING_AWAY.has(c.kind)) unstampedTakingAway.push(c);
      else voidIds.add(c.id);
    } else if (c.stamp.fingerprint !== c.id) {
      voidIds.add(c.id); // a stamp must name the change it stamps
    } else {
      stamped.push(c);
    }
  }

  // Signed material per stay (for effectiveLeaveForWitness): change stamps and witness-note stamps.
  const signedByStayId = new Map<StayId, { stampT: number }[]>();
  const recordSigned = (stayId: StayId, t: number) => {
    const list = signedByStayId.get(stayId) ?? [];
    list.push({ stampT: t });
    signedByStayId.set(stayId, list);
  };
  for (const c of stamped) recordSigned(c.authorStayId, (c.stamp as { t: number }).t);
  for (const n of notes) recordSigned(n.witnessStayId, n.stamp.t);
  const leaves = stamped.filter((c) => c.kind === 'leave');
  // leaveKnownBasis is computed ONCE, before the settlement pass, so effLeave never depends on voidIds or on
  // input order. A key a switch-time-server brings verifies stamps ONLY at or after that switch's own stamp time
  // (rule (b)), and the switch itself counts ONLY when it carries Section-2b authority — signed by whoever holds
  // founder authority at its stamp time — and is validly witnessed within L. An unauthorized or unwitnessed
  // switch adds nothing, so keys it names can never cut off hidden-period witnessing.
  const keyValidFrom = new Map<string, number>([
    [genesis.mainTimeKeyId, -Infinity],
    [genesis.spareTimeKeyId, -Infinity],
  ]);
  const acceptedKeysAt = (t: number): Set<string> => {
    const out = new Set<string>();
    for (const [k, validFrom] of keyValidFrom) if (validFrom <= t) out.add(k);
    return out;
  };
  const basisNoteValid = (x: GroupChange, keys: Set<string>): boolean => {
    const xt = (x.stamp as SignedTimeStamp).t;
    return notes.some((n) =>
      n.changeId === x.id
      && n.witnessFp !== x.authorFp
      && !banished.has(n.witnessFp)
      && n.stamp.t >= xt
      && n.stamp.t <= xt + policy.L
      && input.verifyTimeStamp(n.stamp, keys) === true);
  };
  // Walk everything in stamp order, tracking founder authority through witnessed handovers so a switch is judged
  // against whoever held the founder seat at the switch's own stamp time. Conservative approximation: in
  // after-wait mode any object-successor stamped inside the wait window cancels the transfer, and claim-successor
  // takeovers are not tracked (an untracked transfer only ever shrinks the basis, never widens it).
  const sortedForBasis = [...stamped].sort((a, b) =>
    (a.stamp as SignedTimeStamp).t - (b.stamp as SignedTimeStamp).t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const transfers: Array<{ effectT: number; fp: MemberFp | null }> = [];
  const basisFounderAt = (t: number): MemberFp | null => {
    let fp: MemberFp | null = genesis.founderFp;
    for (const tr of transfers) if (tr.effectT <= t) fp = tr.fp;
    return fp;
  };
  for (const x of sortedForBasis) {
    const xt = (x.stamp as SignedTimeStamp).t;
    if (x.kind === 'switch-time-server' && x.switchData) {
      const switchVerifyKeys = new Set([...acceptedKeysAt(xt), x.switchData.newMainKeyId, x.switchData.newSpareKeyId]);
      const authoritative = x.authorFp === basisFounderAt(xt) && basisFounderAt(xt) !== null;
      const stampOk = input.verifyTimeStamp(x.stamp as SignedTimeStamp, switchVerifyKeys) === true;
      if (authoritative && stampOk && basisNoteValid(x, switchVerifyKeys)) {
        const record = (k: string) => keyValidFrom.set(k, Math.min(keyValidFrom.get(k) ?? Infinity, xt));
        record(x.switchData.newMainKeyId);
        record(x.switchData.newSpareKeyId);
      }
    } else if (x.kind === 'handover-founder' && x.targetFp && x.authorFp === basisFounderAt(xt)) {
      if (basisNoteValid(x, acceptedKeysAt(xt))) {
        let effectT = xt;
        let objected = false;
        if (policy.successorTakeoverMode === 'after-wait') {
          effectT = xt + policy.successorWaitDuration;
          objected = sortedForBasis.some((o) =>
            o.kind === 'object-successor'
            && (o.stamp as SignedTimeStamp).t > xt
            && (o.stamp as SignedTimeStamp).t <= xt + policy.successorWaitDuration);
        }
        if (!objected) transfers.push({ effectT, fp: x.targetFp });
      }
    }
  }
  const leaveKnownBasis = stamped.filter((c) =>
    input.verifyTimeStamp(c.stamp as SignedTimeStamp, acceptedKeysAt((c.stamp as SignedTimeStamp).t)) === true);
  const effLeave = (stayId: StayId): number | null =>
    effectiveLeaveForWitness(
      stayId,
      leaves,
      signedByStayId.get(stayId) ?? [],
      leaveKnownBasis,
    );

  // ---- Chronological settlement pass ----
  const seen = new Map<ChangeId, number>();
  const settledValid = new Set<ChangeId>();
  const invalidAtSettlement = new Set<ChangeId>();

  interface StayState {
    fp: MemberFp;
    stayId: StayId;
    admin: boolean;
    removed: boolean;
    removalId: ChangeId | null;
    demotedIds: ChangeId[];
    pausedUntil: number | null;
    pauseIds: ChangeId[];
    joinedAt: number;
    adminEvents: Array<{ id: ChangeId; kind: 'promote' | 'demote'; seenT: number }>;
    acceptChangeId: ChangeId | null;
  }
  const stays = new Map<StayId, StayState>();
  stays.set(genesis.founderStayId, {
    fp: genesis.founderFp, stayId: genesis.founderStayId, admin: true, removed: false,
    removalId: null, demotedIds: [], pausedUntil: null, pauseIds: [], joinedAt: genesis.createdAt, adminEvents: [],
    acceptChangeId: null,
  });
  const pendingInvitesTl = new Map<ChangeId, { targetFp: MemberFp; invitedByStayId: StayId; seenAt: number; targetStayId?: StayId }>();
  const removalsByFp = new Map<MemberFp, Array<{ id: ChangeId; seenT: number; stampT: number; stayId: StayId | null }>>();
  const recordRemoval = (fp: MemberFp, entry: { id: ChangeId; seenT: number; stampT: number; stayId: StayId | null }) => {
    const list = removalsByFp.get(fp) ?? [];
    list.push(entry);
    removalsByFp.set(fp, list);
  };

  // Time-server key state (Section 2b).
  const baseKeys = new Set([genesis.mainTimeKeyId, genesis.spareTimeKeyId]);
  let activeKeys = new Set(baseKeys);
  const switchKeyMap = new Map<ChangeId, { newKeys: Set<string>; activationT: number; carried: Map<ChangeId, number> }>();
  const activations: Array<{ t: number; switchId: ChangeId }> = [];
  let activeSwitchId: ChangeId | null = null;

  function stampKeyValid(c: GroupChange): boolean {
    const stamp = c.stamp;
    if (!stamp) return false;
    if (input.verifyTimeStamp(stamp, activeKeys) !== true) return false;
    const sw = activeSwitchId ? switchKeyMap.get(activeSwitchId) : undefined;
    if (!sw) return baseKeys.has(stamp.keyId);
    if (sw.newKeys.has(stamp.keyId)) {
      // A stamp by a new key counts ONLY on changes naming the switch in knownParents.
      return c.knownParents.includes(activeSwitchId as ChangeId);
    }
    if (baseKeys.has(stamp.keyId)) {
      // After the switch, an old-key stamp counts ONLY if carried in the switch.
      return sw.carried.get(c.id) === stamp.t;
    }
    return false;
  }

  function noteKeyValid(n: WitnessNote): boolean {
    if (input.verifyTimeStamp(n.stamp, activeKeys) !== true) return false;
    const sw = activeSwitchId ? switchKeyMap.get(activeSwitchId) : undefined;
    if (!sw) return baseKeys.has(n.stamp.keyId);
    return sw.newKeys.has(n.stamp.keyId);
  }

  /** A removal of this stay visible at or before t — read straight from the seen map, because effect application is
   *  buffered inside a timestamp while v8 Q8 #5 ties depend on exactly this ordering. */
  function removalSeenAtOrBefore(st: StayState, t: number): boolean {
    for (const c of changes.values()) {
      if (c.kind !== 'remove') continue;
      const seenT = seen.get(c.id);
      if (seenT === undefined || seenT > t) continue;
      if (c.targetStayId === st.stayId) return true;
      if (!c.targetStayId && c.targetFp === st.fp && st.joinedAt <= (c.stamp?.t ?? 0)) return true;
    }
    return false;
  }

  /** Witness-eligible stay test at time t, per v8 Q8 #1/#2/#5. */
  function stayWitnessEligible(st: StayState, t: number): boolean {
    if (removalSeenAtOrBefore(st, t)) return false; // v8 Q8 #5: removal seen AT the note time disqualifies
    if (st.joinedAt >= t && st.stayId !== genesis.founderStayId) return false; // settled membership STRICTLY before t
    const left = effLeave(st.stayId);
    if (left !== null && left <= t) return false; // v8 Q8 #1 + v9: left at or before the note under the bounded self-outranking rule
    if (banished.has(st.fp)) return false;
    return true;
  }

  function witnessEligibleCount(excludeFps: Set<MemberFp>, t: number): number {
    let count = 0;
    for (const st of stays.values()) {
      if (excludeFps.has(st.fp)) continue;
      // NB: no blanket skip of removed/left stays here — eligibility is a point-in-time question and a stay whose
      // hidden leave is outranked by its own later signature still counts (v8 Q8 #1).
      if (!stayWitnessEligible(st, t)) continue;
      count += 1;
    }
    return count;
  }

  /** Rule 2/4 + v8 Q8 #4 admin authority of authorStayId at stamp time stampT. */
  function holdsAdminAt(stayId: StayId, fp: MemberFp, stampT: number): boolean {
    const st = stays.get(stayId);
    if (fp === currentFounderFp() && fp !== null) return true; // the founder always holds admin, whoever the seat has passed to
    if (!st || st.removed) return false;
    // Needs a settled promote with seen(promote) < stampT, no remove/demote of the stay in (seen(promote), stampT].
    let best: { seenT: number } | null = null;
    for (const c of changes.values()) {
      if (c.kind !== 'promote') continue;
      if ((c.targetStayId ?? '') !== stayId && c.targetFp !== fp) continue;
      const seenT = seen.get(c.id);
      if (seenT === undefined || !settledValid.has(c.id)) continue;
      if (seenT >= stampT) continue;
      // v8 Q8 #4: a promote stamped before a demote/remove of this person was seen can never outrank it.
      let stale = false;
      for (const d of changes.values()) {
        if (d.kind !== 'demote' && d.kind !== 'remove') continue;
        if ((d.targetStayId ?? '') !== stayId && d.targetFp !== fp) continue;
        const dSeen = seen.get(d.id);
        if (dSeen === undefined || !settledValid.has(d.id)) continue;
        if ((c.stamp?.t ?? 0) <= dSeen && dSeen < stampT) stale = true;
      }
      if (!stale && (!best || seenT > best.seenT)) best = { seenT };
    }
    if (!best) return false;
    for (const d of changes.values()) {
      if (d.kind !== 'demote' && d.kind !== 'remove') continue;
      if ((d.targetStayId ?? '') !== stayId && d.targetFp !== fp) continue;
      const dSeen = seen.get(d.id);
      if (dSeen === undefined || !settledValid.has(d.id)) continue;
      if (dSeen > best.seenT && dSeen <= stampT) return false;
    }
    return true;
  }

  // Founder / successor timeline state.
  let founderFp: MemberFp | null = genesis.founderFp;
  let founderStayId: StayId | null = genesis.founderStayId;
  function currentFounderFp(): MemberFp | null {
    return founderFp;
  }

  function activeStayOf(fp: MemberFp | null): StayId | null {
    if (fp === null) return null;
    const mine = [...stays.values()].filter((st) => st.fp === fp && !st.removed).sort((x, y) => y.joinedAt - x.joinedAt);
    return mine[0]?.stayId ?? null;
  }

  const authorityCache = new Map<ChangeId, boolean>();
  function authorAuthority(c: GroupChange): boolean {
    const cached = authorityCache.get(c.id);
    if (cached !== undefined) return cached;
    // invites, removes, demotes, pauses, promotes need admin authority; accepts/leaves/successor-claims are personal.
    let ok = true;
    if (['invite', 'remove', 'demote', 'pause', 'promote'].includes(c.kind)) {
      ok = holdsAdminAt(c.authorStayId, c.authorFp, c.stamp?.t ?? 0);
    }
    if (c.kind === 'switch-time-server') {
      // Section 2b: the founder signs a switch — never an admin, never anyone else.
      ok = currentFounderFp() !== null && c.authorFp === currentFounderFp();
    }
    authorityCache.set(c.id, ok);
    return ok;
  }

  /** Kind-specific validity, evaluated at the moment the change settles. */
  function validAtSettlement(c: GroupChange, seenT: number): boolean {
    if (!authorAuthority(c)) return false;
    // The founder is immune: no admin can remove, demote, or pause them, however well witnessed.
    if (TAKING_AWAY.has(c.kind)) {
      if ((c.targetFp !== undefined && c.targetFp === founderFp) || (c.targetStayId !== undefined && c.targetStayId === founderStayId)) return false;
    }
    switch (c.kind) {
      case 'invite': {
        if (!c.targetFp) return false;
        // Removal beats a concurrent invite; a re-invite must name the target's latest settled removal.
        const removals = (removalsByFp.get(c.targetFp) ?? []).filter((r) => r.seenT <= seenT);
        if (removals.length > 0) {
          const latest = removals.reduce((a, b) => (a.seenT >= b.seenT ? a : b));
          if (c.referencesRemovalId !== latest.id) return false;
        }
        return true;
      }
      case 'accept': {
        // Must be the invitee themselves answering a settled invite (seen strictly before the accept settles).
        const invId = c.knownParents.find((p) => {
          const parent = changes.get(p);
          return parent?.kind === 'invite' && parent.targetFp === c.authorFp;
        }) ?? c.referencesRemovalId; // accepts reference their invite through knownParents
        const inv = invId ? changes.get(invId) : undefined;
        const direct = [...pendingInvitesTl.entries()].find(([, inv2]) => inv2.targetFp === c.authorFp);
        const inviteId = inv?.kind === 'invite' ? inv.id : direct?.[0];
        if (!inviteId) return false;
        const invSeen = seen.get(inviteId);
        if (invSeen === undefined || invSeen >= seenT) return false;
        const invite = changes.get(inviteId);
        if (!invite || invite.targetFp !== c.authorFp) return false;
        // D1: the stay id an accept occupies must be fresh — never the founder's, an admin's, or any existing/past stay.
        if (stays.has(c.targetStayId ?? c.id)) return false;
        return true;
      }
      case 'promote': {
        // v8 Q8 #4: re-promotion after a demotion must be stamped after the demotion was seen.
        const targetKey = c.targetStayId ?? c.targetFp ?? '';
        for (const d of changes.values()) {
          if (d.kind !== 'demote' && d.kind !== 'remove') continue;
          if ((d.targetStayId ?? d.targetFp ?? '') !== targetKey && d.targetFp !== c.targetFp) continue;
          const dSeen = seen.get(d.id);
          if (dSeen === undefined || !settledValid.has(d.id) || dSeen >= seenT) continue;
          if ((c.stamp?.t ?? 0) <= dSeen) return false; // NEVER outranks it, however it is witnessed
        }
        return true;
      }
      case 'switch-time-server': {
        // Section 2b: with a successor claim active, the switch must carry the claim or it is ignored.
        if (!c.switchData) return false;
        const activeClaim = [...changes.values()].some((cl) =>
          cl.kind === 'claim-successor'
          && settledValid.has(cl.id)
          && (seen.get(cl.id) ?? Infinity) < seenT);
        if (activeClaim) {
          const carried = new Set(c.switchData.carriedChanges.map((cc) => cc.changeId));
          const missing = [...changes.values()].some((cl) =>
            cl.kind === 'claim-successor' && settledValid.has(cl.id) && (seen.get(cl.id) ?? Infinity) < seenT && !carried.has(cl.id));
          if (missing) return false;
        }
        return true;
      }
      default:
        return true;
    }
  }

  /** Apply a settled change's membership effects, in effect order. */
  function applyEffects(c: GroupChange, seenT: number): void {
    switch (c.kind) {
      case 'invite': {
        pendingInvitesTl.set(c.id, { targetFp: c.targetFp as MemberFp, invitedByStayId: c.authorStayId, seenAt: seenT, targetStayId: c.targetStayId });
        break;
      }
      case 'accept': {
        const invEntry = [...pendingInvitesTl.entries()].find(([, inv]) => inv.targetFp === c.authorFp);
        if (invEntry) pendingInvitesTl.delete(invEntry[0]);
        const stayId = c.targetStayId ?? c.id;
        if (!stays.has(stayId)) {
          stays.set(stayId, {
            fp: c.authorFp, stayId, admin: false, removed: false, removalId: null,
            demotedIds: [], pausedUntil: null, pauseIds: [], joinedAt: seenT, adminEvents: [],
            acceptChangeId: c.id,
          });
        }
        break;
      }
      case 'leave': {
        const st = stays.get(c.authorStayId);
        if (st) st.removed = true; // a leave takes the stay out; sealing/exit use leave.stamp.t itself
        break;
      }
      case 'remove': {
        const st = c.targetStayId ? stays.get(c.targetStayId) : [...stays.values()].find((s) => s.fp === c.targetFp && !s.removed);
        if (st && !st.removed) {
          // Removing a stay never touches a LATER stay of the same person.
          if (!c.targetStayId || c.targetStayId === st.stayId) {
            st.removed = true;
            st.removalId = c.id;
            st.admin = false;
          }
        }
        recordRemoval(c.targetFp ?? st?.fp ?? '', { id: c.id, seenT, stampT: c.stamp?.t ?? 0, stayId: c.targetStayId ?? st?.stayId ?? null });
        break;
      }
      case 'promote': {
        const st = c.targetStayId ? stays.get(c.targetStayId) : [...stays.values()].find((s) => s.fp === c.targetFp && !s.removed);
        if (st && !st.removed) {
          st.admin = true;
          st.adminEvents.push({ id: c.id, kind: 'promote', seenT });
        }
        break;
      }
      case 'demote': {
        const st = c.targetStayId ? stays.get(c.targetStayId) : [...stays.values()].find((s) => s.fp === c.targetFp && !s.removed);
        if (st) {
          st.admin = false;
          st.demotedIds.push(c.id);
          st.adminEvents.push({ id: c.id, kind: 'demote', seenT });
        }
        break;
      }
      case 'pause': {
        const st = c.targetStayId ? stays.get(c.targetStayId) : [...stays.values()].find((s) => s.fp === c.targetFp && !s.removed);
        if (st) {
          st.pausedUntil = c.pauseUntil ?? null;
          st.pauseIds.push(c.id);
        }
        break;
      }
      case 'switch-time-server': {
        if (c.switchData) {
          const activationT = seenT + policy.timeServerSwitchCoolingOff;
          switchKeyMap.set(c.id, {
            newKeys: new Set([c.switchData.newMainKeyId, c.switchData.newSpareKeyId]),
            activationT,
            carried: new Map(c.switchData.carriedChanges.map((cc) => [cc.changeId, cc.stampT])),
          });
          activations.push({ t: activationT, switchId: c.id });
          activations.sort((a, b) => a.t - b.t);
        }
        break;
      }
      case 'handover-founder': {
        // Section 4b: in handover-only mode the handover applies once settled. In after-wait mode it waits like a
        // claim, so a thief with the founder's phone cannot give the group away at once (see the takeover pass below).
        if (policy.successorTakeoverMode === 'handover-only' && c.authorFp === founderFp) {
          const next = c.targetFp ?? null;
          founderFp = next;
          founderStayId = activeStayOf(next);
        }
        break;
      }
      default:
        break;
    }
  }

  // Events: stamped changes at their stamp time, notes at their stamp time. Changes first on ties.
  type Ev = { t: number; order: number; kind: 'change' | 'note'; c?: GroupChange; n?: WitnessNote };
  const events: Ev[] = [];
  let ord = 0;
  for (const c of stamped) events.push({ t: (c.stamp as { t: number }).t, order: ord += 1, kind: 'change', c });
  for (const n of notes) events.push({ t: n.stamp.t, order: ord += 1, kind: 'note', n });
  const notePriority = (n: WitnessNote | undefined): number => {
    if (!n) return 0;
    const x = changes.get(n.changeId);
    return x && TAKING_AWAY.has(x.kind) ? 0 : 1; // taking-away settlements land first inside one timestamp (v8 Q8 #5 ties)
  };
  events.sort((a, b) =>
    a.t - b.t
    || (a.kind === 'change' ? 0 : 1) - (b.kind === 'change' ? 0 : 1)
    || notePriority(a.n) - notePriority(b.n)
    || a.order - b.order);

  const applyActivations = (t: number) => {
    for (const a of activations) {
      if (a.t <= t && activeSwitchId !== a.switchId) {
        activeSwitchId = a.switchId;
        activeKeys = new Set(switchKeyMap.get(a.switchId)?.newKeys ?? []);
      }
    }
  };

  // Per-timestamp settlement buffer so Rule 4 ties apply in effect order.
  let bufferT: number | null = null;
  let buffer: Array<{ c: GroupChange; seenT: number }> = [];
  const flushBuffer = () => {
    buffer.sort((a, b) =>
      (KIND_ORDER[a.c.kind] ?? 4) - (KIND_ORDER[b.c.kind] ?? 4)
      || a.c.authorFp.localeCompare(b.c.authorFp)
      || a.c.id.localeCompare(b.c.id));
    for (const item of buffer) {
      if (validAtSettlement(item.c, item.seenT)) {
        settledValid.add(item.c.id);
        applyEffects(item.c, item.seenT);
      } else {
        invalidAtSettlement.add(item.c.id);
      }
    }
    buffer = [];
  };
  const settleAt = (c: GroupChange, seenT: number) => {
    if (seen.has(c.id)) return;
    seen.set(c.id, seenT);
    if (bufferT !== null && seenT !== bufferT) flushBuffer();
    bufferT = seenT;
    buffer.push({ c, seenT });
  };

  const AUTHORITY_KINDS = new Set(['invite', 'remove', 'demote', 'pause', 'promote']);

  for (const ev of events) {
    applyActivations(ev.t);
    // Settlements buffered at an earlier timestamp must land before anything later reads them.
    if (bufferT !== null && ev.t > bufferT) flushBuffer();
    if (ev.kind === 'change') {
      const c = ev.c as GroupChange;
      if (!stampKeyValid(c)) {
        voidIds.add(c.id);
        continue;
      }
      // Authority is evaluated at the change's own stamp time and cached for the settlement check.
      if (AUTHORITY_KINDS.has(c.kind)) authorAuthority(c);
      if (c.kind === 'leave') {
        settleAt(c, (c.stamp as { t: number }).t); // Rule 6: no witness, never expires
        continue;
      }
      // Rule 7: nobody eligible to witness -> the change counts from its own stamp.
      const excluded = new Set<MemberFp>([c.authorFp]);
      if (c.targetFp) excluded.add(c.targetFp);
      if (witnessEligibleCount(excluded, (c.stamp as { t: number }).t) === 0) {
        settleAt(c, (c.stamp as { t: number }).t);
      }
    } else {
      const n = ev.n as WitnessNote;
      const x = changes.get(n.changeId);
      if (!x || x.stamp === null || seen.has(x.id)) continue;
      if (!noteKeyValid(n)) continue;
      if (n.changeStampT !== x.stamp.t) continue;
      if (n.stamp.t < x.stamp.t) continue;
      if (n.stamp.t - x.stamp.t > policy.L) continue;
      if (n.witnessFp === x.authorFp || n.witnessFp === x.targetFp) continue;
      const wStay = stays.get(n.witnessStayId);
      if (!wStay || wStay.fp !== n.witnessFp) continue;
      if (!stayWitnessEligible(wStay, n.stamp.t)) continue;
      settleAt(x, n.stamp.t);
    }
  }
  flushBuffer();
  applyActivations(nowT); // activations whose cooling-off ends after the last event still count at evaluation time

  // ---- Founder leave with no successor: the founder seat empties (Section 4b). ----
  // Successor naming: the latest settled name-successor by the founder.
  let successorFp: MemberFp | null = null;
  const successorEvents = [...changes.values()]
    .filter((c) => c.kind === 'name-successor' && settledValid.has(c.id) && c.authorFp === genesis.founderFp)
    .sort((a, b) => (seen.get(a.id) ?? 0) - (seen.get(b.id) ?? 0));
  for (const c of successorEvents) successorFp = c.successorFp ?? null;

  // Section 4b takeover under 'after-wait': claims by the successor AND handovers by the founder both wait
  // seen + successorWaitDuration + L, so a thief with the founder's phone cannot give the group away at once.
  const takeoverSeeds: Array<{ c: GroupChange; next: MemberFp | null; kinds: Array<'object-successor' | 'name-successor'> }> = [];
  if (policy.successorTakeoverMode === 'after-wait') {
    for (const claim of [...changes.values()].filter((c) => c.kind === 'claim-successor' && settledValid.has(c.id))) {
      if (claim.authorFp === successorFp) takeoverSeeds.push({ c: claim, next: claim.authorFp, kinds: ['object-successor', 'name-successor'] });
    }
    for (const handover of [...changes.values()].filter((c) => c.kind === 'handover-founder' && settledValid.has(c.id))) {
      if (handover.authorFp === founderFp) takeoverSeeds.push({ c: handover, next: handover.targetFp ?? null, kinds: ['object-successor'] });
    }
    takeoverSeeds.sort((a, b) => (seen.get(a.c.id) ?? 0) - (seen.get(b.c.id) ?? 0));
  }
  for (const seed of takeoverSeeds) {
    const claim = seed.c;
    const claimSeen = seen.get(claim.id) ?? 0;
    const completesAt = claimSeen + policy.successorWaitDuration + policy.L;
    // Objection or withdrawal stamped before the wait ends, seen within L, cancels the takeover.
    let cancelled = false;
    for (const o of changes.values()) {
      if (!settledValid.has(o.id)) continue;
      if (o.authorFp !== founderFp && o.authorFp !== genesis.founderFp) continue;
      const oSeen = seen.get(o.id) ?? 0;
      // Only a change of mind stamped AFTER the claim itself can cancel it — the original naming is not an objection.
      const afterClaim = (o.stamp?.t ?? 0) > (claim.stamp?.t ?? 0);
      const stampedBefore = (o.stamp?.t ?? 0) < claimSeen + policy.successorWaitDuration;
      const seenWithin = oSeen <= claimSeen + policy.successorWaitDuration + policy.L;
      if (!afterClaim || !stampedBefore || !seenWithin) continue;
      if (o.kind === 'object-successor' && seed.kinds.includes('object-successor') && (!o.claimId || o.claimId === claim.id)) cancelled = true;
      if (o.kind === 'name-successor' && seed.kinds.includes('name-successor')) cancelled = true;
    }
    const stillSuccessor = seed.next !== claim.authorFp || seed.next === successorFp;
    if (!cancelled && nowT >= completesAt && stillSuccessor) {
      founderFp = seed.next;
      founderStayId = activeStayOf(seed.next);
      if (seed.next === claim.authorFp && claim.kind === 'claim-successor') successorFp = null;
    }
  }
  const founderLeave = leaves.find((l) => l.authorFp === founderFp && settledValid.has(l.id));
  if (founderLeave && !successorFp && founderFp !== null) {
    founderFp = null;
    founderStayId = null;
  }

  const isVoidChange = (id: ChangeId): boolean => voidIds.has(id) || invalidAtSettlement.has(id);

  // ---- V2: stamp-time founder and admin sets for checkpoint signer authority. ----
  // A pure replay of the founder timeline using only settled changes, so a checkpoint is judged by who held the
  // seat AT cp.stamp.t — never by the final state (an admin promoted afterwards must not count toward its majority).
  function takeoverCancelled(claim: GroupChange, claimSeen: number): boolean {
    for (const o of changes.values()) {
      if (!settledValid.has(o.id)) continue;
      if (o.kind !== 'object-successor' && o.kind !== 'name-successor') continue;
      const afterClaim = (o.stamp?.t ?? 0) > (claim.stamp?.t ?? 0);
      const stampedBefore = (o.stamp?.t ?? 0) < claimSeen + policy.successorWaitDuration;
      const seenWithin = (seen.get(o.id) ?? Infinity) <= claimSeen + policy.successorWaitDuration + policy.L;
      if (afterClaim && stampedBefore && seenWithin) return true;
    }
    return false;
  }

  function founderAt(t: number): MemberFp | null {
    let f: MemberFp | null = genesis.founderFp;
    let succ: MemberFp | null = null;
    type FEv = { t: number; kind: 'name' | 'handover' | 'takeover' | 'leave'; c: GroupChange };
    const fevs: FEv[] = [];
    for (const c of changes.values()) {
      if (!settledValid.has(c.id) || isVoidChange(c.id)) continue;
      const seenT = seen.get(c.id);
      if (seenT === undefined) continue;
      if (c.kind === 'name-successor') fevs.push({ t: seenT, kind: 'name', c });
      if (c.kind === 'handover-founder') {
        const effectT = policy.successorTakeoverMode === 'handover-only' ? seenT : seenT + policy.successorWaitDuration + policy.L;
        fevs.push({ t: effectT, kind: 'handover', c });
      }
      if (c.kind === 'claim-successor' && policy.successorTakeoverMode === 'after-wait') {
        fevs.push({ t: seenT + policy.successorWaitDuration + policy.L, kind: 'takeover', c });
      }
      if (c.kind === 'leave') fevs.push({ t: c.stamp?.t ?? seenT, kind: 'leave', c });
    }
    fevs.sort((a, b) => a.t - b.t || a.c.id.localeCompare(b.c.id));
    for (const ev of fevs) {
      if (ev.t >= t) break; // only what took effect STRICTLY before t
      if (ev.kind === 'name') {
        if (ev.c.authorFp === f) succ = ev.c.successorFp ?? null;
      } else if (ev.kind === 'handover') {
        if (ev.c.authorFp !== f) continue;
        if (policy.successorTakeoverMode === 'after-wait' && takeoverCancelled(ev.c, seen.get(ev.c.id) ?? 0)) continue;
        f = ev.c.targetFp ?? null;
      } else if (ev.kind === 'takeover') {
        if (ev.c.authorFp !== succ) continue;
        if (takeoverCancelled(ev.c, seen.get(ev.c.id) ?? 0)) continue;
        f = ev.c.authorFp;
        succ = null;
      } else if (ev.kind === 'leave') {
        if (ev.c.authorFp === f && succ === null) f = null;
      }
    }
    return f;
  }

  function adminsAt(t: number): StayState[] {
    const out: StayState[] = [];
    for (const st of stays.values()) {
      if (st.stayId !== genesis.founderStayId && st.joinedAt >= t) continue;
      if (removalSeenAtOrBefore(st, t)) continue;
      const leftBefore = leaves.some((l) => l.authorStayId === st.stayId && settledValid.has(l.id) && (l.stamp?.t ?? Infinity) <= t);
      if (leftBefore) continue;
      if (!holdsAdminAt(st.stayId, st.fp, t)) continue;
      out.push(st);
    }
    return out;
  }

  // ---- Q9 checkpoints ----
  const checkpointsOut = new Map<ChangeId, CheckpointStatus>();
  const checkpointVoidIds = new Set<ChangeId>();
  const cps = [...changes.values()]
    .filter((c) => c.kind === 'checkpoint' && settledValid.has(c.id) && c.checkpointData)
    .sort((a, b) => (seen.get(a.id) ?? 0) - (seen.get(b.id) ?? 0));
  const finalIncluded = new Set<ChangeId>();
  let prevFinal: { id: ChangeId; included: Set<ChangeId> } | null = null;
  for (const cp of cps) {
    const data = cp.checkpointData as NonNullable<GroupChange['checkpointData']>;
    const cpSeen = seen.get(cp.id) as number;
    // D3: the cutoff lag can only ever be LENGTHENED by the author — never shortened below the policy floor.
    const lag = Math.max(policy.checkpointCutoffLag, data.cutoffOffsetL !== undefined ? data.cutoffOffsetL * policy.L : 0);
    const cutoffT = cpSeen - lag; // measured from seen(cp), NEVER the author's stamp
    const windowEndsAt = cpSeen + policy.checkpointChallengeWindow + policy.L; // v9: the proof window is W plus the same L settlement bound as Section 4b
    // Signer rule, judged at cp.stamp.t (V2): the founder then, or — with no founder — a strict majority of the
    // admins then. D2: every co-signer must carry a verified signature over the checkpoint id; unverified entries
    // are ignored, never counted.
    const cpStampT = cp.stamp?.t ?? 0;
    const founderThen = founderAt(cpStampT);
    let signerOk = founderThen !== null && cp.authorFp === founderThen;
    if (!signerOk && founderThen === null) {
      const adminsThen = adminsAt(cpStampT);
      const adminFpsThen = new Set(adminsThen.map((st) => st.fp));
      const verifiedSigners = new Set<MemberFp>();
      if (input.verifyAuthorSignature(cp.authorFp, cp.id, cp.authorSignature) === true) verifiedSigners.add(cp.authorFp);
      for (const signer of data.additionalSigners ?? []) {
        if (verifiedSigners.has(signer.fp)) continue;
        if (input.verifyAuthorSignature(signer.fp, cp.id, signer.signature) === true) verifiedSigners.add(signer.fp);
      }
      const signed = [...verifiedSigners].filter((fp) => adminFpsThen.has(fp)).length;
      signerOk = adminsThen.length > 0 && signed > adminsThen.length / 2;
    }
    // Causal closure (v9): everything a listed change causally depends on must be listed too.
    const included = new Set(data.includedChangeIds);
    for (const id of [...included]) {
      const parentIds = changes.get(id)?.knownParents ?? [];
      for (const parentId of parentIds) {
        if (settledValid.has(parentId) && !included.has(parentId)) signerOk = false;
      }
    }
    // Monotonic inclusion against the previous finalized checkpoint.
    if (prevFinal) {
      for (const id of prevFinal.included) if (!included.has(id)) signerOk = false;
    }
    if (!signerOk) {
      invalidAtSettlement.add(cp.id);
      continue;
    }
    // Omission proofs inside the challenge window union their omitted changes in.
    for (const om of changes.values()) {
      if (om.kind !== 'checkpoint-omission' || !settledValid.has(om.id) || !om.omissionData) continue;
      if (om.omissionData.checkpointId !== cp.id) continue;
      const omSeen = seen.get(om.id) ?? Infinity;
      if ((om.stamp?.t ?? Infinity) >= cpSeen + policy.checkpointChallengeWindow) continue; // v9: stamped before seen(cp) + W
      if (omSeen < cpSeen || omSeen > windowEndsAt) continue; // seen within W + L
      const omitted = changes.get(om.omissionData.omittedChangeId);
      if (!omitted || !settledValid.has(omitted.id) || !omitted.stamp) continue;
      if (omitted.stamp.t > cutoffT) continue; // only genuinely omitted pre-cutoff changes count
      const noteOk = notes.some((n) => n.id === (om.omissionData as { witnessNoteId: string }).witnessNoteId && n.changeId === omitted.id);
      if (!noteOk) continue;
      included.add(omitted.id);
    }
    const status: 'settled' | 'final' = nowT > windowEndsAt ? 'final' : 'settled';
    checkpointsOut.set(cp.id, { checkpointId: cp.id, seenAt: cpSeen, cutoffT, windowEndsAt, status, includedChangeIds: included });
    if (status === 'final') {
      prevFinal = { id: cp.id, included };
      for (const id of included) finalIncluded.add(id);
      // Anything stamped at or before the cutoff that the finalized checkpoint does not include is void.
      for (const c of stamped) {
        if ((c.stamp as { t: number }).t <= cutoffT && !included.has(c.id) && c.kind !== 'checkpoint' && c.kind !== 'checkpoint-omission' && c.kind !== 'leave') {
          checkpointVoidIds.add(c.id);
        }
      }
    }
  }
  for (const id of checkpointVoidIds) voidIds.add(id);

  // ---- Final fold ----
  const isVoid = (id: ChangeId) => voidIds.has(id) || invalidAtSettlement.has(id);
  const activeStays = new Map<StayId, { fp: MemberFp; stayId: StayId; admin: boolean; chatPausedUntil: number | null; settledAt: number }>();
  const sealRecipients = new Set<MemberFp>();
  // Recompute removal/pause exclusion directly from the timeline state, skipping voided changes.
  const voidedEffect = (id: ChangeId | null) => id !== null && isVoid(id);

  for (const st of stays.values()) {
    if (st.acceptChangeId !== null && isVoid(st.acceptChangeId)) continue; // V3: a voided accept leaves no member behind
    if (st.removed && !voidedEffect(st.removalId)) continue;
    const leaveC = leaves.find((l) => l.authorStayId === st.stayId && settledValid.has(l.id) && !isVoid(l.id));
    if (leaveC && (leaveC.stamp?.t ?? Infinity) <= nowT) continue; // leave counts for exit immediately from stamp.t
    // Pause: an active pause keeps the person out of sealRecipients but they stay a member for group records.
    let pausedUntil: number | null = null;
    for (const pid of st.pauseIds) {
      if (isVoid(pid)) continue;
      const pc = changes.get(pid);
      if (!pc || !settledValid.has(pid)) continue;
      pausedUntil = pc.pauseUntil ?? null;
    }
    const adminEvents = st.adminEvents.filter((ev) => !isVoid(ev.id) && settledValid.has(ev.id));
    const latestAdminEvent = adminEvents.sort((a2, b2) => a2.seenT - b2.seenT).at(-1);
    const admin = st.fp === founderFp && founderFp !== null
      ? true
      : latestAdminEvent
        ? latestAdminEvent.kind === 'promote'
        : st.adminEvents.length === 0 && st.admin;
    activeStays.set(st.stayId, {
      fp: st.fp, stayId: st.stayId, admin, chatPausedUntil: pausedUntil, settledAt: st.joinedAt,
    });
    const pauseActive = st.pauseIds.some((pid) => {
      if (isVoid(pid) || !settledValid.has(pid)) return false;
      const pc = changes.get(pid);
      return pc ? (pc.pauseUntil === undefined || pc.pauseUntil > nowT) : false;
    });
    if (banished.has(st.fp)) continue; // Section 9: banished is NEVER in sealRecipients
    if (pauseActive) continue;
    sealRecipients.add(st.fp);
  }

  // Section 5: valid-author unstamped taking-aways act at once, locally, even unwitnessed.
  const unsettledTakingAway = new Set<ChangeId>();
  const finalAdminFps = new Set<MemberFp>();
  for (const st of activeStays.values()) if (st.admin) finalAdminFps.add(st.fp);
  for (const c of unstampedTakingAway) {
    const targetsFounder = (c.targetFp !== undefined && c.targetFp === founderFp) || (c.targetStayId !== undefined && c.targetStayId === founderStayId);
    const authoritative = (founderFp !== null && c.authorFp === founderFp) || finalAdminFps.has(c.authorFp);
    if (!authoritative || targetsFounder) {
      voidIds.add(c.id); // the founder is immune even to offline acts, however authoritative the author
      continue;
    }
    unsettledTakingAway.add(c.id);
    if (c.kind === 'remove' && c.targetFp) sealRecipients.delete(c.targetFp);
    if (c.kind === 'pause' && c.targetFp) {
      const untilOk = c.pauseUntil === undefined || c.pauseUntil > nowT;
      if (untilOk) sealRecipients.delete(c.targetFp);
    }
  }
  // Stamped-but-unwitnessed taking-aways of valid authors also act at once (Section 5: taking away does not wait).
  for (const c of stamped) {
    if (!TAKING_AWAY.has(c.kind)) continue;
    if (seen.has(c.id) || voidIds.has(c.id)) continue;
    if (!authorAuthority(c)) continue;
    if ((c.targetFp !== undefined && c.targetFp === founderFp) || (c.targetStayId !== undefined && c.targetStayId === founderStayId)) {
      voidIds.add(c.id); // founder immunity applies before settlement too
      continue;
    }
    if (nowT > (c.stamp as { t: number }).t + policy.L) continue; // the witness window has closed with nothing known
    unsettledTakingAway.add(c.id);
    if (c.kind === 'remove' && c.targetFp) sealRecipients.delete(c.targetFp);
    if (c.kind === 'pause' && c.targetFp && (c.pauseUntil === undefined || c.pauseUntil > nowT)) sealRecipients.delete(c.targetFp);
  }

  // Pending invites in the final snapshot.
  const pendingOut = new Map<ChangeId, { targetFp: MemberFp; invitedByStayId: StayId; seenAt: number }>();
  for (const [id, inv] of pendingInvitesTl) {
    if (isVoid(id)) continue;
    pendingOut.set(id, { targetFp: inv.targetFp, invitedByStayId: inv.invitedByStayId, seenAt: inv.seenAt });
  }

  const settledChangeIds = new Set<ChangeId>();
  for (const id of settledValid) if (!isVoid(id)) settledChangeIds.add(id);

  const statusLabelFor = (changeId: ChangeId): 'open' | 'not-settled-yet' | 'no-open-notes-known' | 'settled' | 'final' | 'void' => {
    if (voidIds.has(changeId) || invalidAtSettlement.has(changeId)) return 'void';
    if (finalIncluded.has(changeId)) return 'final';
    if (settledValid.has(changeId)) return 'settled';
    if (unsettledTakingAway.has(changeId)) return 'not-settled-yet';
    const c = changes.get(changeId);
    if (!c) return 'void';
    if (c.stamp === null) return TAKING_AWAY.has(c.kind) ? 'not-settled-yet' : 'void';
    return nowT <= c.stamp.t + policy.L ? 'open' : 'no-open-notes-known';
  };

  return {
    founderFp,
    founderStayId,
    successorFp,
    activeTimeKeys: new Set(activeKeys),
    activeStays,
    pendingInvites: pendingOut,
    sealRecipients,
    unsettledTakingAway,
    settledChangeIds,
    voidChangeIds: voidIds,
    checkpoints: checkpointsOut,
    statusLabelFor,
  };
}
