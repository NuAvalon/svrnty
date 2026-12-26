// Groups v8 core types — Flint's PAPER v7 Sections 1-5 & 9, the five v8 Q8 rule fixes, and the Q9 checkpoints.
// Pure data + verifier shapes; the evaluator never does crypto itself, it calls the injected verifiers.

export type StayId = string;
export type MemberFp = string;
export type ChangeId = string;

export interface SignedTimeStamp {
  keyId: string;
  fingerprint: ChangeId;
  t: number;
  signature: string;
}

export type VerifyTimeStamp = (stamp: SignedTimeStamp, activeKeys: ReadonlySet<string>) => boolean;
export type VerifyAuthorSignature = (authorFp: MemberFp, changeId: ChangeId, signature: string) => boolean;

export type ChangeKind =
  | 'invite'
  | 'accept'
  | 'leave'
  | 'remove'
  | 'promote'
  | 'demote'
  | 'pause'
  | 'name-successor'
  | 'claim-successor'
  | 'object-successor'
  | 'handover-founder'
  | 'switch-time-server'
  | 'checkpoint'
  | 'checkpoint-omission';

export interface GroupGenesis {
  groupId: string;
  founderFp: MemberFp;
  founderStayId: StayId;
  createdAt: number;
  mainTimeKeyId: string;
  spareTimeKeyId: string;
}

export interface GroupChange {
  id: ChangeId;
  kind: ChangeKind;
  authorFp: MemberFp;
  authorStayId: StayId;
  targetFp?: MemberFp;
  targetStayId?: StayId;
  /** 32-byte hex nonce (Section 2). */
  nonceHex: string;
  /** Section 1 / 2b: the changes the author knew when writing this one. */
  knownParents: ChangeId[];
  /** Section 9: a re-invite after removal must name the removal. */
  referencesRemovalId?: ChangeId;
  /** v8 Q8 #4: a re-promotion after demotion must name the demotion. */
  referencesDemotionId?: ChangeId;
  /** Section 1: pause takes chat only, never the admin role. */
  pauseUntil?: number;
  /** Section 4b: null withdraws the naming. */
  successorFp?: MemberFp | null;
  /** Section 4b: the claim an objection answers. */
  claimId?: ChangeId;
  switchData?: {
    newMainKeyId: string;
    newSpareKeyId: string;
    carriedChanges: Array<{ changeId: ChangeId; stampT: number; witnessT?: number }>;
  };
  /** Q9: the cutoff is measured from seen(checkpoint) - policy.checkpointCutoffLag, NEVER from the author's stamp. */
  checkpointData?: {
    cutoffOffsetL?: number;
    prevCheckpointId?: ChangeId;
    includedChangeIds: ChangeId[];
    additionalSigners?: Array<{ fp: MemberFp; stayId: StayId; signature: string }>;
  };
  omissionData?: { checkpointId: ChangeId; omittedChangeId: ChangeId; witnessNoteId: ChangeId };
  authorSignature: string;
  /** null is permitted only for Section 5 offline taking-away: remove, demote, pause. */
  stamp: SignedTimeStamp | null;
}

export interface WitnessNote {
  id: ChangeId;
  changeId: ChangeId;
  changeStampT: number;
  witnessFp: MemberFp;
  witnessStayId: StayId;
  signature: string;
  stamp: SignedTimeStamp;
}

/** Section 10's open items are explicit policy hooks, NEVER hardcoded. */
export interface GroupPolicy {
  /** Witness settlement window in time units. */
  L: number;
  /** Section 4b OPEN: does a successor claim ever take over on its own? */
  successorTakeoverMode: 'handover-only' | 'after-wait';
  successorWaitDuration: number;
  /** Section 7 OPEN. */
  falloutMode: 'both-stay-hidden' | 'one-goes';
  /** Q9: checkpoint cutoff lag, default 2 * L. */
  checkpointCutoffLag: number;
  /** Q9: omission challenge window, default L. */
  checkpointChallengeWindow: number;
  /** Section 2b OPEN(a). */
  timeServerSwitchCoolingOff: number;
  /** Section 8 Q7. */
  removedAdminInvitePolicy: 'keep-all' | 'void-unseen-and-recent';
}

export interface CheckpointStatus {
  checkpointId: ChangeId;
  seenAt: number;
  cutoffT: number;
  windowEndsAt: number;
  status: 'settled' | 'final';
  includedChangeIds: ReadonlySet<ChangeId>;
}

export interface EvaluatedGroupState {
  founderFp: MemberFp | null;
  founderStayId: StayId | null;
  successorFp: MemberFp | null;
  activeTimeKeys: ReadonlySet<string>;
  activeStays: ReadonlyMap<StayId, {
    fp: MemberFp;
    stayId: StayId;
    admin: boolean;
    chatPausedUntil: number | null;
    settledAt: number;
  }>;
  pendingInvites: ReadonlyMap<ChangeId, { targetFp: MemberFp; invitedByStayId: StayId; seenAt: number }>;
  /** Section 9: ONLY accepted, active, non-banished members nobody took away from. An immediate (even unstamped or
   *  unwitnessed) removal or an active pause keeps a person OUT, whatever the settled group state says. */
  sealRecipients: ReadonlySet<MemberFp>;
  /** Section 5: removals/demotions/pauses already acting locally with status 'not-settled-yet'. */
  unsettledTakingAway: ReadonlySet<ChangeId>;
  settledChangeIds: ReadonlySet<ChangeId>;
  voidChangeIds: ReadonlySet<ChangeId>;
  checkpoints: ReadonlyMap<ChangeId, CheckpointStatus>;
  statusLabelFor(changeId: ChangeId): 'open' | 'not-settled-yet' | 'no-open-notes-known' | 'settled' | 'final' | 'void';
}
