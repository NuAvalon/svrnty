// src/lib/trust/joiner-accept.ts
// The joiner's Accept on the sheet: the sheet IS the joiner's Admit. ONE commit makes the contact (with what the sheet chose)
// AND, when pass exchange is live, the joiner's set (a pass issued to the giver, its id and seq, and the pair key K). Only after that commit, and only after the
// set is read back as stored, does the answer carry the set (plan v8 M1j: nothing leaves before the commit).
//
// What this module decides, and nothing else: whether a set is made, which one is carried, and that a failed commit carries nothing. The screen sends the answer.
// Every outside call is injected (the real ones are in realJoinerAcceptDeps) so a test can plant a failure at each step.
//
// K and the pass never appear in a log, an error message or a returned report: only in the returned `carried`, which goes straight into the signed, sealed answer.
import type { AdmitIdentityOutcome, ContactWriteExtra, FreshJoinerSet, JoinerSetDecision, SessionSnapshot } from '@/lib/identity/client-store';
import type { JoinerCarriedPass } from './joiner-response';

export interface JoinerAcceptDeps {
  /** Pass exchange is live (claim-gates isPassExchangeLive). False: no set is made, no pass is written, nothing is carried. */
  live(): boolean;
  /** The joiner's own v2 mailbox id, or null when no mailbox root is stored (an identity from before the root was minted). Throws when locked or unreadable. */
  mailboxId(owner: string): Promise<string | null>;
  /** A fresh pass and K, made BEFORE the commit (plan v8 R3). */
  fresh(): FreshJoinerSet;
  /** The set rows for one person (the store's set-rows function, given by joiner-accept-real.ts). */
  setRows(owner: string, peer: string, fresh: FreshJoinerSet, decided: (d: JoinerSetDecision) => void, snap?: SessionSnapshot): Promise<ContactWriteExtra>;
  /** The ONE commit: admitWithVisibility with the sheet's arguments and `more` (undefined = no set). Throws = nothing was written. */
  admit(more: ((snap?: SessionSnapshot) => Promise<ContactWriteExtra>) | undefined): Promise<AdmitIdentityOutcome | undefined | void>;
  /** Read back: is exactly this set stored, waiting, for this person (the store's read-back, given by joiner-accept-real.ts)? */
  stored(owner: string, peer: string, d: JoinerSetDecision): Promise<boolean>;
  /** Tell the trust-evidence listeners that the pass book changed (client-store fireTrustEvidenceChange). */
  evidenceChanged(owner: string): void;
}

/** What the Accept left: `carried` is the set for the answer (null = the answer carries none); `why` says why none, for tests and diagnostics (never a secret). */
export type JoinerAcceptResult = (
  | { carried: JoinerCarriedPass; why: 'new-set' | 'same-set' }
  | { carried: null; why: 'not-live' | 'no-mailbox' | 'not-stored' }
) & { identity?: AdmitIdentityOutcome };

/**
 * Accept the sheet. Throws when the commit throws (nothing was written, nothing is to be sent). On success the contact (and the set, when one was made) is
 * committed, and the result says what the answer may carry.
 */
export async function acceptJoinerSheet(owner: string, peer: string, deps: JoinerAcceptDeps, lensRows?: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>): Promise<JoinerAcceptResult> {
  // The confirmed lens change (lens-grant-rows.ts) rides the SAME commit on every road below, with or without a set. Absent = no lens is given.
  const withLens = (setMore?: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>): ((snap?: SessionSnapshot) => Promise<ContactWriteExtra>) | undefined => joinRows(setMore, lensRows);
  if (!deps.live()) {
    const identity = await deps.admit(withLens());
    return { carried: null, why: 'not-live', ...(identity ? { identity } : {}) };
  }
  // Before the commit: without a mailbox id the answer can't carry a set (all five fields or none), so none is made. A locked or unreadable root throws here: nothing written.
  const mailboxId = await deps.mailboxId(owner);
  if (mailboxId === null) {
    const identity = await deps.admit(withLens());
    return { carried: null, why: 'no-mailbox', ...(identity ? { identity } : {}) };
  }
  const fresh = deps.fresh();
  let last: JoinerSetDecision | null = null;
  const identity = await deps.admit(withLens((snap) => deps.setRows(owner, peer, fresh, (d) => { last = d; }, snap)));
  const d = last as JoinerSetDecision | null;
  // The commit returned, but the set it decided may not be the one stored (a road that committed without it): then nothing is carried. The contact stands; a later Grow sends a set.
  if (d === null || !(await deps.stored(owner, peer, d))) return { carried: null, why: 'not-stored', ...(identity ? { identity } : {}) };
  if (!d.reused) deps.evidenceChanged(owner);
  return { carried: { pass: d.pass, passId: d.passId, seq: d.seq, mailboxId, pairKey: d.key }, why: d.reused ? 'same-set' : 'new-set', ...(identity ? { identity } : {}) };
}

/** Two sets of rows as one: every Expect and every op of both, judged and committed together. Either absent = the other alone; both absent = none. */
export function joinRows(a?: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>, b?: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>): ((snap?: SessionSnapshot) => Promise<ContactWriteExtra>) | undefined {
  if (!a) return b;
  if (!b) return a;
  return async (snap) => {
    const x = await a(snap);
    const y = await b(snap);
    return { expects: [...x.expects, ...y.expects], ops: [...x.ops, ...y.ops] };
  };
}
