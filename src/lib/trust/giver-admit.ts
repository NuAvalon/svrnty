// src/lib/trust/giver-admit.ts
// M2: the giver's Admit takes the joiner's carried set out of the Gate's hold ONCE, and commits it with the contact (giverSetRows as admitWithVisibility's `more`).
// - The session epoch is captured BEFORE the hold is taken. If the commit fails, the set goes back with THAT epoch, so a lock, logout or identity switch during the attempt
//   leaves nothing held (holdCarried answers 'stale').
// - An answer already used (AnswerAlreadyUsed) is not put back: it can never be admitted, so holding it would only keep it in memory.
// - After a commit that wrote the book and the outbound list ('new', 'new-leaving'), the trust mirror is told (trust-grants.test.ts G17).
// - Nothing here reads or reports the set's contents: the pass, ids and K stay inside the hold and the store.
import { holdCarried, holdEpoch, takeHeld } from './carried-pass-hold';
import type { JoinerCarriedPass } from './joiner-response';
import { AnswerAlreadyUsed, fireTrustEvidenceChange, giverSetRows, type ContactWriteExtra, type GiverSetDecision, type SessionSnapshot } from '@/lib/identity/client-store';

export interface GiverAdmitPerson { fingerprint: string; inviteNonce: string; publicKeyArmored: string }

export interface GiverAdmitDeps {
  holdEpoch: () => number;
  takeHeld: (owner: string, nonce: string, fp: string) => JoinerCarriedPass | null;
  holdCarried: (owner: string, nonce: string, fp: string, set: JoinerCarriedPass, atEpoch: number) => unknown;
  rows: (owner: string, person: GiverAdmitPerson, set: JoinerCarriedPass | null, decided: (d: GiverSetDecision) => void, nowSeconds?: number, snap?: SessionSnapshot) => Promise<ContactWriteExtra>;
  /** Tells the trust mirror the pass lists changed (trust-grants G17: every writer of the book or the outbound list tells it). */
  evidenceChanged: (owner: string) => void;
}

const realDeps: GiverAdmitDeps = { holdEpoch, takeHeld, holdCarried, rows: giverSetRows, evidenceChanged: fireTrustEvidenceChange };

/**
 * Run the owner's Admit `write` with the giver's set rows as its `more`. `write` is the one admit call (admitWithVisibility with this `more`); its outcome is returned or thrown
 * unchanged. Returns the road the committed attempt took ('no-set' when no set was held).
 */
export async function admitWithGiverSet(
  owner: string,
  person: GiverAdmitPerson,
  write: (more: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>) => Promise<void>,
  deps: GiverAdmitDeps = realDeps,
): Promise<GiverSetDecision | null> {
  const epoch = deps.holdEpoch();
  const set = deps.takeHeld(owner, person.inviteNonce, person.fingerprint);
  let last: GiverSetDecision | null = null;
  try {
    await write((snap) => deps.rows(owner, person, set, (d) => { last = d; }, undefined, snap));
    const road = last as GiverSetDecision | null;
    if (road === 'new' || road === 'new-leaving') deps.evidenceChanged(owner); // the book and the outbound list changed ('same' and 'no-set' wrote neither)
    return road;
  } catch (err) {
    if (set && !(err instanceof AnswerAlreadyUsed)) deps.holdCarried(owner, person.inviteNonce, person.fingerprint, set, epoch);
    throw err;
  }
}
