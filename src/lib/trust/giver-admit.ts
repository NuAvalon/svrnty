// src/lib/trust/giver-admit.ts
// M2: the giver's Admit commits the joiner's set with the contact (as admitWithVisibility's `more`). The set is the one held for the person at the moment of the commit
// (client-store heldSetAdmitRows), so a lock before the tap loses nothing and a newer answer that lands during it is the one admitted.
// - After a commit that wrote the book and the outbound list ('new', 'new-leaving'), the trust mirror is told (trust-grants.test.ts G17).
// - Admitted WITHOUT the link the answer offered: reported after the commit, person and reason only, and never for a session that has ended.
// - Nothing here reads or reports the set's contents: the pass, ids and K stay inside the store.
import { fireTrustEvidenceChange, heldSetAdmitRows, type BlockStanding, type ContactWriteExtra, type GiverSetDecision, type NoLinkReason, type SessionSnapshot } from '@/lib/identity/client-store';
import { holdEpoch, noteGateReport, type GateReport } from './carried-pass-hold';

export interface GiverAdmitPerson { fingerprint: string; publicKeyArmored: string }

export interface GiverAdmitDeps {
  rows: (owner: string, person: GiverAdmitPerson, decided: (d: GiverSetDecision, why?: NoLinkReason) => void, nowSeconds?: number, snap?: SessionSnapshot, standing?: BlockStanding) => Promise<ContactWriteExtra>;
  /** Tells the trust mirror the pass lists changed (trust-grants G17: every writer of the book or the outbound list tells it). */
  evidenceChanged: (owner: string) => void;
  report?: (r: GateReport) => void;
}

const realDeps: GiverAdmitDeps = { rows: heldSetAdmitRows, evidenceChanged: fireTrustEvidenceChange };

/**
 * Run the owner's Admit `write` with the giver's set rows as its `more`. `write` is the one admit call (admitWithVisibility with this `more`); its outcome is returned or thrown
 * unchanged. Returns the road the committed attempt took ('no-set' when no set was held).
 */
export async function admitWithGiverSet(
  owner: string,
  person: GiverAdmitPerson,
  write: (more: (snap?: SessionSnapshot, standing?: BlockStanding) => Promise<ContactWriteExtra>) => Promise<unknown>,
  deps: GiverAdmitDeps = realDeps,
): Promise<GiverSetDecision | null> {
  let last: { road: GiverSetDecision; why?: NoLinkReason } | null = null;
  const atEpoch = holdEpoch();
  await write((snap, standing) => deps.rows(owner, person, (road, why) => { last = { road, why }; }, undefined, snap, standing));
  const { road, why } = (last as { road: GiverSetDecision; why?: NoLinkReason } | null) ?? { road: null, why: undefined };
  if (why && holdEpoch() === atEpoch) (deps.report ?? noteGateReport)({ person: person.fingerprint, kind: `no-link-${why}` });
  if (road === 'new' || road === 'new-leaving') deps.evidenceChanged(owner); // the book and the outbound list changed ('same' and 'no-set' wrote neither)
  return road;
}
