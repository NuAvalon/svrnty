// src/components/joiner-sheet-commit.ts
// The joiner's sheet: the ONE commit behind Accept, built from what the card screen holds. The sheet is the joiner's Admit: the person becomes a contact
// with what the sheet chose, the joiner's set (when pass exchange is live) and the confirmed lens rows, all in one transaction (joiner-accept.ts). Nothing is put
// at the Gate first and nothing is saved for later: the tap that used to do that is gone from this screen.
//
// Every outside call is injected, so a test can see exactly which arguments reach the store.
import type { ContactWriteExtra, GateArrival, SessionSnapshot } from '@/lib/identity/client-store';
import type { AdmitAnswer, AdmitDocumentInput, AdmitVisibilityFields, ExpectedVisibility } from '@/lib/contacts/pending-visibility';
import type { JoinerAcceptDeps, JoinerAcceptResult } from '@/lib/trust/joiner-accept';
import type { LensReassignPlan } from '@/lib/lenses/lens-plan';
import type { OwnerCardBag } from './identity/owner-card';
import type { SheetGo } from './joiner-sheet-accept';

/** What the screen kept of the verified card (the fields a contact is made from). */
export interface SheetCard {
  name: string;
  fingerprint: string;
  publicKey: string;
  pq: { pq_kem_public_key: string; pq_sig_public_key: string } | null;
}

/**
 * The arrival the Accept admits: the same fields the old tap wrote at the Gate. `pin` = the pin after the Gate's first-write-wins check (mergeArrivalPin), null = none.
 * Scan provenance is never "verified" (mintChannel 'remote'); `name` is already clamped by the caller (clampArrivalName).
 */
export function sheetArrival(card: SheetCard, name: string, code: string, pin: string | null, now: Date): GateArrival {
  return {
    fingerprint: card.fingerprint,
    displayName: name,
    publicKeyArmored: card.publicKey,
    epoch: 0,
    inviteNonce: code,
    mintChannel: 'remote',
    arrivedAt: now.toISOString(),
    direction: 'scanned_giver',
    ...(card.pq ? { pqKemPublicKey: card.pq.pq_kem_public_key, pqSigPublicKey: card.pq.pq_sig_public_key } : {}),
    ...(pin ? { nextAuthorityCommitment: pin } : {}),
  };
}

/** The lens change the owner confirmed on the sheet. `defaultShown` = the default lens id the sheet showed ("Apply defaults" road only: the commit pins the owner card to it). */
export interface SheetLensChoice {
  bag: OwnerCardBag;
  plan: LensReassignPlan;
  defaultShown?: string;
}

export interface SheetCommitDeps {
  accept(owner: string, peer: string, deps: JoinerAcceptDeps, lensRows?: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>): Promise<JoinerAcceptResult>;
  acceptDeps(admit: JoinerAcceptDeps['admit']): JoinerAcceptDeps;
  admit(arrival: GateArrival, visible: boolean, fields: AdmitVisibilityFields, expected: ExpectedVisibility, answer: AdmitAnswer, more?: (snap?: SessionSnapshot) => Promise<ContactWriteExtra>, document?: AdmitDocumentInput): ReturnType<JoinerAcceptDeps['admit']>;
  lensRows(owner: string, bag: OwnerCardBag, plan: LensReassignPlan, defaultShown?: string): (snap?: SessionSnapshot) => Promise<ContactWriteExtra>;
}

/**
 * The `commit` for acceptSheet: one call per attempt, with that attempt's visibility answer. `lens` null = no lens is given (Keep as it is, or nothing to give).
 * The lens rows are built again in every attempt, so a retry plans against the book as stored then.
 */
export function sheetCommit(owner: string, arrival: GateArrival, lens: SheetLensChoice | null, deps: SheetCommitDeps, document?: AdmitDocumentInput): (go: SheetGo) => Promise<JoinerAcceptResult> {
  return (go) =>
    deps.accept(
      owner,
      arrival.fingerprint,
      deps.acceptDeps((more) => document === undefined
        ? deps.admit(arrival, go.on, { name: arrival.displayName, tags: [], notes: '' }, go.expected, go.answer, more)
        : deps.admit(arrival, go.on, { name: arrival.displayName, tags: [], notes: '' }, go.expected, go.answer, more, document)),
      lens ? deps.lensRows(owner, lens.bag, lens.plan, lens.defaultShown) : undefined,
    );
}

/** How long the done screen waits for the answer's send. The send has no deadline of its own (a bare fetch can hang for minutes), and the person is already a contact. */
export const ANSWER_WAIT_MS = 15_000;

/**
 * The send's outcome, or 'not-delivered' once `ms` has passed: the done screen then says the answer didn't reach them, never that it was sent. The send itself goes on;
 * if it lands late, opening the link again sends the same set again, which the giver's side already expects.
 */
export function answerWithin<T>(send: Promise<T>, ms: number = ANSWER_WAIT_MS, timer: (fn: () => void, ms: number) => unknown = setTimeout): Promise<T | 'not-delivered'> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (v: T | 'not-delivered') => { if (!settled) { settled = true; resolve(v); } };
    timer(() => finish('not-delivered'), ms);
    send.then(finish, () => finish('not-delivered'));
  });
}

export interface TimedMeetingAnswerResult {
  state: 'sent' | 'waiting' | 'expired' | 'withheld' | 'failed';
  recordKept: boolean | 'unknown';
}

/**
 * The meeting answer's local record step is not relay time. Wait for that step itself to end (the record callback, or the
 * send ending before any record can exist); only then start the ordinary 15 second limit around the POST. A slow local
 * write therefore shows nothing final, while a relay still hanging after the record exists is honestly "waiting".
 */
export async function meetAnswerOutcomeWithin<T extends TimedMeetingAnswerResult>(
  start: (afterRecord: () => void) => Promise<T>,
  ms: number = ANSWER_WAIT_MS,
  timer: (fn: () => void, ms: number) => unknown = setTimeout,
): Promise<T> {
  let recordWritten = false;
  let markRecord!: () => void;
  const recordStep = new Promise<void>((resolve) => { markRecord = resolve; });
  const send = start(() => { recordWritten = true; markRecord(); });
  await Promise.race([recordStep, send.then(() => undefined, () => undefined)]);
  if (!recordWritten) return send;
  const outcome = await answerWithin(send, ms, timer);
  return outcome === 'not-delivered' ? { state: 'waiting', recordKept: true } as T : outcome;
}
