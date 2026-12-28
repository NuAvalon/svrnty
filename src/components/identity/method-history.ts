// CUR-2 / L1c — owner method-revision log + restore-previous seam (UI glass).
import { deleteSetAsideRow, getAllContacts, getSetAsideRow, readOwedUpdates, type SealedRow } from '@/lib/identity/client-store';
import { readOwnerRow, saveOwnerRow, whenOwnerRowWritten, type OwnerRowSpec, type OwnerRowState } from '@/lib/identity/owner-data';
import { SET_ASIDE_RULES, type MethodKind, type MethodOwedOutcome, type MethodRevision } from '@/lib/identity/owner-data-rows';
import { restoreClosedLine } from './owner-data-copy';
import { forgetOwedEntries } from '@/lib/sync/owed-live';
import { derivedIdOfStoredRow } from '@/lib/trust/admit-person';
import { canonicalPersonId } from '@/lib/trust/person-id';

// ⛔ Signed monotonic ContactUpdateEnvelope + per-peer encrypt live in the crypto layer.
// Cursor may append local drafts and render history; never invent signatures
// or roll version backward on the wire (receivers reject stale-version).

export { parseMethodHistory, unionMethodHistory, type MethodKind, type MethodOwedOutcome, type MethodRevision, type MethodRevisionStatus } from '@/lib/identity/owner-data-rows';

/** The older history kept here, looked up when the owner taps "Forget who I told": null = none, undefined = couldn't look, which is never taken for either. */
export function lookForOlderHistory(ownerFingerprint: string): Promise<SealedRow | null | undefined> {
  return getSetAsideRow(ownerFingerprint, 'method-history').catch(() => undefined);
}

/**
 * "Forget who I told", with the older history that was set aside: nobody can take one entry out of a record that doesn't open, so it goes whole (said before the tap).
 * `older` is the record the question was about, undefined when we couldn't look: then nothing older is deleted, because nobody was shown that there is one.
 * null: there was none, so only the list goes.
 * Nothing older is deleted, and nobody hears "forgotten", before the owed row is clear and the sealed history holds the emptied list. 'not-written': the first write failed, so nothing was changed.
 * 'not-finished': the names are gone from the history, but a later write failed. The row stays pending, and the same Forget again ends it.
 * 'older-kept': this revision's list is gone, and the older record wasn't deleted (another one stands there now, or the delete failed).
 */
export async function forgetRecipientsAndOlder(ownerFingerprint: string, revisionId: string, older: SealedRow | null | undefined): Promise<'forgotten' | 'refused' | 'not-written' | 'not-finished' | 'older-kept'> {
  const first = await forgetRecipientsDetailed(ownerFingerprint, revisionId);
  if (first !== 'forgotten') return first;
  if (older === null) return 'forgotten';
  try {
    const done = older ? await deleteSetAsideRow(ownerFingerprint, 'method-history', older) : (await getSetAsideRow(ownerFingerprint, 'method-history')) === null;
    return done ? 'forgotten' : 'older-kept';
  } catch {
    return 'older-kept';
  }
}

export type RestorePreviousResult =
  | {
      ok: true;
      restored: MethodRevision;
      message: string;
    }
  | {
      ok: false;
      reason: 'no-previous' | 'signing-not-live' | 'empty-log' | 'not-open';
      message: string;
    };

// Held sealed at rest (client-store 'method-history' row) and in memory only while unlocked (../../lib/identity/owner-data.ts). Locked or not loaded: empty, and a
// write is refused. The old plaintext key below is moved into the sealed row on the first unlocked load, then removed.
// The old key was this prefix + the fingerprint exactly as the caller passed it, so one owner can have two case spellings (the migration finds and joins both).

export const METHOD_HISTORY_ROW: OwnerRowSpec<MethodRevision[]> = { row: 'method-history', ...SET_ASIDE_RULES['method-history'] };

/**
 * What a SEND does with its history entry, by the state of the history. 'record' it; 'skip' it when the history can't be opened here: telling people a new number is what protects
 * someone, the record of who was told is a convenience, so the update goes out, nothing is written over the row, and the owner is told; or 'wait' while it is locked or still loading.
 */
export function historyForSend(state: OwnerRowState): 'record' | 'skip' | 'wait' {
  if (state === 'ok') return 'record';
  return state === 'not-loaded' ? 'wait' : 'skip';
}

/** Load owner method-revision log (newest last). Empty while locked or not loaded. */
export function loadMethodHistory(ownerFingerprint: string): MethodRevision[] {
  if (!ownerFingerprint) return [];
  return readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).value;
}

export function nextLocalVersion(revisions: MethodRevision[]): number {
  let max = 0;
  for (const r of revisions) if (r.localVersion > max) max = r.localVersion;
  return max + 1;
}

function historyPersonKey(person: string): string {
  return canonicalPersonId(person) ?? person;
}

function sameHistoryPerson(a: string, b: string): boolean {
  return historyPersonKey(a) === historyPersonKey(b);
}

/** A sent answer stops counting when the same person was later written into a different value of the same method. */
function laterOtherValueLineNamesPerson(revisions: readonly MethodRevision[], sentIndex: number, sent: MethodRevision, person: string): boolean {
  return revisions.slice(sentIndex + 1).some((line) =>
    line.kind === sent.kind
    && line.value !== sent.value
    && line.recipientFingerprints.some((recipient) => sameHistoryPerson(recipient, person)),
  );
}

function sentOutcomeCountsForPerson(revisions: readonly MethodRevision[], index: number, revision: MethodRevision, person: string): boolean {
  return revision.owedOutcome?.result === 'sent' && !laterOtherValueLineNamesPerson(revisions, index, revision, person);
}

/** True when a same-value send for this person stands after the last other-value line that overtook the answer. */
function newerSameValueSendAfterOtherValue(
  revisions: readonly MethodRevision[],
  index: number,
  revision: MethodRevision,
  person: string,
): boolean {
  let lastOtherValueIndex = -1;
  revisions.forEach((line, lineIndex) => {
    if (
      lineIndex > index
      && line.kind === revision.kind
      && line.value !== revision.value
      && line.recipientFingerprints.some((recipient) => sameHistoryPerson(recipient, person))
    ) lastOtherValueIndex = lineIndex;
  });
  if (lastOtherValueIndex < 0) return false;
  return revisions.slice(lastOtherValueIndex + 1).some((line) =>
    line.kind === revision.kind
    && line.value === revision.value
    && line.owedOutcome === undefined
    && line.recipientFingerprints.some((recipient) => sameHistoryPerson(recipient, person)),
  );
}

/** True when this answer is newer than the line that overtook its old position, so updating there would misfile it. */
function outcomeAnswerMovesToEndForAnyPerson(
  revisions: readonly MethodRevision[],
  index: number,
  revision: MethodRevision,
  people: readonly string[],
): boolean {
  return revision.recipientFingerprints.some((person) =>
    people.some((outcomePerson) => sameHistoryPerson(person, outcomePerson))
    && laterOtherValueLineNamesPerson(revisions, index, revision, person)
    && newerSameValueSendAfterOtherValue(revisions, index, revision, person),
  );
}

/** The dialog's accepted-retry people: exact canonical ids whose sent outcome has not been overtaken by another value of the same method. */
export function acceptedAnswerPeopleForLiveCount(revisions: readonly MethodRevision[], method: string, value: string | undefined): string[] {
  const out: string[] = [];
  revisions.forEach((revision, index) => {
    if (revision.kind !== method || revision.value !== value || revision.owedOutcome?.result !== 'sent') return;
    for (const person of revision.recipientFingerprints) {
      const canonical = canonicalPersonId(person);
      if (canonical && sentOutcomeCountsForPerson(revisions, index, revision, person)) out.push(canonical);
    }
  });
  return [...new Set(out)];
}

/** Append a local draft revision (does not transmit). One atomic save: appended to the log as stored. Null when refused (locked or not loaded). */
export function appendMethodRevision(
  ownerFingerprint: string,
  input: {
    kind: MethodKind;
    value: string;
    previousValue?: string;
    recipientFingerprints?: string[];
    note?: string;
    owedOutcome?: MethodOwedOutcome;
  }
): MethodRevision | null {
  const draft = newRevision(input);
  const saved = saveOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint, (held) => [...held, { ...draft, localVersion: nextLocalVersion(held) }]);
  if (!saved.accepted) return null;
  return saved.value.find((r) => r.id === draft.id) ?? null;
}

/**
 * Append a revision and say whether the log really keeps it: true only once the sealed write has committed, false when it was refused or the write failed.
 * Never throws. A send uses it to tell the owner that the record of who was told couldn't be kept.
 */
export function recordMethodRevision(ownerFingerprint: string, input: Parameters<typeof appendMethodRevision>[1]): Promise<boolean> {
  if (appendMethodRevision(ownerFingerprint, input) === null) return Promise.resolve(false);
  return whenOwnerRowWritten(METHOD_HISTORY_ROW, ownerFingerprint); // asked in the same turn, so the last queued write is this one
}

function newRevision(input: { kind: MethodKind; value: string; previousValue?: string; recipientFingerprints?: string[]; note?: string; owedOutcome?: MethodOwedOutcome }): MethodRevision {
  const rev: MethodRevision = {
    id: `rev_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
    localVersion: 0, // set against the stored log when it is appended
    created_at: new Date().toISOString(),
    kind: input.kind,
    value: input.value.trim(),
    recipientFingerprints: input.recipientFingerprints ?? [],
    status: 'local-only',
  };
  if (input.previousValue !== undefined) rev.previousValue = input.previousValue;
  if (input.note !== undefined) rev.note = input.note;
  if (input.owedOutcome !== undefined) rev.owedOutcome = input.owedOutcome;
  return rev;
}

/**
 * Append or replace owed-outcome lines. The unit is one person and one method+value change: a later relay answer for that same unit replaces
 * the earlier line instead of growing the history with every refusal. A group give-up is the later answer for every person it covers, so it folds
 * away their earlier refusal lines for that change. The send's own record and answers for people outside it are untouched.
 */
export function upsertOwedOutcomeRevision(
  ownerFingerprint: string,
  input: {
    kind: MethodKind;
    value: string;
    recipientFingerprints: string[];
    owedOutcome: MethodOwedOutcome;
  }
): MethodRevision | null {
  const draft = newRevision(input);
  const outcome = draft.owedOutcome as MethodOwedOutcome; // required by this function's input; newRevision's type only widens it to optional
  const samePeople = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);
  let writtenRecipients = [...draft.recipientFingerprints];
  const saved = saveOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint, (held) => {
    // Sent is final until a different value of the same method is written for that person. A later give-up that names
    // a person whose sent line still counts is a give-up only for the others.
    const alreadySent = new Set(held
      .flatMap((r, index) => {
        if (r.kind !== draft.kind || r.value !== draft.value || r.owedOutcome?.result !== 'sent') return [];
        return r.recipientFingerprints.filter((person) => sentOutcomeCountsForPerson(held, index, r, person)).map(historyPersonKey);
      }));
    const effectiveRecipients = outcome.result === 'give-up'
      ? draft.recipientFingerprints.filter((person) => !alreadySent.has(historyPersonKey(person)))
      : [...draft.recipientFingerprints];
    if (outcome.result === 'give-up' && effectiveRecipients.length === 0) return null;
    const effectiveOutcome: MethodOwedOutcome = outcome.result === 'give-up' ? { ...outcome, people: effectiveRecipients.length } : outcome;
    writtenRecipients = [...effectiveRecipients];
    const covered = (r: MethodRevision): boolean => {
      if (r.kind !== draft.kind || r.value !== draft.value || r.owedOutcome === undefined) return false;
      if (samePeople(r.recipientFingerprints, effectiveRecipients)) return true;
      // A give-up is the later answer for every person it covers. It replaces their earlier per-person refusal line rather than
      // leaving one stale line beside the group outcome; every duplicate covered by the same answer is folded away.
      return outcome.result === 'give-up'
        && r.recipientFingerprints.length > 0
        && r.recipientFingerprints.every((person) => effectiveRecipients.includes(person));
    };
    const targetIndex = held.findIndex((r) => covered(r));
    // An answer belongs to the newest send of its method+value, even when the same unit has an older answer line.
    // Move it to the end only when such a newer send stands after the middle value; without one it is a late answer
    // for the old batch and stays where it was first written, so it cannot hide the newer value's sent line.
    const moveAnswerToEnd = targetIndex >= 0 && outcomeAnswerMovesToEndForAnyPerson(held, targetIndex, held[targetIndex], effectiveRecipients);
    let wrote = false;
    let suppressed = false;
    const next: MethodRevision[] = [];
    for (const [index, r] of held.entries()) {
      if (!covered(r)) { next.push(r); continue; }
      if (moveAnswerToEnd) continue; // every stale copy of the overtaken answer line goes; the current answer is appended below
      // An accepting answer is final for this method+value+person only while no different value has been written
      // for that person. A slower duplicate/refused answer from the first batch must never rewrite a still-final sent line.
      if (
        r.owedOutcome?.result === 'sent'
        && (outcome.result === 'not-sent' || outcome.result === 'give-up')
        && r.recipientFingerprints.some((person) =>
          effectiveRecipients.some((outcomePerson) => sameHistoryPerson(person, outcomePerson))
          && sentOutcomeCountsForPerson(held, index, r, person),
        )
      ) {
        next.push(r);
        suppressed = true;
        continue;
      }
      if (wrote) continue; // a duplicate line for a person this answer covers is removed, not kept as history growth
      next.push({ ...r, recipientFingerprints: [...effectiveRecipients], owedOutcome: effectiveOutcome, created_at: draft.created_at });
      wrote = true;
    }
    if (wrote || suppressed) return next;
    const answerLine = { ...draft, recipientFingerprints: [...effectiveRecipients], owedOutcome: effectiveOutcome, localVersion: nextLocalVersion(held) };
    return moveAnswerToEnd ? [...next, answerLine] : [...held, answerLine];
  });
  if (!saved.accepted) return null;
  return saved.value.find((r) => r.id === draft.id) ?? saved.value.find((r) => r.kind === draft.kind && r.value === draft.value && r.owedOutcome !== undefined && samePeople(r.recipientFingerprints, writtenRecipients)) ?? null;
}

/**
 * The people a history audience names in the owed row. History lines can hold a contact row's stored fingerprint while the owed row holds the
 * key-derived person id; the fresh book is the only honest map between them. The stored ids are kept too because outcome lines already use canonical ids.
 */
async function owedPeopleForHistoryAudience(ownerFingerprint: string, recipients: readonly string[]): Promise<string[]> {
  const wanted = new Set(recipients.map((f) => canonicalPersonId(f)).filter((f): f is string => f !== null));
  const out = new Set(wanted);
  if (wanted.size === 0) return []; // a retry after the first history write has no audience left to map, and must still finish the exact owed entries
  try {
    for (const row of await getAllContacts(ownerFingerprint)) {
      const stored = canonicalPersonId(row.fingerprint);
      if (!stored || !wanted.has(stored)) continue;
      const derived = await derivedIdOfStoredRow(row);
      if (derived) out.add(derived);
    }
  } catch (e) {
    // Forget must be exact. Without the book, stored row ids cannot be joined to canonical people,
    // so the safe outcome is not-forgotten rather than a partial clear.
    throw e instanceof Error ? e : new Error('contact book could not be read');
  }
  return [...out];
}

/**
 * Forget who was told about one change: first prove the recipient ids in EVERY line of the same method and value are written empty, marked pending rather than forgotten;
 * then clear the exact method+value entries the owed row still holds, including every person the history audience maps to; only then write the forgotten mark.
 * Nothing is sent. False means the pair did not finish; while anybody is still owed, the row neither says "forgotten" nor hides the retry.
 */
async function forgetRecipientsDetailed(ownerFingerprint: string, revisionId: string): Promise<'forgotten' | 'refused' | 'not-written' | 'not-finished'> {
  const history = readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).value;
  const revision = history.find((r) => r.id === revisionId);
  if (!revision) return 'refused';
  // Every line of this method+value change carries part of the audience: the send line, per-person answers,
  // and group give-ups. Forgetting only the tapped line would leave another recipient in the owed row.
  const allRecipients = [...new Set(history
    .filter((r) => r.kind === revision.kind && r.value === revision.value)
    .flatMap((r) => r.recipientFingerprints))];
  let people: string[];
  try {
    people = await owedPeopleForHistoryAudience(ownerFingerprint, allRecipients);
  } catch {
    return 'refused';
  }
  const owedBefore = await readOwedUpdates(ownerFingerprint).catch(() => null);
  if (owedBefore === null || owedBefore.state === 'unreadable') return 'refused';
  const accepted = saveOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint, (held) =>
    held.some((r) => r.id === revisionId)
      ? held.map((r) => {
        if (r.kind !== revision.kind || r.value !== revision.value) return r;
        const unfinished: MethodRevision = { ...r, recipientFingerprints: [], recipientsForgetPending: true as const };
        delete unfinished.recipientsForgotten;
        return unfinished;
      })
      : null,
  ).accepted;
  if (!accepted) return 'refused';
  if (!(await whenOwnerRowWritten(METHOD_HISTORY_ROW, ownerFingerprint))) return 'not-written';
  const owed = await forgetOwedEntries(ownerFingerprint, { method: revision.kind, value: revision.value, people }).catch(() => ({ unreadable: true }));
  if (owed.unreadable) return 'not-finished'; // from here on the names are already gone, so no answer may say that nothing was changed
  const finished = saveOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint, (held) =>
    held.some((r) => r.id === revisionId)
      ? held.map((r) => {
        if (r.kind !== revision.kind || r.value !== revision.value) return r;
        const done: MethodRevision = { ...r, recipientFingerprints: [], recipientsForgotten: true as const };
        delete done.recipientsForgetPending;
        return done;
      })
      : null,
  ).accepted;
  if (!finished) return 'not-finished';
  if (!(await whenOwnerRowWritten(METHOD_HISTORY_ROW, ownerFingerprint))) return 'not-finished';
  return 'forgotten';
}

export async function forgetRecipients(ownerFingerprint: string, revisionId: string): Promise<boolean> {
  return (await forgetRecipientsDetailed(ownerFingerprint, revisionId)) === 'forgotten';
}

/** Revisions that notified (or would notify) a given peer — for contact-sheet filter. */
export function revisionsForPeer(
  revisions: MethodRevision[],
  peerFingerprint: string
): MethodRevision[] {
  if (!peerFingerprint) return revisions;
  const hit = revisions.filter((r) =>
    r.recipientFingerprints.includes(peerFingerprint)
  );
  // If nothing was audience-tagged yet, show full owner log (honest empty→full).
  return hit.length > 0 ? hit : revisions;
}

/**
 * One-tap restore-previous: append a NEW local revision that re-applies the
 * prior value. Does NOT sign or deposit — the crypto layer replaces the stub body.
 *
 * Constitutional: never decreases wire version; restore = next higher revision
 * with prior field values (receivers reject rollback).
 */
export async function requestRestorePrevious(args: {
  ownerFingerprint: string;
  /** Revision to restore toward (uses its previousValue, or the prior log entry). */
  revisionId: string;
}): Promise<RestorePreviousResult> {
  // A history that is locked, still loading or can't be opened also reads as an empty list. Only an OPEN, empty one may say that there is nothing yet.
  const { state } = readOwnerRow(METHOD_HISTORY_ROW, args.ownerFingerprint);
  if (state !== 'ok') return { ok: false, reason: 'not-open', message: restoreClosedLine(state) };
  const list = loadMethodHistory(args.ownerFingerprint);
  if (list.length === 0) {
    return {
      ok: false,
      reason: 'empty-log',
      message: 'No method revisions yet — revise a contact method first.',
    };
  }
  const idx = list.findIndex((r) => r.id === args.revisionId);
  if (idx < 0) {
    return {
      ok: false,
      reason: 'no-previous',
      message: 'That revision is not in your local history.',
    };
  }
  const target = list[idx];
  const prior =
    target.previousValue !== undefined
      ? target.previousValue
      : idx > 0
        ? list[idx - 1].value
        : undefined;
  if (prior === undefined) {
    return {
      ok: false,
      reason: 'no-previous',
      message: 'No earlier value to restore for this revision.',
    };
  }

  // Local draft of the correction (UI glass).
  const restored = appendMethodRevision(args.ownerFingerprint, {
    kind: target.kind,
    value: prior,
    previousValue: target.value,
    recipientFingerprints: target.recipientFingerprints,
    note: `Restore previous (from local v${target.localVersion})`,
  });
  // Refused although it was open above: nothing was written, and the list is not empty.
  if (!restored) return { ok: false, reason: 'not-open', message: restoreClosedLine(readOwnerRow(METHOD_HISTORY_ROW, args.ownerFingerprint).state) };

  // ⛔ Crypto layer: sign ContactUpdateEnvelope at wire version+1 + encrypt-to-audience.
  return {
    ok: false,
    reason: 'signing-not-live',
    message:
      'Restored locally as a draft. Signed broadcast is not live yet.',
  };
}

/** Latest revision in the log (for “current” badge). */
export function latestRevision(
  revisions: MethodRevision[]
): MethodRevision | null {
  if (revisions.length === 0) return null;
  return revisions[revisions.length - 1];
}

export function summarizeRevision(r: MethodRevision): string {
  const val = r.value.length > 36 ? `${r.value.slice(0, 34)}…` : r.value;
  return `${r.kind}: ${val || '(empty)'}`;
}
