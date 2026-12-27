// CUR-2 / L1c — owner method-revision log + restore-previous seam (UI glass).
import { deleteSetAsideRow, getSetAsideRow, type SealedRow } from '@/lib/identity/client-store';
import { readOwnerRow, saveOwnerRow, whenOwnerRowWritten, type OwnerRowSpec, type OwnerRowState } from '@/lib/identity/owner-data';
import { SET_ASIDE_RULES, type MethodKind, type MethodRevision } from '@/lib/identity/owner-data-rows';
import { restoreClosedLine } from './owner-data-copy';

// ⛔ Signed monotonic ContactUpdateEnvelope + per-peer encrypt live in the crypto layer.
// Cursor may append local drafts and render history; never invent signatures
// or roll version backward on the wire (receivers reject stale-version).

export { parseMethodHistory, unionMethodHistory, type MethodKind, type MethodRevision, type MethodRevisionStatus } from '@/lib/identity/owner-data-rows';

/** The older history kept here, looked up when the owner taps "Forget who I told": null = none, undefined = couldn't look, which is never taken for either. */
export function lookForOlderHistory(ownerFingerprint: string): Promise<SealedRow | null | undefined> {
  return getSetAsideRow(ownerFingerprint, 'method-history').catch(() => undefined);
}

/**
 * "Forget who I told", with the older history that was set aside: nobody can take one entry out of a record that doesn't open, so it goes whole (said before the tap).
 * `older` is the record the question was about, undefined when we couldn't look: then nothing older is deleted, because nobody was shown that there is one.
 * null: there was none, so only the list goes.
 * Nothing older is deleted, and nobody hears "forgotten", before the sealed history holds the emptied list. 'not-written': that write failed, so the names are still stored.
 * 'older-kept': this revision's list is gone, and the older record wasn't deleted (another one stands there now, or the delete failed).
 */
export async function forgetRecipientsAndOlder(ownerFingerprint: string, revisionId: string, older: SealedRow | null | undefined): Promise<'forgotten' | 'refused' | 'not-written' | 'older-kept'> {
  if (!forgetRecipients(ownerFingerprint, revisionId)) return 'refused';
  if (!(await whenOwnerRowWritten(METHOD_HISTORY_ROW, ownerFingerprint))) return 'not-written'; // asked in the same turn, so the last queued write is this one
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

/** Append a local draft revision (does not transmit). One atomic save: appended to the log as stored. Null when refused (locked or not loaded). */
export function appendMethodRevision(
  ownerFingerprint: string,
  input: {
    kind: MethodKind;
    value: string;
    previousValue?: string;
    recipientFingerprints?: string[];
    note?: string;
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

function newRevision(input: { kind: MethodKind; value: string; previousValue?: string; recipientFingerprints?: string[]; note?: string }): MethodRevision {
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
  return rev;
}

/**
 * Forget who was told about one revision: one sealed write that sets that revision's recipient list to [], leaving the change itself and every other
 * revision as they are. Nothing is sent. Returns false when refused (locked, not loaded, or no such revision).
 */
export function forgetRecipients(ownerFingerprint: string, revisionId: string): boolean {
  return saveOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint, (held) =>
    held.some((r) => r.id === revisionId) ? held.map((r) => (r.id === revisionId ? { ...r, recipientFingerprints: [], recipientsForgotten: true as const } : r)) : null,
  ).accepted;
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
